"""PRA-481 - a probe that needs SSH never commits a held claim.

``dispatch_next_batch`` runs its default dispatch on a session of its own, with
the system loaded in that same session. These tests run on scratch databases
with independently committing connections.
"""

from __future__ import annotations

import time

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import object_session, sessionmaker

from app.db.models import PatchUpdateExecutionHost, System, SystemMetadata
from app.services import patch_execution_dispatch_service as dispatch
from tests.helpers.pra460_apt import AptHost
from tests.services.test_pra460_real_transactions import (  # noqa: F401; pylint: disable=unused-import
    NOON,
    _approved_manual,
    quiet,
    seed,
    sessions,
)


def _claimed_host(sessions_factory, ids):
    """A session holding a flushed, uncommitted claim on the execution's host."""
    work, execution_id = _approved_manual(sessions_factory, ids)
    run = work.query(PatchUpdateExecutionHost).one()
    run.state = dispatch.EXECUTION_HOST_STATE_RUNNING
    work.flush()
    return work, run


def _committed_state(sessions_factory):
    other = sessions_factory()
    try:
        return other.query(PatchUpdateExecutionHost.state).scalar()
    finally:
        other.close()


def test_the_dispatch_runs_on_its_own_session_with_the_system_loaded_in_it(
    sessions, monkeypatch
):
    ids = seed(sessions, "iso")
    work, run = _claimed_host(sessions, ids)
    system = work.get(System, ids["host"])
    seen = {}

    def spy(db, target, cmd):
        seen.update(
            db=db,
            target_id=target.id,
            loaded_in=object_session(target),
            same_object=target is system,
            cmd=list(cmd),
        )
        db.commit()  # the SSH service's own housekeeping commit
        return dispatch.DispatchResult(exit_code=0)

    monkeypatch.setattr(dispatch, "default_dispatch", spy)
    result = dispatch.isolated_default_dispatch(work, system, ["true"])
    assert result.exit_code == 0 and seen["cmd"] == ["true"]
    assert seen["db"] is not work
    assert seen["target_id"] == system.id and not seen["same_object"]
    assert seen["loaded_in"] is seen["db"]
    # The claim the caller still holds was not committed by that commit.
    assert _committed_state(sessions) == "pending"
    work.rollback()
    assert _committed_state(sessions) == "pending"
    work.close()


@pytest.mark.parametrize("failure", [RuntimeError("boom"), KeyboardInterrupt()])
def test_the_session_is_released_when_the_dispatch_fails(
    sessions, monkeypatch, failure
):
    ids = seed(sessions, "iso-fail")
    work, _run = _claimed_host(sessions, ids)
    system = work.get(System, ids["host"])
    opened = []

    def explode(db, _target, _cmd):
        opened.append(db)
        raise failure

    monkeypatch.setattr(dispatch, "default_dispatch", explode)
    pool = sessions.kw["bind"].pool
    held_by_caller = pool.checkedout()
    with pytest.raises(type(failure)):
        dispatch.isolated_default_dispatch(work, system, ["true"])
    assert pool.checkedout() == held_by_caller  # only the caller's connection
    work.rollback()
    work.close()


def test_a_missing_system_is_reported_unsent(sessions, monkeypatch):
    ids = seed(sessions, "iso-gone")
    work, _run = _claimed_host(sessions, ids)
    system = work.get(System, ids["host"])
    called = []
    monkeypatch.setattr(dispatch, "default_dispatch", lambda *a: called.append(a))
    other = sessions()
    other.execute(text("SET session_replication_role = replica"))
    other.execute(text("DELETE FROM systems WHERE id = :i"), {"i": ids["host"]})
    other.commit()
    other.close()
    result = dispatch.isolated_default_dispatch(work, system, ["true"])
    assert result.exit_code == -1
    assert result.error == dispatch.ERROR_CODE_TRANSPORT_UNAVAILABLE
    assert called == []
    work.rollback()
    work.close()


def test_an_exhausted_pool_refuses_at_the_timeout_and_keeps_the_claim_usable(
    sessions, monkeypatch
):
    """The probe needs a second connection while the caller holds one. When none
    is free the wait ends at the pool timeout with an error, which a probe
    records as a failed check; the caller's claim is intact."""
    ids = seed(sessions, "iso-pool")
    small = create_engine(
        sessions.kw["bind"].url, pool_size=1, max_overflow=0, pool_timeout=1
    )
    try:
        work = sessionmaker(bind=small)()
        system = work.get(System, ids["host"])
        monkeypatch.setattr(
            dispatch, "default_dispatch", lambda *a: pytest.fail("must not run")
        )
        begun = time.monotonic()
        with pytest.raises(Exception) as caught:  # pylint: disable=broad-except
            dispatch.isolated_default_dispatch(work, system, ["true"])
        assert "timeout" in type(caught.value).__name__.lower()
        assert 0.8 <= time.monotonic() - begun < 10
        assert work.execute(text("SELECT 1")).scalar() == 1
        work.rollback()
        work.close()
        assert small.pool.checkedout() == 0
    finally:
        small.dispose()


def test_a_caller_supplied_dispatch_is_used_as_it_is(sessions, monkeypatch):
    """Only the default callable is isolated; an injected one is not wrapped."""
    ids = seed(sessions, "iso-custom")
    work, execution_id = _approved_manual(sessions, ids)
    isolated = []
    monkeypatch.setattr(
        dispatch, "isolated_default_dispatch", lambda *a: isolated.append(a)
    )
    calls = []

    def custom(system, cmd):
        calls.append((system.id, list(cmd)))
        return dispatch.DispatchResult(exit_code=0)

    dispatch.dispatch_next_batch(
        work, execution_id, actor_user_id=ids["admin"], dispatch_callable=custom
    )
    assert isolated == [] and calls
    work.close()


def test_a_session_bound_to_one_open_connection_is_isolated_on_its_engine(
    sessions, monkeypatch
):
    """The caller's claim sits in a transaction on one open connection. The probe
    runs on a different connection from the same engine, and its commit neither
    sees nor persists that claim."""
    ids = seed(sessions, "iso-conn")
    _work, _execution = _approved_manual(sessions, ids)
    _work.close()
    seen = {}

    def spy(db, target, cmd):
        seen["db"] = db
        seen["target_id"] = target.id
        seen["claim_visible"] = (
            db.query(PatchUpdateExecutionHost.state).scalar() == "running"
        )
        db.commit()
        return dispatch.DispatchResult(exit_code=0)

    monkeypatch.setattr(dispatch, "default_dispatch", spy)
    engine = sessions.kw["bind"]
    with engine.connect() as connection:
        outer = connection.begin()
        held = sessionmaker(bind=connection)()
        held.query(PatchUpdateExecutionHost).one().state = "running"
        held.flush()
        system = held.get(System, ids["host"])
        result = dispatch.isolated_default_dispatch(held, system, ["true"])
        assert result.exit_code == 0 and seen["target_id"] == ids["host"]
        assert seen["db"].get_bind() is engine  # not the caller's connection
        assert seen["claim_visible"] is False  # the claim is not committed
        assert _committed_state(sessions) == "pending"
        held.close()
        outer.rollback()
    assert _committed_state(sessions) == "pending"


@pytest.mark.parametrize(
    "change",
    [
        lambda s, i: setattr(s.get(System, i), "hostname", "renamed.example"),
        lambda s, i: setattr(s.get(System, i), "transport_preference", "agent"),
        lambda s, i: setattr(s.get(System, i), "ip_address", "10.255.255.1"),
        lambda s, i: setattr(
            s.query(SystemMetadata).filter_by(system_id=i).one(), "ssh_port", 2222
        ),
    ],
    ids=["hostname", "route", "address", "ssh_port"],
)
def test_a_target_that_changed_since_the_claim_is_refused_unsent_not_rebound(
    sessions, monkeypatch, change
):
    ids = seed(sessions, "iso-moved")
    work, _run = _claimed_host(sessions, ids)
    system = work.get(System, ids["host"])
    assert system.system_metadata.ssh_port == 22  # read at the claim
    called = []
    monkeypatch.setattr(dispatch, "default_dispatch", lambda *a: called.append(a))
    other = sessions()
    change(other, ids["host"])
    other.commit()
    other.close()
    result = dispatch.isolated_default_dispatch(work, system, ["true"])
    assert result.exit_code == -1
    assert result.error == dispatch.ERROR_CODE_TRANSPORT_UNAVAILABLE
    assert called == []
    work.rollback()
    work.close()


def test_only_the_candidate_probes_are_isolated_and_the_send_stays_on_the_claim(
    sessions, monkeypatch
):
    ids = seed(sessions, "iso-split")
    work, execution_id = _approved_manual(sessions, ids)
    apt = AptHost(work)
    used = []

    def record(db, system, cmd):
        used.append((list(cmd)[:2], db))
        return apt(db, system, cmd)

    monkeypatch.setattr(dispatch, "default_dispatch", record)
    summary = dispatch.dispatch_next_batch(
        work, execution_id, actor_user_id=ids["admin"], clock=lambda: NOON
    )
    assert summary.no_pending is False
    probes = [db for cmd, db in used if cmd[0] in ("apt-mark", "apt-cache")]
    sends = [db for cmd, db in used if cmd[0] not in ("apt-mark", "apt-cache")]
    assert probes and all(db is not work for db in probes)
    assert len(sends) == 1 and sends[0] is work
    work.close()


def test_the_validated_target_survives_a_bookkeeping_commit_on_the_probe_session(
    sessions, monkeypatch
):
    """The SSH service commits while it connects. What was validated stays what
    the rest of that probe uses, even if the stored row moves meanwhile."""
    ids = seed(sessions, "iso-stable")
    work, _run = _claimed_host(sessions, ids)
    system = work.get(System, ids["host"])
    validated = (system.hostname, system.system_metadata.ssh_port)
    seen = {}

    def spy(db, target, _cmd):
        other = sessions()
        other.get(System, target.id).hostname = "moved.example"
        other.commit()
        other.close()
        db.commit()  # the SSH service's own housekeeping commit
        seen["after"] = (target.hostname, target.system_metadata.ssh_port)
        seen["expired"] = set(inspect(target).expired_attributes)
        return dispatch.DispatchResult(exit_code=0)

    monkeypatch.setattr(dispatch, "default_dispatch", spy)
    result = dispatch.isolated_default_dispatch(work, system, ["true"])
    assert result.exit_code == 0
    assert seen["after"] == validated and seen["expired"] == set()
    work.rollback()
    work.close()
