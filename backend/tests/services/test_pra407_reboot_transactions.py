"""PRA-407: reboot sends, verdicts and schedule changes on real, independently
committing connections.

The shared ``db`` fixture runs a test inside one outer transaction, which hides
what another connection can see between two commits. These tests run the real
services on a scratch database at the migration head, with separate sessions and
threads. No test reaches a host: every transport is a fake.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from app.db.access_models import AuditEvent
from app.db.models import (
    MaintenanceWindow,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionReboot,
    Role,
    System,
)
from app.services import (
    audit_event_service,
    patch_reboot_automation,
    patch_reboot_batch,
    patch_reboot_dispatch_service,
    patch_reboot_operator_service,
    patch_reboot_service,
    patch_reboot_settings,
    patch_reboot_verify_service,
)
from app.services.patch_reboot_operator_service import Operator
from tests.conftest import _make_user
from tests.helpers.reboots import (
    FakeHosts,
    completed_run,
    fake_ssh,
    make_hosts,
    still_running,
)

BACKEND = Path(__file__).resolve().parents[2]


class _Interrupted(BaseException):
    """Stands for the process ending: nothing after it runs."""


def _admin_engine():
    base = make_url(os.environ["DATABASE_URL"])
    return base, create_engine(
        base.set(database="postgres"), isolation_level="AUTOCOMMIT"
    )


@pytest.fixture(scope="module")
def template():
    """A scratch database migrated to head, copied once for each test."""
    base, admin = _admin_engine()
    name = f"pra407_tx_{uuid.uuid4().hex[:8]}"
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        url = base.set(database=name).render_as_string(hide_password=False)
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=BACKEND,
            env={**os.environ, "DATABASE_URL": url},
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
        assert result.returncode == 0, result.stderr[-2000:]
        yield name
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture
def sessions(template, monkeypatch):
    """Sessions on a fresh copy of the template. Each call to the factory is an
    independent connection that really commits."""
    base, admin = _admin_engine()
    name = f"{template}_{uuid.uuid4().hex[:6]}"
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}" TEMPLATE "{template}"'))
    engine = create_engine(
        base.set(database=name).render_as_string(hide_password=False), pool_size=10
    )
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    # Events written outside a caller's session belong to the same database.
    monkeypatch.setattr(audit_event_service, "SessionLocal", factory)
    try:
        yield factory
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def _run(sessions, label, count=2, **kwargs):
    """A committed run with ``count`` due reboots."""
    with sessions() as db:
        role = db.query(Role).filter_by(name="admin").first()
        if role is None:
            role = Role(name="admin", description="admin")
            db.add(role)
            db.flush()
        user = _make_user(db, {"admin": role}, f"admin-{label}", ["admin"])
        db.commit()
        execution, rows, window, _ = completed_run(
            db, user, make_hosts(db, count, label=label), label=label, **kwargs
        )
        return SimpleNamespace(
            execution_id=execution.id,
            row_ids=sorted(r.id for r in rows),
            window_id=window.id,
            operator=Operator(user_id=user.id, username=user.username),
        )


def _row(sessions, row_id) -> PatchUpdateExecutionReboot:
    with sessions() as db:
        return db.get(PatchUpdateExecutionReboot, row_id)


def _batch(sessions, execution_id):
    with sessions() as db:
        return patch_reboot_batch.view(patch_reboot_batch.control_for(db, execution_id))


def _pause_events(sessions) -> int:
    with sessions() as db:
        return (
            db.query(AuditEvent)
            .filter(AuditEvent.action == patch_reboot_batch.AUDIT_BATCH_PAUSED)
            .count()
        )


def _later(seconds: int):
    return lambda: datetime.utcnow() + timedelta(seconds=seconds)


def _work(sessions, row_id, fake, clock=datetime.utcnow, **seams):
    with sessions() as db:
        patch_reboot_automation.process_row(
            db, row_id, **{**fake.seams(clock), **seams}
        )


def _failing_step(sessions, run, stage):
    """The step in which the first reboot of ``run`` fails: its send, or the
    last verification of one that was sent."""
    fake = FakeHosts()
    fake.reboots = False
    if stage == "send":
        fake.signal, fake.exit_code = "non_zero", 1
        return fake, datetime.utcnow
    _work(sessions, run.row_ids[0], fake)
    assert _row(sessions, run.row_ids[0]).state == "rebooting"
    return fake, _later(patch_reboot_settings.timeout_seconds() + 5)


def _waits_for_a_lock(sessions, thread, seconds=20) -> bool:
    deadline = time.monotonic() + seconds
    with sessions() as probe:
        while thread.is_alive() and time.monotonic() < deadline:
            waiting = probe.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity WHERE "
                    "datname = current_database() AND wait_event_type = 'Lock'"
                )
            ).scalar()
            probe.rollback()
            if waiting:
                return True
            time.sleep(0.05)
    return False


# ---------------------------------------------------------------------------
# A failure and its pause
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("stage", ["send", "verification"])
def test_no_other_host_is_claimed_between_a_failure_and_its_pause(
    sessions, monkeypatch, stage
):
    run = _run(sessions, f"atomic-{stage}", threshold=0)
    first, second = run.row_ids
    fake, clock = _failing_step(sessions, run, stage)
    others = FakeHosts()
    competing = {}
    errors = []

    def send_second():
        try:
            _work(sessions, second, others)
        except BaseException as exc:  # pylint: disable=broad-except
            errors.append(exc)

    real = patch_reboot_batch.threshold_breach

    def breach(db, execution):
        if not competing:
            # The failure is written and the pause is about to be decided.
            thread = threading.Thread(target=send_second, daemon=True)
            competing["thread"] = thread
            thread.start()
            competing["waited"] = _waits_for_a_lock(sessions, thread)
        return real(db, execution)

    monkeypatch.setattr(patch_reboot_batch, "threshold_breach", breach)
    _work(sessions, first, fake, clock)
    competing["thread"].join(30)

    assert not competing["thread"].is_alive() and errors == []
    assert competing["waited"] is True
    assert others.sent == []
    assert _row(sessions, first).state == "failed"
    held = _row(sessions, second)
    assert held.state == "scheduled" and held.started_at is None
    assert held.decision_details["dispatch_hold"]["code"] == (
        "reboot_failure_threshold_exceeded"
    )
    assert _batch(sessions, run.execution_id)["source"] == "threshold"
    assert _pause_events(sessions) == 1


@pytest.mark.parametrize("stage", ["send", "verification"])
def test_a_stop_before_the_failure_commits_leaves_it_to_be_verified(
    sessions, monkeypatch, stage
):
    run = _run(sessions, f"before-{stage}", threshold=0)
    first, second = run.row_ids
    fake, clock = _failing_step(sessions, run, stage)

    def dies(*_args, **_kwargs):
        raise _Interrupted()

    with monkeypatch.context() as stopping:
        # The failure and the pause are written; nothing is committed yet.
        stopping.setattr(patch_reboot_batch, "_audit", dies)
        with pytest.raises(_Interrupted):
            _work(sessions, first, fake, clock)

    row = _row(sessions, first)
    assert row.state == ("rebooting" if stage == "send" else "verifying")
    assert row.verified_at is None
    assert _batch(sessions, run.execution_id)["state"] == "active"
    assert _pause_events(sessions) == 0

    with sessions() as db:
        patch_reboot_verify_service.release_abandoned_claims(db, run.execution_id)
    _work(sessions, first, fake, _later(patch_reboot_settings.timeout_seconds() + 60))
    assert _row(sessions, first).state == "failed"
    assert _batch(sessions, run.execution_id)["source"] == "threshold"

    others = FakeHosts()
    _work(sessions, second, others)
    assert others.sent == []


@pytest.mark.parametrize("stage", ["send", "verification"])
def test_a_stop_after_the_failure_commits_keeps_the_pause(sessions, monkeypatch, stage):
    run = _run(sessions, f"after-{stage}", threshold=0)
    first, second = run.row_ids
    fake, clock = _failing_step(sessions, run, stage)

    def dies(**_kwargs):
        raise _Interrupted()

    module = (
        patch_reboot_dispatch_service
        if stage == "send"
        else patch_reboot_verify_service
    )
    with monkeypatch.context() as stopping:
        stopping.setattr(module, "_emit_audit", dies)
        with pytest.raises(_Interrupted):
            _work(sessions, first, fake, clock)

    assert _row(sessions, first).state == "failed"
    assert _batch(sessions, run.execution_id)["source"] == "threshold"
    assert _pause_events(sessions) == 1
    others = FakeHosts()
    _work(sessions, second, others)
    assert others.sent == []


# ---------------------------------------------------------------------------
# A schedule changed while a due send is under way
# ---------------------------------------------------------------------------


def _soon() -> datetime:
    return (datetime.utcnow() + timedelta(minutes=30)).replace(microsecond=0)


def _reschedule(sessions, run, row_id, target):
    with sessions() as db:
        patch_reboot_operator_service.reschedule(
            db,
            run.execution_id,
            row_id,
            run.operator,
            reason="later",
            scheduled_for_at=target,
        )


def _assert_unsent_at(sessions, row_id, target):
    row = _row(sessions, row_id)
    assert (row.state, row.scheduled_for_at) == ("scheduled", target)
    assert row.started_at is None and row.attempt_count == 0
    assert "dispatch_hold" not in row.decision_details


def test_a_reschedule_after_the_worker_picked_the_row_holds_until_send_now(
    sessions, monkeypatch
):
    run = _run(sessions, "resched-worker", count=1)
    [row_id] = run.row_ids
    target = _soon()
    fake = FakeHosts()
    real = patch_reboot_dispatch_service.build_send_request

    def build(*args, **kwargs):
        _reschedule(sessions, run, row_id, target)
        return real(*args, **kwargs)

    with monkeypatch.context() as interleaved:
        interleaved.setattr(patch_reboot_dispatch_service, "build_send_request", build)
        _work(sessions, row_id, fake)

    assert fake.sent == []
    _assert_unsent_at(sessions, row_id, target)

    # An operator asking for it now still passes over the schedule.
    with sessions() as db:
        result = patch_reboot_operator_service.dispatch_now(
            db,
            run.execution_id,
            row_id,
            run.operator,
            reason="now after all",
            dispatch_callable=fake.dispatch,
            facts_callable=fake.facts,
        )
    assert result.state == "rebooting" and len(fake.sent) == 1


def test_a_reschedule_during_send_due_reboots_holds_the_later_host(sessions):
    run = _run(sessions, "resched-batch")
    first, second = run.row_ids
    target = _soon()
    fake = FakeHosts()

    def dispatch(system, cmd):
        if not fake.sent:
            _reschedule(sessions, run, second, target)
        return fake.dispatch(system, cmd)

    with sessions() as db:
        summary = patch_reboot_dispatch_service.dispatch_due_reboots(
            db,
            run.execution_id,
            actor_user_id=run.operator.user_id,
            dispatch_callable=dispatch,
            facts_callable=fake.facts,
        )

    assert summary.dispatched_count == 1 and len(fake.sent) == 1
    assert _row(sessions, first).state == "rebooting"
    _assert_unsent_at(sessions, second, target)


def test_a_schedule_moved_while_the_host_is_read_is_seen_by_the_claim(sessions):
    run = _run(sessions, "resched-read", count=1)
    [row_id] = run.row_ids
    target = _soon()
    fake = FakeHosts()

    def facts(db, system):
        with sessions() as other:
            other.get(PatchUpdateExecutionReboot, row_id).scheduled_for_at = target
            other.commit()
        return fake.facts(db, system)

    _work(sessions, row_id, fake, facts_callable=facts)

    assert fake.sent == []
    _assert_unsent_at(sessions, row_id, target)


def test_a_reschedule_after_a_send_was_held_is_not_moved(sessions, monkeypatch):
    run = _run(sessions, "resched-roll", count=1)
    [row_id] = run.row_ids
    closed = datetime.utcnow() + timedelta(hours=6)
    with sessions() as db:
        window = db.get(MaintenanceWindow, run.window_id)
        opening = patch_reboot_service.next_window_start(window, now=closed)
    target = opening + timedelta(days=1, minutes=30)
    fake = FakeHosts()
    real = patch_reboot_automation._roll_to_next_window

    def roll(db, held_id, *, now):
        _reschedule(sessions, run, held_id, target)
        real(db, held_id, now=now)

    monkeypatch.setattr(patch_reboot_automation, "_roll_to_next_window", roll)
    _work(sessions, row_id, fake, lambda: closed)

    row = _row(sessions, row_id)
    assert fake.sent == []
    assert row.scheduled_for_at == target


def test_evidence_changed_while_the_host_is_read_stops_the_claim(sessions):
    def needed(_system, _argv):
        return {"exit_code": 0, "stdout": "PRAXIS_REBOOT_PROBE=true"}

    run = _run(
        sessions,
        "evidence-claim",
        count=1,
        reboot_policy="if_required",
        evidence_runner=needed,
    )
    [row_id] = run.row_ids
    fake = FakeHosts()

    def facts(db, system):
        with sessions() as other:
            row = other.get(PatchUpdateExecutionReboot, row_id)
            details = dict(row.decision_details)
            details["reboot_evidence"] = {
                **details["reboot_evidence"],
                "source": "none",
            }
            row.decision_details = details
            other.commit()
        return fake.facts(db, system)

    _work(sessions, row_id, fake, facts_callable=facts)

    row = _row(sessions, row_id)
    assert fake.sent == [] and row.started_at is None
    assert row.decision_details["dispatch_hold"]["code"] == "reboot_evidence_unknown"


# ---------------------------------------------------------------------------
# Changes made between the claim and the command
# ---------------------------------------------------------------------------


def _set_host_state(sessions, row_id, state):
    with sessions() as db:
        row = db.get(PatchUpdateExecutionReboot, row_id)
        host = db.get(PatchUpdateExecutionHost, row.execution_host_id)
        host.state = state
        host.completed_at = None if state == "pending" else datetime.utcnow()
        db.commit()


def _running_wave(sessions, label):
    """A run still under way whose first wave has finished."""
    run = _run(sessions, label, count=2)
    with sessions() as db:
        execution = db.get(PatchUpdateExecution, run.execution_id)
        rows = [db.get(PatchUpdateExecutionReboot, i) for i in run.row_ids]
        still_running(db, execution, rows, waiting=1)
    _set_host_state(sessions, run.row_ids[1], "succeeded")
    return run


def test_the_claim_sees_a_wave_that_is_no_longer_complete(sessions):
    run = _running_wave(sessions, "claim-wave")
    first, other = run.row_ids
    fake = FakeHosts()

    def facts(db, system):
        # After the first check, another host of the wave is waiting again.
        _set_host_state(sessions, other, "pending")
        return fake.facts(db, system)

    _work(sessions, first, fake, facts_callable=facts)

    row = _row(sessions, first)
    assert fake.sent == [] and row.started_at is None
    assert row.decision_details["dispatch_hold"]["code"] == "reboot_phase_not_ready"


@pytest.mark.parametrize("change", ["wave", "evidence"])
def test_a_change_while_the_session_opens_stops_the_command(
    sessions, monkeypatch, change
):
    def needed(_system, _argv):
        return {"exit_code": 0, "stdout": "PRAXIS_REBOOT_PROBE=true"}

    if change == "wave":
        run = _running_wave(sessions, "open-wave")
        code = "reboot_phase_not_ready"
    else:
        run = _run(
            sessions,
            "open-evidence",
            count=2,
            reboot_policy="if_required",
            evidence_runner=needed,
        )
        code = "reboot_evidence_unknown"
    first, other = run.row_ids

    with sessions() as db:
        hosts = [
            db.get(System, db.get(PatchUpdateExecutionReboot, i).system_id_snapshot)
            for i in (first, other)
        ]
        wire = fake_ssh(monkeypatch, db, hosts)

    def connecting():
        if change == "wave":
            _set_host_state(sessions, other, "pending")
            return
        with sessions() as db:
            row = db.get(PatchUpdateExecutionReboot, first)
            details = dict(row.decision_details)
            details["reboot_evidence"] = {**details["reboot_evidence"], "exit_code": 1}
            row.decision_details = details
            db.commit()

    wire.connecting = connecting
    with sessions() as db:
        patch_reboot_automation.process_row(db, first, facts_callable=FakeHosts().facts)

    row = _row(sessions, first)
    assert wire.commands == []
    assert (row.state, row.started_at, row.attempt_count) == ("scheduled", None, 0)
    assert row.decision_details["dispatch_hold"]["code"] == code
