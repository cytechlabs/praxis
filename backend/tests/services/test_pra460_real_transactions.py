"""PRA-460 - transaction boundaries on real, independently committing connections.

The shared ``db`` fixture runs a test inside one outer transaction, which hides
whether work was committed before an effect or visible to another connection.
These tests run the real services on a scratch database at the migration head,
with separate sessions and threads, so a claim that was only flushed, an
association written from a stale read, or a reservation that was not
transactional would show.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from app.db.models import (
    Distro,
    PatchPolicy,
    PatchRemediationItem,
    PatchRemediationRule,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdatePlan,
    Role,
    SystemMetadata,
    User,
)
from app.services import patch_advisory_service as svc
from app.services import patch_execution_dispatch_service as dispatch
from app.services import patch_execution_service as executions
from app.services import patch_remediation_reconcile_service as recon
from app.services import patch_remediation_rules_service as rules
from app.services import patch_remediation_service as rem
from app.services import patch_update_plan_service as plans
from app.services.advisory_feeds import sync as feed_sync
from tests.conftest import _make_user
from tests.helpers.enrichment_lab import Lab
from tests.helpers.pra460_apt import AptHost
from tests.services.test_pra207_patch_findings import GLIBC, advisory, compute, listing

BACKEND = Path(__file__).resolve().parents[2]
FIXED = "2.36-9+deb12u3"


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    # No test reaches a host: fresh inventory is collected only where a test says so.
    monkeypatch.setattr(recon, "request_evidence", lambda *_a, **_k: False)
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    for module in (feed_sync, svc, rem, recon, plans, dispatch, executions):
        monkeypatch.setattr(module, "safe_emit", lambda **kw: None)


@pytest.fixture
def sessions():
    """Sessions on a scratch database migrated to head. Each call to the factory
    is an independent connection that really commits."""
    base = make_url(os.environ["DATABASE_URL"])
    name = f"pra460_tx_{uuid.uuid4().hex[:8]}"
    admin = create_engine(base.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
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
    engine = create_engine(url, pool_size=10)
    try:
        yield sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


class Crash(BaseException):
    """The process dying: not an error the dispatcher can catch."""


def seed(sessions, suffix, count=1):
    """A committed Debian host with a fixable CVE, a policy and an operator."""
    s = sessions()
    roles = {}
    for role in ("admin", "maintainer"):
        row = s.query(Role).filter_by(name=role).first() or Role(
            name=role, description=role
        )
        s.add(row)
        s.flush()
        roles[role] = row
    admin = _make_user(s, roles, f"admin-{suffix}", ["admin"])
    distro = Distro(
        name=f"Debian-{suffix}",
        version="12",
        release_date=datetime(2023, 6, 10).date(),
        end_of_life_date=datetime(2028, 6, 10).date(),
    )
    s.add(distro)
    s.flush()
    lab = Lab(s, distro)
    advisory(s, GLIBC, f"DSA-{suffix}", "libc6", FIXED)
    extra = []
    for n in range(count):
        host = lab.host(f"tx-{suffix}-{n}", "debian", "12")
        package = lab.deb(host, "libc6", "2.36-9+deb12u1", source="libc6")
        compute(s, host)
        listing(s, host, package, FIXED)
        s.add(SystemMetadata(system_id=host.id, connection_status="connected"))
        extra.append(host.id)
    s.add(
        PatchPolicy(
            slug=f"p-{suffix}",
            name="p",
            scope_kind="security_only",
            scope_packages=[],
            reboot_policy="never",
            rollout_cadence="immediate",
            failure_policy="continue",
            requires_approval=False,
            required_approvals=1,
            enabled=True,
            is_fleet_default=True,
            created_by=admin.id,
        )
    )
    s.commit()
    ids = {
        "host": extra[0],
        "hosts": extra,
        "package": package.id,
        "admin": admin.id,
    }
    s.close()
    return ids


def test_the_claim_and_intent_are_committed_before_the_remote_call_and_survive_a_crash(
    sessions, monkeypatch
):
    ids = seed(sessions, "crash")
    work = sessions()
    proposals = [
        p
        for p in rem.build_proposals(work, {ids["host"]})
        if p["state"] == "proposable"
    ]
    staged = rem.stage_proposals(
        work,
        proposals,
        origin="manual",
        actor=type("A", (), {"id": ids["admin"], "username": "a"})(),
    )
    plan_id = staged["plans"][0].id
    plans.approve_directly(work, plan_id, actor_user_id=ids["admin"])
    execution_id = executions.start_execution(
        work, plan_id=plan_id, actor_user_id=ids["admin"]
    ).id
    work.commit()

    remote = []
    seen = {}

    def submit(_db, _system, cmd):
        remote.append(list(cmd))
        other = sessions()  # a different connection, as another worker would be
        try:
            run = other.query(PatchUpdateExecutionHost).one()
            seen["state"], seen["intent"] = run.state, run.mutation_intent
        finally:
            other.close()
        raise Crash()

    monkeypatch.setattr(dispatch, "default_dispatch", AptHost(work, submit))
    with pytest.raises(Crash):
        dispatch.dispatch_next_batch(work, execution_id, actor_user_id=ids["admin"])
    work.rollback()
    work.close()
    # Another connection already saw the committed claim and intent at the moment
    # of submission, so the crash lost nothing.
    assert seen["state"] == "running"
    assert seen["intent"]["argv"] == remote[0]

    after = sessions()  # the restarted worker
    summary = dispatch.dispatch_next_batch(
        after, execution_id, actor_user_id=ids["admin"]
    )
    assert summary.no_pending is True and len(remote) == 1
    execution = (
        after.get(PatchUpdatePlan, plan_id)
        and after.query(executions.PatchUpdateExecution).one()
    )
    later = datetime.utcnow() + timedelta(hours=1)
    assert recon.reconcile_interrupted(after, execution, now=later)[0]["state"] == (
        "unresolved"
    )
    package = after.get(rem.Package, ids["package"])
    package.installed_version = FIXED
    package.last_audited = datetime.utcnow() + timedelta(seconds=5)
    after.commit()
    settled = recon.reconcile_interrupted(after, execution, now=later)
    assert settled[0]["state"] == "succeeded" and len(remote) == 1
    after.close()


def test_rules_attached_at_once_from_separate_connections_are_all_kept(sessions):
    ids = seed(sessions, "attach")
    s = sessions()
    proposals = [
        p for p in rem.build_proposals(s, {ids["host"]}) if p["state"] == "proposable"
    ]
    item = rem.stage_proposals(
        s,
        proposals,
        origin="manual",
        actor=type("A", (), {"id": ids["admin"], "username": "a"})(),
    )["items"][0]
    item_id = item.id
    s.close()
    barrier = threading.Barrier(8)
    errors = []

    def attach(rule_id):
        local = sessions()
        try:
            row = local.get(
                PatchRemediationItem, item_id
            )  # read before the others write
            barrier.wait(timeout=30)
            rem.attach_rule(local, row, rule_id)
        except Exception as exc:  # pylint: disable=broad-except
            errors.append(exc)
        finally:
            local.close()

    threads = [threading.Thread(target=attach, args=(n,)) for n in range(101, 109)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert errors == []
    check = sessions()
    assert check.get(PatchRemediationItem, item_id).rule_ids == list(range(101, 109))
    check.close()


def test_two_writers_staging_the_same_change_create_one_item_and_one_plan(sessions):
    ids = seed(sessions, "race")
    barrier = threading.Barrier(2)
    outcomes = []
    errors = []

    def stage():
        local = sessions()
        try:
            proposals = [
                p
                for p in rem.build_proposals(local, {ids["host"]})
                if p["state"] == "proposable"
            ]
            barrier.wait(timeout=30)  # both saw it proposable
            outcomes.append(
                rem.stage_proposals(
                    local,
                    proposals,
                    origin="manual",
                    actor=type("A", (), {"id": ids["admin"], "username": "a"})(),
                )
            )
        except Exception as exc:  # pylint: disable=broad-except
            errors.append(exc)
        finally:
            local.close()

    threads = [threading.Thread(target=stage) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    assert errors == []
    check = sessions()
    assert (
        check.query(PatchRemediationItem).filter_by(system_id=ids["host"]).count() == 1
    )
    assert check.query(PatchUpdatePlan).count() == 1
    assert sorted(len(o["items"]) for o in outcomes) == [0, 1]
    item = check.query(PatchRemediationItem).filter_by(system_id=ids["host"]).one()
    assert item.plan_id is not None and item.plan_host_id is not None
    check.close()


def test_concurrent_dispatches_never_exceed_max_parallel_and_count_running_hosts(
    sessions, monkeypatch
):
    """Independent connections dispatching the same execution at once must not
    together run more hosts than the wave allows, and a host already running
    counts against the limit."""
    ids = seed(sessions, "cap", count=4)
    work = sessions()
    proposals = [
        p
        for p in rem.build_proposals(work, set(ids["hosts"]))
        if p["state"] == "proposable"
    ]
    plan_id = rem.stage_proposals(
        work,
        proposals,
        origin="manual",
        actor=type("A", (), {"id": ids["admin"], "username": "a"})(),
    )["plans"][0].id
    plans.approve_directly(work, plan_id, actor_user_id=ids["admin"])
    execution_id = executions.start_execution(
        work, plan_id=plan_id, actor_user_id=ids["admin"], max_parallel_per_wave=2
    ).id
    first = (
        work.query(PatchUpdateExecutionHost)
        .order_by(PatchUpdateExecutionHost.id)
        .first()
    )
    first.state = "running"  # already running before either dispatcher starts
    first.started_at = datetime.utcnow()
    work.commit()
    work.close()

    gate = threading.Barrier(3)
    live = {"now": 0, "peak": 0}
    lock = threading.Lock()

    def slow_install(_db, _system, _argv):
        with lock:
            live["now"] += 1
            live["peak"] = max(live["peak"], live["now"])
        threading.Event().wait(0.5)  # the host stays busy while the other asks
        with lock:
            live["now"] -= 1
        return dispatch.DispatchResult(exit_code=0)

    monkeypatch.setattr(dispatch, "default_dispatch", AptHost(None, slow_install))
    errors = []

    def dispatcher():
        local = sessions()
        try:
            gate.wait(timeout=30)
            dispatch.dispatch_next_batch(
                local, execution_id, actor_user_id=ids["admin"]
            )
        except Exception as exc:  # pylint: disable=broad-except
            errors.append(exc)
        finally:
            local.close()

    threads = [threading.Thread(target=dispatcher) for _ in range(2)]
    for t in threads:
        t.start()
    gate.wait(timeout=30)
    for t in threads:
        t.join(timeout=120)
    assert errors == []
    # One host was already running, so at most one more may run at once.
    assert live["peak"] <= 1, live
    check = sessions()
    states = [r.state for r in check.query(PatchUpdateExecutionHost)]
    assert states.count("running") + states.count("succeeded") <= 3, states
    assert states.count("pending") >= 1, states
    check.close()


# -- rule edit and enable are serialized across sessions -------------------------------------


def _rule_in(sessions, ids, name="serial"):

    s = sessions()
    admin = s.get(User, ids["admin"])
    rule = rules.create_rule(
        s,
        actor=admin,
        caller_scope=None,
        name=name,
        description=None,
        mode="dispatch",
        scope_kind="all",
        scope_id=None,
        criteria={"cve_ids": [GLIBC]},
    )
    token = rules.preview(s, rule, scope=None, actor=admin)["confirmation"]
    s.commit()
    return s, rule.id, token


@pytest.mark.parametrize("holder", ["editor", "enabler"])
def test_two_sessions_cannot_enable_an_unpreviewed_edit_whichever_runs_first(
    sessions, monkeypatch, holder
):
    """The edit and the enable of one rule are serialized on its row. Whoever
    holds the lock is slowed down while the other waits; the outcome must be the
    same either way: the rule never ends up enabled with a definition nobody
    previewed."""

    ids = seed(sessions, f"ser-{holder}")
    a, rule_id, token = _rule_in(sessions, ids)
    stale_b = sessions()
    admin_b = stale_b.get(User, ids["admin"])
    rule_b = stale_b.get(PatchRemediationRule, rule_id)  # loaded before the edit
    rule_a = a.get(PatchRemediationRule, rule_id)
    admin_a = a.get(User, ids["admin"])
    entered, release = threading.Event(), threading.Event()
    real = rules.rule_within_scope

    def slow(db_, rule, scope):
        if threading.current_thread().name == holder:
            entered.set()
            release.wait(30)
        return real(db_, rule, scope)

    monkeypatch.setattr(rules, "rule_within_scope", slow)
    errors = {}

    def edit():
        try:
            rules.update_rule(
                a,
                rule_a,
                actor=admin_a,
                caller_scope=None,
                fields={"criteria": {"min_severity": "low"}},
            )
        except Exception as exc:  # pylint: disable=broad-except
            errors["edit"] = exc

    def enable():
        try:
            rules.set_enabled(
                stale_b,
                rule_b,
                actor=admin_b,
                enabled=True,
                confirmation=token,
                caller_scope=None,
            )
        except Exception as exc:  # pylint: disable=broad-except
            errors["enable"] = exc

    editor = threading.Thread(target=edit, name="editor")
    enabler = threading.Thread(target=enable, name="enabler")
    first, second = (editor, enabler) if holder == "editor" else (enabler, editor)
    first.start()
    assert entered.wait(30)
    second.start()
    second.join(timeout=1.5)
    assert second.is_alive(), "the second session must wait for the row lock"
    release.set()
    first.join(timeout=60)
    second.join(timeout=60)
    check = sessions()
    row = check.get(PatchRemediationRule, rule_id)
    assert row.criteria["min_severity"] == "low"
    assert row.enabled is False, "an edited definition must not be enabled"
    if holder == "editor":
        assert "enable" in errors and errors["enable"].code == "preview_required"
    else:
        assert "enable" not in errors and "edit" not in errors
    check.close()


# -- a deferral never commits a running claim ------------------------------------------------


def _closed_window(work, admin_id, policy_id):
    from tests.services.test_pra460_remediation_rules import window

    class _U:
        id = admin_id

    row = window(
        work,
        _U,
        now=datetime.utcnow(),
        open_now=False,
        extra={"day_of_week": [(datetime.utcnow().weekday() + 3) % 7]},
    )
    work.get(PatchPolicy, policy_id).maintenance_window_id = row.id
    work.commit()


def _approved_manual(sessions, ids, hosts=None):
    work = sessions()
    proposals = [
        p
        for p in rem.build_proposals(work, set(hosts or [ids["host"]]))
        if p["state"] == "proposable"
    ]
    plan_id = rem.stage_proposals(
        work,
        proposals,
        origin="manual",
        actor=type("A", (), {"id": ids["admin"], "username": "a"})(),
    )["plans"][0].id
    plans.approve_directly(work, plan_id, actor_user_id=ids["admin"])
    execution_id = executions.start_execution(
        work, plan_id=plan_id, actor_user_id=ids["admin"]
    ).id
    work.commit()
    return work, execution_id


def test_a_deferred_host_is_never_committed_as_running_even_across_a_crash(
    sessions, monkeypatch
):

    ids = seed(sessions, "defer")
    work = sessions()
    policy_id = work.query(PatchPolicy.id).scalar()
    _closed_window(work, ids["admin"], policy_id)
    work.close()
    work, execution_id = _approved_manual(sessions, ids)
    monkeypatch.setattr(dispatch, "default_dispatch", AptHost(work))
    seen = {}
    real_recheck = recon.host_recheck

    def watched(*args, **kwargs):
        other = sessions()  # another connection, at the moment of the check
        try:
            run = other.query(PatchUpdateExecutionHost).one()
            seen["state"], seen["started"] = run.state, run.started_at
        finally:
            other.close()
        return real_recheck(*args, **kwargs)

    class Crash2(BaseException):
        pass

    def die(*_a, **_k):
        raise Crash2()

    monkeypatch.setattr(recon, "host_recheck", watched)
    monkeypatch.setattr(recon, "record_host_deferral", die)
    with pytest.raises(Crash2):
        dispatch.dispatch_next_batch(work, execution_id, actor_user_id=ids["admin"])
    work.rollback()
    work.close()
    # At the moment of the last check, and after a crash while recording the
    # deferral, no connection ever sees the host claimed.
    assert seen["state"] == "pending" and seen["started"] is None
    after = sessions()
    run = after.query(PatchUpdateExecutionHost).one()
    assert run.state == "pending" and run.started_at is None
    assert run.mutation_intent is None
    # A later attempt records the reason in its own transaction.
    monkeypatch.undo()
    monkeypatch.setattr(recon, "request_evidence", lambda *_a, **_k: False)
    monkeypatch.setattr(dispatch, "default_dispatch", AptHost(after))
    for module in (rem, recon, plans, dispatch, executions):
        monkeypatch.setattr(module, "safe_emit", lambda **kw: None)
    summary = dispatch.dispatch_next_batch(
        after, execution_id, actor_user_id=ids["admin"]
    )
    assert summary.pause_reason == dispatch.PAUSE_REASON_RECHECK_FAILED
    after.expire_all()
    run = after.query(PatchUpdateExecutionHost).one()
    assert run.state == "pending" and run.started_at is None
    after.close()


# -- unattended provenance across independent sessions ---------------------------------------


@pytest.mark.parametrize("lose", ["disable", "delete", "staging"])
def test_a_rule_lost_by_another_session_after_the_live_probe_never_runs_as_manual(
    sessions, monkeypatch, lose
):

    ids = seed(sessions, f"prov-{lose}")
    s, rule_id, token = _rule_in(sessions, ids)
    admin = s.get(User, ids["admin"])
    rules.set_enabled(
        s,
        s.get(PatchRemediationRule, rule_id),
        actor=admin,
        enabled=True,
        confirmation=token,
        caller_scope=None,
    )
    rules.evaluate_rules(s, trigger="test")
    host = AptHost(s)
    monkeypatch.setattr(dispatch, "default_dispatch", host)

    def other_session_acts():
        o = sessions()
        try:
            row = o.get(PatchRemediationRule, rule_id)
            who = o.get(User, ids["admin"])
            if lose == "disable":
                rules.set_enabled(o, row, actor=who, enabled=False, caller_scope=None)
            elif lose == "delete":
                rules.delete_rule(o, row, actor=who, caller_scope=None)
            else:
                rules.update_rule(
                    o,
                    row,
                    actor=who,
                    caller_scope=None,
                    fields={"mode": "stage"},
                )
        finally:
            o.close()

    host.after_probe = other_session_acts
    for _ in range(3):
        recon.reconcile(s)
    assert host.probes and host.calls == []
    check = sessions()
    run = check.query(PatchUpdateExecutionHost).one()
    assert run.state == "pending" and run.mutation_intent is None
    item = check.query(PatchRemediationItem).one()
    assert item.waiting["code"] == "rule_not_dispatching"
    check.close()


# -- a rule is authorized as it is committed now, under its lock -----------------------------


def _scoped_rule(sessions, ids, suffix):
    """An enabled dispatch rule on the first host, and a maintainer who may act
    on that host alone."""
    s = sessions()
    admin = s.get(User, ids["admin"])
    rule = rules.create_rule(
        s,
        actor=admin,
        caller_scope=None,
        name=f"scoped-{suffix}",
        description=None,
        mode="dispatch",
        scope_kind="system",
        scope_id=ids["hosts"][0],
        criteria={"cve_ids": [GLIBC]},
    )
    token = rules.preview(s, rule, scope=None, actor=admin)["confirmation"]
    rules.set_enabled(
        s, rule, actor=admin, enabled=True, confirmation=token, caller_scope=None
    )
    maintainer = s.query(Role).filter_by(name="maintainer").one()
    writer = _make_user(
        s, {"maintainer": maintainer}, f"writer-{suffix}", ["maintainer"]
    )
    s.commit()
    out = (rule.id, writer.id)
    s.close()
    return out


def _writer_action(kind, ids, rule_id, writer_scope):
    def run(session, rule, writer):
        if kind == "rename":
            return rules.update_rule(
                session,
                rule,
                actor=writer,
                caller_scope=writer_scope,
                fields={"name": "renamed-by-writer"},
            )
        if kind == "retarget_back":
            return rules.update_rule(
                session,
                rule,
                actor=writer,
                caller_scope=writer_scope,
                fields={"scope_kind": "system", "scope_id": ids["hosts"][0]},
            )
        if kind == "disable":
            return rules.set_enabled(
                session, rule, actor=writer, enabled=False, caller_scope=writer_scope
            )
        return rules.delete_rule(session, rule, actor=writer, caller_scope=writer_scope)

    return run


@pytest.mark.parametrize("kind", ["rename", "retarget_back", "disable", "delete"])
def test_a_scoped_writer_cannot_change_a_rule_another_session_just_moved_out_of_scope(
    sessions, monkeypatch, kind
):
    """The writer read the rule while it was theirs. An administrator's retarget
    to another host commits while the writer is queued on the row lock; the
    writer's change is judged against the rule as it now stands and refused,
    whether it edits, moves it back into scope, disables or deletes."""
    ids = seed(sessions, f"mv-{kind}", count=2)
    rule_id, writer_id = _scoped_rule(sessions, ids, kind)
    admin_s, writer_s = sessions(), sessions()
    admin = admin_s.get(User, ids["admin"])
    writer = writer_s.get(User, writer_id)
    admin_rule = admin_s.get(PatchRemediationRule, rule_id)
    stale = writer_s.get(PatchRemediationRule, rule_id)  # read while in scope
    assert stale.scope_id == ids["hosts"][0]
    entered, release = threading.Event(), threading.Event()
    real = rules.rule_within_scope

    def hold(db_, rule, scope):
        if threading.current_thread().name == "admin" and not entered.is_set():
            entered.set()
            release.wait(30)
        return real(db_, rule, scope)

    monkeypatch.setattr(rules, "rule_within_scope", hold)
    outcome = {}

    def retarget():
        try:
            rules.update_rule(
                admin_s,
                admin_rule,
                actor=admin,
                caller_scope=None,
                fields={"scope_kind": "system", "scope_id": ids["hosts"][1]},
            )
        except Exception as exc:  # pylint: disable=broad-except
            outcome["admin"] = exc

    run = _writer_action(kind, ids, rule_id, {ids["hosts"][0]})

    def write():
        try:
            run(writer_s, stale, writer)
            outcome["writer"] = None
        except Exception as exc:  # pylint: disable=broad-except
            outcome["writer"] = exc

    first = threading.Thread(target=retarget, name="admin")
    second = threading.Thread(target=write, name="writer")
    first.start()
    assert entered.wait(30)
    second.start()
    second.join(timeout=1.5)
    assert second.is_alive(), "the writer must wait for the administrator's lock"
    release.set()
    first.join(timeout=60)
    second.join(timeout=60)
    assert "admin" not in outcome, outcome.get("admin")
    refused = outcome["writer"]
    assert isinstance(refused, rules.RuleError) and refused.code == "scope", refused
    check = sessions()
    row = check.get(PatchRemediationRule, rule_id)
    assert row is not None, "the writer must not have deleted the rule"
    assert (row.scope_kind, row.scope_id) == ("system", ids["hosts"][1])
    assert row.name == f"scoped-{kind}"
    assert row.updated_by == ids["admin"]
    for each in (admin_s, writer_s, check):
        each.close()


@pytest.mark.parametrize("target", ["other_host", "whole_fleet"])
def test_moving_a_rule_needs_scope_over_where_it_would_go(sessions, target):
    ids = seed(sessions, f"to-{target}", count=2)
    rule_id, writer_id = _scoped_rule(sessions, ids, target)
    s = sessions()
    writer = s.get(User, writer_id)
    rule = s.get(PatchRemediationRule, rule_id)
    fields = (
        {"scope_kind": "system", "scope_id": ids["hosts"][1]}
        if target == "other_host"
        else {"scope_kind": "all", "scope_id": None}
    )
    with pytest.raises(rules.RuleError) as refused:
        rules.update_rule(
            s, rule, actor=writer, caller_scope={ids["hosts"][0]}, fields=fields
        )
    assert refused.value.code == "scope"
    check = sessions()
    row = check.get(PatchRemediationRule, rule_id)
    assert (row.scope_kind, row.scope_id) == ("system", ids["hosts"][0])
    assert row.enabled is True, "a refused move changes nothing"
    s.close()
    check.close()


def test_a_change_to_a_rule_without_a_stated_scope_is_refused(sessions):
    ids = seed(sessions, "noscope", count=1)
    rule_id, _ = _scoped_rule(sessions, {**ids, "hosts": ids["hosts"]}, "noscope")
    s = sessions()
    rule = s.get(PatchRemediationRule, rule_id)
    admin = s.get(User, ids["admin"])
    with pytest.raises(rules.RuleError):
        rules.set_enabled(s, rule, actor=admin, enabled=False)
    with pytest.raises(rules.RuleError):
        rules.delete_rule(s, rule, actor=admin)
    with pytest.raises(rules.RuleError):
        rules.update_rule(s, rule, actor=admin, fields={"name": "x"})
    s.close()


# -- a host is never claimed by a run that is no longer running ------------------------------


def _operator_pause(other, execution_id, ids):
    executions.pause_execution(
        other, execution_id, actor_user_id=ids["admin"], pause_reason="operator"
    )


def _threshold_pause(other, execution_id, ids):
    execution = other.get(PatchUpdateExecution, execution_id)
    execution.failure_threshold_percent = 0
    last = (
        other.query(PatchUpdateExecutionHost)
        .filter_by(execution_id=execution_id)
        .order_by(PatchUpdateExecutionHost.id.desc())
        .first()
    )
    last.state = "failed"
    other.flush()
    breach = dispatch._maybe_threshold_auto_pause(  # pylint: disable=protected-access
        other,
        execution=execution,
        actor_user_id=ids["admin"],
        actor_username=None,
        actor_ip=None,
    )
    assert breach is not None
    other.commit()


def _operator_cancel(other, execution_id, ids):
    executions.cancel_execution(other, execution_id, actor_user_id=ids["admin"])


@pytest.mark.parametrize(
    "stop, state",
    [
        (_operator_pause, "paused"),
        (_threshold_pause, "paused"),
        (_operator_cancel, "canceled"),
    ],
)
def test_an_execution_stopped_by_another_session_never_has_a_host_claimed(
    sessions, monkeypatch, stop, state
):
    """The dispatcher read the execution as running. Another session pauses it
    (an operator, or a threshold auto-pause by another dispatcher) or cancels it
    after that read and before the dispatcher locks the row. The host must not be
    claimed, probed or sent a command."""
    ids = seed(sessions, f"stop-{state}-{stop.__name__}", count=2)
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    host = AptHost(work)
    monkeypatch.setattr(dispatch, "default_dispatch", host)
    for module in (rem, recon, plans, dispatch, executions):
        monkeypatch.setattr(module, "safe_emit", lambda **kw: None)
    real = dispatch._process_host  # pylint: disable=protected-access

    def after_the_outer_read(*args, **kwargs):
        other = sessions()
        try:
            stop(other, execution_id, ids)
        finally:
            other.close()
        return real(*args, **kwargs)

    monkeypatch.setattr(dispatch, "_process_host", after_the_outer_read)
    summary = dispatch.dispatch_next_batch(
        work, execution_id, actor_user_id=ids["admin"]
    )
    assert host.probes == [] and host.calls == []
    assert summary.dispatched_count == 0 and "mid-batch" in summary.pause_reason
    check = sessions()
    assert check.get(PatchUpdateExecution, execution_id).state == state
    for run in check.query(PatchUpdateExecutionHost).filter_by(
        execution_id=execution_id
    ):
        assert run.state != "running" and run.started_at is None
        assert run.mutation_intent is None
    check.close()
    work.close()


# -- a probe over the real SSH path never commits a deferred host's claim -----------------------


# Every day from midnight to the last minute, judged at a fixed noon, so the
# window is open whatever the wall clock says when the test runs.
ALWAYS_OPEN = {
    "day_of_week": [0, 1, 2, 3, 4, 5, 6],
    "start_time": "00:00",
    "end_time": "23:59",
    "timezone": "UTC",
}
NOON = datetime(2026, 12, 9, 12, 0, 0)


class _FakeSSHClient:
    """The paramiko client behind the real transport: answers the package
    probes from the inventory and records any other command as a mutation."""

    def __init__(self, sessions, apt):
        self.sessions = sessions
        self.apt = apt

    def exec_command(self, cmd_str, timeout=None):
        import shlex
        from types import SimpleNamespace

        reader = self.sessions()
        try:
            result = self.apt(
                reader, SimpleNamespace(id=self.system_id), shlex.split(cmd_str)
            )
        finally:
            reader.close()

        class _Stream:
            def __init__(self, data=b""):
                self.data = data
                self.channel = SimpleNamespace(
                    recv_exit_status=lambda: result.exit_code
                )

            def write(self, _data):
                pass

            def flush(self):
                pass

            def close(self):
                pass

            def read(self):
                return self.data

        return (
            _Stream(),
            _Stream((result.stdout or "").encode()),
            _Stream((result.stderr or "").encode()),
        )


def _real_ssh_path(sessions, monkeypatch, apt):
    """Run the real ``default_dispatch`` and ``SSHService`` over a fake paramiko
    client. A successful connection records its state and commits, as the real
    one does on whichever session the service was built on."""
    from app.services import ssh_service as ssh

    client = _FakeSSHClient(sessions, apt)

    def get_connection(self, system_id):
        client.system_id = system_id
        system = self.db.query(ssh.System).filter(ssh.System.id == system_id).one()
        self._update_system_connection_status(system, "connected")
        return client, False

    monkeypatch.setattr(ssh.SSHService, "get_connection", get_connection)
    monkeypatch.setattr(ssh.SSHService, "close_all_connections", lambda self: None)


def test_a_probe_over_the_real_ssh_path_never_commits_the_claim_of_a_deferred_host(
    sessions, monkeypatch
):
    ids = seed(sessions, "sshdefer")
    work = sessions()
    work.get(rem.System, ids["host"]).transport_preference = "ssh"
    # Known starting state, so the probe's own commit is a real transition.
    work.query(SystemMetadata).filter_by(
        system_id=ids["host"]
    ).one().connection_status = "disconnected"
    policy_id = work.query(PatchPolicy.id).scalar()
    _closed_window(work, ids["admin"], policy_id)
    work.close()
    work, execution_id = _approved_manual(sessions, ids)
    apt = AptHost(work)
    _real_ssh_path(sessions, monkeypatch, apt)
    seen = []
    real_recheck = recon.host_recheck

    def watched(*args, **kwargs):
        # Another connection, at the moment of the last check: the probe has run.
        other = sessions()
        try:
            run = other.query(PatchUpdateExecutionHost).one()
            seen.append((run.state, run.started_at))
        finally:
            other.close()
        return real_recheck(*args, **kwargs)

    monkeypatch.setattr(recon, "host_recheck", watched)
    summary = dispatch.dispatch_next_batch(
        work, execution_id, actor_user_id=ids["admin"]
    )
    work.close()
    assert apt.probes, "the live probe must have gone through the real SSH path"
    assert seen == [("pending", None)]
    assert summary.pause_reason == dispatch.PAUSE_REASON_RECHECK_FAILED
    assert apt.calls == []  # nothing mutated the host

    after = sessions()
    run = after.query(PatchUpdateExecutionHost).one()
    assert run.state == "pending" and run.started_at is None
    assert run.mutation_intent is None
    # The probe's own housekeeping is kept: disconnected -> connected, committed
    # on its own transaction while the claim was rolled back.
    assert (
        after.query(SystemMetadata).filter_by(system_id=ids["host"]).one()
    ).connection_status == "connected"

    # The window opens: the same host is dispatched, once.
    import json

    from app.db.models import MaintenanceWindow

    after.query(MaintenanceWindow).one().schedule = json.dumps(ALWAYS_OPEN)
    after.commit()
    summary = dispatch.dispatch_next_batch(
        after, execution_id, actor_user_id=ids["admin"], clock=lambda: NOON
    )
    assert summary.no_pending is False
    assert len(apt.calls) == 1
    # The finished execution takes no second dispatch, so nothing is sent twice.
    with pytest.raises(executions.PatchUpdateExecutionError):
        dispatch.dispatch_next_batch(after, execution_id, actor_user_id=ids["admin"])
    assert len(apt.calls) == 1
    after.expire_all()
    assert after.query(PatchUpdateExecutionHost).one().state == "succeeded"
    after.close()
