"""PRA-490 - an execution whose interrupted hosts were reconciled is completed.

Reconciling an interrupted dispatch settles each host from fresh package
evidence. These tests prove that the execution those hosts belong to is then
completed through the dispatcher's own lifecycle bookkeeping: its aggregate
terminal state, ``completed_at``, the ``wave_completed`` and ``completed``
events, the notification, the CVE status and the reboot queue, each once, with
nothing dispatched again. They run on scratch databases with independently
committing connections, so a completion recorded twice by two workers, or one a
second pass repeats, would show.
"""

from __future__ import annotations

import contextlib
import json
import threading
import time
from collections import Counter
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from app.db.models import (
    AuditEvent,
    Notification,
    Package,
    PatchPolicy,
    PatchRemediationItem,
    PatchRemediationRule,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionHostPackage,
    PatchUpdateExecutionReboot,
)
from app.services import (
    audit_event_service,
    notification_events,
    patch_cve_changes_service,
)
from app.services import patch_execution_dispatch_service as dispatch
from app.services import patch_execution_service as executions
from app.services import patch_reboot_service
from app.services import patch_remediation_reconcile_service as recon
from app.services import patch_remediation_service as rem
from tests.helpers.pra460_apt import AptHost
from tests.services.test_pra460_real_transactions import (  # noqa: F401; pylint: disable=unused-import
    FIXED,
    _approved_manual,
    _rule_in,
    quiet,
    seed,
    sessions,
)

LATER = timedelta(hours=1)
REAL_ISOLATED_DISPATCH = dispatch.isolated_default_dispatch
REAL_SAFE_EMIT = dispatch.safe_emit
REAL_EMIT_AUDIT = dispatch.emit_audit
REAL_NOTIFY = notification_events.emit_patch_executed
FOLLOWUP = dispatch.COMPLETION_FOLLOWUP_KEY


@pytest.fixture
def effects(monkeypatch):
    """Records every lifecycle event, notification, reboot reconciliation and
    host command, and refuses any command: nothing may be dispatched again."""
    seen = {
        "audit": [],
        "notified": [],
        "reboot": [],
        "cve": [],
        "sent": [],
    }
    lock = threading.Lock()

    def audit(**kw):
        with lock:
            seen["audit"].append((kw["action"], kw.get("target_id"), kw))

    def notified(_db, **kw):
        with lock:
            seen["notified"].append(kw)

    real_reboot = patch_reboot_service.auto_reconcile_on_terminal

    def reboot(db, execution_id, **kw):
        with lock:
            seen["reboot"].append(execution_id)
        return real_reboot(db, execution_id, **kw)

    real_cve = dispatch._record_cve_status  # pylint: disable=protected-access

    def cve(db, execution_id):
        with lock:
            seen["cve"].append(execution_id)
        return real_cve(db, execution_id)

    def sent(_db, system, cmd):
        with lock:
            seen["sent"].append((system.id, list(cmd)))
        raise AssertionError("a settled execution must not reach a host")

    def transactional_audit(db, **kw):
        audit(**kw)
        db.commit()  # the event commits the state it reports

    monkeypatch.setattr(dispatch, "safe_emit", audit)
    monkeypatch.setattr(dispatch, "emit_audit", transactional_audit)
    monkeypatch.setattr(recon, "safe_emit", audit)
    monkeypatch.setattr(notification_events, "emit_patch_executed", notified)
    monkeypatch.setattr(patch_reboot_service, "auto_reconcile_on_terminal", reboot)
    monkeypatch.setattr(dispatch, "_record_cve_status", cve)
    monkeypatch.setattr(dispatch, "default_dispatch", sent)
    monkeypatch.setattr(dispatch, "isolated_default_dispatch", sent)
    return seen


def actions(seen, execution_id=None):
    return Counter(
        action
        for action, target, _ in seen["audit"]
        if execution_id is None
        or action == recon.AUDIT_RECONCILED
        or target == str(execution_id)
    )


def _hosts(ids, count):
    """The seeded hosts' ids, exactly ``count`` of them."""
    hosts = ids["hosts"]
    assert len(hosts) == count, hosts
    return tuple(hosts[n] for n in range(count))


def interrupt(work, execution_id, system_ids):
    """Leave the hosts ``running`` as a dispatcher that died after claiming them
    would, long enough ago to count as interrupted."""
    claimed = datetime.utcnow() - timedelta(hours=2)
    for run in work.query(PatchUpdateExecutionHost).filter(
        PatchUpdateExecutionHost.execution_id == execution_id,
        PatchUpdateExecutionHost.system_id_snapshot.in_(system_ids),
    ):
        run.state = dispatch.EXECUTION_HOST_STATE_RUNNING
        run.started_at = claimed
    work.commit()


def collect(work, system_id, installed):
    """Package evidence collected after the interrupted dispatch."""
    package = (
        work.query(Package)
        .filter(Package.system_id == system_id, Package.name == "libc6")
        .one()
    )
    package.installed_version = installed
    package.last_audited = datetime.utcnow() + timedelta(seconds=5)
    work.commit()


def stale(work, system_id):
    """Package evidence that predates the interrupted dispatch."""
    work.query(Package).filter(Package.system_id == system_id).update(
        {Package.last_audited: datetime.utcnow() - timedelta(hours=5)},
        synchronize_session=False,
    )
    work.commit()


def execution_row(sessions_factory, execution_id):
    other = sessions_factory()  # what another connection sees as committed
    try:
        row = other.get(PatchUpdateExecution, execution_id)
        hosts = {
            h.system_id_snapshot: h.state
            for h in other.query(PatchUpdateExecutionHost).filter(
                PatchUpdateExecutionHost.execution_id == execution_id
            )
        }
        return row.state, row.completed_at, dict(row.progress_summary or {}), hosts
    finally:
        other.close()


def reconcile_now(work, execution_id):
    work.expire_all()
    execution = work.get(PatchUpdateExecution, execution_id)
    return recon.reconcile_interrupted(work, execution, now=datetime.utcnow() + LATER)


# -- both settled outcomes ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "installed, host_state, final",
    [(FIXED, "succeeded", "succeeded"), ("2.36-9+deb12u1", "failed", "failed")],
)
def test_a_reconciled_last_host_completes_its_execution_once(
    sessions, effects, installed, host_state, final
):
    ids = seed(sessions, f"one-{host_state}")
    work, execution_id = _approved_manual(sessions, ids)
    interrupt(work, execution_id, [ids["host"]])
    collect(work, ids["host"], installed)

    decisions = reconcile_now(work, execution_id)

    assert [d["state"] for d in decisions] == [host_state]
    state, completed_at, progress, hosts = execution_row(sessions, execution_id)
    assert state == final and completed_at is not None
    assert hosts == {ids["host"]: host_state}
    assert progress["completed_wave_indexes"] == [0]
    assert progress["host_counts_by_state"][host_state] == 1
    counts = actions(effects, execution_id)
    assert counts[recon.AUDIT_RECONCILED] == 1
    assert counts[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED] == 1
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    completed = next(
        (
            kw
            for action, _, kw in effects["audit"]
            if action == dispatch.AUDIT_EXECUTION_COMPLETED
        ),
        None,
    )
    assert completed is not None
    assert completed["context"]["final_state"] == final
    assert completed["context"]["failed_terminal_hosts"] == int(final == "failed")
    assert completed["context"]["terminal_hosts"] == 1
    # Attributed to the operator who started the run, as its batches were.
    assert completed["actor_user_id"] == ids["admin"]
    assert [n["state"] for n in effects["notified"]] == [final]
    # The notification reports the counts the run ended with.
    counted = effects["notified"][0]["progress"]["host_counts_by_state"]
    assert counted[host_state] == 1 and counted["running"] == 0
    assert effects["reboot"] == [execution_id] and effects["cve"] == [execution_id]

    # Every later pass, and the dispatcher, find nothing left to do.
    reconcile_now(work, execution_id)
    recon.reconcile(work, now=datetime.utcnow() + LATER)
    with pytest.raises(executions.PatchUpdateExecutionError):
        dispatch.dispatch_next_batch(work, execution_id, actor_user_id=ids["admin"])
    assert actions(effects, execution_id) == counts
    assert len(effects["notified"]) == 1 and len(effects["reboot"]) == 1
    assert effects["sent"] == []
    assert execution_row(sessions, execution_id)[:2] == (state, completed_at)
    work.close()


# -- mixed multi-host and work that is still pending or unresolved -----------------------------


def test_a_mixed_run_is_failed_with_the_counts_of_every_host(sessions, effects):
    ids = seed(sessions, "mixed", count=3)
    a, b, c = _hosts(ids, 3)
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    # One host finished normally before the interruption, and two were cut off.
    done = (
        work.query(PatchUpdateExecutionHost)
        .filter(PatchUpdateExecutionHost.system_id_snapshot == a)
        .one()
    )
    done.state, done.completed_at = "succeeded", datetime.utcnow()
    work.commit()
    interrupt(work, execution_id, [b, c])
    collect(work, b, FIXED)
    collect(work, c, "2.36-9+deb12u1")

    reconcile_now(work, execution_id)

    state, completed_at, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "succeeded", b: "succeeded", c: "failed"}
    assert state == "failed" and completed_at is not None
    by_state = {k: v for k, v in progress["host_counts_by_state"].items() if v}
    assert by_state == {"succeeded": 2, "failed": 1}
    counts = actions(effects, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    assert counts[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED] == 1
    completed = next(
        (
            kw
            for action, _, kw in effects["audit"]
            if action == dispatch.AUDIT_EXECUTION_COMPLETED
        ),
        None,
    )
    assert completed is not None
    assert completed["context"]["failed_terminal_hosts"] == 1
    assert completed["context"]["terminal_hosts"] == 3
    assert effects["sent"] == []
    work.close()


def test_a_pending_host_keeps_the_execution_running_and_is_not_dispatched(
    sessions, effects
):
    ids = seed(sessions, "pending", count=2)
    a, b = _hosts(ids, 2)
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    interrupt(work, execution_id, [a])
    collect(work, a, FIXED)

    reconcile_now(work, execution_id)
    reconcile_now(work, execution_id)

    state, completed_at, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "succeeded", b: "pending"}
    assert state == "running" and completed_at is None
    assert not progress.get("completed_wave_indexes")
    counts = actions(effects, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 0
    assert counts[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED] == 0
    assert effects["notified"] == [] and effects["reboot"] == []
    assert effects["sent"] == []
    work.close()


def test_an_unresolved_host_keeps_the_execution_running(sessions, effects):
    ids = seed(sessions, "unresolved", count=2)
    a, b = _hosts(ids, 2)
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    interrupt(work, execution_id, [a, b])
    stale(work, b)  # nothing has been collected from b since the interruption
    collect(work, a, FIXED)

    decisions = reconcile_now(work, execution_id)

    assert sorted(d["state"] for d in decisions) == ["succeeded", "unresolved"]
    state, completed_at, _, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "succeeded", b: "running"}
    assert state == "running" and completed_at is None
    assert actions(effects, execution_id)[dispatch.AUDIT_EXECUTION_COMPLETED] == 0

    # Once evidence arrives for b, the same pass completes the run.
    collect(work, b, FIXED)
    reconcile_now(work, execution_id)
    state, completed_at, _, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "succeeded", b: "succeeded"}
    assert state == "succeeded" and completed_at is not None
    assert actions(effects, execution_id)[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    assert effects["sent"] == []
    work.close()


@pytest.mark.parametrize("control", ["pause", "cancel"])
def test_an_execution_an_operator_stopped_is_left_as_it_is(sessions, effects, control):
    ids = seed(sessions, f"stop-{control}")
    work, execution_id = _approved_manual(sessions, ids)
    interrupt(work, execution_id, [ids["host"]])
    if control == "pause":
        executions.pause_execution(work, execution_id, actor_user_id=ids["admin"])
    else:
        executions.cancel_execution(work, execution_id, actor_user_id=ids["admin"])
    stopped = execution_row(sessions, execution_id)[0]
    collect(work, ids["host"], FIXED)

    reconcile_now(work, execution_id)
    assert (
        dispatch.complete_settled_hosts(work, execution_id, actor_user_id=ids["admin"])
        is None
    )

    assert execution_row(sessions, execution_id)[0] == stopped
    counts = actions(effects, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 0
    assert effects["notified"] == [] and effects["sent"] == []
    work.close()


# -- parents an earlier release left running ---------------------------------------------------


def test_a_pass_completes_an_execution_an_earlier_reconciliation_left_running(
    sessions, effects
):
    ids = seed(sessions, "stranded", count=2)
    a, b = _hosts(ids, 2)
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    interrupt(work, execution_id, [a, b])
    # Both hosts were settled without the execution being completed, and their
    # items have since left the active statuses the plan pass visits.
    for run in work.query(PatchUpdateExecutionHost):
        dispatch.settle_interrupted_host(
            work,
            run,
            dispatch.selected_packages_for_host(work, run.plan_host_id),
            succeeded=False,
            now=datetime.utcnow(),
        )
    rem.refresh_items(work)
    work.commit()
    items = work.query(PatchRemediationItem).all()
    assert {i.status for i in items} == {rem.ITEM_FAILED}
    assert {i.execution_id for i in items} == {execution_id}
    assert execution_row(sessions, execution_id)[0] == "running"

    recon.reconcile(work, now=datetime.utcnow() + LATER)
    recon.reconcile(work, now=datetime.utcnow() + LATER)

    state, completed_at, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "failed", b: "failed"}
    assert state == "failed" and completed_at is not None
    assert progress["completed_wave_indexes"] == [0]
    counts = actions(effects, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    assert counts[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED] == 1
    assert len(effects["notified"]) == 1 and effects["reboot"] == [execution_id]
    assert effects["sent"] == []
    work.close()


# -- races between workers ---------------------------------------------------------------------


def _settle_without_completing(work, execution_id, outcomes):
    """Settle hosts the way an earlier release did: each host recorded, the
    execution never completed."""
    interrupt(work, execution_id, list(outcomes))
    for run in work.query(PatchUpdateExecutionHost).filter(
        PatchUpdateExecutionHost.execution_id == execution_id
    ):
        dispatch.settle_interrupted_host(
            work,
            run,
            dispatch.selected_packages_for_host(work, run.plan_host_id),
            succeeded=outcomes[run.system_id_snapshot],
            now=datetime.utcnow(),
        )


def _settled_but_running(sessions_factory, suffix, count=1):
    ids = seed(sessions_factory, suffix, count=count)
    work, execution_id = _approved_manual(sessions_factory, ids, hosts=ids["hosts"])
    _settle_without_completing(work, execution_id, dict.fromkeys(ids["hosts"], True))
    work.close()
    return ids, execution_id


def _in_parallel(*bodies):
    gate = threading.Barrier(len(bodies))
    errors = []

    def run(body):
        try:
            gate.wait()
            body()
        except BaseException as exc:  # pylint: disable=broad-except
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(b,)) for b in bodies]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors, errors


def _slow_wave_audits(monkeypatch, effects):
    """Hold the first worker inside the bookkeeping long enough for the other to
    arrive while it is still there."""
    real = dispatch._emit_lifecycle_audit  # pylint: disable=protected-access

    def slow(db, **kw):
        real(db, **kw)
        if kw["action"] == dispatch.AUDIT_EXECUTION_WAVE_COMPLETED:
            time.sleep(0.5)

    monkeypatch.setattr(dispatch, "_emit_lifecycle_audit", slow)


@pytest.mark.parametrize("other", ["reconciler", "dispatcher"])
def test_two_workers_completing_the_same_execution_complete_it_once(
    sessions, effects, monkeypatch, other
):
    ids, execution_id = _settled_but_running(sessions, f"race-{other}", count=2)
    _slow_wave_audits(monkeypatch, effects)

    def reconciler():
        s = sessions()
        try:
            recon.complete_settled(s, s.get(PatchUpdateExecution, execution_id))
        finally:
            s.close()

    def dispatcher():
        s = sessions()
        try:
            dispatch.dispatch_next_batch(s, execution_id, actor_user_id=ids["admin"])
        except executions.PatchUpdateExecutionError:
            pass  # the other worker completed it first
        finally:
            s.close()

    _in_parallel(reconciler, reconciler if other == "reconciler" else dispatcher)

    state, completed_at, progress, _ = execution_row(sessions, execution_id)
    assert state == "succeeded" and completed_at is not None
    assert progress["completed_wave_indexes"] == [0]
    counts = actions(effects, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED] == 1
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    assert len(effects["notified"]) == 1
    assert effects["reboot"] == [execution_id] and effects["cve"] == [execution_id]
    assert effects["sent"] == []


def test_a_worker_that_cannot_take_the_lock_records_nothing(
    sessions, effects, monkeypatch
):
    _, execution_id = _settled_but_running(sessions, "busy")
    monkeypatch.setattr(dispatch, "LIFECYCLE_LOCK_TIMEOUT_MS", 200)
    holder = sessions()
    holder.execute(
        text("SELECT pg_advisory_xact_lock(:ns, :id)"),
        {
            "ns": dispatch._LIFECYCLE_LOCK_NAMESPACE,  # pylint: disable=protected-access
            "id": execution_id,
        },
    )
    work = sessions()
    try:
        recon.complete_settled(work, work.get(PatchUpdateExecution, execution_id))
        assert execution_row(sessions, execution_id)[0] == "running"
        assert actions(effects, execution_id)[dispatch.AUDIT_EXECUTION_COMPLETED] == 0
        holder.rollback()  # the other worker finishes without completing it
        recon.reconcile(work, now=datetime.utcnow() + LATER)
        assert execution_row(sessions, execution_id)[0] == "succeeded"
        counts = actions(effects, execution_id)
        assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
        assert counts[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED] == 1
    finally:
        holder.close()
        work.close()


def test_a_pause_committed_first_wins_over_the_completion(sessions, effects):
    ids, execution_id = _settled_but_running(sessions, "paused-first")
    work = sessions()
    stale = work.get(PatchUpdateExecution, execution_id)
    assert stale.state == "running"
    other = sessions()
    executions.pause_execution(other, execution_id, actor_user_id=ids["admin"])
    other.close()
    # This session still holds the row as it read it before the pause.
    assert (
        dispatch._maybe_finalize_execution(  # pylint: disable=protected-access
            work,
            execution=stale,
            actor_user_id=ids["admin"],
            actor_username=None,
            actor_ip=None,
        )
        is False
    )
    work.commit()
    assert stale.state == "paused"
    assert execution_row(sessions, execution_id)[:2] == ("paused", None)
    assert actions(effects, execution_id)[dispatch.AUDIT_EXECUTION_COMPLETED] == 0
    assert effects["notified"] == []
    work.close()


def test_no_connection_free_for_the_lock_records_nothing_and_raises_nothing(
    sessions, effects
):
    _, execution_id = _settled_but_running(sessions, "no-connection")
    url = sessions.kw["bind"].url
    engine = create_engine(url, pool_size=1, max_overflow=0, pool_timeout=0.2)
    try:
        work = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
        # The session holds the only connection, so the lock cannot get one.
        execution = work.get(PatchUpdateExecution, execution_id)
        recon.complete_settled(work, execution)
        assert execution_row(sessions, execution_id)[0] == "running"
        assert actions(effects, execution_id)[dispatch.AUDIT_EXECUTION_COMPLETED] == 0
        work.close()
    finally:
        engine.dispose()


# -- review corrections: threshold, reboot evidence, progress, recovery, races -----------------


def _hold_lifecycle_lock(sessions_factory, execution_id):
    holder = sessions_factory()
    holder.execute(
        text("SELECT pg_advisory_xact_lock(:ns, :id)"),
        {
            "ns": dispatch._LIFECYCLE_LOCK_NAMESPACE,  # pylint: disable=protected-access
            "id": execution_id,
        },
    )
    return holder


def _threshold(work, execution_id, percent=0, parallel=None):
    execution = work.get(PatchUpdateExecution, execution_id)
    execution.failure_threshold_percent = percent
    if parallel is not None:
        execution.max_parallel_per_wave = parallel
    work.commit()


def test_a_failure_while_another_worker_holds_the_lock_still_pauses_the_batch(
    sessions, effects, monkeypatch
):
    ids = seed(sessions, "busy-threshold", count=2)
    a, b = _hosts(ids, 2)
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    _threshold(work, execution_id, percent=0, parallel=2)
    apt = AptHost(work)
    apt.result = dispatch.DispatchResult(exit_code=100, stderr="E: install failed")
    monkeypatch.setattr(dispatch, "default_dispatch", apt)
    monkeypatch.setattr(dispatch, "isolated_default_dispatch", REAL_ISOLATED_DISPATCH)
    monkeypatch.setattr(dispatch, "LIFECYCLE_LOCK_TIMEOUT_MS", 200)
    holder = _hold_lifecycle_lock(sessions, execution_id)
    try:
        summary = dispatch.dispatch_next_batch(
            work, execution_id, actor_user_id=ids["admin"]
        )
        assert summary.pause_reason == dispatch.PAUSE_REASON_THRESHOLD_EXCEEDED
        state, _, progress, hosts = execution_row(sessions, execution_id)
        assert (
            state == "paused" and progress["threshold_pause"]["failed_terminal_hosts"]
        )
        assert sorted(hosts.values()) == ["failed", "pending"]
        # Only the first host was sent anything, and no later request sends more.
        assert len(apt.calls) == 1
        with pytest.raises(executions.PatchUpdateExecutionError):
            dispatch.dispatch_next_batch(work, execution_id, actor_user_id=ids["admin"])
        assert len(apt.calls) == 1
        assert actions(effects, execution_id)[dispatch.AUDIT_EXECUTION_PAUSED] == 1
    finally:
        holder.close()
        work.close()
    assert {a, b} == set(hosts)


def test_a_reconciled_failure_with_pending_work_pauses_before_the_next_host(
    sessions, effects, monkeypatch
):
    ids = seed(sessions, "recon-threshold", count=2)
    a, b = _hosts(ids, 2)
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    _threshold(work, execution_id, percent=0)
    interrupt(work, execution_id, [a])
    collect(work, a, "2.36-9+deb12u1")
    holder = _hold_lifecycle_lock(sessions, execution_id)
    try:
        reconcile_now(work, execution_id)
    finally:
        holder.close()
    state, _, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "failed", b: "pending"}
    assert (
        state == "paused" and progress["threshold_pause"]["failed_terminal_hosts"] == 1
    )
    with pytest.raises(executions.PatchUpdateExecutionError):
        dispatch.dispatch_next_batch(work, execution_id, actor_user_id=ids["admin"])
    assert effects["sent"] == []
    assert actions(effects, execution_id)[dispatch.AUDIT_EXECUTION_PAUSED] == 1
    work.close()


def _policy(work, reboot_policy):
    work.query(PatchPolicy).update({PatchPolicy.reboot_policy: reboot_policy})
    work.commit()


@pytest.mark.parametrize("by", ["reconciliation", "dispatcher"])
def test_if_required_completion_by_reconciliation_sends_no_command(
    sessions, effects, by
):
    ids = seed(sessions, f"if-required-{by}")
    setup = sessions()
    _policy(setup, "if_required")
    setup.close()
    work, execution_id = _approved_manual(sessions, ids)
    interrupt(work, execution_id, [ids["host"]])
    collect(work, ids["host"], FIXED)
    if by == "reconciliation":
        reconcile_now(work, execution_id)
    else:
        # The host is settled first; the dispatcher's own drained pass then
        # completes the run with its existing live reboot probe.
        work.expire_all()
        run = work.query(PatchUpdateExecutionHost).one()
        dispatch.settle_interrupted_host(
            work,
            run,
            dispatch.selected_packages_for_host(work, run.plan_host_id),
            succeeded=True,
            now=datetime.utcnow(),
        )
        dispatch.dispatch_next_batch(work, execution_id, actor_user_id=ids["admin"])
    assert execution_row(sessions, execution_id)[0] == "succeeded"
    row = work.query(PatchUpdateExecutionReboot).one()
    # Nothing was observed, so the reboot stays required: queued as unknown.
    assert row.state in (
        patch_reboot_service.REBOOT_STATE_PENDING,
        patch_reboot_service.REBOOT_STATE_SCHEDULED,
    )
    assert row.decision_code == patch_reboot_service.REBOOT_DECISION_EVIDENCE_UNKNOWN
    if by == "reconciliation":
        assert effects["sent"] == []
    else:
        # The dispatcher keeps its live, read-only reboot probe.
        assert effects["sent"]
        assert all("PRAXIS_REBOOT_PROBE" in cmd[-1] for _, cmd in effects["sent"])
    work.close()


def test_a_counts_rebuild_never_overwrites_a_marker_committed_meanwhile(
    sessions, effects, monkeypatch
):
    ids, execution_id = _settled_but_running(sessions, "stale-progress")
    building = threading.Event()
    real_build = dispatch._build_progress_summary  # pylint: disable=protected-access

    def slow_build(db, eid):
        built = real_build(db, eid)
        building.set()
        time.sleep(0.5)
        return built

    monkeypatch.setattr(dispatch, "_build_progress_summary", slow_build)

    def rebuild():
        s = sessions()
        try:
            dispatch._refresh_progress(  # pylint: disable=protected-access
                s, s.get(PatchUpdateExecution, execution_id)
            )
            s.commit()
        finally:
            s.close()

    def mark():
        building.wait(10)
        s = sessions()
        try:
            dispatch._record_completed_wave(  # pylint: disable=protected-access
                s, s.get(PatchUpdateExecution, execution_id), 0
            )
            s.commit()
        finally:
            s.close()

    _in_parallel(rebuild, mark)
    progress = execution_row(sessions, execution_id)[2]
    assert progress["completed_wave_indexes"] == [0]
    assert progress["host_counts_by_state"]["succeeded"] == 1
    assert ids["admin"]


def _durable(sessions_factory, monkeypatch):
    """Events written for real to the scratch database: lifecycle events in the
    transaction of what they report, host events on sessions of their own."""
    monkeypatch.setattr(dispatch, "safe_emit", REAL_SAFE_EMIT)
    monkeypatch.setattr(dispatch, "emit_audit", REAL_EMIT_AUDIT)
    monkeypatch.setattr(audit_event_service, "SessionLocal", sessions_factory)


@contextlib.contextmanager
def _insert_fails(sessions_factory, table, action=None):
    """A real insert failure: while open, the database refuses new rows of
    ``table`` (only events of ``action``, for the audit log)."""
    s = sessions_factory()
    s.execute(
        text(
            "CREATE OR REPLACE FUNCTION pra490_refuse() RETURNS trigger AS $$ "
            "BEGIN RAISE EXCEPTION 'store unavailable'; END $$ LANGUAGE plpgsql"
        )
    )
    when = f"WHEN (NEW.action = '{action}') " if action else ""
    s.execute(
        text(
            f"CREATE TRIGGER pra490_refuse BEFORE INSERT ON {table} "
            f"FOR EACH ROW {when}EXECUTE FUNCTION pra490_refuse()"
        )
    )
    s.commit()
    try:
        yield
    finally:
        s.execute(text(f"DROP TRIGGER pra490_refuse ON {table}"))
        s.commit()
        s.close()


def _completed_context(sessions_factory, execution_id):
    other = sessions_factory()
    try:
        (raw,) = (
            other.query(AuditEvent.context_json)
            .filter(
                AuditEvent.action == dispatch.AUDIT_EXECUTION_COMPLETED,
                AuditEvent.target_id == str(execution_id),
            )
            .one()
        )
        return json.loads(raw)
    finally:
        other.close()


def _notices(sessions_factory, execution_id):
    """The real ``patch.executed`` notification rows for this execution."""
    other = sessions_factory()
    try:
        return (
            other.query(Notification)
            .filter(
                Notification.type == notification_events.EVENT_PATCH_EXECUTED,
                Notification.message.like(f"%execution #{execution_id} for%"),
            )
            .count()
        )
    finally:
        other.close()


def durable_counts(sessions_factory, execution_id):
    other = sessions_factory()
    try:
        return Counter(
            action
            for (action,) in other.query(AuditEvent.action).filter(
                AuditEvent.target_kind == "patch_update_execution",
                AuditEvent.target_id == str(execution_id),
            )
        )
    finally:
        other.close()


class Crash(BaseException):
    """The worker dying: not an error anything here catches."""


def test_a_two_wave_run_repairs_its_reboot_rows_and_completes_once(
    sessions, effects, monkeypatch
):
    ids = seed(sessions, "two-wave", count=2)
    a, b = _hosts(ids, 2)
    setup = sessions()
    _policy(setup, "always")
    setup.close()
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    work.query(PatchUpdateExecutionHost).filter(
        PatchUpdateExecutionHost.system_id_snapshot == b
    ).update({PatchUpdateExecutionHost.wave_index: 1})
    work.commit()
    _durable(sessions, monkeypatch)

    real_wave = patch_reboot_service.reconcile_wave_reboots
    failures = {"left": 1}

    def failing_once(*args, **kwargs):
        if failures["left"]:
            failures["left"] -= 1
            raise RuntimeError("reboot queue unavailable")
        return real_wave(*args, **kwargs)

    monkeypatch.setattr(patch_reboot_service, "reconcile_wave_reboots", failing_once)

    def wave_rows():
        work.expire_all()
        return (
            work.query(PatchUpdateExecutionReboot)
            .filter(PatchUpdateExecutionReboot.wave_index == 0)
            .all()
        )

    # Wave 0 is interrupted and reconciled; its reboot setup fails once.
    interrupt(work, execution_id, [a])
    collect(work, a, FIXED)
    reconcile_now(work, execution_id)
    assert wave_rows() == []
    assert execution_row(sessions, execution_id)[2]["completed_wave_indexes"] == [0]
    # A later pass repairs the rows, still requiring the reboot, and writes no
    # second event.
    reconcile_now(work, execution_id)
    rows = wave_rows()
    assert [r.decision_code for r in rows] == [
        patch_reboot_service.REBOOT_DECISION_POLICY_ALWAYS
    ]
    assert rows[0].state in (
        patch_reboot_service.REBOOT_STATE_PENDING,
        patch_reboot_service.REBOOT_STATE_SCHEDULED,
    )
    assert (
        durable_counts(sessions, execution_id)[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED]
        == 1
    )

    # Wave 1 is interrupted too; the database refuses the completion event, so
    # nothing of the completion is committed, and a later pass completes it.
    interrupt(work, execution_id, [b])
    collect(work, b, FIXED)
    with _insert_fails(sessions, "audit_events", dispatch.AUDIT_EXECUTION_COMPLETED):
        reconcile_now(work, execution_id)
    state, completed_at, progress, _ = execution_row(sessions, execution_id)
    assert state == "running" and completed_at is None and FOLLOWUP not in progress
    assert (
        durable_counts(sessions, execution_id)[dispatch.AUDIT_EXECUTION_COMPLETED] == 0
    )
    assert effects["notified"] == []
    reconcile_now(work, execution_id)

    state, completed_at, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "succeeded", b: "succeeded"}
    assert state == "succeeded" and completed_at is not None
    assert progress["completed_wave_indexes"] == [0, 1]
    counts = durable_counts(sessions, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED] == 2
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    assert len(effects["notified"]) == 1 and effects["sent"] == []
    work.close()


def test_a_wave_event_the_database_refuses_records_neither_and_is_retried(
    sessions, effects, monkeypatch
):
    ids, execution_id = _settled_but_running(sessions, "wave-refused", count=2)
    _durable(sessions, monkeypatch)
    work = sessions()
    with _insert_fails(
        sessions, "audit_events", dispatch.AUDIT_EXECUTION_WAVE_COMPLETED
    ):
        recon.reconcile(work, now=datetime.utcnow() + LATER)
    # Neither the event nor the marker it reports was committed.
    state, _, progress, _ = execution_row(sessions, execution_id)
    assert state == "running" and not progress.get("completed_wave_indexes")
    assert durable_counts(sessions, execution_id) == Counter()

    for _ in range(2):
        recon.reconcile(work, now=datetime.utcnow() + LATER)
    state, _, progress, _ = execution_row(sessions, execution_id)
    assert state == "succeeded" and progress["completed_wave_indexes"] == [0]
    counts = durable_counts(sessions, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED] == 1
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    assert ids["admin"]
    work.close()


def test_a_completion_event_the_database_refuses_commits_none_of_the_completion(
    sessions, effects, monkeypatch
):
    ids = seed(sessions, "completion-refused")
    work, execution_id = _approved_manual(sessions, ids)
    _durable(sessions, monkeypatch)
    monkeypatch.setattr(notification_events, "emit_patch_executed", REAL_NOTIFY)
    interrupt(work, execution_id, [ids["host"]])
    collect(work, ids["host"], FIXED)
    with _insert_fails(sessions, "audit_events", dispatch.AUDIT_EXECUTION_COMPLETED):
        reconcile_now(work, execution_id)
    state, completed_at, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {ids["host"]: "succeeded"}  # the host's own result stands
    assert state == "running" and completed_at is None and FOLLOWUP not in progress
    assert (
        durable_counts(sessions, execution_id)[dispatch.AUDIT_EXECUTION_COMPLETED] == 0
    )
    assert _notices(sessions, execution_id) == 0

    for _ in range(2):
        recon.reconcile(work, now=datetime.utcnow() + LATER)
    reconcile_now(work, execution_id)
    state, completed_at, progress, _ = execution_row(sessions, execution_id)
    assert state == "succeeded" and FOLLOWUP not in progress
    assert (
        durable_counts(sessions, execution_id)[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    )
    # The event carries the completed_at committed with it.
    assert _completed_context(sessions, execution_id)["completed_at"] == (
        completed_at.isoformat()
    )
    assert _notices(sessions, execution_id) == 1
    assert effects["sent"] == []
    work.close()


def test_two_passes_reconciling_the_same_running_host_settle_it_once(
    sessions, effects, monkeypatch
):
    ids = seed(sessions, "double-settle")
    work, execution_id = _approved_manual(sessions, ids)
    interrupt(work, execution_id, [ids["host"]])
    collect(work, ids["host"], FIXED)
    work.close()
    real_settle = dispatch.settle_interrupted_host

    def slow_settle(*args, **kwargs):
        time.sleep(0.5)  # the other pass reaches the host meanwhile
        return real_settle(*args, **kwargs)

    monkeypatch.setattr(dispatch, "settle_interrupted_host", slow_settle)
    decided = []

    def reconciler():
        s = sessions()
        try:
            decided.extend(
                recon.reconcile_interrupted(
                    s,
                    s.get(PatchUpdateExecution, execution_id),
                    now=datetime.utcnow() + LATER,
                )
            )
        finally:
            s.close()

    _in_parallel(reconciler, reconciler)

    assert [d["state"] for d in decided] == ["succeeded"]
    check = sessions()
    try:
        results = check.query(PatchUpdateExecutionHostPackage).all()
        assert len(results) == len(
            dispatch.selected_packages_for_host(
                check, check.query(PatchUpdateExecutionHost).one().plan_host_id
            )
        )
    finally:
        check.close()
    counts = actions(effects, execution_id)
    assert counts[recon.AUDIT_RECONCILED] == 1
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    assert execution_row(sessions, execution_id)[0] == "succeeded"
    assert effects["sent"] == []


def test_a_drained_run_busy_elsewhere_does_not_hold_back_the_next_one(
    sessions, effects, monkeypatch
):
    ids = seed(sessions, "fair", count=2)
    a, b = _hosts(ids, 2)
    runs = []
    for host in (a, b):
        work, execution_id = _approved_manual(sessions, ids, hosts=[host])
        _settle_without_completing(work, execution_id, {host: True})
        rem.refresh_items(work)
        work.commit()
        work.close()
        runs.append(execution_id)
    first, second = runs[0], runs[1]
    monkeypatch.setattr(recon, "MAX_EXAMINED_PER_PASS", 1)
    # pylint: disable-next=protected-access
    monkeypatch.setitem(recon._DRAINED_SWEEP, "after", 0)
    work = sessions()
    holder = _hold_lifecycle_lock(sessions, first)  # busy elsewhere, every pass
    try:
        for _ in range(2):
            recon._complete_drained(work)  # pylint: disable=protected-access
        assert execution_row(sessions, first)[0] == "running"
        assert execution_row(sessions, second)[0] == "succeeded"
    finally:
        holder.close()
    recon._complete_drained(work)  # pylint: disable=protected-access
    assert execution_row(sessions, first)[0] == "succeeded"
    assert actions(effects)[dispatch.AUDIT_EXECUTION_COMPLETED] == 2
    work.close()


# -- public reconciliation by origin: manual, disabled rule, enabled rule (control) -----------


def _origin(sessions_factory, ids, execution_id, origin):
    """Give the run's items the origin under test. An enabled rule lets the
    pass drive the run through the dispatcher too, so it is the control for
    completion recorded once whoever gets there first."""
    if origin == "manual":
        return
    s, rule_id, _ = _rule_in(sessions_factory, ids, name=f"rule-{origin}")
    rule = s.get(PatchRemediationRule, rule_id)
    rule.enabled = origin == "enabled_rule"
    rule.enabled_by = ids["admin"] if rule.enabled else None
    rule.enabled_at = datetime.utcnow() if rule.enabled else None
    for item in s.query(PatchRemediationItem).filter(
        PatchRemediationItem.execution_id.is_(None)
        | (PatchRemediationItem.execution_id == execution_id)
    ):
        item.origin = "rule"
        item.rule_ids = [rule_id]
    s.commit()
    s.close()


def _competing_passes(sessions_factory, ids, execution_id):
    """A public reconciliation pass and a dispatcher call at once, then more of
    both."""

    def reconciler():
        s = sessions_factory()
        try:
            recon.reconcile(s, now=datetime.utcnow() + LATER)
        finally:
            s.close()

    def dispatcher():
        s = sessions_factory()
        try:
            dispatch.dispatch_next_batch(s, execution_id, actor_user_id=ids["admin"])
        except executions.PatchUpdateExecutionError:
            pass  # already completed: only a running execution dispatches
        finally:
            s.close()

    _in_parallel(reconciler, dispatcher)
    reconciler()
    dispatcher()
    reconciler()


def _reconciliation_alone_completes(sessions_factory, execution_id):
    """Public reconciliation passes, with no dispatcher call, complete the run:
    a dispatcher finalizer cannot be what closes it."""
    s = sessions_factory()
    try:
        for _ in range(2):
            recon.reconcile(s, now=datetime.utcnow() + LATER)
    finally:
        s.close()
    assert execution_row(sessions_factory, execution_id)[0] == "failed"


def _package_results_once(sessions_factory, system_ids):
    """Each settled host has exactly one result row per selected package."""
    check = sessions_factory()
    try:
        per_host = Counter(
            h for (h,) in check.query(PatchUpdateExecutionHostPackage.execution_host_id)
        )
        expected = {
            run.id: len(dispatch.selected_packages_for_host(check, run.plan_host_id))
            for run in check.query(PatchUpdateExecutionHost).filter(
                PatchUpdateExecutionHost.system_id_snapshot.in_(system_ids)
            )
        }
        return {k: per_host[k] for k in expected} == expected
    finally:
        check.close()


@pytest.mark.parametrize("origin", ["manual", "disabled_rule", "enabled_rule"])
def test_public_reconciliation_completes_a_mixed_interrupted_run_once(
    sessions, effects, monkeypatch, origin
):
    ids = seed(sessions, f"pub-{origin}", count=4)
    a, b, c, d = _hosts(ids, 4)
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    _origin(sessions, ids, execution_id, origin)
    _durable(sessions, monkeypatch)
    done = (
        work.query(PatchUpdateExecutionHost)
        .filter(PatchUpdateExecutionHost.system_id_snapshot == a)
        .one()
    )
    done.state, done.completed_at = "succeeded", datetime.utcnow()
    work.commit()
    interrupt(work, execution_id, [b, c])
    stale(work, d)
    collect(work, b, FIXED)
    collect(work, c, "2.36-9+deb12u1")

    if origin == "enabled_rule":
        # An enabled rule would dispatch a pending sibling, so the control has
        # none: its fourth host was interrupted too and is shown fixed.
        interrupt(work, execution_id, [d])
        collect(work, d, FIXED)
    else:
        # A pending sibling keeps the run open; nothing dispatches it.
        for _ in range(2):
            recon.reconcile(work, now=datetime.utcnow() + LATER)
        state, completed_at, _, hosts = execution_row(sessions, execution_id)
        assert hosts == {a: "succeeded", b: "succeeded", c: "failed", d: "pending"}
        assert state == "running" and completed_at is None
        assert (
            durable_counts(sessions, execution_id)[dispatch.AUDIT_EXECUTION_COMPLETED]
            == 0
        )
        assert effects["notified"] == [] and effects["sent"] == []
        # Then a dispatcher claims it and dies; fresh evidence shows it fixed.
        interrupt(work, execution_id, [d])
        collect(work, d, FIXED)
    work.close()

    _reconciliation_alone_completes(sessions, execution_id)
    _competing_passes(sessions, ids, execution_id)

    state, completed_at, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "succeeded", b: "succeeded", c: "failed", d: "succeeded"}
    assert state == "failed" and completed_at is not None
    by_state = {k: v for k, v in progress["host_counts_by_state"].items() if v}
    assert by_state == {"succeeded": 3, "failed": 1}
    assert FOLLOWUP not in progress
    assert _completed_context(sessions, execution_id)["completed_at"] == (
        completed_at.isoformat()
    )
    counts = durable_counts(sessions, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    assert counts[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED] == 1
    assert [n["state"] for n in effects["notified"]] == ["failed"]
    notified = effects["notified"][0]["progress"]["host_counts_by_state"]
    assert {k: v for k, v in notified.items() if v} == by_state
    assert effects["sent"] == []  # nothing dispatched or sent to a host again
    assert _package_results_once(sessions, [b, c, d])


@pytest.mark.parametrize("origin", ["manual", "disabled_rule", "enabled_rule"])
def test_public_reconciliation_recovers_a_parent_an_earlier_release_stranded(
    sessions, effects, monkeypatch, origin
):
    ids = seed(sessions, f"old-{origin}", count=3)
    a, b, c = _hosts(ids, 3)
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    _origin(sessions, ids, execution_id, origin)
    _settle_without_completing(work, execution_id, {a: True, b: True, c: False})
    rem.refresh_items(work)
    work.commit()
    work.close()
    assert execution_row(sessions, execution_id)[0] == "running"
    _durable(sessions, monkeypatch)

    _reconciliation_alone_completes(sessions, execution_id)
    _competing_passes(sessions, ids, execution_id)

    state, completed_at, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "succeeded", b: "succeeded", c: "failed"}
    assert state == "failed" and completed_at is not None
    by_state = {k: v for k, v in progress["host_counts_by_state"].items() if v}
    assert by_state == {"succeeded": 2, "failed": 1}
    counts = durable_counts(sessions, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    assert counts[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED] == 1
    assert [n["state"] for n in effects["notified"]] == ["failed"]
    assert effects["sent"] == []
    assert _package_results_once(sessions, [a, b, c])


# -- round three: atomic failure + threshold, follow-up retries, reboot marker -----------------


def _failed_with_pending(sessions_factory, suffix, parallel=None):
    ids = seed(sessions_factory, suffix, count=2)
    work, execution_id = _approved_manual(sessions_factory, ids, hosts=ids["hosts"])
    _threshold(work, execution_id, percent=0, parallel=parallel)
    interrupt(work, execution_id, [ids["hosts"][0]])
    collect(work, ids["hosts"][0], "2.36-9+deb12u1")
    return ids, work, execution_id


def _package_rows(sessions_factory, execution_id):
    check = sessions_factory()
    try:
        return (
            check.query(PatchUpdateExecutionHostPackage)
            .join(
                PatchUpdateExecutionHost,
                PatchUpdateExecutionHost.id
                == PatchUpdateExecutionHostPackage.execution_host_id,
            )
            .filter(PatchUpdateExecutionHost.execution_id == execution_id)
            .count()
        )
    finally:
        check.close()


@pytest.mark.parametrize("interruption", ["refused", "crash"])
def test_a_reconciled_failure_and_its_pause_commit_together(
    sessions, effects, monkeypatch, interruption
):
    ids, work, execution_id = _failed_with_pending(sessions, f"pause-{interruption}")
    a, b = _hosts(ids, 2)
    _durable(sessions, monkeypatch)
    if interruption == "refused":
        with _insert_fails(sessions, "audit_events", dispatch.AUDIT_EXECUTION_PAUSED):
            reconcile_now(work, execution_id)
    else:
        real_pause = (
            dispatch._maybe_threshold_auto_pause
        )  # pylint: disable=protected-access

        def die(*_a, **_k):
            raise Crash()

        monkeypatch.setattr(dispatch, "_maybe_threshold_auto_pause", die)
        with pytest.raises(Crash):
            reconcile_now(work, execution_id)
        work.rollback()
        monkeypatch.setattr(dispatch, "_maybe_threshold_auto_pause", real_pause)
    # Neither the failure nor the pause was committed: no gap between them.
    state, _, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "running", b: "pending"}
    assert state == "running" and not progress.get("threshold_pause")
    assert _package_rows(sessions, execution_id) == 0
    assert durable_counts(sessions, execution_id)[dispatch.AUDIT_EXECUTION_PAUSED] == 0

    reconcile_now(work, execution_id)
    state, _, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "failed", b: "pending"}
    assert (
        state == "paused" and progress["threshold_pause"]["failed_terminal_hosts"] == 1
    )
    assert durable_counts(sessions, execution_id)[dispatch.AUDIT_EXECUTION_PAUSED] == 1
    assert _package_results_once(sessions, [a])
    assert effects["sent"] == []
    work.close()


def test_a_dispatcher_racing_a_reconciled_failure_claims_no_further_host(
    sessions, effects, monkeypatch
):
    # Two hosts may run at once, so only the threshold keeps the second back.
    ids, work, execution_id = _failed_with_pending(sessions, "pause-race", parallel=2)
    a, b = _hosts(ids, 2)
    apt = AptHost(work)
    monkeypatch.setattr(dispatch, "default_dispatch", apt)
    monkeypatch.setattr(dispatch, "isolated_default_dispatch", REAL_ISOLATED_DISPATCH)
    settling = threading.Event()
    real_pause = (
        dispatch._maybe_threshold_auto_pause
    )  # pylint: disable=protected-access

    def slow_pause(db, **kw):
        # The failure is recorded but not committed: the dispatcher arrives now.
        settling.set()
        time.sleep(1.0)
        return real_pause(db, **kw)

    monkeypatch.setattr(dispatch, "_maybe_threshold_auto_pause", slow_pause)

    def reconciler():
        s = sessions()
        try:
            reconcile_now(s, execution_id)
        finally:
            s.close()

    def dispatcher():
        assert settling.wait(30)
        s = sessions()
        try:
            dispatch.dispatch_next_batch(s, execution_id, actor_user_id=ids["admin"])
        except executions.PatchUpdateExecutionError:
            pass  # paused before this request began
        finally:
            s.close()

    _in_parallel(reconciler, dispatcher)
    state, _, _, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "failed", b: "pending"} and state == "paused"
    assert apt.calls == [] and apt.probes == []
    assert actions(effects, execution_id)[dispatch.AUDIT_EXECUTION_PAUSED] == 1
    work.close()


def test_an_operator_resume_after_a_reconciled_breach_dispatches_the_next_host(
    sessions, effects, monkeypatch
):
    ids, work, execution_id = _failed_with_pending(sessions, "resume")
    a, b = _hosts(ids, 2)
    reconcile_now(work, execution_id)
    assert execution_row(sessions, execution_id)[0] == "paused"
    executions.resume_execution(work, execution_id, actor_user_id=ids["admin"])
    apt = AptHost(work)
    monkeypatch.setattr(dispatch, "default_dispatch", apt)
    monkeypatch.setattr(dispatch, "isolated_default_dispatch", REAL_ISOLATED_DISPATCH)
    summary = dispatch.dispatch_next_batch(
        work, execution_id, actor_user_id=ids["admin"]
    )
    installs = [h for h, cmd in apt.calls if "PRAXIS_REBOOT_PROBE" not in cmd[-1]]
    assert installs == [b]  # the resume is honored: the next host is dispatched
    # Every host is now terminal: completion takes precedence over a pause.
    state, _, _, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "failed", b: "succeeded"} and state == "failed"
    assert summary.finalized_state == "failed"
    assert actions(effects, execution_id)[dispatch.AUDIT_EXECUTION_PAUSED] == 1
    work.close()


def test_a_reconciled_failure_of_the_last_host_completes_rather_than_pauses(
    sessions, effects
):
    ids = seed(sessions, "last-failure")
    work, execution_id = _approved_manual(sessions, ids)
    _threshold(work, execution_id, percent=0)
    interrupt(work, execution_id, [ids["host"]])
    collect(work, ids["host"], "2.36-9+deb12u1")
    reconcile_now(work, execution_id)
    assert execution_row(sessions, execution_id)[0] == "failed"
    counts = actions(effects, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_PAUSED] == 0
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    work.close()


def test_a_notice_the_database_refused_is_sent_once_by_a_later_pass(
    sessions, effects, monkeypatch
):
    _, execution_id = _settled_but_running(sessions, "notice-retry")
    _durable(sessions, monkeypatch)
    monkeypatch.setattr(notification_events, "emit_patch_executed", REAL_NOTIFY)
    work = sessions()
    with _insert_fails(sessions, "notifications"):
        recon.reconcile(work, now=datetime.utcnow() + LATER)
    state, _, progress, _ = execution_row(sessions, execution_id)
    assert state == "succeeded"
    assert progress[FOLLOWUP]["steps"] == [dispatch.FOLLOWUP_NOTICE]
    assert progress[FOLLOWUP]["attempts"] == 1
    assert _notices(sessions, execution_id) == 0

    for _ in range(3):
        recon.reconcile(work, now=datetime.utcnow() + LATER)
    progress = execution_row(sessions, execution_id)[2]
    assert FOLLOWUP not in progress
    assert _notices(sessions, execution_id) == 1
    counts = durable_counts(sessions, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    assert effects["sent"] == []
    work.close()


def test_cve_status_and_reboot_queue_left_undone_are_retried_without_host_commands(
    sessions, effects, monkeypatch
):
    ids = seed(sessions, "followup-retry")
    setup = sessions()
    _policy(setup, "always")
    setup.close()
    work, execution_id = _approved_manual(sessions, ids)
    _durable(sessions, monkeypatch)
    real_cve = patch_cve_changes_service.record_execution_host
    cve_calls = []

    def cve_store(*args, **kwargs):
        cve_calls.append(args)
        if len(cve_calls) <= 2:  # the host's own recording, then the follow-up
            raise RuntimeError("cve store unavailable")
        return real_cve(*args, **kwargs)

    monkeypatch.setattr(patch_cve_changes_service, "record_execution_host", cve_store)
    interrupt(work, execution_id, [ids["host"]])
    collect(work, ids["host"], FIXED)
    with _insert_fails(sessions, "patch_update_execution_reboots"):
        reconcile_now(work, execution_id)
    state, _, progress, _ = execution_row(sessions, execution_id)
    assert state == "succeeded"
    assert set(progress[FOLLOWUP]["steps"]) == {
        dispatch.FOLLOWUP_CVE_STATUS,
        dispatch.FOLLOWUP_REBOOT_QUEUE,
    }
    assert work.query(PatchUpdateExecutionReboot).count() == 0

    recon.reconcile(work, now=datetime.utcnow() + LATER)
    work.expire_all()
    progress = execution_row(sessions, execution_id)[2]
    assert FOLLOWUP not in progress and "reboot_reconciliation" not in progress
    rows = work.query(PatchUpdateExecutionReboot).all()
    assert [r.decision_code for r in rows] == [
        patch_reboot_service.REBOOT_DECISION_POLICY_ALWAYS
    ]
    assert len(cve_calls) == 3
    recon.reconcile(work, now=datetime.utcnow() + LATER)
    assert len(cve_calls) == 3  # nothing left to retry
    assert effects["notified"] and len(effects["notified"]) == 1
    assert effects["sent"] == []
    work.close()


def _due_now(sessions_factory, execution_id):
    """Move the marker's next attempt into the past, as time passing would."""
    s = sessions_factory()
    row = s.get(PatchUpdateExecution, execution_id)
    progress = dict(row.progress_summary)
    progress[FOLLOWUP] = {
        **progress[FOLLOWUP],
        "next_attempt_at": (datetime.utcnow() - timedelta(seconds=1)).isoformat(),
    }
    row.progress_summary = progress
    s.commit()
    s.close()


def test_follow_up_retries_back_off_and_are_repaired_after_five(
    sessions, effects, monkeypatch
):
    _, execution_id = _settled_but_running(sessions, "followup-backoff")
    _durable(sessions, monkeypatch)
    real_queue = patch_reboot_service.reconcile_reboot_queue
    queue = {"up": False}

    def reboot_queue(*args, **kwargs):
        if not queue["up"]:
            raise RuntimeError("reboot queue unavailable")
        return real_queue(*args, **kwargs)

    monkeypatch.setattr(patch_reboot_service, "reconcile_reboot_queue", reboot_queue)
    work = sessions()
    # One attempt per pass for the first five, then the marker waits.
    for _ in range(8):
        recon.reconcile(work, now=datetime.utcnow() + LATER)
    marker = execution_row(sessions, execution_id)[2][FOLLOWUP]
    assert marker["steps"] == [dispatch.FOLLOWUP_REBOOT_QUEUE]
    assert marker["attempts"] == dispatch.COMPLETION_FOLLOWUP_MAX_ATTEMPTS == 5
    assert effects["reboot"] == [execution_id] * 5
    waited = datetime.fromisoformat(marker["next_attempt_at"]) - (
        datetime.fromisoformat(marker["last_attempt_at"])
    )
    assert waited == timedelta(seconds=dispatch.COMPLETION_FOLLOWUP_BACKOFF_SECONDS)

    # Still failing when due: tried once more, and the wait doubles.
    _due_now(sessions, execution_id)
    recon.reconcile(work, now=datetime.utcnow() + LATER)
    recon.reconcile(work, now=datetime.utcnow() + LATER)
    marker = execution_row(sessions, execution_id)[2][FOLLOWUP]
    assert marker["attempts"] == 6 and len(effects["reboot"]) == 6
    waited = datetime.fromisoformat(marker["next_attempt_at"]) - (
        datetime.fromisoformat(marker["last_attempt_at"])
    )
    assert waited == timedelta(seconds=2 * dispatch.COMPLETION_FOLLOWUP_BACKOFF_SECONDS)

    # Repaired: the next due pass finishes the work, never given up on.
    queue["up"] = True
    _due_now(sessions, execution_id)
    recon.reconcile(work, now=datetime.utcnow() + LATER)
    assert FOLLOWUP not in execution_row(sessions, execution_id)[2]
    assert len(effects["reboot"]) == 7
    recon.reconcile(work, now=datetime.utcnow() + LATER)
    assert len(effects["reboot"]) == 7
    assert effects["sent"] == []
    work.close()


def test_a_completed_run_without_a_marker_is_not_swept(sessions, effects):
    _, execution_id = _settled_but_running(sessions, "no-marker")
    s = sessions()
    row = s.get(PatchUpdateExecution, execution_id)
    row.state, row.completed_at = "succeeded", datetime.utcnow()
    s.commit()
    s.close()
    work = sessions()
    recon.reconcile(work, now=datetime.utcnow() + LATER)
    assert effects["reboot"] == [] and effects["cve"] == [] and effects["sent"] == []
    work.close()


@pytest.mark.parametrize("change", ["record", "clear"])
def test_the_reboot_failure_marker_keeps_progress_another_session_committed(
    sessions, effects, change
):
    ids, execution_id = _settled_but_running(sessions, f"reboot-marker-{change}")
    if change == "clear":
        s = sessions()
        patch_reboot_service.record_reconciliation_failure(
            s, execution_id, reason="earlier", phase="wave_reconcile", wave_index=0
        )
        s.close()
    holding = threading.Event()

    def mark():
        s = sessions()
        try:
            dispatch._record_completed_wave(  # pylint: disable=protected-access
                s, s.get(PatchUpdateExecution, execution_id), 0
            )
            holding.set()  # the row is locked, the marker not yet committed
            time.sleep(0.5)
            s.commit()
        finally:
            s.close()

    def reboot_marker():
        assert holding.wait(10)
        s = sessions()
        try:
            if change == "record":
                patch_reboot_service.record_reconciliation_failure(
                    s, execution_id, reason="x", phase="wave_reconcile", wave_index=0
                )
            else:
                patch_reboot_service.clear_reconciliation_failure(s, execution_id)
                s.commit()
        finally:
            s.close()

    _in_parallel(mark, reboot_marker)
    progress = execution_row(sessions, execution_id)[2]
    assert progress["completed_wave_indexes"] == [0]
    assert ("reboot_reconciliation" in progress) == (change == "record")
    assert ids["admin"]


# -- the dispatcher's own threshold pause --------------------------------------


def _failing_dispatcher(work, monkeypatch):
    apt = AptHost(work)
    apt.result = dispatch.DispatchResult(exit_code=100, stderr="E: install failed")
    monkeypatch.setattr(dispatch, "default_dispatch", apt)
    monkeypatch.setattr(dispatch, "isolated_default_dispatch", REAL_ISOLATED_DISPATCH)
    return apt


def _installs(apt):
    return [h for h, cmd in apt.calls if "PRAXIS_REBOOT_PROBE" not in cmd[-1]]


def _unpaused_failure(sessions_factory, monkeypatch, suffix, count=3, parallel=1):
    """A dispatcher records a host's failure, but the database refuses the
    threshold pause's event: the failure is committed, the pause is not."""
    ids = seed(sessions_factory, suffix, count=count)
    work, execution_id = _approved_manual(sessions_factory, ids, hosts=ids["hosts"])
    _threshold(work, execution_id, percent=0, parallel=parallel)
    _durable(sessions_factory, monkeypatch)
    apt = _failing_dispatcher(work, monkeypatch)
    with _insert_fails(
        sessions_factory, "audit_events", dispatch.AUDIT_EXECUTION_PAUSED
    ):
        with pytest.raises(SQLAlchemyError):
            dispatch.dispatch_next_batch(work, execution_id, actor_user_id=ids["admin"])
        work.rollback()
        state, _, progress, hosts = execution_row(sessions_factory, execution_id)
        assert state == "running" and not progress.get("threshold_pause")
        assert sorted(hosts.values()) == ["failed"] + ["pending"] * (count - 1)
        assert len(_installs(apt)) == 1
        # Refused again: a later request claims, probes and sends nothing.
        probes = len(apt.probes)
        with pytest.raises(SQLAlchemyError):
            dispatch.dispatch_next_batch(work, execution_id, actor_user_id=ids["admin"])
        work.rollback()
        assert len(_installs(apt)) == 1 and len(apt.probes) == probes
        assert execution_row(sessions_factory, execution_id)[0] == "running"
    assert (
        durable_counts(sessions_factory, execution_id)[dispatch.AUDIT_EXECUTION_PAUSED]
        == 0
    )
    return ids, work, execution_id, apt


def test_a_dispatcher_pause_the_database_refuses_blocks_every_claim_until_recorded(
    sessions, effects, monkeypatch
):
    ids, work, execution_id, apt = _unpaused_failure(sessions, monkeypatch, "claim")
    a, b, c = _hosts(ids, 3)

    # The event can be written again: the next request records the pause for
    # the failure already committed, before claiming anything.
    summary = dispatch.dispatch_next_batch(
        work, execution_id, actor_user_id=ids["admin"]
    )
    assert summary.pause_reason == dispatch.PAUSE_REASON_THRESHOLD_EXCEEDED
    assert summary.threshold_pause["failed_terminal_hosts"] == 1
    state, _, progress, hosts = execution_row(sessions, execution_id)
    assert (
        state == "paused" and progress["threshold_pause"]["failed_terminal_hosts"] == 1
    )
    assert hosts == {a: "failed", b: "pending", c: "pending"}
    assert len(_installs(apt)) == 1
    assert durable_counts(sessions, execution_id)[dispatch.AUDIT_EXECUTION_PAUSED] == 1

    # A deliberate resume acknowledges that failure: the next host proceeds,
    # and its own new failure pauses the run again.
    executions.resume_execution(work, execution_id, actor_user_id=ids["admin"])
    summary = dispatch.dispatch_next_batch(
        work, execution_id, actor_user_id=ids["admin"]
    )
    assert summary.pause_reason == dispatch.PAUSE_REASON_THRESHOLD_EXCEEDED
    state, _, progress, hosts = execution_row(sessions, execution_id)
    assert (
        state == "paused" and progress["threshold_pause"]["failed_terminal_hosts"] == 2
    )
    assert sorted(hosts.values()) == ["failed", "failed", "pending"]
    assert len(_installs(apt)) == 2

    # Resumed again, the last host runs; with every host terminal the run
    # completes rather than pausing.
    executions.resume_execution(work, execution_id, actor_user_id=ids["admin"])
    summary = dispatch.dispatch_next_batch(
        work, execution_id, actor_user_id=ids["admin"]
    )
    assert summary.finalized_state == "failed"
    state, completed_at, _, hosts = execution_row(sessions, execution_id)
    assert state == "failed" and completed_at is not None
    assert set(hosts.values()) == {"failed"} and len(_installs(apt)) == 3
    counts = durable_counts(sessions, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_PAUSED] == 2
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    work.close()


def test_a_resumed_run_is_not_paused_again_by_failures_already_acknowledged(
    sessions, effects, monkeypatch
):
    ids, work, execution_id, apt = _unpaused_failure(
        sessions, monkeypatch, "ack", count=3
    )
    dispatch.dispatch_next_batch(work, execution_id, actor_user_id=ids["admin"])
    assert execution_row(sessions, execution_id)[0] == "paused"
    executions.resume_execution(work, execution_id, actor_user_id=ids["admin"])
    apt.result = dispatch.DispatchResult(exit_code=0)
    # 1 of 2 hosts failed is still over the threshold, but no new failure: the
    # next host proceeds and the run stays running for the third.
    summary = dispatch.dispatch_next_batch(
        work, execution_id, actor_user_id=ids["admin"]
    )
    assert summary.pause_reason is None and summary.threshold_pause is None
    state, _, _, hosts = execution_row(sessions, execution_id)
    assert state == "running"
    assert sorted(hosts.values()) == ["failed", "pending", "succeeded"]
    assert durable_counts(sessions, execution_id)[dispatch.AUDIT_EXECUTION_PAUSED] == 1
    work.close()


def test_concurrent_and_public_dispatch_after_an_unrecorded_pause_claim_nothing(
    sessions, effects, monkeypatch
):
    # Two hosts may run at once, so only the threshold keeps them back.
    ids, work, execution_id, apt = _unpaused_failure(
        sessions, monkeypatch, "claim-race", count=3, parallel=2
    )
    _origin(sessions, ids, execution_id, "enabled_rule")
    installs = len(_installs(apt))
    probes = len(apt.probes)

    def dispatcher():
        s = sessions()
        try:
            dispatch.dispatch_next_batch(s, execution_id, actor_user_id=ids["admin"])
        except executions.PatchUpdateExecutionError:
            pass  # already paused when this request began
        finally:
            s.close()

    def reconciler():
        s = sessions()
        try:
            recon.reconcile(s, now=datetime.utcnow() + LATER)
        finally:
            s.close()

    _in_parallel(dispatcher, dispatcher, reconciler)
    reconciler()
    state, _, progress, hosts = execution_row(sessions, execution_id)
    assert (
        state == "paused" and progress["threshold_pause"]["failed_terminal_hosts"] == 1
    )
    assert sorted(hosts.values()) == ["failed", "pending", "pending"]
    assert len(_installs(apt)) == installs and len(apt.probes) == probes
    assert durable_counts(sessions, execution_id)[dispatch.AUDIT_EXECUTION_PAUSED] == 1
    work.close()


def test_a_stale_candidate_for_the_last_host_never_pauses_a_drained_run(
    sessions, effects, monkeypatch
):
    """Dispatcher B selects the last host while it is pending; dispatcher A
    claims it, sends, and commits its failure; B then reaches its claim before
    A's lifecycle hooks run. The run is completed, never paused."""
    ids = seed(sessions, "stale-last")
    work, execution_id = _approved_manual(sessions, ids)
    _threshold(work, execution_id, percent=0, parallel=2)
    _durable(sessions, monkeypatch)
    monkeypatch.setattr(notification_events, "emit_patch_executed", REAL_NOTIFY)
    apt = _failing_dispatcher(work, monkeypatch)
    b_selected, a_committed, b_claimed = (threading.Event() for _ in range(3))
    role = threading.local()
    real_claim = dispatch._claim_host  # pylint: disable=protected-access
    real_hooks = dispatch._run_lifecycle_hooks  # pylint: disable=protected-access
    outcomes = {}

    def claim(db, execution, execution_host, audit_actor):
        if getattr(role, "name", None) == "B":
            b_selected.set()
            assert a_committed.wait(30)
            try:
                result = real_claim(db, execution, execution_host, audit_actor)
                outcomes["B"] = result
                return result
            finally:
                b_claimed.set()
        return real_claim(db, execution, execution_host, audit_actor)

    def hooks(db, execution, summary, audit_actor, **kw):
        if getattr(role, "name", None) == "A":
            # The failure is committed; B claims before these hooks run.
            a_committed.set()
            assert b_claimed.wait(30)
        return real_hooks(db, execution, summary, audit_actor, **kw)

    monkeypatch.setattr(dispatch, "_claim_host", claim)
    monkeypatch.setattr(dispatch, "_run_lifecycle_hooks", hooks)

    def dispatcher(name):
        def body():
            role.name = name
            if name == "A":
                assert b_selected.wait(30)
            s = sessions()
            try:
                outcomes[name + "-summary"] = dispatch.dispatch_next_batch(
                    s, execution_id, actor_user_id=ids["admin"]
                )
            finally:
                s.close()

        return body

    _in_parallel(dispatcher("A"), dispatcher("B"))
    assert outcomes["B"]["outcome"] == dispatch.OUTCOME_SKIPPED_CLAIM
    assert outcomes["A-summary"].finalized_state == "failed"
    assert outcomes["B-summary"].threshold_pause is None
    state, completed_at, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {ids["host"]: "failed"}
    assert state == "failed" and completed_at is not None
    assert not progress.get("threshold_pause") and FOLLOWUP not in progress
    counts = durable_counts(sessions, execution_id)
    assert counts[dispatch.AUDIT_EXECUTION_PAUSED] == 0
    assert counts[dispatch.AUDIT_EXECUTION_COMPLETED] == 1
    assert _notices(sessions, execution_id) == 1
    assert len(_installs(apt)) == 1  # sent once, by A; never again
    work.close()


# -- reboot gate and cancel ------------------------------------------------------


@pytest.mark.parametrize("origin", ["manual", "disabled_rule"])
@pytest.mark.parametrize("ending", ["gate_clears", "terminal"])
def test_the_reboot_gate_blocker_survives_reconciliation_until_it_clears(
    sessions, effects, monkeypatch, origin, ending
):
    ids = seed(sessions, f"gate-{origin}-{ending}", count=3)
    a, b, c = _hosts(ids, 3)
    setup = sessions()
    _policy(setup, "always")
    setup.close()
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    _origin(sessions, ids, execution_id, origin)
    work.query(PatchUpdateExecutionHost).filter(
        PatchUpdateExecutionHost.system_id_snapshot.in_([b, c])
    ).update({PatchUpdateExecutionHost.wave_index: 1}, synchronize_session=False)
    work.commit()
    # Wave 0 finishes and its host waits for its reboot.
    interrupt(work, execution_id, [a])
    collect(work, a, FIXED)
    reconcile_now(work, execution_id)
    # Wave 1's first host was claimed before the gate held, and interrupted.
    interrupt(work, execution_id, [b])
    summary = dispatch.dispatch_next_batch(
        work, execution_id, actor_user_id=ids["admin"]
    )
    assert summary.pause_reason == "reboot_gate_pending"
    blocker = execution_row(sessions, execution_id)[2]["wave_reboot_gate_blocker"]
    assert blocker

    collect(work, b, FIXED)
    for _ in range(2):
        recon.reconcile(work, now=datetime.utcnow() + LATER)
    state, _, progress, hosts = execution_row(sessions, execution_id)
    assert hosts == {a: "succeeded", b: "succeeded", c: "pending"}
    assert state == "running"
    assert progress["wave_reboot_gate_blocker"] == blocker
    assert progress["host_counts_by_state"]["succeeded"] == 2
    assert effects["sent"] == []

    if ending == "gate_clears":
        work.query(PatchUpdateExecutionReboot).filter(
            PatchUpdateExecutionReboot.execution_id == execution_id
        ).update(
            {
                PatchUpdateExecutionReboot.state: patch_reboot_service.REBOOT_STATE_HEALTHY
            },
            synchronize_session=False,
        )
        work.commit()
        apt = AptHost(work)
        monkeypatch.setattr(dispatch, "default_dispatch", apt)
        monkeypatch.setattr(
            dispatch, "isolated_default_dispatch", REAL_ISOLATED_DISPATCH
        )
        dispatch.dispatch_next_batch(work, execution_id, actor_user_id=ids["admin"])
        assert _installs(apt) == [c]
    else:
        interrupt(work, execution_id, [c])
        collect(work, c, FIXED)
        recon.reconcile(work, now=datetime.utcnow() + LATER)
    state, _, progress, _ = execution_row(sessions, execution_id)
    assert state == "succeeded"
    assert "wave_reboot_gate_blocker" not in progress
    work.close()


def test_a_cancel_stands_with_its_audit_when_wave_events_are_refused(
    sessions, effects, monkeypatch
):
    ids = seed(sessions, "cancel-wave", count=3)
    a, b, c = _hosts(ids, 3)
    work, execution_id = _approved_manual(sessions, ids, hosts=ids["hosts"])
    work.query(PatchUpdateExecutionHost).filter(
        PatchUpdateExecutionHost.system_id_snapshot == c
    ).update({PatchUpdateExecutionHost.wave_index: 1}, synchronize_session=False)
    done = (
        work.query(PatchUpdateExecutionHost)
        .filter(PatchUpdateExecutionHost.system_id_snapshot == a)
        .one()
    )
    done.state, done.completed_at = "succeeded", datetime.utcnow()
    work.commit()
    _durable(sessions, monkeypatch)
    monkeypatch.setattr(executions, "safe_emit", REAL_SAFE_EMIT)
    with _insert_fails(
        sessions, "audit_events", dispatch.AUDIT_EXECUTION_WAVE_COMPLETED
    ):
        executions.cancel_execution(
            work, execution_id, actor_user_id=ids["admin"], cancel_reason="stop"
        )
    state, completed_at, progress, hosts = execution_row(sessions, execution_id)
    assert state == "canceled" and completed_at is not None
    assert hosts == {a: "succeeded", b: "canceled", c: "canceled"}
    assert not progress.get("completed_wave_indexes")
    counts = durable_counts(sessions, execution_id)
    assert counts[executions.AUDIT_EXECUTION_CANCELED] == 1
    assert counts[dispatch.AUDIT_EXECUTION_WAVE_COMPLETED] == 0

    # A later dispatcher finds the run canceled and touches no host.
    apt = AptHost(work)
    monkeypatch.setattr(dispatch, "default_dispatch", apt)
    monkeypatch.setattr(dispatch, "isolated_default_dispatch", REAL_ISOLATED_DISPATCH)
    with pytest.raises(executions.PatchUpdateExecutionError):
        dispatch.dispatch_next_batch(work, execution_id, actor_user_id=ids["admin"])
    assert apt.calls == [] and apt.probes == []
    assert execution_row(sessions, execution_id)[0] == "canceled"
    work.close()
