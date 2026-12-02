"""PRA-461 - one execution across hosts of several fleets, with mixed outcomes.

A plan or execution that touches a host a viewer cannot see is hidden whole from
that viewer, so findings built for a one-host or scoped view carry no remediation
for it. The change history is therefore recorded from the exact internal context
of the execution, hooked to its completion so that "verification pending" exists
before any post-update inventory arrives, and projected per authorized host when
it is read. These cases run one execution over three hosts: one succeeds, one
fails and one succeeds, with operators who may see only some of them.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.db.models import (
    PatchAdvisoryHostApplicability,
    PatchCveTransition,
    PatchPolicy,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionHostPackage,
    PatchUpdatePlan,
    PatchUpdatePlanHost,
    PatchUpdatePlanPreflightSnapshot,
    PatchUpdatePlanSelectedPackage,
)
from app.services import operator_notice_service as notice_svc
from app.services import patch_cve_changes_service as changes_svc
from app.services import patch_execution_dispatch_service as dispatch
from app.services import patch_findings_service as findings
from tests.services.test_pra207_patch_findings import (  # noqa: F401; pylint: disable=unused-import
    NOT_LISTED,
    advisory,
    compute,
    lab,
    pick,
    quiet,
    snapshot,
)
from tests.services.test_pra461_cve_status_changes import (  # noqa: F401; pylint: disable=unused-import
    FIXED,
    _later,
    _user,
    alerts,
)


@pytest.fixture
def three_hosts(db, lab):
    advisory(db, NOT_LISTED, "DSA-multi", "curl", FIXED)
    hosts = []
    for name in ("alpha", "bravo", "charlie"):
        host = lab.host(name, "debian", "12")
        package = lab.deb(host, "curl", "7.88.1-10+deb12u1")
        package.last_audited = datetime.utcnow() - timedelta(hours=5)
        compute(db, host)
        hosts.append((host, package))
    db.flush()
    return hosts


def _run_across(
    db,
    admin_user,
    entries,
    *,
    state="running",
    waves=None,
    plan_state="approved",
    execute=True,
):
    """One plan and one execution over every ``(host, package, host_state)``;
    ``waves`` maps a host id to its wave (0 by default). ``execute=False`` leaves
    the plan unexecuted, in ``plan_state``."""
    policy = db.query(PatchPolicy).filter_by(slug="pra461-multi").one_or_none()
    if policy is None:
        policy = PatchPolicy(
            slug="pra461-multi",
            name="pra461-multi",
            scope_kind="full",
            scope_packages=[],
            reboot_policy="never",
            rollout_cadence="immediate",
            failure_policy="continue",
            requires_approval=False,
            required_approvals=1,
            enabled=True,
            is_fleet_default=False,
            created_by=admin_user.id,
        )
        db.add(policy)
        db.flush()
    plan = PatchUpdatePlan(
        policy_id=policy.id,
        name="plan-across-fleets",
        state=plan_state,
        policy_snapshot={},
        ring_sequence_snapshot=[],
        request_snapshot={},
        block_reasons=[],
        created_by=admin_user.id,
    )
    db.add(plan)
    db.flush()
    run = None
    if execute:
        run = PatchUpdateExecution(
            plan_id=plan.id,
            state=state,
            started_by=admin_user.id,
            started_at=datetime.utcnow() - timedelta(hours=2),
            max_parallel_per_wave=3,
            plan_state_snapshot="approved",
            policy_snapshot={},
            execution_config_snapshot={},
            progress_summary={},
        )
        db.add(run)
        db.flush()
    for host, package, host_state in entries:
        plan_host = PatchUpdatePlanHost(
            plan_id=plan.id,
            system_id=host.id,
            system_hostname_snapshot=host.hostname,
            policy_resolution_kind="direct_host",
            ring_resolution_status="resolved",
            wave_index=(waves or {}).get(host.id, 0),
            content_profile_state="resolved",
            content_profile_conflict_snapshot=[],
            state="planned",
            block_reasons=[],
        )
        db.add(plan_host)
        db.flush()
        stored = (
            db.query(PatchAdvisoryHostApplicability)
            .filter_by(system_id=host.id, package_name=package.name)
            .first()
        )
        db.add(
            PatchUpdatePlanSelectedPackage(
                plan_host_id=plan_host.id,
                package_name=package.name,
                installed_version_snapshot=package.installed_version,
                available_version_snapshot=stored.required_version,
                advisory_id_snapshot=stored.advisory_id,
                selection_reason="policy_full",
                state="selected",
                details={
                    "required_version": stored.required_version,
                    "architectures": [package.architecture],
                },
            )
        )
        db.add(
            PatchUpdatePlanPreflightSnapshot(
                plan_host_id=plan_host.id,
                package_name=package.name,
                installed_version_at_preflight=package.installed_version,
                package_manager_family_snapshot="apt",
                content_availability_state="available",
                availability_details={},
                evaluated_at=datetime.utcnow(),
            )
        )
        if not execute:
            continue
        run_host = PatchUpdateExecutionHost(
            execution_id=run.id,
            plan_host_id=plan_host.id,
            system_id_snapshot=host.id,
            system_hostname_snapshot=host.hostname,
            wave_index=(waves or {}).get(host.id, 0),
            state=host_state,
            selected_package_count=1,
            skip_reasons=[],
            error_details={},
            completed_at=(
                None
                if host_state in ("pending", "running")
                else datetime.utcnow() - timedelta(minutes=30)
            ),
        )
        db.add(run_host)
        db.flush()
        if host_state not in ("pending", "running"):
            db.add(
                PatchUpdateExecutionHostPackage(
                    execution_host_id=run_host.id,
                    package_name=package.name,
                    package_manager_family_snapshot="apt",
                    outcome="succeeded" if host_state == "succeeded" else "failed",
                    error_code=None if host_state == "succeeded" else "dpkg_failed",
                    details={},
                )
            )
    db.flush()
    return run if execute else plan


def _rows(db, host, kind):
    return (
        db.query(PatchCveTransition)
        .filter_by(system_id=host.id, kind=kind)
        .order_by(PatchCveTransition.id)
        .all()
    )


def _finalize(db, run, admin_user):
    return dispatch._maybe_finalize_execution(  # pylint: disable=protected-access
        db,
        execution=run,
        actor_user_id=admin_user.id,
        actor_username=admin_user.username,
        actor_ip=None,
    )


def test_a_scoped_view_of_a_multi_host_run_has_no_remediation_to_record(
    db, admin_user, three_hosts
):
    (alpha, _), (bravo, _), (charlie, _) = three_hosts
    _run_across(
        db,
        admin_user,
        [
            (h, p, s)
            for (h, p), s in zip(three_hosts, ("succeeded", "failed", "succeeded"))
        ],
        state="succeeded",
    )
    # The one-host view the observation used to be built from does not see the
    # run at all: it also covers hosts outside that scope.
    narrow = pick(snapshot(db, alpha), NOT_LISTED)
    assert narrow["remediation"]["status"] == "none"
    exact = findings.build_snapshot(db, {alpha.id}, viewer_scope=None)
    assert pick(exact, NOT_LISTED)["remediation"]["status"] == "verification_pending"
    assert bravo.id != charlie.id


def test_observing_a_host_of_a_multi_host_run_records_its_pending_state(
    db, admin_user, three_hosts
):
    # No completion hook ran (an execution finished before this was deployed, or
    # the hook failed): the host's own observation still judges the run from the
    # exact internal context rather than from a one-host view that hides it.
    (alpha, _), (bravo, _), _ = three_hosts
    run = _run_across(
        db,
        admin_user,
        [
            (h, p, s)
            for (h, p), s in zip(three_hosts, ("succeeded", "failed", "succeeded"))
        ],
        state="succeeded",
    )
    assert _rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING) == []
    compute(db, alpha)
    compute(db, bravo)
    (pending,) = _rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING)
    assert pending.basis == f"run:{run.id}"
    assert _rows(db, bravo, changes_svc.KIND_VERIFICATION_PENDING) == []


def test_finishing_a_run_records_pending_for_each_host_that_succeeded(
    db, admin_user, three_hosts
):
    (alpha, _), (bravo, _), (charlie, _) = three_hosts
    run = _run_across(
        db,
        admin_user,
        [
            (h, p, s)
            for (h, p), s in zip(three_hosts, ("succeeded", "failed", "succeeded"))
        ],
    )
    assert _finalize(db, run, admin_user) is True
    assert run.state == "failed"
    # No inventory has arrived since: the hosts that installed it await it, the
    # host whose run failed does not.
    assert len(_rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING)) == 1
    assert len(_rows(db, charlie, changes_svc.KIND_VERIFICATION_PENDING)) == 1
    assert _rows(db, bravo, changes_svc.KIND_VERIFICATION_PENDING) == []
    pending = _rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING)[0]
    assert pending.basis == f"run:{run.id}"
    assert pending.detail["execution_id"] == run.id
    # Recording again, or observing the host, adds nothing.
    assert changes_svc.record_execution(db, run.id) == 0
    compute(db, alpha)
    assert len(_rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING)) == 1


def _host_row(db, run, host):
    return (
        db.query(PatchUpdateExecutionHost)
        .filter_by(execution_id=run.id, system_id_snapshot=host.id)
        .one()
    )


def test_a_host_is_recorded_when_it_completes_not_when_the_whole_run_does(
    db, admin_user, three_hosts
):
    (alpha, alpha_pkg), (bravo, _), (charlie, _) = three_hosts
    run = _run_across(
        db,
        admin_user,
        [
            (alpha, three_hosts[0][1], "succeeded"),
            (bravo, three_hosts[1][1], "pending"),
            (charlie, three_hosts[2][1], "pending"),
        ],
        waves={alpha.id: 0, bravo.id: 1, charlie.id: 1},
    )
    # The second wave has not run: the execution is not finished.
    assert _finalize(db, run, admin_user) is False
    assert _rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING) == []
    dispatch._record_cve_status_for_host(  # pylint: disable=protected-access
        db, _host_row(db, run, alpha)
    )
    (pending,) = _rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING)
    assert pending.basis == f"run:{run.id}"
    assert _rows(db, bravo, changes_svc.KIND_VERIFICATION_PENDING) == []
    # A scan of the first host lands before the second wave finishes and moves
    # its status on; the pending record it already has is kept beside it.
    alpha_pkg.last_audited = datetime.utcnow()
    db.flush()
    compute(db, alpha)
    assert _rows(db, alpha, changes_svc.KIND_STILL_AFFECTED)
    assert len(_rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING)) == 1
    # The same hook run twice, or the run later finishing, adds nothing.
    dispatch._record_cve_status_for_host(  # pylint: disable=protected-access
        db, _host_row(db, run, alpha)
    )
    assert len(_rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING)) == 1


def _fake_dispatch(result_by_host):
    from app.services.patch_execution_dispatch_service import DispatchResult

    def call(system, cmd):  # pylint: disable=unused-argument
        code = result_by_host.get(system.id, 0)
        return DispatchResult(
            exit_code=code,
            stdout="done\n" if code == 0 else "",
            stderr="" if code == 0 else "dpkg failed",
            duration_ms=5,
            transport_name="fake",
        )

    return call


def test_dispatching_a_wave_records_each_succeeded_host_before_the_next_wave(
    db, admin_user, three_hosts
):
    (alpha, alpha_pkg), (bravo, bravo_pkg), (charlie, charlie_pkg) = three_hosts
    run = _run_across(
        db,
        admin_user,
        [
            (alpha, alpha_pkg, "pending"),
            (bravo, bravo_pkg, "pending"),
            (charlie, charlie_pkg, "pending"),
        ],
        waves={alpha.id: 0, bravo.id: 1, charlie.id: 1},
    )
    summary = dispatch.dispatch_next_batch(
        db,
        run.id,
        actor_user_id=admin_user.id,
        dispatch_callable=_fake_dispatch({}),
    )
    assert summary.succeeded_count == 1 and summary.finalized_state is None
    assert run.state == "running"
    # The first wave finished on its own, with the rest of the run still to go.
    (pending,) = _rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING)
    assert pending.basis == f"run:{run.id}"
    assert _rows(db, bravo, changes_svc.KIND_VERIFICATION_PENDING) == []
    # A scan then supersedes the first host's status before the run is over.
    alpha_pkg.last_audited = datetime.utcnow() + timedelta(minutes=1)
    db.flush()
    compute(db, alpha)
    assert len(_rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING)) == 1
    assert _rows(db, alpha, changes_svc.KIND_STILL_AFFECTED)
    # The second wave: one host succeeds and one fails.
    second = dispatch.dispatch_next_batch(
        db,
        run.id,
        actor_user_id=admin_user.id,
        dispatch_callable=_fake_dispatch({charlie.id: 100}),
    )
    assert second.finalized_state == "failed"
    assert len(_rows(db, bravo, changes_svc.KIND_VERIFICATION_PENDING)) == 1
    assert _rows(db, charlie, changes_svc.KIND_VERIFICATION_PENDING) == []
    assert len(_rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING)) == 1


def test_a_host_that_did_not_succeed_records_nothing_when_it_completes(
    db, admin_user, three_hosts
):
    (alpha, _), (bravo, _), _ = three_hosts
    run = _run_across(
        db,
        admin_user,
        [(alpha, three_hosts[0][1], "failed"), (bravo, three_hosts[1][1], "skipped")],
    )
    for host in (alpha, bravo):
        dispatch._record_cve_status_for_host(  # pylint: disable=protected-access
            db, _host_row(db, run, host)
        )
        assert _rows(db, host, changes_svc.KIND_VERIFICATION_PENDING) == []


def test_a_failure_recording_one_host_leaves_the_host_state_alone(
    db, admin_user, three_hosts, monkeypatch
):
    (alpha, _), _, _ = three_hosts
    run = _run_across(db, admin_user, [(alpha, three_hosts[0][1], "succeeded")])

    def boom(*a, **k):
        raise RuntimeError("recording failed")

    monkeypatch.setattr(changes_svc, "record_execution_host", boom)
    row = _host_row(db, run, alpha)
    dispatch._record_cve_status_for_host(db, row)  # pylint: disable=protected-access
    db.refresh(row)
    assert row.state == "succeeded"


def test_each_operator_sees_only_their_own_hosts_of_the_same_run(
    db, admin_user, three_hosts, seed_roles
):
    (alpha, _), (bravo, _), (charlie, _) = three_hosts
    run = _run_across(
        db,
        admin_user,
        [
            (h, p, s)
            for (h, p), s in zip(three_hosts, ("succeeded", "failed", "succeeded"))
        ],
    )
    _finalize(db, run, admin_user)
    ab = {alpha.id, bravo.id}
    seen = changes_svc.changes(db, ab)["items"][0]
    by_kind = {t["kind"]: t for t in seen["transitions"]}
    assert by_kind[changes_svc.KIND_VERIFICATION_PENDING]["hosts"] == 1
    assert by_kind[changes_svc.KIND_VERIFICATION_PENDING]["current_hosts"] == 1
    # Each host's own state is projected; the other hosts and the plan are not.
    assert seen["current"]["by_remediation"] == {"failed": 1, "verification_pending": 1}
    assert "alpha" not in str(seen) and "charlie" not in str(seen)
    assert "plan-across-fleets" not in str(seen)
    bravo_only = changes_svc.changes(db, {bravo.id})["items"][0]
    kinds = {t["kind"] for t in bravo_only["transitions"]}
    assert changes_svc.KIND_VERIFICATION_PENDING not in kinds
    assert bravo_only["current"]["by_remediation"] == {"failed": 1}
    both = changes_svc.changes(db, {alpha.id, charlie.id})["items"][0]
    pending = next(
        t
        for t in both["transitions"]
        if t["kind"] == changes_svc.KIND_VERIFICATION_PENDING
    )
    assert pending["hosts"] == 2 and pending["current_hosts"] == 2


def test_the_announcement_reaches_only_operators_of_the_hosts_that_changed(
    db, admin_user, three_hosts, seed_roles
):
    (alpha, _), (bravo, _), (charlie, _) = three_hosts
    only_bravo = _user(db, seed_roles, "multibravo", grants=[bravo])
    ac = _user(db, seed_roles, "multiac", grants=[alpha, charlie])
    run = _run_across(
        db,
        admin_user,
        [
            (h, p, s)
            for (h, p), s in zip(three_hosts, ("succeeded", "failed", "succeeded"))
        ],
    )
    # Exposure for every host was announced earlier; this is the run's own news.
    changes_svc.dispatch_notices(db, now=_later())
    db.query(PatchCveTransition).update({"notified_at": datetime.utcnow()})
    db.flush()
    _finalize(db, run, admin_user)
    changes_svc.dispatch_notices(db, now=_later(600))
    from app.db.models import Notification

    def verification(user):
        return [
            n
            for n in db.query(Notification).filter_by(
                user_id=user.id, type=changes_svc.EVENT_VERIFICATION
            )
        ]

    assert verification(only_bravo) == []
    (note,) = verification(ac)
    assert "2 hosts" in notice_svc.project(db, ac, [note])[note.id][1]
    (mine,) = verification(admin_user)
    assert "2 hosts" in notice_svc.project(db, admin_user, [mine])[mine.id][1]


def test_later_inventory_settles_each_host_and_keeps_the_pending_record(
    db, admin_user, three_hosts
):
    (alpha, a_pkg), (bravo, _), (charlie, c_pkg) = three_hosts
    run = _run_across(
        db,
        admin_user,
        [
            (h, p, s)
            for (h, p), s in zip(three_hosts, ("succeeded", "failed", "succeeded"))
        ],
    )
    _finalize(db, run, admin_user)
    # Fresh packages after the run: alpha now has the fix, charlie still has not.
    a_pkg.installed_version = FIXED
    a_pkg.last_audited = datetime.utcnow()
    c_pkg.last_audited = datetime.utcnow()
    db.flush()
    for host in (alpha, charlie):
        compute(db, host)
    assert len(_rows(db, alpha, changes_svc.KIND_VERIFIED_FIXED)) == 1
    assert len(_rows(db, charlie, changes_svc.KIND_STILL_AFFECTED)) == 1
    assert _rows(db, bravo, changes_svc.KIND_VERIFIED_FIXED) == []
    for host in (alpha, charlie):
        assert len(_rows(db, host, changes_svc.KIND_VERIFICATION_PENDING)) == 1
    bases = {
        r.basis
        for r in db.query(PatchCveTransition).filter(
            PatchCveTransition.kind.in_(
                changes_svc._REMEDIATION_KINDS
            )  # pylint: disable=protected-access
        )
    }
    assert bases == {f"run:{run.id}"}
    item = changes_svc.changes(db, None)["items"][0]
    by_kind = {t["kind"]: t for t in item["transitions"]}
    # Pending was recorded for two hosts and neither is pending now.
    assert by_kind[changes_svc.KIND_VERIFICATION_PENDING]["hosts"] == 2
    assert by_kind[changes_svc.KIND_VERIFICATION_PENDING]["current_hosts"] == 0
    assert by_kind[changes_svc.KIND_VERIFIED_FIXED]["current_hosts"] == 1
    assert by_kind[changes_svc.KIND_STILL_AFFECTED]["current_hosts"] == 1


def test_a_failed_host_record_does_not_stop_the_others(
    db, admin_user, three_hosts, monkeypatch
):
    (alpha, _), _, (charlie, _) = three_hosts
    run = _run_across(
        db,
        admin_user,
        [
            (h, p, s)
            for (h, p), s in zip(three_hosts, ("succeeded", "failed", "succeeded"))
        ],
    )
    db.commit()  # a failed host rolls back to here, not past the run's setup
    real = findings.build_snapshot
    calls = []

    def flaky(db, system_ids, **kw):
        calls.append(system_ids)
        if len(calls) == 1:
            raise RuntimeError("evidence unavailable")
        return real(db, system_ids, **kw)

    monkeypatch.setattr(findings, "build_snapshot", flaky)
    changes_svc.record_execution(db, run.id)
    monkeypatch.setattr(findings, "build_snapshot", real)
    recorded = {
        r.system_id
        for r in db.query(PatchCveTransition).filter_by(
            kind=changes_svc.KIND_VERIFICATION_PENDING
        )
    }
    assert len(recorded) == 1 and recorded <= {alpha.id, charlie.id}
    # The next pass fills in the host that was missed.
    changes_svc.record_execution(db, run.id)
    recorded = {
        r.system_id
        for r in db.query(PatchCveTransition).filter_by(
            kind=changes_svc.KIND_VERIFICATION_PENDING
        )
    }
    assert recorded == {alpha.id, charlie.id}


# -- separate runs inside one episode ----------------------------------------------------------


def test_two_runs_inside_one_episode_are_two_occurrences_with_their_times(
    db, admin_user, three_hosts
):
    (alpha, alpha_pkg), (bravo, bravo_pkg), _ = three_hosts
    first = _run_across(db, admin_user, [(alpha, alpha_pkg, "succeeded")])
    assert changes_svc.record_execution(db, first.id) == 1
    # The same host is updated again in the same episode (the package is still
    # at the old version, so nothing was verified in between).
    second = _run_across(
        db,
        admin_user,
        [(alpha, alpha_pkg, "succeeded"), (bravo, bravo_pkg, "succeeded")],
    )
    assert changes_svc.record_execution(db, second.id) == 2
    rows = _rows(db, alpha, changes_svc.KIND_VERIFICATION_PENDING)
    assert [r.basis for r in rows] == [f"run:{first.id}", f"run:{second.id}"]
    assert {r.episode for r in rows} == {1}
    shown = next(
        t
        for t in changes_svc.changes(db, None)["items"][0]["transitions"]
        if t["kind"] == changes_svc.KIND_VERIFICATION_PENDING
    )
    # Two hosts, three occurrences: one host saw it twice in a single episode.
    assert shown["hosts"] == 2
    assert shown["episodes"] == 2
    assert shown["occurrences"] == 3 and shown["repeated_hosts"] == 1
    assert len(shown["occurrence_times"]) == 3
    assert shown["occurrence_times"] == sorted(shown["occurrence_times"])
    assert shown["first_at"] == shown["occurrence_times"][0]
    assert shown["latest_at"] == shown["occurrence_times"][-1]


def test_only_the_latest_occurrences_are_listed(db, admin_user, three_hosts):
    (alpha, alpha_pkg), _, _ = three_hosts
    for n in range(changes_svc.LISTED_OCCURRENCES + 3):
        run = _run_across(db, admin_user, [(alpha, alpha_pkg, "succeeded")])
        db.query(PatchCveTransition).filter_by(
            system_id=alpha.id, basis=f"run:{run.id}"
        ).delete()
        db.add(
            PatchCveTransition(
                system_id=alpha.id,
                finding_key=NOT_LISTED,
                kind=changes_svc.KIND_VERIFICATION_PENDING,
                basis=f"run:{run.id}",
                episode=1,
                occurred_at=datetime.utcnow() - timedelta(minutes=100 - n),
                detail={},
                baseline=False,
                notified_at=datetime.utcnow(),
            )
        )
    db.flush()
    shown = next(
        t
        for t in changes_svc.changes(db, None)["items"][0]["transitions"]
        if t["kind"] == changes_svc.KIND_VERIFICATION_PENDING
    )
    assert shown["occurrences"] == changes_svc.LISTED_OCCURRENCES + 3
    assert len(shown["occurrence_times"]) == changes_svc.LISTED_OCCURRENCES
    assert shown["latest_at"] == shown["occurrence_times"][-1]


# -- a run that spans hosts the viewer cannot see ----------------------------------------------


def _remediation_for(db, host, scope, tenant_wide=False):
    snap = findings.build_snapshot(
        db,
        {host.id},
        cve_id=NOT_LISTED,
        viewer_scope=None,
        redact_scope=None if tenant_wide else scope,
    )
    return pick(snap, NOT_LISTED)["remediation"]


@pytest.mark.parametrize("plan_state", ["draft", "awaiting_approval", "approved"])
def test_a_plan_before_any_run_is_not_described_through_a_visible_host(
    db, admin_user, three_hosts, plan_state
):
    (alpha, alpha_pkg), (bravo, bravo_pkg), _ = three_hosts
    _run_across(
        db,
        admin_user,
        [(alpha, alpha_pkg, "pending"), (bravo, bravo_pkg, "pending")],
        plan_state=plan_state,
        execute=False,
    )
    # The viewer sees alpha only; the plan also covers bravo.
    seen = _remediation_for(db, alpha, {alpha.id})
    assert seen["status"] == "none" and seen["plan_id"] is None
    assert "plan-across-fleets" not in str(seen)
    # Whoever sees the whole plan is told where it stands.
    whole = _remediation_for(db, alpha, None, tenant_wide=True)
    assert whole["status"] != "none" and whole["plan_name"] == "plan-across-fleets"
    # The counts a viewer reads for the same hosts agree.
    item = changes_svc.changes(db, {alpha.id})["items"][0]
    assert not set(item["current"]["by_remediation"]) & {
        "planned",
        "awaiting_approval",
        "awaiting_window",
        "in_progress",
        "held",
    }


@pytest.mark.parametrize("host_state", ["pending", "running"])
def test_a_host_not_yet_finished_in_a_mixed_run_shows_no_remediation(
    db, admin_user, three_hosts, host_state
):
    (alpha, alpha_pkg), (bravo, bravo_pkg), _ = three_hosts
    _run_across(
        db,
        admin_user,
        [(alpha, alpha_pkg, host_state), (bravo, bravo_pkg, "succeeded")],
    )
    assert _remediation_for(db, alpha, {alpha.id})["status"] == "none"
    assert _remediation_for(db, alpha, None, tenant_wide=True)["status"] == (
        "in_progress"
    )
    # The host that did finish is shown its own outcome, nothing of the plan.
    done = _remediation_for(db, bravo, {bravo.id})
    assert done["status"] == "verification_pending"
    assert done["plan_id"] is None and done["execution_id"] is None
    assert done["plan_name"] is None and done["reason"] is None


def test_a_held_or_paused_mixed_run_is_not_described_before_it_ran(
    db, admin_user, three_hosts
):
    (alpha, alpha_pkg), (bravo, bravo_pkg), _ = three_hosts
    run = _run_across(
        db,
        admin_user,
        [(alpha, alpha_pkg, "paused"), (bravo, bravo_pkg, "pending")],
        state="paused",
    )
    run.pause_reason = "paused because bravo.example failed a canary"
    db.flush()
    seen = _remediation_for(db, alpha, {alpha.id})
    assert seen["status"] == "none"
    assert "bravo" not in str(seen) and "canary" not in str(seen)
    whole = _remediation_for(db, alpha, None, tenant_wide=True)
    assert whole["status"] == "held" and "canary" in whole["reason"]


def test_each_authorized_host_shows_only_its_own_outcome_of_a_mixed_run(
    db, admin_user, three_hosts
):
    (alpha, alpha_pkg), (bravo, bravo_pkg), (charlie, charlie_pkg) = three_hosts
    _run_across(
        db,
        admin_user,
        [
            (alpha, alpha_pkg, "succeeded"),
            (bravo, bravo_pkg, "failed"),
            (charlie, charlie_pkg, "pending"),
        ],
    )
    scope = {alpha.id, bravo.id}
    assert _remediation_for(db, alpha, scope)["status"] == "verification_pending"
    failed = _remediation_for(db, bravo, scope)
    assert failed["status"] == "failed" and failed["plan_id"] is None
    assert _remediation_for(db, charlie, {charlie.id})["status"] == "none"
