"""PRA-460 - second review round regressions.

Host mutation is rechecked against current state immediately before it, a
frozen scope is compared with every durable reservation, verification uses the
item's own run and each CVE's own threshold, interrupted and failed attempts are
settled from fresh inventory, scoped viewers learn nothing about hosts they
cannot see, rules trigger only on CVEs the change is expected to fix, and
``max_parallel`` holds across independent dispatches.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest

from app.db.models import (
    AccessGrant,
    PatchPolicy,
    PatchRemediationItem,
    PatchUpdateExecutionHost,
    PatchUpdatePlan,
)
from app.services import patch_execution_dispatch_service as dispatch
from app.services import patch_execution_service as executions
from app.services import patch_remediation_reconcile_service as recon
from app.services import patch_remediation_rules_service as rules
from app.services import patch_remediation_service as rem
from app.services import patch_update_plan_service as plans
from tests.helpers.pra460_apt import grant_plan_hosts
from tests.helpers.probe_session import (  # noqa: F401; pylint: disable=unused-import
    probes_on_the_fixture_connection,
)
from tests.services.test_pra207_patch_findings import GLIBC
from tests.services.test_pra460_remediation_review import (  # noqa: F401
    after_first_batch,
    kev,
    lab,
    make_host,
    make_policy,
    make_rule,
    one_host_per_batch,
    quiet,
    stage_manual,
    started_manual_run,
    transport,
)
from tests.services.test_pra460_remediation_rules import window

# -- 2. every host mutation is rechecked against current state ------------------------------


def _policy_off(ctx):
    ctx["policy"].enabled = False


def _denied_package(ctx):
    ctx["policy"].scope_kind = "package_denylist"
    ctx["policy"].scope_packages = ["libc6"]


def _operator_loses_grants(ctx):
    ctx["db"].query(AccessGrant).filter_by(user_id=ctx["actor"].id).delete()


def _operator_deactivated(ctx):
    ctx["actor"].is_active = False


def _window_closed(ctx):
    schedule = json.loads(ctx["window"].schedule)
    schedule["day_of_week"] = [(datetime.utcnow().weekday() + 3) % 7]
    ctx["window"].schedule = json.dumps(schedule)


@pytest.mark.parametrize(
    "mutate",
    [
        _policy_off,
        _denied_package,
        _operator_loses_grants,
        _operator_deactivated,
        _window_closed,
    ],
)
def test_a_manual_dispatch_rechecks_current_state_before_the_host_mutates(
    db, lab, admin_user, maintainer_user, kev, transport, mutate
):
    now = datetime.utcnow().replace(hour=10, minute=0, second=0, microsecond=0)
    win = window(db, admin_user, now=now, open_now=True)
    policy = make_policy(db, admin_user)
    policy.maintenance_window_id = win.id
    host, _package = make_host(db, lab, "a")
    plan = stage_manual(db, admin_user, [host.id])["plans"][0]
    grant_plan_hosts(db, maintainer_user, plan)
    plans.approve_directly(db, plan.id, actor_user_id=maintainer_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=maintainer_user.id
    )
    db.commit()
    mutate({"db": db, "policy": policy, "actor": maintainer_user, "window": win})
    db.flush()
    summary = dispatch.dispatch_next_batch(
        db, execution.id, actor_user_id=maintainer_user.id, clock=lambda: now
    )
    assert transport.calls == []
    run = db.query(PatchUpdateExecutionHost).one()
    # Deferred while it may still resume, or failed closed when the change
    # makes the approved row unusable; either way the host was never touched.
    assert run.state in ("pending", "failed")
    assert run.mutation_intent is None
    assert run.state == "failed" or summary.pause_reason is not None


def test_approval_state_changes_are_rechecked_against_current_state(
    db, lab, admin_user, maintainer_user, kev, transport
):
    policy = make_policy(db, admin_user, approval=True)
    host, _package = make_host(db, lab, "a")
    plan = stage_manual(db, admin_user, [host.id])["plans"][0]
    policy.enabled = False
    db.flush()
    with pytest.raises(plans.PatchUpdatePlanError, match="cannot change state"):
        plans.request_approval(db, plan.id, actor_user_id=admin_user.id)
    policy.enabled = True
    db.flush()
    plans.request_approval(db, plan.id, actor_user_id=admin_user.id)
    # A voter without scope over the plan's hosts cannot approve it.
    with pytest.raises(plans.PatchUpdatePlanError, match="cannot change state"):
        plans.record_approval_vote(
            db, plan.id, actor_user_id=maintainer_user.id, decision="approve"
        )
    # And an approver whose grant is withdrawn after the request cannot approve.
    grant_plan_hosts(db, maintainer_user, plan)
    db.query(AccessGrant).filter_by(user_id=maintainer_user.id).delete()
    db.flush()
    with pytest.raises(plans.PatchUpdatePlanError, match="cannot change state"):
        plans.record_approval_vote(
            db, plan.id, actor_user_id=maintainer_user.id, decision="approve"
        )


# -- 3. the frozen scope is compared with every durable reservation -------------------------


def test_terminal_canary_items_stay_in_the_frozen_scope_and_later_waves_advance(
    db, lab, admin_user, kev, transport, monkeypatch
):
    policy = make_policy(db, admin_user)
    make_host(db, lab, "a")
    make_host(db, lab, "b")
    make_rule(db, admin_user)
    one_host_per_batch(monkeypatch)
    after_first_batch(monkeypatch, lambda: setattr(policy, "enabled", False))
    rules.evaluate_rules(db, trigger="test")
    recon.reconcile(db)
    recon.reconcile(db)
    done = db.query(PatchUpdateExecutionHost).filter_by(state="succeeded").all()
    assert len(done) == 1 and len(transport.calls) == 1
    for item in db.query(PatchRemediationItem):
        if item.system_id == done[0].system_id_snapshot:
            item.status = rem.ITEM_VERIFIED_FIXED
            item.completed_at = datetime.utcnow()
    policy.enabled = True
    db.flush()
    plan = db.query(PatchUpdatePlan).one()
    # The terminal item is still part of the frozen scope: nothing is extra.
    assert len(recon.plan_items(db, plan)) == 2
    for _ in range(3):
        recon.reconcile(db)
    states = sorted(r.state for r in db.query(PatchUpdateExecutionHost))
    assert states == ["succeeded", "succeeded"], states
    assert len(transport.calls) == 2


# -- 8. max_parallel holds across independent dispatches -------------------------------------


def test_independent_dispatches_never_exceed_max_parallel_with_running_hosts(
    db, lab, admin_user, kev, transport
):
    make_policy(db, admin_user)
    hosts = [make_host(db, lab, name)[0] for name in ("a", "b", "c")]
    plan = stage_manual(db, admin_user, [h.id for h in hosts])["plans"][0]
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id, max_parallel_per_wave=1
    )
    db.commit()
    running = (
        db.query(PatchUpdateExecutionHost).order_by(PatchUpdateExecutionHost.id).first()
    )
    running.state = "running"
    running.started_at = datetime.utcnow()
    db.flush()
    summary = dispatch.dispatch_next_batch(
        db, execution.id, actor_user_id=admin_user.id
    )
    assert transport.calls == []
    assert summary.pause_reason == dispatch.PAUSE_REASON_AT_CAPACITY
    assert db.query(PatchUpdateExecutionHost).filter_by(state="pending").count() == 2


# -- 7. rules trigger only on addressed, matching CVEs ---------------------------------------


def test_a_rule_preview_shows_every_grouped_cve_with_its_triggers(
    db, lab, admin_user, kev
):
    make_policy(db, admin_user)
    make_host(db, lab, "a")
    rule = make_rule(db, admin_user)
    preview = rules.preview(db, rule, scope=None, actor=admin_user)
    change = preview["matches"][0]
    assert change["triggers"], change
    for cve in change["cves"]:
        assert {"matches_rule", "triggers", "expected"} <= set(cve)
    triggering = {c["cve_id"] for c in change["cves"] if c["triggers"]}
    assert triggering == set(change["triggers"])
    assert all(c["matches_rule"] for c in change["cves"] if c["triggers"])


def test_a_cve_the_rule_does_not_select_never_triggers_it(db, lab, admin_user, kev):
    make_policy(db, admin_user)
    make_host(db, lab, "a")
    rule = rules.create_rule(
        db,
        actor=admin_user,
        caller_scope=None,
        name="other",
        description=None,
        mode="stage",
        scope_kind="all",
        scope_id=None,
        criteria={"cve_ids": ["CVE-1999-0001"]},
    )
    found = rules.matches(db, rule)
    assert all(not m["triggers"] for m in found)
    assert all(c["triggers"] is False for m in found for c in m["cves"])


# -- 4 and 5. verification per CVE threshold, and failed attempts from fresh inventory ----------

SECOND_CVE = "CVE-2023-0001"


def two_threshold_item(db, lab, admin_user, monkeypatch, transport, *, exit_code=100):
    """One package with two CVEs: one fixed at u2, the candidate being u3."""
    from tests.services.test_pra207_patch_findings import advisory, compute

    make_policy(db, admin_user)
    host, package = make_host(db, lab, "a")
    advisory(db, SECOND_CVE, "DSA-a-early", "libc6", "2.36-9+deb12u2")
    compute(db, host)
    plan = stage_manual(db, admin_user, [host.id])["plans"][0]
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    db.commit()
    transport.result = dispatch.DispatchResult(exit_code=exit_code, stderr="boom")
    dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    return host, package


def settle_with(db, host, package, version):
    from tests.services.test_pra207_patch_findings import compute

    package.installed_version = version
    package.last_audited = datetime.utcnow() + timedelta(seconds=30)
    host.last_audited = package.last_audited
    db.flush()
    compute(db, host)


def test_a_partial_install_reports_each_cve_against_its_own_threshold(
    db, lab, admin_user, kev, transport, monkeypatch
):
    host, package = two_threshold_item(db, lab, admin_user, monkeypatch, transport)
    item = db.query(PatchRemediationItem).one()
    rem.refresh_item(db, item)
    assert item.status == rem.ITEM_FAILED
    assert rem.attempt_needs_evidence(db, item) is not None
    # The failed command still moved the package to u2: past the earlier CVE's
    # fixed version, short of the candidate and the later CVE's.
    settle_with(db, host, package, "2.36-9+deb12u2")
    assert recon.reconcile(db)["reconciled_attempts"] == 1
    db.refresh(item)
    outcomes = {c["cve_id"]: c["outcome"] for c in item.cves}
    assert outcomes[SECOND_CVE] == rem.OUTCOME_VERIFIED_FIXED, outcomes
    assert outcomes[GLIBC] == rem.OUTCOME_STILL_AFFECTED, outcomes
    assert item.verification["reconciled"] is True
    assert item.verification["identities"]["state"] == "unmet"
    assert item.status == rem.ITEM_FAILED


def test_a_failed_attempt_stays_unreconciled_until_fresh_inventory_arrives(
    db, lab, admin_user, kev, transport, monkeypatch
):
    host, _package = two_threshold_item(db, lab, admin_user, monkeypatch, transport)
    item = db.query(PatchRemediationItem).one()
    rem.refresh_item(db, item)
    asked = []
    monkeypatch.setattr(
        recon,
        "request_evidence",
        lambda _db, system_id: asked.append(system_id) or False,
    )
    report = recon.reconcile(db)
    assert asked == [host.id]
    assert report.get("reconciled_attempts", 0) == 0
    db.refresh(item)
    assert not (item.verification or {}).get("reconciled")
    # The same package cannot be retried on the old inventory.
    proposal = next(
        (p for p in rem.build_proposals(db, {host.id}) if p["package_name"] == "libc6"),
        None,
    )
    assert proposal is not None
    assert proposal["state"] == "blocked"
    assert proposal["blocking"][0]["code"] == rem.BLOCK_EVIDENCE_AFTER_FAILURE


def test_an_interrupted_host_collects_fresh_inventory_before_it_is_left_unresolved(
    db, lab, admin_user, kev, transport, monkeypatch
):
    host, package, _plan, execution = started_manual_run(db, lab, admin_user)
    run = db.query(PatchUpdateExecutionHost).one()
    run.state = "running"
    run.started_at = datetime.utcnow() - timedelta(hours=2)
    package.last_audited = datetime.utcnow() - timedelta(hours=3)
    db.flush()
    collected = []

    def collect(_db, system_id):
        collected.append(system_id)
        settle_with(db, host, package, "2.36-9+deb12u3")
        return True

    monkeypatch.setattr(recon, "request_evidence", collect)
    decisions = recon.reconcile_interrupted(
        db, execution, now=datetime.utcnow() + timedelta(minutes=1)
    )
    assert collected == [host.id]
    assert decisions[0]["state"] == "succeeded"
    assert transport.calls == []


# -- 6. a scoped viewer learns nothing about hosts or rules outside their scope ----------------


def _leak_probe(db, lab, admin_user, kev):
    """A rule-driven plan over two hosts, held back by a policy the viewer's own
    host would also hit, so both items carry a recorded waiting reason."""
    policy = make_policy(db, admin_user)
    host_a, _ = make_host(db, lab, "visible-a")
    host_b, _ = make_host(db, lab, "hidden-b-secret")
    make_rule(db, admin_user, name="fleet-wide-rule")
    rules.evaluate_rules(db, trigger="test")
    policy.enabled = False
    db.flush()
    recon.reconcile(db)
    return host_a, host_b


def test_waiting_text_rule_cves_and_item_detail_do_not_name_hidden_hosts(
    db, lab, admin_user, kev, transport
):
    from app.api.routes.patch_remediation import _item_view

    host_a, host_b = _leak_probe(db, lab, admin_user, kev)
    item = db.query(PatchRemediationItem).filter_by(system_id=host_a.id).one()
    assert item.waiting and item.waiting["code"] == "policy_blocked"
    view = _item_view(db, item, {host_a.id})
    text = json.dumps(view, default=str)
    assert str(host_b.id) not in json.dumps(view["waiting"])
    assert "hidden-b-secret" not in text
    assert "fleet-wide-rule" not in text
    assert view["rule_ids"] == [] and view["plan_id"] is None
    assert "rule" not in view["rationale"]
    # The tenant-wide viewer still sees the rule and the plan.
    full = _item_view(db, item, None)
    assert full["rule_ids"] and full["plan_id"] is not None


def test_the_waiting_explanation_for_a_scoped_viewer_is_neutral_about_other_hosts(
    db, lab, admin_user, kev, transport
):
    from app.services import patch_findings_service as findings

    host_a, host_b = _leak_probe(db, lab, admin_user, kev)
    snap = findings.build_snapshot(db, {host_a.id})
    finding = next((f for f in snap.findings if f["package"]["name"] == "libc6"), None)
    assert finding is not None
    waiting = rem.why_waiting(db, finding, scope={host_a.id})
    text = json.dumps(waiting, default=str)
    assert "hidden-b-secret" not in text and f"host {host_b.id}" not in text
    assert waiting["plan"] is None and waiting["approval"] is None
    assert waiting["item"]["rule_ids"] == []


def test_a_host_scoped_reason_is_recorded_only_on_that_hosts_items(
    db, lab, admin_user, kev, transport, monkeypatch
):
    host_a, host_b = _leak_probe(db, lab, admin_user, kev)
    for item in db.query(PatchRemediationItem):
        message = item.waiting["message"]
        other = host_b if item.system_id == host_a.id else host_a
        assert f"host {other.id}" not in message, message


def drain(db, execution, actor):
    for _ in range(6):
        db.refresh(execution)
        if execution.state != executions.EXECUTION_STATE_RUNNING:
            return
        dispatch.dispatch_next_batch(db, execution.id, actor_user_id=actor.id)


def test_every_host_of_a_multi_host_run_is_verified_from_its_own_run(
    db, lab, admin_user, kev, transport
):
    make_policy(db, admin_user)
    hosts = [make_host(db, lab, name) for name in ("a", "b")]
    plan = stage_manual(db, admin_user, [h.id for h, _ in hosts])["plans"][0]
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    db.commit()
    drain(db, execution, admin_user)
    assert len(transport.calls) == 2
    for host, package in hosts:
        settle_with(db, host, package, "2.36-9+deb12u3")
    items = rem.refresh_items(db)
    assert sorted(i.status for i in items) == [rem.ITEM_VERIFIED_FIXED] * 2
    for item in items:
        run = item.verification["run"]
        assert run["execution_id"] == execution.id and run["execution_host_id"]
    # Only one host collected after the run: the other is not claimed fixed.


def test_the_other_hosts_of_a_run_do_not_vouch_for_a_host_not_yet_collected(
    db, lab, admin_user, kev, transport
):
    make_policy(db, admin_user)
    hosts = [make_host(db, lab, name) for name in ("a", "b")]
    plan = stage_manual(db, admin_user, [h.id for h, _ in hosts])["plans"][0]
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    db.commit()
    drain(db, execution, admin_user)
    host_a, package_a = hosts[0]
    settle_with(db, host_a, package_a, "2.36-9+deb12u3")
    by_host = {i.system_id: i.status for i in rem.refresh_items(db)}
    assert by_host[host_a.id] == rem.ITEM_VERIFIED_FIXED
    assert by_host[hosts[1][0].id] == rem.ITEM_VERIFYING


def _evidence(
    manager, installed, required, *, arch="amd64", epoch=None, req_epoch=None
):
    return {
        "architectures": [
            {
                "architecture": arch,
                "manager": manager,
                "installed": {"version": installed, "epoch": epoch},
                "required": {"version": required, "epoch": req_epoch},
            }
        ]
    }


@pytest.mark.parametrize(
    "fixed, expected",
    [
        ("2.36-9+deb12u2", "met"),
        ("2.36-9+deb12u3", "unmet"),
        ("2.36-9+deb12u10", "unmet"),  # native order, not string order
        (None, "unknown"),
    ],
)
def test_each_cve_threshold_is_judged_in_native_order(fixed, expected):
    evidence = _evidence("apt", "2.36-9+deb12u2", "2.36-9+deb12u3")
    assert rem.threshold_evidence(evidence, fixed)["state"] == expected


def test_an_architecture_below_a_threshold_keeps_that_cve_open_and_rpm_needs_an_epoch():
    both = {
        "architectures": [
            _evidence("apt", "2.36-9+deb12u3", "x")["architectures"][0],
            _evidence("apt", "2.36-9+deb12u1", "x", arch="i386")["architectures"][0],
        ]
    }
    assert rem.threshold_evidence(both, "2.36-9+deb12u3")["state"] == "unmet"
    rpm = _evidence(
        "rpm", "1.0-1.el9", "3.0-1.el9", arch="x86_64", epoch=None, req_epoch=0
    )
    assert rem.threshold_evidence(rpm, "3.0-1.el9")["state"] == "unknown"
    rpm = _evidence(
        "rpm", "1.0-1.el9", "3.0-1.el9", arch="x86_64", epoch=1, req_epoch=0
    )
    assert rem.threshold_evidence(rpm, "3.0-1.el9")["state"] == "met"


# -- 4. kernel fixes need activation evidence collected after the exact run --------------------

KERNEL = "linux-image-6.1.0-17-amd64"
KERNEL_FIXED = "6.1.76-1"


def kernel_run(db, lab, admin_user, transport, exit_code=0, name="k"):
    from app.db.models import HostFacts, SystemMetadata
    from tests.services.test_pra207_patch_findings import advisory, compute, listing

    if not db.query(PatchPolicy).count():
        make_policy(db, admin_user)
    host = lab.host(name, "debian", "12")
    package = lab.deb(host, KERNEL, "6.1.69-1")
    advisory(db, GLIBC, f"DSA-kernel-{name}", KERNEL, KERNEL_FIXED)
    compute(db, host)
    listing(db, host, package, KERNEL_FIXED)
    db.add(SystemMetadata(system_id=host.id, connection_status="connected"))
    facts = db.query(HostFacts).filter_by(system_id=host.id).one()
    facts.kernel_version = "6.1.0-17-amd64"
    facts.collected_at = datetime.utcnow() - timedelta(hours=1)
    facts.reboot_required = False
    db.flush()
    found = [
        p
        for p in rem.build_proposals(db, {host.id})
        if p["package_name"] == KERNEL and p["state"] == "proposable"
    ]
    assert found, [
        (p["package_name"], p["state"], p["blocking"])
        for p in rem.build_proposals(db, {host.id})
    ]
    plan = rem.stage_proposals(db, found, origin="manual", actor=admin_user)["plans"][0]
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    db.commit()
    transport.result = dispatch.DispatchResult(exit_code=exit_code, stderr="boom")
    drain(db, execution, admin_user)
    return host, package, facts


def test_a_kernel_fix_is_not_verified_by_running_kernel_evidence_from_before_the_run(
    db, lab, admin_user, kev, transport
):
    host, package, _ = kernel_run(db, lab, admin_user, transport)
    item = db.query(PatchRemediationItem).one()
    settle_with(db, host, package, KERNEL_FIXED)  # package collected after the run
    rem.refresh_item(db, item)
    assert item.status != rem.ITEM_VERIFIED_FIXED
    assert {c["outcome"] for c in item.cves} <= {
        rem.OUTCOME_PENDING,
        rem.OUTCOME_REBOOT_PENDING,
    }, item.cves


def test_a_kernel_fix_with_a_restart_outstanding_reports_reboot_pending(
    db, lab, admin_user, kev, transport
):
    host, package, facts = kernel_run(db, lab, admin_user, transport)
    item = db.query(PatchRemediationItem).one()
    settle_with(db, host, package, KERNEL_FIXED)
    facts.collected_at = datetime.utcnow() + timedelta(seconds=60)
    facts.reboot_required = True
    db.flush()
    rem.refresh_item(db, item)
    assert item.status != rem.ITEM_VERIFIED_FIXED
    assert rem.OUTCOME_REBOOT_PENDING in {c["outcome"] for c in item.cves}, item.cves
