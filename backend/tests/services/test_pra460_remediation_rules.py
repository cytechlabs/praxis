"""PRA-460 - operator-enabled remediation rules and unattended progress.

Rules are evaluated and reconciled through the real services. Only the package
manager transport is replaced, so approval, window, revalidation, deduplication
and verification run for real.
"""

from __future__ import annotations

import socket
from datetime import datetime, timedelta

import pytest

from app.db.models import (
    MaintenanceWindow,
    Package,
    PatchRemediationItem,
    PatchRemediationRule,
    PatchUpdateExecutionHost,
    PatchUpdatePlan,
    SystemMetadata,
)
from app.services import patch_advisory_service as svc
from app.services import patch_execution_dispatch_service as dispatch
from app.services import patch_execution_service as executions
from app.services import patch_remediation_reconcile_service as recon
from app.services import patch_remediation_rules_service as rules
from app.services import patch_remediation_service as rem
from app.services import patch_update_plan_service as plans
from app.services.advisory_feeds import sync as feed_sync
from tests.helpers.enrichment_lab import Lab
from tests.helpers.pra460_apt import AptHost, grant_plan_hosts
from tests.helpers.probe_session import (  # noqa: F401; pylint: disable=unused-import
    probes_on_the_fixture_connection,
)
from tests.services.test_pra207_patch_findings import GLIBC, advisory, compute, listing

PLAIN = "CVE-2099-2001"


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
    events = []
    for module in (feed_sync, svc, rem, rules, recon, plans, dispatch):
        monkeypatch.setattr(module, "safe_emit", lambda **kw: events.append(kw))
    monkeypatch.setattr(executions, "safe_emit", lambda **kw: events.append(kw))
    return events


@pytest.fixture
def events(quiet):
    return quiet


@pytest.fixture
def lab(db, seed_distro):
    return Lab(db, seed_distro)


@pytest.fixture
def transport(db, monkeypatch):
    fake = AptHost(db)
    monkeypatch.setattr(dispatch, "default_dispatch", fake)
    return fake


def make_policy(db, admin_user, *, approval=False, window=None, slug="p"):
    from app.db.models import PatchPolicy

    row = PatchPolicy(
        slug=slug,
        name=slug,
        scope_kind="security_only",
        scope_packages=[],
        reboot_policy="never",
        rollout_cadence="immediate",
        failure_policy="continue",
        requires_approval=approval,
        required_approvals=1,
        enabled=True,
        is_fleet_default=True,
        maintenance_window_id=window,
        created_by=admin_user.id,
    )
    db.add(row)
    db.flush()
    return row


def host_with_cve(
    db,
    lab,
    name="web1",
    cve=GLIBC,
    *,
    fixed="2.36-9+deb12u3",
    pkg="libc6",
    installed="2.36-9+deb12u1",
):
    host = lab.host(name, "debian", "12")
    package = lab.deb(host, pkg, installed, source=pkg)
    advisory(db, cve, f"DSA-{name}", pkg, fixed)
    compute(db, host)
    listing(db, host, package, fixed)
    db.add(SystemMetadata(system_id=host.id, connection_status="connected"))
    db.flush()
    return host, package


def make_rule(
    db,
    admin_user,
    *,
    mode="dispatch",
    criteria=None,
    name="kev",
    enable=True,
    scope=("all", None),
):
    rule = rules.create_rule(
        db,
        actor=admin_user,
        caller_scope=None,
        name=name,
        description=None,
        mode=mode,
        scope_kind=scope[0],
        scope_id=scope[1],
        criteria=criteria or {"kev_only": True},
    )
    if enable:
        rules.set_enabled(
            db,
            rule,
            actor=admin_user,
            enabled=True,
            confirmation=rules.preview(db, rule, scope=None, actor=admin_user)[
                "confirmation"
            ],
            caller_scope=None,
        )
    return rule


@pytest.fixture
def kev(db):
    from tests.services.test_pra207_patch_findings import load_catalog

    load_catalog(db)


# -- definition ---------------------------------------------------------------------


def test_a_rule_needs_a_criterion_and_a_valid_scope(db, admin_user):
    with pytest.raises(rules.RuleError):
        make_rule(db, admin_user, criteria={"kev_only": False}, enable=False)
    with pytest.raises(rules.RuleError):
        make_rule(db, admin_user, scope=("group", None), enable=False, name="g")
    with pytest.raises(rules.RuleError):
        make_rule(
            db, admin_user, criteria={"cve_ids": ["nope"]}, enable=False, name="c"
        )


def test_enabling_needs_a_confirmation_from_this_operators_fresh_preview(
    db, admin_user, maintainer_user
):
    rule = make_rule(db, admin_user, enable=False)
    for bad in (None, "", "x", "a.b"):
        with pytest.raises(rules.RuleError) as exc:
            rules.set_enabled(
                db,
                rule,
                actor=admin_user,
                enabled=True,
                confirmation=bad,
                caller_scope=None,
            )
        assert exc.value.code == "preview_required"
    issued = rules.preview(db, rule, scope=None, actor=admin_user)
    token = issued["confirmation"]
    assert token and issued["confirmation_expires_at"]
    # It belongs to the operator who previewed.
    with pytest.raises(rules.RuleError):
        rules.set_enabled(
            db,
            rule,
            actor=maintainer_user,
            enabled=True,
            confirmation=token,
            caller_scope=None,
        )
    # It is not valid for another rule.
    other = make_rule(db, admin_user, enable=False, name="other", mode="dispatch")
    with pytest.raises(rules.RuleError):
        rules.set_enabled(
            db,
            other,
            actor=admin_user,
            enabled=True,
            confirmation=token,
            caller_scope=None,
        )
    # It expires.
    later = datetime.utcnow() + rules.CONFIRMATION_TTL + timedelta(seconds=5)
    assert "expired" in rules.confirmation_problem(rule, admin_user, token, now=later)
    # It does not survive a change to what the rule selects.
    rules.update_rule(
        db, rule, actor=admin_user, caller_scope=None, fields={"mode": "stage"}
    )
    with pytest.raises(rules.RuleError) as exc:
        rules.set_enabled(
            db,
            rule,
            actor=admin_user,
            enabled=True,
            confirmation=token,
            caller_scope=None,
        )
    assert "changed" in str(exc.value)
    assert rule.enabled is False
    # It cannot be forged by editing the signed claims.
    fresh = rules.preview(db, rule, scope=None, actor=admin_user)["confirmation"]
    body, _sig = fresh.split(".")
    with pytest.raises(rules.RuleError):
        rules.set_enabled(
            db,
            rule,
            actor=admin_user,
            enabled=True,
            confirmation=f"{body}.{'0' * 64}",
            caller_scope=None,
        )


def test_only_an_operator_previewing_a_saved_rule_is_issued_a_confirmation(
    db, admin_user, auditor_user
):
    rule = make_rule(db, admin_user, enable=False)
    assert (
        rules.preview(db, rule, scope=None, actor=auditor_user)["confirmation"] is None
    )
    assert rules.preview(db, rule, scope=None)["confirmation"] is None
    draft = PatchRemediationRule(
        name="draft", mode="stage", scope_kind="all", criteria={"kev_only": True}
    )
    assert (
        rules.preview(db, draft, scope=None, actor=admin_user)["confirmation"] is None
    )


def test_enabling_requires_scope_over_every_host_of_the_rule(db, lab, admin_user):
    host, _package = host_with_cve(db, lab, "scoped", GLIBC, fixed="2.36-9+deb12u9")
    rule = make_rule(db, admin_user, enable=False, scope=("system", host.id))
    token = rules.preview(db, rule, scope=None, actor=admin_user)["confirmation"]
    with pytest.raises(rules.RuleError) as exc:
        rules.set_enabled(
            db,
            rule,
            actor=admin_user,
            enabled=True,
            confirmation=token,
            caller_scope={host.id + 1000},
        )
    assert exc.value.code == "scope" and rule.enabled is False
    with pytest.raises(rules.RuleError):
        rules.set_enabled(db, rule, actor=admin_user, enabled=True, confirmation=token)


def test_changing_what_a_rule_selects_disables_it(db, admin_user):
    rule = make_rule(db, admin_user)
    assert rule.enabled
    rules.update_rule(
        db,
        rule,
        actor=admin_user,
        caller_scope=None,
        fields={"mode": "stage"},
    )
    assert rule.enabled is False
    rules.set_enabled(
        db,
        rule,
        actor=admin_user,
        enabled=True,
        confirmation=rules.preview(db, rule, scope=None, actor=admin_user)[
            "confirmation"
        ],
        caller_scope=None,
    )
    rules.update_rule(
        db, rule, actor=admin_user, caller_scope=None, fields={"description": "d"}
    )
    assert rule.enabled is True  # a description change selects nothing new


def test_a_scoped_caller_cannot_create_or_see_a_fleet_wide_rule(db, admin_user, lab):
    host = lab.host("scoped", "debian", "12")
    with pytest.raises(rules.RuleError) as exc:
        rules.create_rule(
            db,
            actor=admin_user,
            caller_scope={host.id},
            name="w",
            description=None,
            mode="stage",
            scope_kind="all",
            scope_id=None,
            criteria={"kev_only": True},
        )
    assert exc.value.code == "scope"
    rule = rules.create_rule(
        db,
        actor=admin_user,
        caller_scope={host.id},
        name="one",
        description=None,
        mode="stage",
        scope_kind="system",
        scope_id=host.id,
        criteria={"kev_only": True},
    )
    assert rules.rule_within_scope(db, rule, {host.id})
    assert not rules.rule_within_scope(db, rule, {host.id + 1})
    assert not rules.rule_within_scope(db, rule, set())


# -- matching and preview ---------------------------------------------------------------


def test_a_known_exploited_rule_selects_only_listed_cves_with_a_fix(
    db, lab, admin_user, kev
):
    make_policy(db, admin_user)
    listed, _ = host_with_cve(db, lab, "listed", GLIBC)
    host_with_cve(
        db, lab, "plain", PLAIN, pkg="openssl", installed="3.0.9-1", fixed="3.0.11-1"
    )
    rule = make_rule(db, admin_user, enable=False)
    found = rules.matches(db, rule)
    assert {m["hostname"] for m in found} == {listed.hostname}
    assert found[0]["would"] == "dispatch" and found[0]["matched_cves"] == [GLIBC]


def test_the_preview_lists_waiting_matches_with_the_reason(db, lab, admin_user, kev):
    make_policy(db, admin_user)
    host, _ = host_with_cve(db, lab, "behind", GLIBC, fixed="2.36-9+deb12u9")
    package_row = db.query(Package).filter_by(system_id=host.id).one()
    db.query(Package).filter_by(id=package_row.id).update({"is_held": True})
    db.flush()
    rule = make_rule(db, admin_user, enable=False)
    preview = rules.preview(db, rule, scope=None)
    assert preview["counts"] == {"wait": 1}
    assert "held" in preview["matches"][0]["would_reason"]
    assert "definition_digest" not in preview


# -- evaluation, deduplication ----------------------------------------------------------------


def test_repeated_evaluation_and_overlapping_rules_share_one_item(
    db, lab, admin_user, kev
):
    make_policy(db, admin_user)
    _, _ = host_with_cve(db, lab)
    first = make_rule(db, admin_user, mode="stage", name="a")
    second = make_rule(
        db, admin_user, mode="stage", name="b", criteria={"min_severity": "high"}
    )
    rules.evaluate_rules(db, trigger="test")
    assert first.last_evaluation["staged"] == 1
    assert second.last_evaluation["staged"] == 0
    assert second.last_evaluation["deduplicated"] == 1
    for _ in range(2):
        rules.evaluate_rules(db, trigger="test")
    item = db.query(PatchRemediationItem).one()
    assert item.rule_ids == sorted([first.id, second.id])
    assert db.query(PatchUpdatePlan).count() == 1


def test_a_staging_rule_leaves_the_plan_for_review(db, lab, admin_user, kev, transport):
    make_policy(db, admin_user)
    host_with_cve(db, lab)
    make_rule(db, admin_user, mode="stage")
    rules.evaluate_rules(db, trigger="test")
    recon.reconcile(db)
    plan = db.query(PatchUpdatePlan).one()
    assert plan.state == "draft"
    assert transport.calls == []


def test_a_disabled_rule_stages_nothing(db, lab, admin_user, kev):
    make_policy(db, admin_user)
    host_with_cve(db, lab)
    rule = make_rule(db, admin_user, enable=False)
    assert rules.evaluate_rules(db, trigger="test") == []
    assert db.query(PatchRemediationItem).count() == 0
    assert rule.last_evaluated_at is None


# -- unattended dispatch --------------------------------------------------------------------------


def run_to_completion(db, rounds=3):
    last = None
    for _ in range(rounds):
        last = recon.reconcile(db)
    return last


def recollect(db, host, package, version):
    """The host's packages as collected after the update."""
    package.installed_version = version
    package.last_audited = datetime.utcnow() + timedelta(seconds=5)
    host.last_audited = package.last_audited
    db.flush()
    compute(db, host)


def test_an_approved_automatic_plan_is_dispatched_and_verified_from_evidence(
    db, lab, admin_user, kev, transport, events
):
    make_policy(db, admin_user)
    host, package = host_with_cve(db, lab)
    rule = make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test")
    run_to_completion(db)
    item = db.query(PatchRemediationItem).one()
    assert len(transport.calls) == 1
    assert "libc6:amd64=2.36-9+deb12u3" in " ".join(transport.calls[0][1])
    assert item.status == "verifying"
    assert item.execution_id is not None
    assert item.cves[0]["outcome"] == "pending_verification"

    recollect(db, host, package, "2.36-9+deb12u3")
    rem.refresh_item(db, item)
    assert item.status == "verified_fixed"
    assert item.cves[0]["outcome"] == "verified_fixed"
    assert item.verification["outcomes"] == {"verified_fixed": 1}
    actions = [e["action"] for e in events]
    for expected in (
        "patch_remediation.staged",
        "patch_update_plan.approved",
        "patch_update_execution.started",
        "patch_remediation.status_changed",
    ):
        assert expected in actions, actions
    approved = next(
        (e for e in events if e["action"] == "patch_update_plan.approved"), None
    )
    assert approved is not None
    assert approved["actor_user_id"] == admin_user.id
    staged = next(
        (e for e in events if e["action"] == "patch_remediation.staged"), None
    )
    assert staged is not None
    assert staged["context"]["rule_ids"] == [rule.id]
    assert staged["context"]["cves"][0]["cve_id"] == GLIBC


def test_unchanged_evidence_after_a_run_is_still_affected_not_fixed(
    db, lab, admin_user, kev, transport
):
    make_policy(db, admin_user)
    host, package = host_with_cve(db, lab)
    make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test")
    run_to_completion(db)
    package.last_audited = datetime.utcnow() + timedelta(seconds=5)  # recollected
    host.last_audited = package.last_audited
    db.flush()
    compute(db, host)
    item = db.query(PatchRemediationItem).one()
    rem.refresh_item(db, item)
    assert item.status == "still_affected"
    assert item.cves[0]["outcome"] == "still_affected"


def test_a_failed_run_is_failed_not_pending_and_blocks_blind_retry(
    db, lab, admin_user, kev, transport
):
    make_policy(db, admin_user)
    host, package = host_with_cve(db, lab)
    make_rule(db, admin_user)
    transport.result = dispatch.DispatchResult(exit_code=100, stderr="dpkg error")
    rules.evaluate_rules(db, trigger="test")
    run_to_completion(db)
    item = db.query(PatchRemediationItem).one()
    assert item.status == "failed"
    assert item.cves[0]["expected"] == "fixed"
    calls = len(transport.calls)
    rules.evaluate_rules(db, trigger="test")
    run_to_completion(db)
    # No new item or dispatch until the host's packages are collected again.
    assert db.query(PatchRemediationItem).count() == 1
    assert len(transport.calls) == calls
    change = list(rem.build_proposals(db, {host.id}))[0]
    assert change["blocking"][0]["code"] == "awaiting_fresh_evidence"
    package.last_audited = datetime.utcnow() + timedelta(seconds=5)
    host.last_audited = package.last_audited
    db.flush()
    again = list(rem.build_proposals(db, {host.id}))[0]
    assert again["state"] == "proposable"


def test_policy_that_requires_approval_waits_for_the_recorded_approval(
    db, lab, admin_user, maintainer_user, kev, transport
):
    make_policy(db, admin_user, approval=True)
    host_with_cve(db, lab)
    make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test")
    run_to_completion(db)
    plan = db.query(PatchUpdatePlan).one()
    item = db.query(PatchRemediationItem).one()
    assert plan.state == "awaiting_approval" and transport.calls == []
    assert item.status == "awaiting_approval"
    grant_plan_hosts(db, maintainer_user, plan)
    plans.record_approval_vote(
        db, plan.id, actor_user_id=maintainer_user.id, decision="approve"
    )
    db.refresh(plan)
    assert plan.state == "approved"
    run_to_completion(db)
    assert len(transport.calls) == 1
    assert db.query(PatchRemediationItem).one().status == "verifying"


def test_a_rejected_approval_never_dispatches(
    db, lab, admin_user, maintainer_user, kev, transport
):
    make_policy(db, admin_user, approval=True)
    host_with_cve(db, lab)
    make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test")
    run_to_completion(db)
    plan = db.query(PatchUpdatePlan).one()
    grant_plan_hosts(db, maintainer_user, plan)
    plans.record_approval_vote(
        db, plan.id, actor_user_id=maintainer_user.id, decision="reject"
    )
    run_to_completion(db)
    assert transport.calls == []
    assert db.query(PatchRemediationItem).one().status in ("held", "canceled")


def window(db, admin_user, *, now, open_now, extra=None):
    import json

    start = (now - timedelta(minutes=30)) if open_now else (now + timedelta(hours=3))
    end = start + timedelta(hours=1)
    schedule = {
        "day_of_week": [start.weekday()],
        "start_time": start.strftime("%H:%M"),
        "end_time": end.strftime("%H:%M"),
        **(extra or {}),
    }
    row = MaintenanceWindow(
        name="w",
        target_type="all",
        schedule=json.dumps(schedule),
        enabled=True,
        created_by=admin_user.id,
    )
    db.add(row)
    db.flush()
    return row


def test_a_closed_window_defers_dispatch_with_the_next_opening(
    db, lab, admin_user, kev, transport
):
    now = datetime.utcnow().replace(hour=10, minute=0, second=0, microsecond=0)
    win = window(db, admin_user, now=now, open_now=False)
    make_policy(db, admin_user, window=win.id)
    host_with_cve(db, lab)
    make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test", now=now)
    recon.reconcile(db, now=now, clock=lambda: now)
    recon.reconcile(db, now=now, clock=lambda: now)
    item = db.query(PatchRemediationItem).one()
    assert transport.calls == []
    assert item.waiting["code"] == "window_closed"
    assert item.waiting["resume"] == "automatic"
    assert item.waiting["window"]["timezone"] == "UTC"
    assert item.waiting["window"]["next_open_at"].startswith(now.strftime("%Y-%m-%d"))
    # The window opens with no feed or inventory change at all.
    opened = now + timedelta(hours=3, minutes=5)
    recon.reconcile(db, now=opened, clock=lambda: opened)
    assert len(transport.calls) == 1


@pytest.mark.parametrize(
    "extra, state",
    [({"timezone": "America/New_York"}, "unusable"), ({"day_of_week": []}, "unusable")],
)
def test_an_unusable_window_never_dispatches(
    db, lab, admin_user, kev, transport, extra, state
):
    now = datetime.utcnow().replace(hour=10, minute=0, second=0, microsecond=0)
    win = window(db, admin_user, now=now, open_now=True, extra=extra)
    make_policy(db, admin_user, window=win.id)
    host_with_cve(db, lab)
    make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test", now=now)
    recon.reconcile(db, now=now, clock=lambda: now)
    recon.reconcile(db, now=now, clock=lambda: now)
    assert transport.calls == []
    item = db.query(PatchRemediationItem).one()
    assert item.waiting["code"] == "window_" + state
    assert item.waiting["resume"] == "operator"


def test_an_offline_host_resumes_when_it_returns(db, lab, admin_user, kev, transport):
    make_policy(db, admin_user)
    host, _ = host_with_cve(db, lab)
    meta = db.query(SystemMetadata).filter_by(system_id=host.id).one()
    meta.connection_status = "unreachable"
    db.flush()
    make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test")
    run_to_completion(db)
    item = db.query(PatchRemediationItem).one()
    assert transport.calls == [] and item.waiting["code"] == "host_offline"
    meta.connection_status = "connected"
    db.flush()
    recon.reconcile(db)
    assert len(transport.calls) == 1  # with feeds and inventory unchanged


def test_disabling_the_rule_stops_dispatch_of_staged_work(
    db, lab, admin_user, kev, transport
):
    make_policy(db, admin_user, approval=True)
    host_with_cve(db, lab, "gate")
    rule = make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test")
    recon.reconcile(db)
    plan = db.query(PatchUpdatePlan).one()
    rules.set_enabled(db, rule, actor=admin_user, enabled=False, caller_scope=None)
    plans.record_approval_vote(
        db, plan.id, actor_user_id=admin_user.id, decision="approve"
    )
    recon.reconcile(db)
    item = db.query(PatchRemediationItem).one()
    assert transport.calls == []
    assert item.waiting["code"] == "rule_not_dispatching"


def test_the_enabling_operator_losing_scope_stops_unattended_dispatch(
    db, lab, admin_user, maintainer_user, kev, transport
):
    make_policy(db, admin_user)
    host, _ = host_with_cve(db, lab)
    rule = rules.create_rule(
        db,
        actor=admin_user,
        caller_scope=None,
        name="scoped",
        description=None,
        mode="dispatch",
        scope_kind="system",
        scope_id=host.id,
        criteria={"kev_only": True},
    )
    rules.set_enabled(
        db,
        rule,
        actor=maintainer_user,
        enabled=True,
        confirmation=rules.preview(db, rule, scope=None, actor=maintainer_user)[
            "confirmation"
        ],
        caller_scope=None,
    )
    rules.evaluate_rules(db, trigger="test")
    # The maintainer holds no grant on the host, so the rule has no authority.
    assert "scope" in rule.last_evaluation["error"]
    assert db.query(PatchRemediationItem).count() == 0
    assert transport.calls == []


def test_a_package_held_after_approval_stops_the_work_before_any_host_runs(
    db, lab, admin_user, kev, transport
):
    make_policy(db, admin_user, approval=True)
    _, package = host_with_cve(db, lab)
    make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test")
    recon.reconcile(db)
    plan = db.query(PatchUpdatePlan).one()
    plans.record_approval_vote(
        db, plan.id, actor_user_id=admin_user.id, decision="approve"
    )
    package.is_held = True  # after approval, before dispatch
    db.flush()
    run_to_completion(db)
    assert transport.calls == []
    item = db.query(PatchRemediationItem).one()
    assert item.status == "approved"
    assert item.waiting["code"] == "rule_scope"
    assert db.query(PatchUpdateExecutionHost).filter_by(state="succeeded").count() == 0


@pytest.mark.parametrize(
    "change",
    [
        {"held": True},
        {"candidate": "2.36-9+deb12u9"},
        {"installed": "2.36-9+deb12u2"},
        {"probe_failure": True},
    ],
)
def test_an_out_of_band_change_after_approval_is_caught_on_the_host_before_install(
    db, lab, admin_user, kev, transport, change
):
    """A hold, a moved candidate or a changed install made on the host itself
    after approval is invisible to the inventory; the live query refuses it."""
    make_policy(db, admin_user, approval=True)
    host_with_cve(db, lab)
    make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test")
    recon.reconcile(db)
    plan = db.query(PatchUpdatePlan).one()
    plans.record_approval_vote(
        db, plan.id, actor_user_id=admin_user.id, decision="approve"
    )
    transport.override(**change)
    run_to_completion(db)
    assert transport.calls == []
    assert transport.probes, "the host was never queried"
    run = db.query(PatchUpdateExecutionHost).one()
    assert run.state == "failed"
    assert db.query(PatchRemediationItem).one().status == "failed"


# -- interruption ----------------------------------------------------------------------------------


def stuck_execution(db, lab, admin_user, maintainer_user, kev, transport):
    make_policy(db, admin_user, approval=True)
    host, package = host_with_cve(db, lab)
    make_rule(db, admin_user)
    rules.evaluate_rules(db, trigger="test")
    recon.reconcile(db)  # requests approval
    plan = db.query(PatchUpdatePlan).one()
    grant_plan_hosts(db, maintainer_user, plan)
    plans.record_approval_vote(
        db, plan.id, actor_user_id=maintainer_user.id, decision="approve"
    )
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    item = db.query(PatchRemediationItem).one()
    item.execution_id = execution.id
    run = db.query(PatchUpdateExecutionHost).one()
    run.state = "running"  # the dispatcher died after claiming the host
    run.started_at = datetime.utcnow() - timedelta(hours=2)
    db.flush()
    return host, package, execution, run


def test_an_interrupted_host_is_not_redispatched_without_fresh_evidence(
    db, lab, admin_user, maintainer_user, kev, transport
):
    _, package, execution, run = stuck_execution(
        db, lab, admin_user, maintainer_user, kev, transport
    )
    package.last_audited = datetime.utcnow() - timedelta(hours=5)
    db.flush()
    decisions = recon.reconcile_interrupted(db, execution, now=datetime.utcnow())
    assert decisions[0]["state"] == "unresolved"
    assert "fresh evidence" in decisions[0]["reason"]
    assert run.state == "running" and transport.calls == []
    recon.reconcile(db)
    assert transport.calls == []  # a running host is never claimed again


def test_an_interrupted_host_that_fresh_evidence_shows_fixed_is_recorded_succeeded(
    db, lab, admin_user, maintainer_user, kev, transport
):
    host, package, execution, run = stuck_execution(
        db, lab, admin_user, maintainer_user, kev, transport
    )
    recollect(db, host, package, "2.36-9+deb12u3")
    package.last_audited = datetime.utcnow()
    db.flush()
    decisions = recon.reconcile_interrupted(db, execution, now=datetime.utcnow())
    assert decisions[0]["state"] == "succeeded"
    assert run.state == "succeeded" and transport.calls == []


def test_an_interrupted_host_that_fresh_evidence_shows_unfixed_is_failed(
    db, lab, admin_user, maintainer_user, kev, transport
):
    host, package, execution, run = stuck_execution(
        db, lab, admin_user, maintainer_user, kev, transport
    )
    package.last_audited = datetime.utcnow()
    db.flush()
    compute(db, host)
    decisions = recon.reconcile_interrupted(db, execution, now=datetime.utcnow())
    assert decisions[0]["state"] == "failed"
    assert run.error_details["code"] == "interrupted"
    assert transport.calls == []
