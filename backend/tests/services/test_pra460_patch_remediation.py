"""PRA-460 - governed remediation of applicable host CVEs.

Advisories, hosts and repository listings are built the way the findings tests
build them, and the unit under test is ``patch_remediation_service``: which CVEs
an update is proposed for, how they are grouped into one package change per host,
how the change becomes a frozen plan, and how repeated or overlapping requests
converge on one item.
"""

from __future__ import annotations

import socket
from datetime import datetime, timedelta

import pytest

from app.db.models import (
    PatchPolicy,
    PatchRemediationItem,
    PatchUpdatePlan,
    PatchUpdatePlanHost,
    PatchUpdatePlanSelectedPackage,
)
from app.services import patch_advisory_service as svc
from app.services import patch_remediation_service as rem
from app.services.advisory_feeds import sync as feed_sync
from tests.helpers.enrichment_lab import Lab
from tests.services.test_pra207_patch_findings import advisory, compute, listing

CVE_A = "CVE-2099-1001"
CVE_B = "CVE-2099-1002"


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    monkeypatch.setattr(feed_sync, "safe_emit", lambda **kw: None)
    monkeypatch.setattr(svc, "safe_emit", lambda **kw: None)
    emitted = []
    for module in (rem,):
        monkeypatch.setattr(module, "safe_emit", lambda **kw: emitted.append(kw))
    from app.services import patch_update_plan_service as plans

    monkeypatch.setattr(plans, "safe_emit", lambda **kw: emitted.append(kw))
    return emitted


@pytest.fixture
def emitted(quiet):
    return quiet


@pytest.fixture
def lab(db, seed_distro):
    return Lab(db, seed_distro)


@pytest.fixture
def policy(db, admin_user):
    row = PatchPolicy(
        slug="fleet-default",
        name="Fleet default",
        scope_kind="security_only",
        scope_packages=[],
        reboot_policy="never",
        rollout_cadence="immediate",
        failure_policy="continue",
        requires_approval=False,
        required_approvals=1,
        enabled=True,
        is_fleet_default=True,
        created_by=admin_user.id,
    )
    db.add(row)
    db.flush()
    return row


def vulnerable_host(db, lab, name="web1", *, candidate="2.36-9+deb12u4"):
    """A Debian host with libc6 below two fixes and a repository candidate."""
    host = lab.host(name, "debian", "12")
    package = lab.deb(host, "libc6", "2.36-9+deb12u1")
    advisory(db, CVE_A, f"DSA-{name}-A", "libc6", "2.36-9+deb12u3")
    advisory(db, CVE_B, f"DSA-{name}-B", "libc6", "2.36-9+deb12u5", severity="medium")
    compute(db, host)
    listing(db, host, package, candidate)
    return host, package


def proposal_for(db, host, package="libc6", **kw):
    found = [
        p
        for p in rem.build_proposals(db, {host.id}, **kw)
        if p["package_name"] == package
    ]
    assert len(found) == 1, found
    return found[0]


# -- eligibility and grouping ---------------------------------------------------------


def test_cves_one_update_addresses_form_one_change_with_expected_outcomes(
    db, lab, policy
):
    host, _ = vulnerable_host(db, lab)  # candidate meets A (u3) but not B (u5)
    change = proposal_for(db, host)
    assert change["state"] == "proposable"
    assert change["candidate_version"] == "2.36-9+deb12u4"
    by_cve = {c["cve_id"]: c for c in change["cves"]}
    assert by_cve[CVE_A]["expected"] == "fixed"
    assert by_cve[CVE_B]["expected"] == "remains"
    assert by_cve[CVE_B]["block_code"] == "insufficient_candidate"
    assert "2.36-9+deb12u5" in by_cve[CVE_B]["reason"]
    assert change["addressed_count"] == 1
    assert change["remaining_count"] == 1


def test_a_newer_candidate_below_the_vendor_threshold_is_not_a_fix(db, lab, policy):
    host, _ = vulnerable_host(db, lab, candidate="2.36-9+deb12u2")  # newer, still < u3
    change = proposal_for(db, host)
    assert change["state"] == "blocked"
    assert {b["code"] for b in change["blocking"]} == {"insufficient_candidate"}
    assert all(c["expected"] == "remains" for c in change["cves"])


def test_a_held_package_is_blocked_with_its_reason(db, lab, policy):
    host, package = vulnerable_host(db, lab)
    package.is_held = True
    db.flush()
    change = proposal_for(db, host)
    assert change["state"] == "blocked"
    assert change["blocking"][0]["code"] == "held_package"


def test_no_vendor_fix_is_awaiting_action_not_selectable(db, lab, policy):
    host = lab.host("nofix", "debian", "12")
    package = lab.deb(host, "libc6", "2.36-9+deb12u1")
    advisory(db, CVE_A, "DSA-nofix", "libc6", None, state="affected")
    compute(db, host)
    listing(db, host, package, "2.36-9+deb12u9")
    change = proposal_for(db, host)
    assert change["state"] == "blocked"
    assert change["cves"][0]["block_code"] == "fix_unavailable"


def test_stale_repository_evidence_is_never_selected(db, lab, policy):
    host, package = vulnerable_host(db, lab)
    host.update_listing_observed_at = datetime.utcnow() - timedelta(days=10)
    db.flush()
    change = proposal_for(db, host)
    assert change["state"] == "blocked"
    assert change["blocking"][0]["code"] == "stale_evidence"


def test_a_host_without_an_effective_policy_cannot_be_staged(db, lab):
    host, _ = vulnerable_host(db, lab)
    change = proposal_for(db, host)
    assert change["state"] == "blocked"
    assert change["blocking"][0]["code"] == "no_effective_policy"


# -- plans, deduplication ---------------------------------------------------------------


def stage(db, admin_user, proposals, **kw):
    return rem.stage_proposals(db, proposals, origin="manual", actor=admin_user, **kw)


def test_staging_freezes_one_row_per_package_with_the_cve_mapping(
    db, lab, policy, admin_user
):
    host, _ = vulnerable_host(db, lab)
    result = stage(db, admin_user, [proposal_for(db, host)])
    assert len(result["plans"]) == 1 and len(result["items"]) == 1
    plan = result["plans"][0]
    assert plan.state == "draft"
    assert plan.request_snapshot["remediation"]["origin"] == "manual"
    rows = db.query(PatchUpdatePlanSelectedPackage).all()
    assert len(rows) == 1
    row = rows[0]
    assert row.state == "selected" and row.package_name == "libc6"
    assert row.available_version_snapshot == "2.36-9+deb12u4"
    expected = {c["cve_id"]: c["expected"] for c in row.details["remediation"]["cves"]}
    assert expected == {CVE_A: "fixed", CVE_B: "remains"}
    item = result["items"][0]
    assert item.status == "staged" and item.plan_id == plan.id
    assert {c["cve_id"]: c["outcome"] for c in item.cves} == {
        CVE_A: "pending_verification",
        CVE_B: None,
    }


def test_the_same_request_twice_creates_one_item_and_one_plan(
    db, lab, policy, admin_user
):
    host, _ = vulnerable_host(db, lab)
    first = stage(db, admin_user, [proposal_for(db, host)])
    again = stage(db, admin_user, rem.build_proposals(db, {host.id}))
    assert len(first["items"]) == 1
    assert again["plans"] == [] and again["items"] == []
    assert again["skipped"][0]["code"] == "already_in_progress"
    assert db.query(PatchRemediationItem).count() == 1
    assert db.query(PatchUpdatePlan).count() == 1


def test_a_stale_proposal_cannot_bypass_the_active_item(db, lab, policy, admin_user):
    host, _ = vulnerable_host(db, lab)
    old = proposal_for(db, host)
    stage(db, admin_user, [old])
    again = stage(db, admin_user, [old])  # old snapshot still says proposable
    assert again["items"] == [] and again["skipped"][0]["code"] == "already_in_progress"
    assert db.query(PatchRemediationItem).count() == 1


def test_the_plan_row_is_refused_when_eligibility_is_lost_before_refresh(
    db, lab, policy, admin_user
):
    from app.services import patch_update_plan_service as plans

    host, package = vulnerable_host(db, lab)
    result = stage(db, admin_user, [proposal_for(db, host)])
    package.is_held = True
    db.flush()
    plans.refresh_plan(db, result["plans"][0].id, actor_user_id=admin_user.id)
    row = db.query(PatchUpdatePlanSelectedPackage).one()
    assert row.state == "unresolvable"
    assert "held" in row.details["message"]


def test_a_finding_covered_by_an_active_item_reports_in_progress(
    db, lab, policy, admin_user
):
    host, _ = vulnerable_host(db, lab)
    stage(db, admin_user, [proposal_for(db, host)])
    change = proposal_for(db, host)
    assert change["state"] == "in_progress"
    assert change["item"]["status"] == "staged"


def test_potentially_vulnerable_findings_never_select_a_package(db, lab, policy):
    from tests.services.test_pra207_patch_findings import (
        POTENTIAL,
        _widget_record,
        load_record,
        pick,
        snapshot,
    )

    host = lab.host("potential", "debian", "12")
    package = lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    compute(db, host)
    listing(db, host, package, "1.9.0-1")
    assert pick(snapshot(db, host), POTENTIAL)["verdict"] == "potentially_vulnerable"
    change = proposal_for(db, host, "widget")
    assert change["state"] == "review_only"
    assert change["blocking"][0]["code"] == "review_only"
    assert rem.stage_proposals(db, [change], origin="manual", actor=None)["items"] == []
    assert db.query(PatchUpdatePlan).count() == 0


def test_a_changed_vendor_fix_waits_for_reassessment_instead_of_selecting(
    db, lab, policy
):
    from app.db.models import PatchAdvisoryFixedPackage

    host, _ = vulnerable_host(db, lab)
    target = (
        db.query(PatchAdvisoryFixedPackage)
        .filter_by(package_name="libc6", fixed_version="2.36-9+deb12u3")
        .one()
    )
    target.fixed_version = "2.36-9+deb12u9"
    db.flush()
    change = proposal_for(db, host)
    by_cve = {c["cve_id"]: c for c in change["cves"]}
    assert by_cve[CVE_A]["expected"] == "remains"
    assert by_cve[CVE_A]["block_code"] == "pending_reassessment"
    assert change["state"] == "blocked"
