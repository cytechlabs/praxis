"""PRA-207 - findings ranked by explainable risk, with their next action.

Vendor advisories, CVE records and the CISA catalog arrive through the real
import paths, hosts are joined to them by the real resolver, and the read model
under test is ``patch_findings_service``. The cases follow the acceptance
contract: a KEV match rises, a vendor-fixed backport stays fixed, missing
intelligence never implies low risk, a potential match needs a credible package
identity and yields to a vendor verdict, and a review annotates without
deciding.
"""

from __future__ import annotations

import socket
from datetime import datetime, timedelta

import pytest

from app.db.models import (
    CveHostMatch,
    HostFacts,
    PackageUpdate,
    PatchAdvisory,
    PatchAdvisoryFixedPackage,
    PatchAdvisoryHostApplicability,
    PatchFindingTimeline,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionHostPackage,
    PatchUpdatePlan,
    PatchUpdatePlanHost,
    PatchUpdatePlanSelectedPackage,
    SystemMetadata,
)
from app.services import patch_advisory_service as svc
from app.services import patch_finding_review_service as reviews
from app.services import patch_findings_service as findings
from app.services.advisory_feeds import sync as feed_sync
from tests.helpers.enrichment_lab import Lab
from tests.helpers.enrichment_publishers import (
    load_kev,
    make_record,
    semver_range,
    typed_record,
)

GLIBC = "CVE-2023-4911"  # listed in the sample KEV catalog
NOT_LISTED = "CVE-2099-0001"
POTENTIAL = "CVE-2099-0100"
COLLISION = "CVE-2099-0200"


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
    monkeypatch.setattr(reviews, "emit", lambda *a, **kw: _commit(a[0]))


def _commit(db):
    db.commit()


@pytest.fixture
def lab(db, seed_distro):
    return Lab(db, seed_distro)


def load_catalog(db):
    result = feed_sync.run_import(db, "cisa_kev", load_kev())
    assert result.status == "success", result.error


def load_record(db, doc):
    result = feed_sync.run_import(db, "cve_list_v5", doc)
    assert result.status == "success", result.error


def advisory(
    db,
    cve,
    source_id,
    package,
    fixed_version,
    *,
    severity="high",
    release="bookworm",
    state="fixed",
    backport=None,
    revision="r1",
    arch="",
    distro="debian",
):
    row = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id=source_id,
        advisory_class="security",
        severity=severity,
        title=f"{source_id}: {package}",
        distro_family="debian",
        digest=source_id,
        cve_ids=[cve] if cve else None,
        external_refs=(
            [f"https://security-tracker.debian.org/tracker/{cve}"] if cve else None
        ),
        origin="feed",
        source_revision=revision,
        vendor_observed_at=datetime.utcnow(),
    )
    db.add(row)
    db.flush()
    target = PatchAdvisoryFixedPackage(
        advisory_id=row.id,
        distro_id=distro,
        distro_release=release,
        package_name=package,
        fixed_version=fixed_version,
        package_kind="binary",
        arch=arch,
        vendor_state=state,
        backport=backport,
    )
    db.add(target)
    db.flush()
    return row, target


def compute(db, host):
    svc.compute_host_applicability(db, host.id, emit_audit=False)


def listing(db, host, package, version, *, observed=None, state="fresh"):
    """A fresh listing of the host's repositories that offers ``version``."""
    observed = observed or datetime.utcnow()
    host.update_listing_state = state
    host.update_listing_observed_at = observed
    db.add(
        PackageUpdate(
            package_id=package.id,
            system_id=host.id,
            available_version=version,
            available_arch=package.architecture,
            observed_at=observed,
            listing_state=state,
            source="listing",
            update_type="security",
            discovered_on=observed,
        )
    )
    db.flush()


def fresh_listing(db, host):
    host.update_listing_state = "fresh"
    host.update_listing_observed_at = datetime.utcnow()
    db.flush()


def snapshot(db, *hosts, **kw):
    return findings.build_snapshot(db, {h.id for h in hosts}, **kw)


def pick(snap, cve, package=None, host=None):
    rows = [
        f
        for f in snap.findings
        if f["cve_id"] == cve
        and (package is None or f["package"]["name"] == package)
        and (host is None or f["system_id"] == host.id)
    ]
    assert len(rows) == 1, [(f["cve_id"], f["package"]["name"]) for f in snap.findings]
    return rows[0]


# -- ranking --------------------------------------------------------------------


def test_a_known_exploited_match_rises_above_a_more_severe_unlisted_one(db, lab):
    load_catalog(db)
    host = lab.host("rank", "debian", "12")
    lab.deb(host, "libc6", "2.36-9+deb12u1")
    lab.deb(host, "openssl", "3.0.9-1")
    advisory(db, GLIBC, "DSA-1", "libc6", "2.36-9+deb12u3", severity="medium")
    advisory(db, NOT_LISTED, "DSA-2", "openssl", "3.0.11-1", severity="high")
    compute(db, host)
    snap = snapshot(db, host)
    exploited = pick(snap, GLIBC)
    plain = pick(snap, NOT_LISTED)
    assert exploited["verdict"] == plain["verdict"] == "confirmed_affected"
    assert exploited["exploitation"]["status"] == "listed"
    assert plain["exploitation"]["status"] == "not_listed"
    assert exploited["priority"]["score"] > plain["priority"]["score"]
    assert [f["cve_id"] for f in findings.ranked(snap.findings)] == [GLIBC, NOT_LISTED]


def test_an_applicable_listing_adds_exactly_the_exploitation_weight(db, lab):
    host = lab.host("delta", "debian", "12")
    lab.deb(host, "libc6", "2.36-9+deb12u1")
    advisory(db, GLIBC, "DSA-1", "libc6", "2.36-9+deb12u3")
    compute(db, host)
    before = pick(snapshot(db, host), GLIBC)  # no catalog loaded yet
    assert before["exploitation"]["status"] == "unknown"
    load_catalog(db)
    after = pick(snapshot(db, host), GLIBC)
    assert after["exploitation"]["status"] == "listed"
    assert (
        after["priority"]["score"] - before["priority"]["score"]
        == 30 - findings.scoring.EXPLOITATION_POINTS["unknown"]
    )
    assert after["exploitation"]["entry"]["cve_id"] == GLIBC


def test_missing_intelligence_is_reported_and_never_ranks_a_finding_low(db, lab):
    host = lab.host("missing", "debian", "12")
    lab.deb(host, "openssl", "3.0.9-1")
    advisory(db, NOT_LISTED, "DSA-9", "openssl", "3.0.11-1", severity="unknown")
    compute(db, host)  # no KEV catalog, no environment, vendor severity unknown
    finding = pick(snapshot(db, host), NOT_LISTED)
    priority = finding["priority"]
    assert set(priority["missing_inputs"]) >= {
        "severity",
        "exploitation",
        "criticality",
    }
    assert priority["band"] != "low" and priority["confidence"] == "reduced"
    by_key = {c["key"]: c for c in priority["components"]}
    assert by_key["severity"]["points"] == findings.scoring.UNKNOWN_SEVERITY_POINTS
    assert by_key["exploitation"]["points"] > 0


def test_the_order_is_stable_across_repeated_reads_and_inputs(db, lab):
    hosts = [lab.host(f"stable{i}", "debian", "12") for i in range(3)]
    for host in hosts:
        lab.deb(host, "openssl", "3.0.9-1")
    advisory(db, NOT_LISTED, "DSA-2", "openssl", "3.0.11-1")
    for host in hosts:
        compute(db, host)
    first = [f["id"] for f in findings.ranked(snapshot(db, *hosts).findings)]
    again = [f["id"] for f in findings.ranked(snapshot(db, *reversed(hosts)).findings)]
    assert first == again and len(first) == 3
    page = findings.list_ranked(db, {h.id for h in hosts}, limit=2)
    assert [f["id"] for f in page["items"]] == first[:2]
    assert page["total"] == 3


def test_a_development_host_ranks_below_the_same_finding_in_production(db, lab):
    prod = lab.host("prod", "debian", "12")
    dev = lab.host("dev", "debian", "12")
    for host, env in ((prod, "production"), (dev, "development")):
        lab.deb(host, "openssl", "3.0.9-1")
        db.add(SystemMetadata(system_id=host.id, environment_type=env))
    advisory(db, NOT_LISTED, "DSA-2", "openssl", "3.0.11-1")
    for host in (prod, dev):
        compute(db, host)
    snap = snapshot(db, prod, dev)
    assert (
        pick(snap, NOT_LISTED, host=prod)["priority"]["score"]
        > pick(snap, NOT_LISTED, host=dev)["priority"]["score"]
    )
    assert pick(snap, NOT_LISTED, host=prod)["priority"]["components"][3]["value"] == (
        "production"
    )


# -- a vendor-fixed backport stays fixed ------------------------------------------


def test_a_vendor_backport_stays_fixed_whatever_the_upstream_range_says(db, lab):
    host = lab.host("backport", "debian", "12")
    lab.deb(host, "libc6", "2.36-9+deb12u4", source="glibc")
    advisory(
        db,
        GLIBC,
        "DSA-5",
        "libc6",
        "2.36-9+deb12u3",
        backport="vendor_backport",
    )
    load_record(db, typed_record(GLIBC))
    compute(db, host)
    snap = snapshot(db, host)
    finding = pick(snap, GLIBC)
    assert finding["verdict"] == "fixed"
    assert finding["next_action"]["state"] == "fixed"
    assert finding["backport_released"] is True
    assert finding["priority"] is None
    assert findings.ranked(snap.findings) == []
    # The upstream range alone would say affected; the vendor verdict wins and
    # the candidate is suppressed rather than shown as potential.
    assert not [f for f in snap.findings if f["verdict"] == "potentially_vulnerable"]
    from app.services.cve_enrichment_service import list_host_matches

    assert [m["state"] for m in list_host_matches(db, host.id)] == ["superseded"]


def test_the_backport_marker_is_shown_alongside_an_affected_state(db, lab):
    host = lab.host("backport-open", "debian", "12")
    lab.deb(host, "libc6", "2.36-9+deb12u1", source="glibc")
    advisory(db, GLIBC, "DSA-5", "libc6", "2.36-9+deb12u3", backport="vendor_backport")
    compute(db, host)
    finding = pick(snapshot(db, host), GLIBC)
    assert finding["verdict"] == "confirmed_affected"
    assert finding["backport_released"] is True
    assert finding["vendor"]["backport_released"] is True


# -- potentially vulnerable ---------------------------------------------------------


def _widget_record(cve, **kw):
    return make_record(
        cve,
        package=kw.pop("package", "widget"),
        versions=[semver_range("1.0.0", "2.0.0")],
        default_status="unaffected",
        **kw,
    )


def test_a_credible_unconfirmed_match_is_potentially_vulnerable_with_its_evidence(
    db, lab
):
    host = lab.host("potential", "debian", "12")
    lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    compute(db, host)
    snap = snapshot(db, host)
    finding = pick(snap, POTENTIAL)
    assert finding["verdict"] == "potentially_vulnerable"
    assert finding["next_action"]["state"] == "potentially_vulnerable"
    assert finding["package"]["installed_version"] == "1.5.0-1"
    potential = finding["potential"]
    assert potential["matched_value"] == "widget"
    assert potential["identity_level"] == "package_name"
    assert potential["affected_ranges"][0]["from"] == "1.0.0"
    assert potential["affected_ranges"][0]["to"] == "2.0.0"
    assert any("backport" in u for u in potential["uncertainty"])
    assert finding["record"]["cve_id"] == POTENTIAL
    assert finding["links"]["cve"].endswith(POTENTIAL)
    # It is ranked, below nothing it has not earned, and counted apart.
    assert findings.ranked(snap.findings)[0]["id"] == finding["id"]
    assert findings._counts(snap.findings)["findings"]["potentially_vulnerable"] == 1
    assert findings._counts(snap.findings)["findings"]["confirmed_affected"] == 0


def test_a_keyword_collision_alone_is_never_a_finding(db, lab):
    host = lab.host("collision", "debian", "12")
    lab.deb(host, "widget", "1.5.0-1")
    # The record names a product, not a package or CPE identity.
    record = make_record(
        COLLISION,
        product="widget",
        versions=[semver_range("1.0.0", "2.0.0")],
    )
    load_record(db, record)
    compute(db, host)
    snap = snapshot(db, host)
    assert [f for f in snap.findings if f["cve_id"] == COLLISION] == []


def test_a_package_outside_the_affected_range_is_not_potential(db, lab):
    host = lab.host("outside", "debian", "12")
    lab.deb(host, "widget", "2.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    compute(db, host)
    assert snapshot(db, host).findings == []


def test_a_candidate_contradicted_by_a_vendor_verdict_for_the_build_is_suppressed(
    db, lab
):
    host = lab.host("contradicted", "debian", "12")
    lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    advisory(db, POTENTIAL, "DSA-7", "widget", "1.4.0-1")  # installed is past the fix
    compute(db, host)
    snap = snapshot(db, host)
    finding = pick(snap, POTENTIAL)
    assert finding["verdict"] == "fixed"
    assert not [f for f in snap.findings if f["verdict"] == "potentially_vulnerable"]


def test_a_vendor_statement_that_confirms_the_package_makes_it_confirmed_not_potential(
    db, lab
):
    host = lab.host("confirmed", "debian", "12")
    lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    advisory(db, POTENTIAL, "DSA-8", "widget", "1.9.0-1")
    compute(db, host)
    finding = pick(snapshot(db, host), POTENTIAL)
    assert finding["verdict"] == "confirmed_affected"
    assert finding["potential"] is None


def test_a_rejected_record_contributes_no_candidate(db, lab):
    host = lab.host("rejected", "debian", "12")
    lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    compute(db, host)
    assert pick(snapshot(db, host), POTENTIAL)["verdict"] == "potentially_vulnerable"
    load_record(db, make_record(POTENTIAL, state="REJECTED"))
    compute(db, host)
    assert snapshot(db, host).findings == []


# -- next action ----------------------------------------------------------------------


def _curl(db, lab, name, *, fixed="7.88.1-10+deb12u5", state="fixed", installed=None):
    host = lab.host(name, "debian", "12")
    package = lab.deb(host, "curl", installed or "7.88.1-10+deb12u1")
    advisory(db, NOT_LISTED, f"DSA-{name}", "curl", fixed, state=state)
    return host, package


def test_pending_vendor_fix_when_affected_and_no_fix_is_published(db, lab):
    host, _ = _curl(db, lab, "novendorfix", fixed=None, state="affected")
    compute(db, host)
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["verdict"] == "confirmed_affected"
    assert finding["next_action"]["state"] == "pending_vendor_fix"
    assert finding["package"]["fixed_version"] is None


def test_pending_repository_update_when_the_vendor_fixed_it_but_repositories_do_not_offer_it(
    db, lab
):
    host, package = _curl(db, lab, "behind")
    # A fresh listing that offers only a candidate below the vendor's fix.
    listing(db, host, package, "7.88.1-10+deb12u2")
    compute(db, host)
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["next_action"]["state"] == "pending_repository_update"
    assert finding["package"]["fixed_version"] == "7.88.1-10+deb12u5"


def test_pending_repository_update_when_a_fresh_listing_offers_nothing(db, lab):
    host, _ = _curl(db, lab, "none-offered")
    fresh_listing(db, host)
    compute(db, host)
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["next_action"]["state"] == "pending_repository_update"


def test_update_available_when_a_qualifying_candidate_is_offered(db, lab):
    host, package = _curl(db, lab, "offered")
    listing(db, host, package, "7.88.1-10+deb12u6")
    compute(db, host)
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["next_action"]["state"] == "update_available"
    assert finding["package"]["candidate_version"] == "7.88.1-10+deb12u6"
    assert finding["evidence"]["repository"]["state"] == "candidate"


def test_stale_repository_evidence_is_not_read_as_no_fix_offered(db, lab):
    host, package = _curl(db, lab, "stale-repo")
    listing(
        db,
        host,
        package,
        "7.88.1-10+deb12u6",
        observed=datetime.utcnow() - timedelta(days=10),
    )
    compute(db, host)
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["next_action"]["state"] == "stale_evidence"
    assert "repository" in finding["next_action"]["why"]
    assert "repository listing" in finding["priority"]["stale_evidence"]


def test_fixed_only_when_fresh_installed_inventory_confirms_the_threshold(db, lab):
    host, _ = _curl(db, lab, "fixed", installed="7.88.1-10+deb12u5")
    compute(db, host)
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["verdict"] == "fixed"
    assert finding["next_action"]["state"] == "fixed"
    host.last_audited = datetime.utcnow() - timedelta(days=10)
    db.flush()
    stale = pick(snapshot(db, host), NOT_LISTED)
    assert stale["verdict"] == "fixed"
    assert stale["next_action"]["state"] == "stale_evidence"
    assert "stale" in " ".join(stale["missing_evidence"])


def test_stale_inventory_cannot_confirm_an_affected_finding_either(db, lab):
    host, package = _curl(db, lab, "stale-inventory")
    listing(db, host, package, "7.88.1-10+deb12u6")
    compute(db, host)
    host.last_audited = datetime.utcnow() - timedelta(days=10)
    package.last_audited = host.last_audited
    db.flush()
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["verdict"] == "confirmed_affected"
    assert finding["next_action"]["state"] == "stale_evidence"
    assert finding["evidence"]["installed"]["state"] == "stale"


def test_a_host_without_a_completed_assessment_is_unassessed(db, lab):
    host = lab.host("nofacts", "", "", facts=False)
    lab.deb(host, "curl", "7.88.1-10+deb12u1")
    advisory(db, NOT_LISTED, "DSA-nf", "curl", "7.88.1-10+deb12u5")
    compute(db, host)
    snap = snapshot(db, host)
    assert snap.hosts[host.id].assessed is False
    # No vendor evidence can be joined without facts: nothing is claimed clear.
    assert snap.findings == []
    rollup = findings.list_ranked_hosts(db, {host.id})["items"][0]
    assert rollup["assessed"] is False and rollup["top_score"] is None


def test_a_potential_match_on_a_host_the_catalog_does_not_cover_stays_potential(
    db, lab
):
    host = lab.host("uncovered", "debian", "12")
    lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))  # no vendor advisory covers 12
    compute(db, host)
    finding = pick(snapshot(db, host), POTENTIAL)
    assert finding["verdict"] == "potentially_vulnerable"
    assert finding["next_action"]["state"] == "potentially_vulnerable"
    assert "no completed assessment for this host" in finding["missing_evidence"]


def test_a_changed_vendor_statement_is_pending_verification_until_reassessed(db, lab):
    host, _ = _curl(db, lab, "revised")
    compute(db, host)
    target = db.query(PatchAdvisoryFixedPackage).one()
    target.fixed_version = "7.88.1-10+deb12u9"
    db.flush()
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["next_action"]["state"] == "pending_verification"
    assert finding["vendor"]["superseded"] is True
    compute(db, host)
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["next_action"]["state"] != "pending_verification"
    assert finding["package"]["fixed_version"] == "7.88.1-10+deb12u9"


def test_applicability_verdicts_and_fix_availability_stay_separate(db, lab):
    host, package = _curl(db, lab, "separate")
    listing(db, host, package, "7.88.1-10+deb12u6")
    compute(db, host)
    finding = pick(snapshot(db, host), NOT_LISTED)
    # Confirmed affected is a verdict; "update available" is what to do about it.
    assert finding["verdict"] == "confirmed_affected"
    assert finding["next_action"]["state"] == "update_available"
    assert set(findings.VALID_VERDICTS) == {
        "confirmed_affected",
        "potentially_vulnerable",
        "fixed",
        "not_applicable",
        "unknown",
    }


# -- timeline -----------------------------------------------------------------------------


def _timeline(db, host, key=NOT_LISTED):
    return (
        db.query(PatchFindingTimeline)
        .filter_by(system_id=host.id, finding_key=key)
        .one_or_none()
    )


def test_first_detection_is_recorded_once_and_survives_unchanged_rescans(db, lab):
    host, _ = _curl(db, lab, "timeline")
    compute(db, host)
    row = _timeline(db, host)
    first = row.first_detected_at
    updated = row.updated_at
    assert row.fix_first_available_at is None
    for _ in range(3):
        compute(db, host)
    row = _timeline(db, host)
    assert row.first_detected_at == first and row.updated_at == updated
    view = pick(snapshot(db, host), NOT_LISTED)["timeline"]
    assert view["source"] == "praxis_observation"
    assert (
        view["first_detected"]["at"] and view["first_detected"]["elapsed_seconds"] >= 0
    )
    assert view["fix_first_available"]["at"] is None
    assert "no fresh listing" in view["fix_first_available"]["missing"]


def test_fix_availability_is_dated_by_the_listing_that_first_offered_it(db, lab):
    host, package = _curl(db, lab, "fixdate")
    compute(db, host)
    seen = datetime.utcnow() - timedelta(days=2)
    listing(db, host, package, "7.88.1-10+deb12u6", observed=seen)
    compute(db, host)
    row = _timeline(db, host)
    assert row.fix_first_available_at == seen
    assert row.fix_available_version == "7.88.1-10+deb12u6"
    # A later listing offering the same fix does not move the first observation.
    db.query(PackageUpdate).delete()
    listing(db, host, package, "7.88.1-10+deb12u6", observed=datetime.utcnow())
    compute(db, host)
    assert _timeline(db, host).fix_first_available_at == seen


def test_a_long_standing_finding_with_a_new_fix_differs_from_one_long_fixable(db, lab):
    new_host, new_pkg = _curl(db, lab, "newfix")
    old_host, old_pkg = _curl(db, lab, "oldfix")
    now = datetime.utcnow()
    for host, package in ((new_host, new_pkg), (old_host, old_pkg)):
        listing(db, host, package, "7.88.1-10+deb12u6", observed=now)
        compute(db, host)
    # Both findings were first detected 90 days ago. The fix first showed up in
    # this host's repositories today on one, and 20 days ago on the other.
    for host in (new_host, old_host):
        _timeline(db, host).first_detected_at = now - timedelta(days=90)
    _timeline(db, new_host).fix_first_available_at = now
    _timeline(db, old_host).fix_first_available_at = now - timedelta(days=20)
    db.flush()
    snap = snapshot(db, new_host, old_host, now=now)
    new_fix = pick(snap, NOT_LISTED, host=new_host)["timeline"]
    old_fix = pick(snap, NOT_LISTED, host=old_host)["timeline"]
    day = 86400
    assert new_fix["first_detected"]["elapsed_seconds"] >= 90 * day
    assert old_fix["first_detected"]["elapsed_seconds"] >= 90 * day
    assert new_fix["fix_first_available"]["elapsed_seconds"] < day
    assert old_fix["fix_first_available"]["elapsed_seconds"] >= 20 * day
    assert new_fix["fix_first_available"]["offered_now"] is True
    # Both are Praxis's own observations, and a later scan leaves them alone.
    assert new_fix["source"] == old_fix["source"] == "praxis_observation"
    compute(db, new_host)
    assert _timeline(db, new_host).fix_first_available_at == now


def test_a_resolved_finding_that_returns_starts_a_new_episode(db, lab):
    host, package = _curl(db, lab, "episode")
    compute(db, host)
    row = _timeline(db, host)
    row.first_detected_at = datetime.utcnow() - timedelta(days=40)
    original = row.first_detected_at
    package.installed_version = "7.88.1-10+deb12u5"  # the fix is installed
    db.flush()
    compute(db, host)
    assert _timeline(db, host).resolved_at is not None
    package.installed_version = "7.88.1-10+deb12u1"  # downgraded: affected again
    db.flush()
    compute(db, host)
    row = _timeline(db, host)
    assert row.resolved_at is None and row.episode == 2
    # The first detection is history; only the episode restarts.
    assert row.first_detected_at == original
    assert row.episode_started_at > original


# -- review --------------------------------------------------------------------------------------


def _shown(db, host, key=POTENTIAL, package="widget"):
    """What the operator was shown with the finding: its evidence digest and the
    review they saw."""
    finding = pick(snapshot(db, host), key, package)
    return finding["review_basis"], finding["review"].get("event_id")


def _review(db, host, **kw):
    args = dict(
        system_id=host.id,
        finding_key=POTENTIAL,
        package_name="widget",
        package_arch="amd64",
        decision="likely_not_affected",
        reason="The build links a patched vendored copy of the library.",
        viewer_scope=None,
        actor_user_id=None,
        actor_username="reviewer",
    )
    args.update(kw)
    if "evidence_basis" not in args:
        try:
            args["evidence_basis"], args["previous_event_id"] = _shown(
                db, host, args["finding_key"], args["package_name"]
            )
        except AssertionError:
            args["evidence_basis"], args["previous_event_id"] = "none", None
    return reviews.record_review(
        db,
        evidence_basis=args.pop("evidence_basis"),
        previous_event_id=args.pop("previous_event_id"),
        **args,
    )


def test_a_review_annotates_the_finding_and_never_decides_it(db, lab):
    host = lab.host("review", "debian", "12")
    lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    compute(db, host)
    result = _review(db, host)
    assert result["review"]["status"] == "current"
    assert result["review"]["decision"] == "likely_not_affected"
    assert result["review"]["reviewed_by"] == "reviewer"
    finding = pick(snapshot(db, host), POTENTIAL)
    # Still potentially vulnerable, still ranked, still not fixed, not remediable.
    assert finding["verdict"] == "potentially_vulnerable"
    assert finding["priority"] is not None
    assert finding["next_action"]["state"] == "potentially_vulnerable"
    assert finding["remediation"]["status"] == "none"
    assert finding["package"]["fixed_version"] is None


def test_a_review_needs_a_real_reason_and_a_known_decision(db, lab):
    host = lab.host("review-input", "debian", "12")
    lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    compute(db, host)
    for bad in ({"reason": "   "}, {"reason": "short"}, {"reason": "x" * 1001}):
        with pytest.raises(reviews.FindingReviewError):
            _review(db, host, **bad)
    with pytest.raises(reviews.FindingReviewError):
        _review(db, host, decision="fixed")
    with pytest.raises(reviews.FindingReviewError) as missing:
        _review(db, host, package_name="nope")
    assert missing.value.code == "not_found"


def test_only_a_potential_match_can_be_reviewed(db, lab):
    host, _ = _curl(db, lab, "review-confirmed")
    compute(db, host)
    with pytest.raises(reviews.FindingReviewError) as refused:
        _review(db, host, finding_key=NOT_LISTED, package_name="curl")
    assert refused.value.code == "not_reviewable"


@pytest.mark.parametrize(
    "change, because",
    [
        ("package", "the installed package"),
        ("record", "the CVE record"),
        ("advisory", "a vendor advisory"),
        ("configuration", "the host's distribution or release"),
    ],
)
def test_a_review_reopens_when_the_evidence_it_was_scoped_to_changes(
    db, lab, change, because
):
    host = lab.host("reopen", "debian", "12")
    package = lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    compute(db, host)
    _review(db, host)
    assert pick(snapshot(db, host), POTENTIAL)["review"]["status"] == "current"
    if change == "package":
        package.installed_version = "1.6.0-1"
        package.source_version = "1.6.0-1"
    elif change == "record":
        load_record(db, _widget_record(POTENTIAL, updated="2026-11-20T00:00:00.000Z"))
    elif change == "advisory":
        # A vendor statement for the same CVE that cannot decide this build (it
        # lists fixes for another architecture) still joins the evidence the
        # finding rests on, and a review written without it no longer applies.
        advisory(db, POTENTIAL, "DSA-r", "widget", "9.9.9-1", arch="arm64")
        compute(db, host)
    else:
        db.query(HostFacts).filter_by(system_id=host.id).one().distro_release = "12.1"
    db.flush()
    if change != "advisory":
        compute(db, host)
    finding = pick(snapshot(db, host), POTENTIAL)
    assert finding["verdict"] == "potentially_vulnerable"
    assert finding["review"]["status"] == "reopened"
    assert because in finding["review"]["reopened_because"]
    assert "no longer applies" in finding["review"]["note"]
    # The earlier decision is kept for history.
    assert finding["review"]["decision"] == "likely_not_affected"


def test_a_review_replaces_the_previous_one_for_the_same_finding(db, lab):
    host = lab.host("rereview", "debian", "12")
    lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    compute(db, host)
    _review(db, host)
    result = _review(
        db,
        host,
        decision="needs_investigation",
        reason="Waiting on the vendor to answer whether the fork is affected.",
    )
    assert result["review"]["decision"] == "needs_investigation"
    from app.db.models import PatchFindingReview

    assert db.query(PatchFindingReview).count() == 1


# -- remediation progress, kept apart from the verdict -------------------------------------------


@pytest.fixture
def remediation(db, lab, admin_user):
    from app.db.models import PatchPolicy

    policy = PatchPolicy(
        slug="pra207",
        name="pra207",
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

    def make(host, package, *, plan_state="approved", execution=None, outcome=None):
        plan = PatchUpdatePlan(
            policy_id=policy.id,
            name=f"plan-{host.hostname}",
            state=plan_state,
            policy_snapshot={},
            ring_sequence_snapshot=[],
            request_snapshot={},
            block_reasons=[],
            created_by=admin_user.id,
        )
        db.add(plan)
        db.flush()
        plan_host = PatchUpdatePlanHost(
            plan_id=plan.id,
            system_id=host.id,
            system_hostname_snapshot=host.hostname,
            policy_resolution_kind="direct_host",
            ring_resolution_status="resolved",
            wave_index=0,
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
        db.flush()
        if execution is None:
            return plan
        run = PatchUpdateExecution(
            plan_id=plan.id,
            state="succeeded",
            started_by=admin_user.id,
            started_at=datetime.utcnow() - timedelta(hours=2),
            completed_at=datetime.utcnow() - timedelta(hours=1),
            max_parallel_per_wave=1,
            plan_state_snapshot=plan.state,
            policy_snapshot={},
            execution_config_snapshot={},
            progress_summary={},
        )
        db.add(run)
        db.flush()
        run_host = PatchUpdateExecutionHost(
            execution_id=run.id,
            plan_host_id=plan_host.id,
            system_id_snapshot=host.id,
            system_hostname_snapshot=host.hostname,
            wave_index=0,
            state=execution,
            selected_package_count=1,
            skip_reasons=(
                [
                    {
                        "code": "outside_maintenance_window",
                        "details": {"window": "other hosts' window"},
                    }
                ]
                if execution == "skipped"
                else []
            ),
            error_details={},
            completed_at=datetime.utcnow() - timedelta(hours=1),
        )
        db.add(run_host)
        db.flush()
        if outcome:
            db.add(
                PatchUpdateExecutionHostPackage(
                    execution_host_id=run_host.id,
                    package_name=package.name,
                    package_manager_family_snapshot="apt",
                    outcome=outcome,
                    error_code="dpkg_failed" if outcome == "failed" else None,
                    details={},
                )
            )
            db.flush()
        return plan

    return make


@pytest.mark.parametrize(
    "plan_state, expected",
    [
        ("draft", "planned"),
        ("awaiting_approval", "awaiting_approval"),
        ("approved", "awaiting_window"),
    ],
)
def test_remediation_before_execution_is_shown_apart_from_the_verdict(
    db, lab, remediation, plan_state, expected
):
    host, package = _curl(db, lab, f"plan-{plan_state}")
    compute(db, host)
    remediation(host, package, plan_state=plan_state)
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["remediation"]["status"] == expected
    assert finding["verdict"] == "confirmed_affected"


def test_a_failed_execution_is_reported_with_its_reason(db, lab, remediation):
    host, package = _curl(db, lab, "failed-exec")
    compute(db, host)
    remediation(host, package, execution="failed", outcome="failed")
    rem = pick(snapshot(db, host), NOT_LISTED)["remediation"]
    assert rem["status"] == "failed" and rem["reason"] == "dpkg_failed"


def test_a_skipped_execution_names_why(db, lab, remediation):
    host, package = _curl(db, lab, "skipped-exec")
    compute(db, host)
    remediation(host, package, execution="skipped")
    rem = pick(snapshot(db, host), NOT_LISTED)["remediation"]
    assert rem["status"] == "skipped"
    assert rem["reason"] == "outside maintenance window"
    assert "other hosts" not in str(rem)


def test_a_successful_execution_is_only_verified_by_a_later_inventory(
    db, lab, remediation
):
    host, package = _curl(db, lab, "verify")
    compute(db, host)
    remediation(host, package, execution="succeeded", outcome="succeeded")
    # The package has not been collected since the execution finished, however
    # recently the host's other packages were.
    package.last_audited = datetime.utcnow() - timedelta(hours=5)
    host.last_audited = datetime.utcnow()
    db.flush()
    assert (
        pick(snapshot(db, host), NOT_LISTED)["remediation"]["status"]
        == "verification_pending"
    )
    # Collected afterwards and still affected.
    package.last_audited = datetime.utcnow()
    db.flush()
    compute(db, host)
    assert (
        pick(snapshot(db, host), NOT_LISTED)["remediation"]["status"]
        == "still_affected"
    )
    # Collected afterwards and the fix is installed.
    package.installed_version = "7.88.1-10+deb12u5"
    db.flush()
    compute(db, host)
    fixed = pick(snapshot(db, host), NOT_LISTED)
    assert fixed["verdict"] == "fixed"
    assert fixed["remediation"]["status"] == "verified_fixed"


def test_installation_and_activation_are_separate_when_a_restart_is_outstanding(
    db, lab
):
    host, _ = _curl(db, lab, "restart", installed="7.88.1-10+deb12u5")
    db.query(HostFacts).filter_by(system_id=host.id).one().reboot_required = True
    compute(db, host)
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["verdict"] == "fixed"
    assert finding["activation"]["installed"] is True
    assert finding["activation"]["active"] is False
    assert "not active until" in finding["activation"]["note"]


# -- rollups ------------------------------------------------------------------------------------------


def test_a_host_counts_once_per_cve_per_verdict(db, lab):
    host = lab.host("rollup", "debian", "12")
    lab.deb(host, "libssl3", "3.0.9-1")
    lab.deb(host, "openssl", "3.0.9-1")
    for package in ("libssl3", "openssl"):
        advisory(db, NOT_LISTED, f"DSA-{package}", package, "3.0.11-1")
    compute(db, host)
    counts = findings._counts(snapshot(db, host).findings)
    assert counts["findings"]["confirmed_affected"] == 2
    assert counts["hosts"]["confirmed_affected"] == 1
    assert counts["host_findings"]["confirmed_affected"] == 1


def test_outcomes_group_a_mixed_fleet_and_drill_down_by_cve_and_action(db, lab):
    behind, _ = _curl(db, lab, "mix-behind")
    offered, offered_pkg = _curl(db, lab, "mix-offered")
    fixed, _ = _curl(db, lab, "mix-fixed", installed="7.88.1-10+deb12u5")
    fresh_listing(db, behind)
    listing(db, offered, offered_pkg, "7.88.1-10+deb12u6")
    for host in (behind, offered, fixed):
        compute(db, host)
    scope = {behind.id, offered.id, fixed.id}
    groups = findings.outcome_groups(db, scope)
    counts = {g["state"]: g["hosts"] for g in groups["groups"]}
    assert counts["pending_repository_update"] == 1
    assert counts["update_available"] == 1
    assert counts["fixed"] == 1
    mixed = {m["cve_id"]: m for m in groups["mixed_cves"]}
    assert mixed[NOT_LISTED]["hosts"] == 3
    drill = findings.list_ranked(
        db, scope, cve_id=NOT_LISTED, next_action="update_available"
    )
    assert [f["system_id"] for f in drill["items"]] == [offered.id]


def test_a_host_without_an_assessment_is_listed_apart_and_never_scored_clear(db, lab):
    scored, _ = _curl(db, lab, "scored")
    compute(db, scored)
    bare = lab.host("bare-host", "", "", facts=False)
    listing_ = findings.list_ranked_hosts(db, {scored.id, bare.id})
    assert [h["hostname"] for h in listing_["items"]] == [
        scored.hostname,
        bare.hostname,
    ]
    unscored = listing_["items"][1]
    assert unscored["assessed"] is False
    assert unscored["top_score"] is None and unscored["top_band"] is None
    assert listing_["unassessed"] == 1


def test_coverage_reports_assessed_stale_and_missing_hosts(db, lab):
    ok, _ = _curl(db, lab, "cov-ok")
    stale, _ = _curl(db, lab, "cov-stale")
    never = lab.host("cov-never", "debian", "12")
    compute(db, ok)
    compute(db, stale)
    stale.last_audited = datetime.utcnow() - timedelta(days=9)
    never.last_audited = None
    db.flush()
    report = findings.coverage(db, {ok.id, stale.id, never.id})
    assert report["hosts_total"] == 3
    assert report["hosts_assessed"] == 2 and report["hosts_unassessed"] == 1
    assert report["inventory"] == {
        "fresh": 1,
        "stale": 1,
        "missing": 1,
        "max_age_hours": 72,
    }
    assert {"distro_id": "debian", "release": "bookworm"} in report[
        "supported_distributions"
    ]
    assert report["complete"] is False
    assert report["last_feed_refresh_at"] is None  # no feed has refreshed


# -- CVE lookup -----------------------------------------------------------------------------------------


def test_cve_lookup_distinguishes_absent_from_assessed_with_no_affected_hosts(db, lab):
    host = lab.host("lookup-clean", "debian", "12")
    lab.deb(host, "curl", "7.88.1-10+deb12u9")
    # A CVE the catalog holds, that touches nothing on this host.
    advisory(db, "CVE-2099-0300", "DSA-clean", "nothere", "1.0")
    compute(db, host)
    absent = findings.cve_lookup(db, {host.id}, "cve-2099-9999")
    assert absent["status"] == "not_in_catalog"
    assert absent["catalog"] == {"present": False, "sources": []}
    assert absent["counts"]["hosts"]["confirmed_affected"] == 0
    zero = findings.cve_lookup(db, {host.id}, "CVE-2099-0300")
    assert zero["status"] == "assessed_no_affected_hosts"
    assert zero["catalog"]["present"] is True
    assert zero["counts"]["hosts"]["confirmed_affected"] == 0
    assert zero["counts"]["assessed_hosts_without_finding"] == 1


def test_cve_lookup_counts_every_verdict_across_distributions_with_drill_down(db, lab):
    load_catalog(db)
    affected = lab.host("l-affected", "debian", "12")
    fixed = lab.host("l-fixed", "debian", "12")
    unassessed = lab.host("l-unassessed", "debian", "12")
    unassessed.last_audited = None
    potential = lab.host("l-potential", "debian", "12")
    lab.deb(affected, "libc6", "2.36-9+deb12u1", source="glibc")
    lab.deb(fixed, "libc6", "2.36-9+deb12u4", source="glibc")
    lab.deb(unassessed, "libc6", "2.36-9+deb12u1", source="glibc")
    advisory(db, GLIBC, "DSA-5", "libc6", "2.36-9+deb12u3", backport="vendor_backport")
    for host in (affected, fixed, unassessed):
        compute(db, host)
    result = findings.cve_lookup(
        db, {affected.id, fixed.id, unassessed.id, potential.id}, GLIBC.lower()
    )
    assert result["cve_id"] == GLIBC and result["status"] == "affected_hosts"
    # The host with no completed assessment is not called affected; its stored
    # row is shown as unknown and the host is counted as unassessed.
    assert result["counts"]["hosts"]["confirmed_affected"] == 1
    assert result["counts"]["hosts"]["unknown"] == 1
    assert result["counts"]["hosts"]["fixed"] == 1
    assert result["known_exploited"]["status"] == "listed"
    # The unassessed host and the host with no assessment at all are not
    # counted as clear: coverage says so.
    assert result["counts"]["unassessed_hosts"] >= 1
    assert result["coverage"]["complete"] is False
    assert result["coverage"]["hosts_unassessed"] >= 1
    only_fixed = findings.cve_lookup(
        db, {affected.id, fixed.id}, GLIBC, verdict="fixed"
    )
    assert [i["hostname"] for i in only_fixed["items"]] == [fixed.hostname]
    assert only_fixed["total"] == 1
    assert result["by_distribution"][0]["distribution"] == "debian 12"


def test_cve_lookup_never_counts_a_host_outside_the_scope(db, lab):
    mine = lab.host("scope-mine", "debian", "12")
    theirs = lab.host("scope-theirs", "debian", "12")
    for host in (mine, theirs):
        lab.deb(host, "libc6", "2.36-9+deb12u1", source="glibc")
    advisory(db, GLIBC, "DSA-5", "libc6", "2.36-9+deb12u3")
    for host in (mine, theirs):
        compute(db, host)
    one = findings.cve_lookup(db, {mine.id}, GLIBC)
    both = findings.cve_lookup(db, {mine.id, theirs.id}, GLIBC)
    none = findings.cve_lookup(db, set(), GLIBC)
    assert one["counts"]["hosts"]["confirmed_affected"] == 1
    assert both["counts"]["hosts"]["confirmed_affected"] == 2
    assert none["counts"]["hosts"]["confirmed_affected"] == 0
    assert none["coverage"]["hosts_in_scope"] == 0
    assert {i["system_id"] for i in one["items"]} == {mine.id}


def test_cve_lookup_rejects_a_malformed_identifier(db):
    with pytest.raises(ValueError):
        findings.cve_lookup(db, None, "CVE-2024")


# -- stored shapes --------------------------------------------------------------------------------


def test_the_timeline_and_review_tables_enforce_their_contracts(db, lab):
    from sqlalchemy.exc import IntegrityError

    from app.db.models import PatchFindingReview

    host = lab.host("constraints", "debian", "12")
    now = datetime.utcnow()

    def timeline(**kw):
        base = dict(
            system_id=host.id,
            finding_key=NOT_LISTED,
            package_name="curl",
            package_arch="amd64",
            first_detected_at=now,
        )
        base.update(kw)
        return PatchFindingTimeline(**base)

    def review(**kw):
        base = dict(
            system_id=host.id,
            finding_key=POTENTIAL,
            package_name="widget",
            package_arch="amd64",
            decision="needs_investigation",
            reason="r" * 12,
            evidence_fingerprint={},
            reviewed_at=now,
        )
        base.update(kw)
        return PatchFindingReview(**base)

    db.add_all([timeline(), review()])
    db.flush()
    for duplicate in (timeline(), review()):
        with (
            pytest.raises(IntegrityError),
            db.begin_nested(),
        ):
            db.add(duplicate)
            db.flush()
    with (
        pytest.raises(IntegrityError),
        db.begin_nested(),
    ):
        db.add(timeline(package_name="other", episode=0))
        db.flush()
    with (
        pytest.raises(IntegrityError),
        db.begin_nested(),
    ):
        db.add(review(package_name="other", decision="fixed"))
        db.flush()


# -- corrections: evaluated evidence is not current evidence -----------------------------------------


def _unknown_because(finding, fragment):
    assert finding["verdict"] == "unknown", finding["verdict"]
    assert finding["next_action"]["state"] == "pending_verification"
    assert finding["evaluation"]["current"] is False
    assert any(fragment in r for r in finding["evaluation"]["reasons"]), finding[
        "evaluation"
    ]["reasons"]


def test_a_downgrade_after_the_evaluation_is_not_called_fixed(db, lab):
    host, package = _curl(db, lab, "downgrade", installed="7.88.1-10+deb12u5")
    compute(db, host)
    assert pick(snapshot(db, host), NOT_LISTED)["verdict"] == "fixed"
    package.installed_version = "7.88.1-10+deb12u1"
    db.flush()
    finding = pick(snapshot(db, host), NOT_LISTED)
    _unknown_because(finding, "installed version changed")
    assert finding["evaluated_verdict"] == "fixed"
    assert finding["evaluation"]["evaluated"]["installed_version"] == (
        "7.88.1-10+deb12u5"
    )
    assert finding["evaluation"]["current_evidence"]["installed_version"] == (
        "7.88.1-10+deb12u1"
    )
    # A recompute makes the evaluation current again, and the verdict follows.
    compute(db, host)
    assert pick(snapshot(db, host), NOT_LISTED)["verdict"] == "confirmed_affected"


def test_a_revised_advisory_is_not_asserted_until_the_host_is_reassessed(db, lab):
    host, _ = _curl(db, lab, "revised")
    compute(db, host)
    assert pick(snapshot(db, host), NOT_LISTED)["verdict"] == "confirmed_affected"
    row = db.query(PatchAdvisory).filter_by(source_advisory_id="DSA-revised").one()
    row.source_revision = "r2"
    db.flush()
    finding = pick(snapshot(db, host), NOT_LISTED)
    _unknown_because(finding, "advisory was revised")
    assert finding["vendor"]["superseded"] is True
    assert finding["vendor"]["evaluated_revision"] == "r1"
    assert finding["vendor"]["source_revision"] == "r2"


def test_a_changed_vendor_target_is_not_compared_against_the_old_one(db, lab):
    host, _ = _curl(db, lab, "target", installed="7.88.1-10+deb12u5")
    compute(db, host)
    target = db.query(PatchAdvisoryFixedPackage).filter_by(package_name="curl").one()
    target.fixed_version = "7.88.1-10+deb12u9"
    db.flush()
    finding = pick(snapshot(db, host), NOT_LISTED)
    _unknown_because(finding, "vendor fix changed to 7.88.1-10+deb12u9")
    # A target that was replaced by a new row (a feed refresh rewrites them) is
    # a different target, even with the same content.
    advisory_id = target.advisory_id
    db.delete(target)
    db.flush()
    db.add(
        PatchAdvisoryFixedPackage(
            advisory_id=advisory_id,
            distro_id="debian",
            distro_release="bookworm",
            package_name="curl",
            fixed_version="7.88.1-10+deb12u5",
            package_kind="binary",
            arch="",
            vendor_state="fixed",
        )
    )
    db.flush()
    _unknown_because(pick(snapshot(db, host), NOT_LISTED), "no longer exists")


@pytest.mark.parametrize("attempts, error", [(0, None), (2, "boom")])
def test_a_pending_or_failed_recompute_means_the_stored_verdict_is_not_asserted(
    db, lab, attempts, error
):
    from app.db.models import PatchAdvisoryRecomputeQueue

    host, _ = _curl(db, lab, f"queued-{attempts}", installed="7.88.1-10+deb12u5")
    compute(db, host)
    db.add(
        PatchAdvisoryRecomputeQueue(
            system_id=host.id,
            reason="catalog",
            generation=1,
            queued_at=datetime.utcnow(),
            attempts=attempts,
            last_error=error,
        )
    )
    db.flush()
    finding = pick(snapshot(db, host), NOT_LISTED)
    _unknown_because(finding, "recompute")
    assert ("failed" in finding["evaluation"]["reasons"][0]) is bool(attempts)


def test_a_non_current_finding_stays_ranked_with_reduced_confidence(db, lab):
    host, package = _curl(db, lab, "reduced")
    compute(db, host)
    fresh = pick(snapshot(db, host), NOT_LISTED)["priority"]
    package.installed_version = "7.88.1-10+deb12u2"
    db.flush()
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["verdict"] == "unknown"
    assert finding["priority"] is not None
    assert finding["priority"]["confidence"] == "reduced"
    assert finding["priority"]["superseded_evidence"]
    assert any(
        r.startswith("superseded:") for r in finding["priority"]["confidence_reasons"]
    )
    assert fresh["confidence"] in ("complete", "reduced")
    assert finding in findings.ranked(snapshot(db, host).findings)


def test_enrichment_freshness_and_absence_lower_the_ranking_confidence(db, lab):
    host, _ = _curl(db, lab, "confidence")
    compute(db, host)
    # No known-exploitation catalog has ever been loaded.
    unknown = pick(snapshot(db, host), NOT_LISTED)["priority"]
    assert unknown["confidence"] == "reduced"
    assert any("exploitation" in r for r in unknown["confidence_reasons"])
    load_catalog(db)
    compute(db, host)
    known = pick(snapshot(db, host), NOT_LISTED)["priority"]
    assert not any("exploitation" in r for r in known["confidence_reasons"])
    # A catalog that has gone stale is named, with the repository evidence's own
    # timestamp and source shown on the finding.
    source = (
        db.query(feed_sync.PatchAdvisoryFeedSource)
        .filter_by(source_kind="cisa_kev")
        .one()
    )
    source.enabled = True
    source.last_success_at = datetime.utcnow() - timedelta(days=60)
    db.flush()
    stale = pick(snapshot(db, host), NOT_LISTED)
    assert any("exploitation" in r for r in stale["priority"]["confidence_reasons"])
    assert stale["exploitation"]["catalog_freshness"] == "stale"
    repo = stale["evidence"]["repository"]
    assert set(repo) >= {"state", "observed_at", "source", "candidate_version"}


def test_a_repository_listing_shows_when_and_from_where_it_was_observed(db, lab):
    host, package = _curl(db, lab, "repo-evidence")
    seen = datetime.utcnow() - timedelta(hours=3)
    listing(db, host, package, "7.88.1-10+deb12u6", observed=seen)
    compute(db, host)
    repo = pick(snapshot(db, host), NOT_LISTED)["evidence"]["repository"]
    assert repo["state"] == "candidate" and repo["candidate_version"]
    assert repo["observed_at"] and repo["source"]


# -- corrections: remediation belongs to the exact approved finding ----------------------------------


def test_a_pending_execution_is_in_progress_and_never_verified(db, lab, remediation):
    host, package = _curl(db, lab, "pending-exec")
    compute(db, host)
    remediation(host, package, execution="pending")
    rem = pick(snapshot(db, host), NOT_LISTED)["remediation"]
    assert rem["status"] == "in_progress"
    host.last_audited = datetime.utcnow()
    package.last_audited = datetime.utcnow()
    db.flush()
    assert pick(snapshot(db, host), NOT_LISTED)["remediation"]["status"] == (
        "in_progress"
    )


@pytest.mark.parametrize("outcome", [None, "unknown"])
def test_an_uncertain_result_stays_unknown(db, lab, remediation, outcome):
    host, package = _curl(db, lab, f"uncertain-{outcome}")
    compute(db, host)
    remediation(host, package, execution="succeeded", outcome=outcome)
    package.installed_version = "7.88.1-10+deb12u5"
    package.last_audited = datetime.utcnow()
    db.flush()
    compute(db, host)
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["verdict"] == "fixed"
    assert finding["remediation"]["status"] == "unknown"
    assert finding["remediation"]["reason"]


def test_fresh_inventory_is_needed_after_the_run_before_it_is_called_verified(
    db, lab, remediation
):
    host, package = _curl(db, lab, "postrun")
    compute(db, host)
    remediation(host, package, execution="succeeded", outcome="succeeded")
    package.installed_version = "7.88.1-10+deb12u5"
    # The package row predates the run: the inventory says nothing about it yet.
    package.last_audited = datetime.utcnow() - timedelta(hours=3)
    db.flush()
    compute(db, host)
    rem = pick(snapshot(db, host), NOT_LISTED)["remediation"]
    assert rem["status"] == "verification_pending"
    # Collected afterwards, but the evaluation no longer matches current
    # evidence: the outcome stays unknown instead of being called fixed.
    package.last_audited = datetime.utcnow()
    db.query(PatchAdvisory).filter_by(
        source_advisory_id="DSA-postrun"
    ).one().source_revision = "r9"
    db.flush()
    rem = pick(snapshot(db, host), NOT_LISTED)["remediation"]
    assert rem["status"] == "unknown"


def test_a_plan_for_another_advisory_architecture_or_fix_is_not_this_remediation(
    db, lab, remediation
):
    host, package = _curl(db, lab, "other-plan")
    compute(db, host)
    plan = remediation(host, package)
    selected = db.query(PatchUpdatePlanSelectedPackage).one()
    assert pick(snapshot(db, host), NOT_LISTED)["remediation"]["plan_id"] == plan.id
    for field, value, why in (
        ("advisory_id_snapshot", None, "different advisory"),
        ("details", {"architectures": ["arm64"]}, "other architectures"),
        ("details", {"required_version": "9.9.9-1"}, "different fix version"),
    ):
        original = (selected.advisory_id_snapshot, dict(selected.details))
        setattr(selected, field, value)
        if field == "details":
            selected.details = {**original[1], **value}
        db.flush()
        rem = pick(snapshot(db, host), NOT_LISTED)["remediation"]
        assert rem["status"] == "none" and rem["plan_id"] is None
        assert why in str(rem["unrelated_plans"])
        selected.advisory_id_snapshot, selected.details = original
        db.flush()
    # A plan written for a different installed build is not this one either.
    selected.installed_version_snapshot = "7.0.0-1"
    db.flush()
    assert pick(snapshot(db, host), NOT_LISTED)["remediation"]["status"] == "none"


def test_a_hold_and_a_skip_name_the_recorded_reason(db, lab, remediation):
    host, package = _curl(db, lab, "reasons")
    compute(db, host)
    plan = remediation(host, package)
    plan_host = db.query(PatchUpdatePlanHost).one()
    plan_host.state = "blocked"
    plan_host.block_reasons = [
        {"code": "maintenance_window_missing", "details": {"hosts": ["other-1"]}}
    ]
    db.flush()
    rem = pick(snapshot(db, host), NOT_LISTED)["remediation"]
    assert rem["status"] == "held"
    assert rem["reason"] == "maintenance window missing"
    assert "other-1" not in str(rem) and plan.id == rem["plan_id"]


# -- corrections: reviews are bound to the evidence shown ---------------------------------------------


def _potential_host(db, lab, name):
    host = lab.host(name, "debian", "12")
    lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    compute(db, host)
    return host


def test_a_review_against_changed_evidence_is_rejected_and_changes_nothing(db, lab):
    from app.db.models import PatchFindingReview, PatchFindingReviewEvent

    host = _potential_host(db, lab, "stale-evidence")
    basis, event = _shown(db, host)
    load_record(db, _widget_record(POTENTIAL, updated="2026-11-20T00:00:00.000Z"))
    compute(db, host)
    with pytest.raises(reviews.FindingReviewError) as stale:
        _review(db, host, evidence_basis=basis, previous_event_id=event)
    assert stale.value.code == "stale"
    assert db.query(PatchFindingReview).count() == 0
    assert db.query(PatchFindingReviewEvent).count() == 0


def test_a_review_over_one_recorded_meanwhile_is_rejected_with_history_kept(db, lab):
    from app.db.models import PatchFindingReviewEvent

    host = _potential_host(db, lab, "stale-review")
    basis, event = _shown(db, host)
    _review(db, host, evidence_basis=basis, previous_event_id=event)
    # A second reviewer who loaded the finding before the first review.
    with pytest.raises(reviews.FindingReviewError) as stale:
        _review(
            db,
            host,
            decision="likely_affected",
            evidence_basis=basis,
            previous_event_id=event,
        )
    assert stale.value.code == "stale"
    only = db.query(PatchFindingReviewEvent).one()
    assert only.decision == "likely_not_affected"


def test_every_review_is_kept_with_its_decision_reason_and_evidence(db, lab):
    from app.db.models import PatchFindingReviewEvent

    host = _potential_host(db, lab, "history")
    _review(db, host, reason="First look: the build vendors a patched copy.")
    second = _review(
        db,
        host,
        decision="needs_investigation",
        reason="Vendor has not answered whether the fork is affected.",
    )
    events = db.query(PatchFindingReviewEvent).order_by(PatchFindingReviewEvent.id)
    first_event, second_event = events.all()
    assert first_event.reason.startswith("First look")
    assert first_event.evidence_fingerprint and first_event.evidence_basis
    assert second_event.supersedes_event_id == first_event.id
    history = second["review"]["history"]
    assert [h["decision"] for h in history] == [
        "needs_investigation",
        "likely_not_affected",
    ]
    assert history[1]["reason"].startswith("First look")
    assert second["review"]["event_id"] == second_event.id
    # When the evidence changes, earlier decisions say they no longer apply.
    load_record(db, _widget_record(POTENTIAL, updated="2026-11-21T00:00:00.000Z"))
    compute(db, host)
    now = pick(snapshot(db, host), POTENTIAL)["review"]
    assert now["status"] == "reopened"
    assert [h["applies_now"] for h in now["history"]] == [False, False]
    assert now["history"][1]["reason"].startswith("First look")


# -- corrections: earliest detection is kept ------------------------------------------------------------


def test_an_enrichment_only_recompute_records_the_first_detection(db, lab):
    host = lab.host("enrich-only", "debian", "12")
    lab.deb(host, "widget", "1.5.0-1")
    compute(db, host)
    assert _timeline(db, host, POTENTIAL) is None
    load_record(db, _widget_record(POTENTIAL))
    svc.enqueue_hosts(db, [host.id], svc.ENRICHMENT_QUEUE_REASON)
    db.commit()
    before = datetime.utcnow()
    svc.drain_recompute_queue(db)
    row = _timeline(db, host, POTENTIAL)
    assert row is not None and row.first_detected_at >= before - timedelta(seconds=5)
    assert row.episode == 1 and row.episode_started_at == row.first_detected_at
    shown = pick(snapshot(db, host), POTENTIAL)["timeline"]["first_detected"]
    assert shown["at"] is not None


def test_a_second_package_or_architecture_keeps_the_earliest_detection(db, lab):
    host, _ = _curl(db, lab, "two-pkgs")
    compute(db, host)
    first = _timeline(db, host)
    first.first_detected_at = datetime.utcnow() - timedelta(days=30)
    earliest = first.first_detected_at
    db.flush()
    row = db.query(PatchAdvisory).filter_by(source_advisory_id="DSA-two-pkgs").one()
    for name, arch in (("libcurl4", "amd64"), ("curl", "i386")):
        db.add(
            PatchAdvisoryFixedPackage(
                advisory_id=row.id,
                distro_id="debian",
                distro_release="bookworm",
                package_name=name,
                fixed_version="7.88.1-10+deb12u5",
                package_kind="binary",
                arch=arch if name == "curl" else "",
                vendor_state="fixed",
            )
        )
    lab.deb(host, "libcurl4", "7.88.1-10+deb12u1")
    lab.deb(host, "curl", "7.88.1-10+deb12u1", architecture="i386")
    db.flush()
    compute(db, host)
    rows = db.query(PatchFindingTimeline).filter_by(
        system_id=host.id, finding_key=NOT_LISTED
    )
    assert rows.count() >= 2
    # Each row is its package's own first detection; the host and CVE earliest is
    # the minimum across them and the package value is labelled separately.
    assert min(r.first_detected_at for r in rows) == earliest
    later = [r for r in rows if r.id != first.id]
    assert later and all(r.first_detected_at > earliest for r in later)
    seen = 0
    for finding in snapshot(db, host).findings:
        if finding["cve_id"] == NOT_LISTED:
            view = finding["timeline"]
            assert view["scope"] == "host_and_cve"
            assert view["first_detected"]["at"] == findings._iso(earliest)
            if finding["package"]["name"] != first.package_name:
                assert view["package"]["first_detected"]["at"] != findings._iso(
                    earliest
                )
                seen += 1
    assert seen >= 1


def test_the_earliest_fix_is_kept_across_packages_and_recurrence(db, lab):
    host, package = _curl(db, lab, "fix-history")
    compute(db, host)
    first = _timeline(db, host)
    long_ago = datetime.utcnow() - timedelta(days=40)
    first.first_detected_at = long_ago
    first.fix_first_available_at = long_ago + timedelta(days=2)
    first.fix_available_version = "7.88.1-10+deb12u5"
    first.episode_fix_first_available_at = first.fix_first_available_at
    first.episode_fix_available_version = first.fix_available_version
    db.flush()
    # A second package of the same CVE whose fix was offered much later.
    other = PatchFindingTimeline(
        system_id=host.id,
        finding_key=NOT_LISTED,
        package_name="libcurl4",
        package_arch="amd64",
        first_detected_at=datetime.utcnow() - timedelta(days=3),
        episode_started_at=datetime.utcnow() - timedelta(days=3),
        fix_first_available_at=datetime.utcnow() - timedelta(days=1),
        fix_available_version="7.88.1-10+deb12u6",
        episode_fix_first_available_at=datetime.utcnow() - timedelta(days=1),
        episode_fix_available_version="7.88.1-10+deb12u6",
        episode=1,
    )
    db.add(other)
    db.flush()
    package.installed_version = "7.88.1-10+deb12u5"
    db.flush()
    compute(db, host)
    package.installed_version = "7.88.1-10+deb12u1"
    db.flush()
    compute(db, host)
    view = pick(snapshot(db, host), NOT_LISTED)["timeline"]
    assert view["first_detected"]["at"] == findings._iso(long_ago)
    assert view["fix_first_available"]["at"] == findings._iso(
        long_ago + timedelta(days=2)
    )
    assert view["fix_first_available"]["version"] == "7.88.1-10+deb12u5"
    # The package's own values and the new episode's are labelled separately.
    assert view["package"]["first_detected"]["at"] == findings._iso(long_ago)
    assert view["episode"] == 2
    assert view["episode_detail"]["number"] == 2
    assert view["episode_detail"]["started"]["at"] > view["first_detected"]["at"]
    assert view["episode_detail"]["fix_first_available"]["at"] is None or (
        view["episode_detail"]["fix_first_available"]["at"]
        > view["fix_first_available"]["at"]
    )


def test_a_finding_that_returns_keeps_its_first_detection_and_restarts_the_episode(
    db, lab
):
    host, package = _curl(db, lab, "return")
    compute(db, host)
    row = _timeline(db, host)
    row.first_detected_at = datetime.utcnow() - timedelta(days=50)
    earliest = row.first_detected_at
    package.installed_version = "7.88.1-10+deb12u5"
    db.flush()
    compute(db, host)
    package.installed_version = "7.88.1-10+deb12u1"
    db.flush()
    compute(db, host)
    view = pick(snapshot(db, host), NOT_LISTED)["timeline"]
    assert view["first_detected"]["at"] == findings._iso(earliest)
    assert view["episode"] == 2
    assert view["episode_started_at"] > view["first_detected"]["at"]


# -- corrections: lookup covers every host and every outcome ------------------------------------------------


def test_a_lookup_with_unassessed_hosts_is_incomplete_never_clear(db, lab):
    assessed = lab.host("lk-assessed", "debian", "12")
    lab.deb(assessed, "bash", "5.2-1")
    unassessed = lab.host("lk-unassessed", "debian", "12")
    unassessed.last_audited = None
    advisory(db, "CVE-2099-0400", "DSA-lk", "nothere", "1.0")
    compute(db, assessed)
    compute(db, unassessed)
    both = {assessed.id, unassessed.id}
    result = findings.cve_lookup(db, both, "CVE-2099-0400")
    assert result["status"] == "incomplete_assessment"
    assert result["counts"]["unassessed_hosts"] == 1
    assert result["counts"]["assessed_hosts_without_finding"] == 1
    only = findings.cve_lookup(db, {assessed.id}, "CVE-2099-0400")
    assert only["status"] == "assessed_no_affected_hosts"
    nobody = findings.cve_lookup(db, set(), "CVE-2099-0400")
    assert nobody["status"] == "no_hosts_in_scope"


def test_the_lookup_drills_into_hosts_without_findings_and_every_outcome(db, lab):
    installed = lab.host("dr-installed", "debian", "12")
    lab.deb(installed, "curl", "7.88.1-10+deb12u1")
    fixed = lab.host("dr-fixed", "debian", "12")
    lab.deb(fixed, "curl", "7.88.1-10+deb12u5")
    not_affected = lab.host("dr-not-affected", "debian", "12")
    lab.deb(not_affected, "libssl3", "3.0.9-1")
    clear = lab.host("dr-clear", "debian", "12")
    lab.deb(clear, "bash", "5.2-1")
    unassessed = lab.host("dr-unassessed", "debian", "12")
    unassessed.last_audited = None
    advisory(db, NOT_LISTED, "DSA-drill", "curl", "7.88.1-10+deb12u5")
    advisory(db, NOT_LISTED, "DSA-drill-na", "libssl3", None, state="not_affected")
    hosts = [installed, fixed, not_affected, clear, unassessed]
    for host in hosts:
        compute(db, host)
    scope = {h.id for h in hosts}
    verdicts = {}
    for verdict in ("confirmed_affected", "fixed", "not_applicable", "unknown"):
        page = findings.cve_lookup(db, scope, NOT_LISTED, verdict=verdict)
        verdicts[verdict] = {i["hostname"] for i in page["items"]}
        assert page["item_kind"] == "finding" and page["total"] == len(page["items"])
    assert verdicts["confirmed_affected"] == {installed.hostname}
    assert verdicts["fixed"] == {fixed.hostname}
    # A host the vendor says is not affected answers not applicable, and it is
    # shown rather than dropped from the lookup.
    assert verdicts["not_applicable"] == {not_affected.hostname}
    by_outcome = findings.cve_lookup(db, scope, NOT_LISTED, outcome="update_available")
    assert by_outcome["total"] == len(by_outcome["items"])
    no_finding = findings.cve_lookup(
        db, scope, NOT_LISTED, host_group="assessed_no_finding"
    )
    assert no_finding["item_kind"] == "host"
    assert clear.hostname in {i["hostname"] for i in no_finding["items"]}
    assert all(i["assessed"] and i["note"] for i in no_finding["items"])
    none = findings.cve_lookup(db, scope, NOT_LISTED, host_group="unassessed")
    assert [i["hostname"] for i in none["items"]] == [unassessed.hostname]
    assert none["items"][0]["outcome"] == "unassessed"
    # Paging walks every row once, in a stable order.
    seen = []
    for offset in range(0, 5):
        page = findings.cve_lookup(
            db, scope, NOT_LISTED, host_group="with_finding", offset=offset, limit=1
        )
        seen.extend(i["id"] for i in page["items"])
        assert page["total"] >= len(seen) or not page["items"]
    assert len(seen) == len(set(seen)) == page["total"]


def test_the_lookup_never_names_a_host_outside_the_scope_in_any_drilldown(db, lab):
    mine = lab.host("sc-mine", "debian", "12")
    theirs = lab.host("sc-theirs", "debian", "12")
    for host in (mine, theirs):
        lab.deb(host, "curl", "7.88.1-10+deb12u1")
    advisory(db, NOT_LISTED, "DSA-sc", "curl", "7.88.1-10+deb12u5")
    for host in (mine, theirs):
        compute(db, host)
    for group in ("with_finding", "assessed_no_finding", "unassessed"):
        page = findings.cve_lookup(db, {mine.id}, NOT_LISTED, host_group=group)
        assert theirs.hostname not in str(page["items"])


def test_the_review_history_table_is_append_only_and_vocabulary_checked(db, lab):
    from sqlalchemy.exc import IntegrityError

    from app.db.models import PatchFindingReviewEvent

    host = lab.host("events", "debian", "12")

    def event(**kw):
        base = dict(
            system_id=host.id,
            finding_key=POTENTIAL,
            package_name="widget",
            package_arch="amd64",
            decision="needs_investigation",
            reason="r" * 12,
            evidence_fingerprint={},
            evidence_basis="b" * 64,
            reviewed_at=datetime.utcnow(),
        )
        base.update(kw)
        return PatchFindingReviewEvent(**base)

    # The same finding can be reviewed again and again: each is its own row.
    db.add_all([event(), event()])
    db.flush()
    with (
        pytest.raises(IntegrityError),
        db.begin_nested(),
    ):
        db.add(event(decision="fixed"))
        db.flush()


# -- round 2: installed proof, match identity, lookup currency ----------------------------------------------


def test_a_dispatch_that_reported_success_never_implies_installed_or_active(
    db, lab, remediation
):
    host, package = _curl(db, lab, "dispatch-only")
    compute(db, host)
    remediation(host, package, execution="succeeded", outcome="succeeded")
    # Not collected since the run and still the old build.
    package.last_audited = datetime.utcnow() - timedelta(hours=5)
    host.last_audited = datetime.utcnow()
    db.flush()
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["remediation"]["status"] == "verification_pending"
    # The collected inventory predates the run, so it proves neither state.
    assert finding["activation"]["installed"] is None
    assert finding["activation"]["active"] is None
    assert "does not show" in finding["activation"]["note"]
    assert finding["next_action"]["state"] != "fixed"
    # The installed row was edited but the evaluation never saw it: still not
    # installed, because the proof needs the evaluation and the threshold.
    package.installed_version = "7.88.1-10+deb12u5"
    db.flush()
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["verdict"] == "unknown"
    assert finding["activation"]["installed"] is None
    assert finding["activation"]["active"] is None
    assert finding["next_action"]["state"] == "pending_verification"


def test_installed_needs_the_threshold_proof_not_only_a_stored_fixed(
    db, lab, monkeypatch
):
    host, _ = _curl(db, lab, "threshold", installed="7.88.1-10+deb12u5")
    compute(db, host)
    proven = pick(snapshot(db, host), NOT_LISTED)
    assert proven["verdict"] == "fixed"
    assert proven["activation"]["installed"] is True
    monkeypatch.setattr(findings, "_threshold_proof", lambda *a, **k: None)
    unproven = pick(snapshot(db, host), NOT_LISTED)
    assert unproven["verdict"] == "unknown"
    assert unproven["activation"]["installed"] is None
    assert unproven["activation"]["active"] is None
    assert unproven["next_action"]["state"] == "pending_verification"
    assert any("meet the fixed version" in r for r in unproven["evaluation"]["reasons"])


def test_a_still_vulnerable_install_is_reported_not_installed(db, lab):
    host, _ = _curl(db, lab, "still-old")
    compute(db, host)
    finding = pick(snapshot(db, host), NOT_LISTED)
    assert finding["verdict"] == "confirmed_affected"
    assert finding["activation"]["installed"] is False
    assert finding["activation"]["active"] is None


def test_a_changed_source_identity_makes_the_cve_conclusion_stale(db, lab):
    host = lab.host("identity", "debian", "12")
    package = lab.deb(host, "widget", "1.5.0-1")
    load_record(db, _widget_record(POTENTIAL))
    compute(db, host)
    assert pick(snapshot(db, host), POTENTIAL)["verdict"] == "potentially_vulnerable"
    stored = db.query(CveHostMatch).filter_by(system_id=host.id).one()
    assert stored.evidence["installed"]["epoch"] is None
    assert stored.evidence["installed"]["release"] == "12"
    basis, event = _shown(db, host)
    # Binary version and record revision are unchanged; only the source package
    # version, epoch, architecture or platform moves.
    for change in (
        {"source_version": "1.5.0-2"},
        {"source_name": "widget-ng"},
        {"epoch": 3},
        {"architecture": "arm64"},
    ):
        before = {k: getattr(package, k) for k in change}
        for key, value in change.items():
            setattr(package, key, value)
        db.flush()
        view = [
            f
            for f in snapshot(db, host).findings
            if f["cve_id"] == POTENTIAL and f["package"]["name"] == "widget"
        ]
        assert view, change
        finding = view[0]
        assert finding["verdict"] == "unknown", change
        assert finding["evaluation"]["current"] is False
        # Never offered as a settled potential match while the identity moved.
        assert finding["next_action"]["state"] != "potentially_vulnerable"
        with pytest.raises(reviews.FindingReviewError) as stale:
            _review(
                db,
                host,
                package_arch=finding["package"]["arch"],
                evidence_basis=basis,
                previous_event_id=event,
            )
        assert stale.value.code == "stale", change
        for key, value in before.items():
            setattr(package, key, value)
        db.flush()
    # Reassessed against the new identity, the finding is reviewable again.
    package.source_version = "1.5.0-2"
    db.flush()
    compute(db, host)
    again = pick(snapshot(db, host), POTENTIAL)
    assert again["verdict"] == "potentially_vulnerable"
    fresh_basis, fresh_event = _shown(db, host)
    assert _review(db, host, evidence_basis=fresh_basis, previous_event_id=fresh_event)


def test_a_match_without_a_recorded_identity_is_stale_until_reassessed(db, lab):
    host = _potential_host(db, lab, "no-identity")
    match = db.query(CveHostMatch).filter_by(system_id=host.id).one()
    evidence = dict(match.evidence)
    evidence["installed"] = {
        k: v
        for k, v in evidence["installed"].items()
        if k not in ("epoch", "package_type", "distro_id", "release")
    }
    match.evidence = evidence
    db.flush()
    finding = pick(snapshot(db, host), POTENTIAL)
    assert finding["verdict"] == "unknown"
    assert any("not recorded" in r for r in finding["evaluation"]["reasons"])


def test_a_clean_lookup_needs_current_assessments_including_queued_ones(db, lab):
    host = lab.host("lk-current", "debian", "12")
    lab.deb(host, "bash", "5.2-1")
    advisory(db, "CVE-2099-0501", "DSA-lkc", "nothere", "1.0")
    compute(db, host)
    scope = {host.id}
    clean = findings.cve_lookup(db, scope, "CVE-2099-0501")
    assert clean["status"] == "assessed_no_affected_hosts"
    assert clean["coverage"]["complete"] is True
    assert clean["counts"]["assessed_hosts_without_finding"] == 1
    # A queued recompute for a host that has no finding row for this CVE.
    svc.enqueue_hosts(db, [host.id], svc.ENRICHMENT_QUEUE_REASON)
    db.flush()
    queued = findings.cve_lookup(db, scope, "CVE-2099-0501")
    assert queued["status"] == "incomplete_assessment"
    assert queued["coverage"]["complete"] is False
    assert queued["coverage"]["hosts_not_current"] == 1
    assert queued["counts"]["assessed_hosts_without_finding"] == 0
    assert queued["counts"]["not_current_hosts_without_finding"] == 1
    drill = findings.cve_lookup(db, scope, "CVE-2099-0501", host_group="not_current")
    assert [i["system_id"] for i in drill["items"]] == [host.id]
    assert drill["items"][0]["outcome"] == "assessment_not_current"
    assert "queued" in drill["items"][0]["not_current_reasons"][0]
    quiet = findings.cve_lookup(
        db, scope, "CVE-2099-0501", host_group="assessed_no_finding"
    )
    assert quiet["total"] == 0
    # Drained, the answer is clear again.
    svc.drain_recompute_queue(db)
    db.flush()
    assert (
        findings.cve_lookup(db, scope, "CVE-2099-0501")["status"]
        == "assessed_no_affected_hosts"
    )


def test_stale_or_reinventoried_hosts_and_stale_feeds_are_never_clear(db, lab):
    host = lab.host("lk-stale", "debian", "12")
    lab.deb(host, "bash", "5.2-1")
    advisory(db, "CVE-2099-0502", "DSA-lks", "nothere", "1.0")
    compute(db, host)
    scope = {host.id}
    assert (
        findings.cve_lookup(db, scope, "CVE-2099-0502")["status"]
        == "assessed_no_affected_hosts"
    )
    # Collected again after the assessment saw it.
    host.last_audited = datetime.utcnow() + timedelta(seconds=30)
    db.flush()
    body = findings.cve_lookup(db, scope, "CVE-2099-0502")
    assert body["status"] == "incomplete_assessment"
    assert body["coverage"]["hosts_not_current"] == 1
    # The inventory itself went stale.
    host.last_audited = datetime.utcnow() - timedelta(days=30)
    db.flush()
    body = findings.cve_lookup(db, scope, "CVE-2099-0502")
    assert body["status"] == "incomplete_assessment"
    assert body["coverage"]["hosts_with_stale_or_missing_inventory"] == 1
    fleet = findings.coverage(db, scope)
    assert fleet["complete"] is False and fleet["hosts_not_current"] == 1
    # The status, the coverage block and the drill-down agree.
    group = findings.cve_lookup(db, scope, "CVE-2099-0502", host_group="not_current")
    assert group["total"] == body["counts"]["not_current_hosts_without_finding"] == 1


def test_a_lookup_for_a_new_cve_on_a_stale_host_is_not_clear(db, lab):
    host = lab.host("lk-new", "debian", "12")
    lab.deb(host, "bash", "5.2-1")
    compute(db, host)
    # A CVE that arrives after the host was assessed; the host's recompute for
    # it is still queued.
    advisory(db, "CVE-2099-0503", "DSA-lkn", "bash", "5.2-9")
    svc.enqueue_hosts(db, [host.id], "catalog")
    db.flush()
    body = findings.cve_lookup(db, {host.id}, "CVE-2099-0503")
    assert body["status"] == "incomplete_assessment"
    assert body["counts"]["assessed_hosts_without_finding"] == 0
    svc.drain_recompute_queue(db)
    db.flush()
    after = findings.cve_lookup(db, {host.id}, "CVE-2099-0503")
    assert after["status"] == "affected_hosts"


# -- epoch: zero is not missing ---------------------------------------------------------------------


def _rpm_vendor_host(db, lab, name, epoch):
    host = lab.host(name, "rhel", "9.4")
    package = lab.rpm(host, "libwidget", "2.4-4.el9", epoch=epoch)
    advisory(
        db,
        "CVE-2099-0901",
        f"RHSA-{name}",
        "libwidget",
        "1:2.4-5.el9",
        release="9.4",
        distro="rhel",
        arch="x86_64",
    )
    compute(db, host)
    return host, package


def _vendor_finding(db, host):
    return pick(snapshot(db, host), "CVE-2099-0901")


def test_vendor_evidence_distinguishes_epoch_zero_from_absent_both_ways(db, lab):
    # Zero to absent at an epoch-qualified boundary.
    host, package = _rpm_vendor_host(db, lab, "epoch-zero", 0)
    before = _vendor_finding(db, host)
    assert before["verdict"] == "confirmed_affected"
    package.epoch = None
    db.flush()
    stale = _vendor_finding(db, host)
    assert stale["verdict"] == "unknown"
    assert any("epoch" in r for r in stale["evaluation"]["reasons"])
    compute(db, host)
    recomputed = _vendor_finding(db, host)
    # The resolver cannot compare an epoch-qualified fix without an epoch.
    assert recomputed["verdict"] != "confirmed_affected"
    assert recomputed["activation"]["installed"] is None

    # Absent to zero.
    host, package = _rpm_vendor_host(db, lab, "epoch-absent", None)
    unknown = pick(snapshot(db, host), "CVE-2099-0901", host=host)
    assert unknown["verdict"] != "confirmed_affected"
    package.epoch = 0
    db.flush()
    changed = pick(snapshot(db, host), "CVE-2099-0901", host=host)
    assert changed["verdict"] == "unknown"
    assert any("epoch" in r for r in changed["evaluation"]["reasons"])
    compute(db, host)
    assert (
        pick(snapshot(db, host), "CVE-2099-0901", host=host)["verdict"]
        == "confirmed_affected"
    )


def test_cve_match_evidence_distinguishes_epoch_zero_from_absent_both_ways(db, lab):
    load_record(db, _widget_record(POTENTIAL))
    for name, start, end in (("m-zero", 0, None), ("m-absent", None, 0)):
        host = lab.host(name, "rhel", "9.4")
        package = lab.rpm(host, "widget", "1.5.0-1.el9", epoch=start)
        compute(db, host)
        shown = pick(snapshot(db, host), POTENTIAL, host=host)
        assert shown["verdict"] == "potentially_vulnerable", name
        package.epoch = end
        db.flush()
        stale = pick(snapshot(db, host), POTENTIAL, host=host)
        assert stale["verdict"] == "unknown", name
        assert stale["evaluation"]["current"] is False
        assert any("epoch" in r for r in stale["evaluation"]["reasons"]), name
        compute(db, host)
        assert (
            pick(snapshot(db, host), POTENTIAL, host=host)["verdict"]
            == "potentially_vulnerable"
        ), name


def test_the_review_fingerprint_changes_with_package_type_and_epoch_zero(db, lab):
    host = _potential_host(db, lab, "fp-identity")
    package = db.query(findings.Package).filter_by(system_id=host.id).one()
    base = pick(snapshot(db, host), POTENTIAL)["review_basis"]
    package.package_type = "rpm"
    db.flush()
    by_type = pick(snapshot(db, host), POTENTIAL)["review_basis"]
    assert by_type != base
    package.package_type = "deb"
    package.epoch = 0
    db.flush()
    by_zero = pick(snapshot(db, host), POTENTIAL)["review_basis"]
    assert by_zero not in (base, by_type)
