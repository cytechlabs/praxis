"""PRA-192 - what published CVE records say about a host's installed packages.

Records and Debian advisories arrive through the real refresh paths; hosts are
joined to them by the real resolver. The cases follow the rules the matching
must keep: a keyword only nominates a candidate, a host finding needs a credible
package identity, versions are compared under the record's scheme, a
distribution verdict for the exact build wins, and uncertainty is preserved.
"""

from __future__ import annotations

import copy
import socket
from datetime import datetime

import pytest

from app.db.models import (
    CveHostMatch,
    CveRecord,
    PatchAdvisory,
    PatchAdvisoryHostApplicability,
    PatchAdvisoryRecomputeQueue,
)
from app.services import cve_enrichment_service as enrich
from app.services import patch_advisory_service as svc
from app.services.advisory_feeds import cve_list
from app.services.advisory_feeds import sync as feed_sync
from tests.helpers.advisory_publishers import Publishers
from tests.helpers.enrichment_lab import Lab
from tests.helpers.enrichment_publishers import (
    EnrichmentPublishers,
    delta,
    load_record,
    typed_record,
)

OPENSSL, XZ, GLIBC, POLKIT, REQUESTS, REJECTED = (
    "CVE-2024-0727",
    "CVE-2024-3094",
    "CVE-2023-4911",
    "CVE-2021-4034",
    "CVE-2024-35195",
    "CVE-2025-33851",
)


@pytest.fixture(autouse=True)
def network(monkeypatch):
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


@pytest.fixture
def lab(db, seed_distro):
    return Lab(db, seed_distro)


@pytest.fixture
def pub():
    # The records declare their version scheme, as a publisher that states it does.
    return EnrichmentPublishers(typed=True)


def load_records(db, *cve_ids, typed=False):
    for cve_id in cve_ids:
        doc = typed_record(cve_id) if typed else load_record(cve_id)
        result = feed_sync.run_import(db, "cve_list_v5", doc)
        assert result.status == "success", result.error


def matches(db, system, cve_id=None):
    query = (
        db.query(CveHostMatch, CveRecord)
        .join(CveRecord, CveRecord.id == CveHostMatch.record_id)
        .filter(CveHostMatch.system_id == system.id)
    )
    if cve_id:
        query = query.filter(CveRecord.cve_id == cve_id)
    return {(r.cve_id, m.package_name): m for m, r in query}


def recompute(db, system):
    return enrich.recompute_host_cve_matches(db, system.id)


def _deb(lab, host, name, version, source=None, **kw):
    return lab.pkg(
        host,
        name,
        version,
        architecture="amd64",
        source_name=source or name,
        source_version=version,
        **kw,
    )


def _rpm(lab, host, name, version, epoch=0, **kw):
    return lab.pkg(
        host,
        name,
        version,
        package_type="rpm",
        epoch=epoch,
        architecture="x86_64",
        **kw,
    )


# -- candidates are not findings ------------------------------------------------


def test_a_product_name_alone_nominates_a_candidate_but_never_a_finding(db, lab):
    host = lab.host("deb", "debian", "12")
    _deb(lab, host, "libssl3", "3.0.11-1~deb12u2", source="openssl")
    load_records(db, OPENSSL)
    recompute(db, host)
    match = matches(db, host)[(OPENSSL, "libssl3")]
    assert match.state == "unknown"
    entry = match.evidence["entries"][0]
    assert entry["identity"]["level"] == "product"
    assert entry["identity"]["credible"] is False
    assert entry["identity"]["matched_on"] == "source_name"
    # What the ranges would say is kept for the operator, never as a verdict.
    assert entry["comparison"]["would_be"] == "in_range"
    assert any(
        "only the product name matched" in m for m in match.evidence["missing_evidence"]
    )
    assert match.evidence["record"]["revision"].startswith("2026-10-15")


def test_a_package_that_no_keyword_names_has_no_row_at_all(db, lab):
    host = lab.host("deb", "debian", "12")
    _deb(lab, host, "curl", "7.88.1-10")
    _deb(lab, host, "xz-utils", "5.4.1-0.2")  # the record names the package "xz"
    load_records(db, OPENSSL, XZ, GLIBC, typed=True)
    recompute(db, host)
    assert matches(db, host) == {}


def test_a_language_ecosystem_package_never_identifies_a_distribution_package(db, lab):
    host = lab.host("deb", "debian", "12")
    _deb(lab, host, "requests", "2.31.0-1")
    record = {
        "cveMetadata": {
            "cveId": "CVE-2025-1111",
            "state": "PUBLISHED",
            "dateUpdated": "2026-01-01T00:00:00.000Z",
        },
        "containers": {
            "cna": {
                "affected": [
                    {
                        "packageName": "requests",
                        "collectionURL": "https://pypi.org/project/requests",
                        "defaultStatus": "unaffected",
                        "versions": [
                            {
                                "version": "2.0.0",
                                "lessThan": "2.32.0",
                                "status": "affected",
                                "versionType": "semver",
                            }
                        ],
                    }
                ]
            }
        },
    }
    feed_sync.run_import(db, "cve_list_v5", record)
    recompute(db, host)
    match = matches(db, host)[("CVE-2025-1111", "requests")]
    assert match.state == "unknown"
    entry = match.evidence["entries"][0]
    assert entry["identity"]["credible"] is False
    assert entry["comparison"]["would_be"] == "in_range"
    assert any("pypi.org" in m for m in match.evidence["missing_evidence"])


def test_free_text_versions_and_product_only_records_stay_unknown(db, lab):
    host = lab.host("rhel", "rhel", "9.4")
    _rpm(lab, host, "polkit", "0.117-11.el9")
    _rpm(lab, host, "requests", "2.25.1-8.el9")
    load_records(db, POLKIT, REQUESTS)
    recompute(db, host)
    found = matches(db, host)
    assert found[(POLKIT, "polkit")].state == "unknown"
    assert found[(REQUESTS, "requests")].state == "unknown"
    assert (
        found[(POLKIT, "polkit")].evidence["entries"][0]["comparison"]["would_be"]
        == "unknown"
    )


# -- credible identity and scheme-aware ranges ----------------------------------


def test_a_source_package_identity_on_a_debian_host_is_credible(db, lab):
    inside = lab.host("deb-in", "debian", "12")
    _deb(lab, inside, "libc6", "2.36-9+deb12u1", source="glibc")
    outside = lab.host("deb-out", "debian", "12")
    _deb(lab, outside, "libc6", "2.40-1", source="glibc")
    load_records(db, GLIBC, typed=True)
    for host in (inside, outside):
        recompute(db, host)
    hit = matches(db, inside)[(GLIBC, "libc6")]
    assert hit.state == "in_range" and hit.installed_version == "2.36-9+deb12u1"
    entry = hit.evidence["entries"][0]
    assert entry["identity"]["level"] == "package_name"
    assert entry["identity"]["credible"] is True
    assert entry["identity"]["matched_on"] == "source_name"
    assert entry["comparison"]["statements"][0]["result"] == "inside"
    # The upstream range cannot see distribution backports, and says so.
    assert any("backported" in c for c in hit.evidence["caveats"])
    assert entry["comparison"]["compared_on"] == "source_name"
    assert hit.evidence["distribution"] is None
    # The statements written for Red Hat's operating systems do not apply here.
    redhat = [
        e for e in hit.evidence["entries"] if e["identity"]["vendor"] == "Red Hat"
    ]
    assert redhat and all(e["state"] == "out_of_range" for e in redhat)
    assert matches(db, outside)[(GLIBC, "libc6")].state == "out_of_range"


def test_the_distribution_statement_in_the_record_outranks_the_generic_range(db, lab):
    stream8 = lab.host("rhel8", "rhel", "8.8")
    _rpm(lab, stream8, "glibc", "2.28-225.el8_8.3")
    fixed8 = lab.host("rhel8-fixed", "rhel", "8.8")
    _rpm(lab, fixed8, "glibc", "2.28-225.el8_8.10")
    stream9 = lab.host("rhel9", "rhel", "9.4")
    # Upstream says glibc 2.34 is vulnerable; Red Hat's own statement says this
    # build is past its fix, and that statement is the one that decides.
    _rpm(lab, stream9, "glibc", "2.34-100.el9_4.2")
    old9 = lab.host("rhel9-old", "rhel", "9.2")
    _rpm(lab, old9, "glibc", "2.34-60.el9_2.3")
    load_records(db, GLIBC, typed=True)
    for host in (stream8, fixed8, stream9, old9):
        recompute(db, host)
    assert matches(db, stream8)[(GLIBC, "glibc")].state == "in_range"
    assert matches(db, fixed8)[(GLIBC, "glibc")].state == "out_of_range"
    decided = matches(db, stream9)[(GLIBC, "glibc")]
    assert decided.state == "out_of_range"
    generic = [
        e for e in decided.evidence["entries"] if e["identity"]["vendor"] is None
    ][0]
    assert generic["state"] == "in_range" and generic["overridden_by_os_statement"]
    assert matches(db, old9)[(GLIBC, "glibc")].state == "in_range"


def test_extended_streams_and_other_vendors_do_not_describe_a_standard_host(db, lab):
    host = lab.host("rhel9", "rhel", "9.4")
    _rpm(lab, host, "glibc", "2.34-100.el9_4.2")
    load_records(db, GLIBC, typed=True)
    recompute(db, host)
    entries = matches(db, host)[(GLIBC, "glibc")].evidence["entries"]
    assert len(entries) <= enrich.MAX_ENTRY_EVIDENCE
    extended = [
        e
        for e in entries
        if "Extended Update Support" in (e["identity"]["product"] or "")
    ]
    assert extended
    assert all(
        e["state"] == "out_of_range" and not e["scoped_to_host_os"] for e in extended
    )


def test_an_os_scoped_record_cannot_be_checked_against_a_distribution_it_cannot_name(
    db, lab
):
    fedora = lab.host("fedora", "fedora", "40")
    _rpm(lab, fedora, "xz", "5.6.1-1.fc40")
    load_records(db, XZ, typed=True)
    recompute(db, fedora)
    match = matches(db, fedora)[(XZ, "xz")]
    # The upstream statement matches (5.6.1 is a listed affected version) while
    # Red Hat's operating system statements cannot be checked for Fedora.
    assert match.state == "in_range"
    scoped = [
        e for e in match.evidence["entries"] if e["identity"]["vendor"] == "Red Hat"
    ]
    assert scoped and all(e["state"] == "unknown" for e in scoped)


def test_an_unlisted_version_is_outside_the_record(db, lab):
    host = lab.host("rhel9", "rhel", "9.4")
    _rpm(lab, host, "xz", "5.2.5-8.el9_0")
    load_records(db, XZ, typed=True)
    recompute(db, host)
    assert matches(db, host)[(XZ, "xz")].state == "out_of_range"


def test_a_package_without_a_recorded_version_is_unknown_not_clear(db, lab):
    host = lab.host("rhel9", "rhel", "9.4")
    package = _rpm(lab, host, "xz", "5.6.1-1.el9")
    package.installed_version = ""
    db.flush()
    load_records(db, XZ)
    recompute(db, host)
    match = matches(db, host)[(XZ, "xz")]
    assert match.state == "unknown" and "not recorded" in match.reason


def test_a_host_with_no_distribution_facts_still_gets_evidence_but_no_os_scoping(
    db, lab
):
    host = lab.host("bare", "", "", facts=False)
    _rpm(lab, host, "glibc", "2.34-100.el9_4.2")
    load_records(db, GLIBC, typed=True)
    recompute(db, host)
    match = matches(db, host)[(GLIBC, "glibc")]
    # The generic upstream range applies; the distribution statements cannot be
    # scoped to an unknown operating system and stay unknown.
    assert match.state == "in_range"
    scoped = [
        e for e in match.evidence["entries"] if e["identity"]["vendor"] == "Red Hat"
    ]
    assert scoped and {e["state"] for e in scoped} == {"unknown"}


# -- distribution verdicts take precedence --------------------------------------


@pytest.fixture
def debian_advisories(db, lab):
    pub = Publishers()
    feed_sync.configure_source(
        db,
        "debian_security",
        enabled=True,
        scope={"releases": ["bookworm"], "options": {"resolved_since_year": 2023}},
    )
    assert (
        feed_sync.run_sync(
            db, "debian_security", trigger="manual", fetcher=pub.fetcher()
        ).status
        == "success"
    )
    return pub


def test_a_distribution_verdict_for_the_exact_build_supersedes_the_upstream_match(
    db, lab, debian_advisories
):
    host = lab.host("deb", "debian", "12")
    _deb(lab, host, "libssl3", "3.0.11-1~deb12u2", source="openssl")
    load_records(db, OPENSSL)
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    vendor = (
        db.query(PatchAdvisoryHostApplicability)
        .filter_by(system_id=host.id, package_name="libssl3")
        .one()
    )
    assert vendor.state == "applicable"
    match = matches(db, host)[(OPENSSL, "libssl3")]
    assert match.state == "superseded"
    assert "distribution verdict" in match.reason
    distribution = match.evidence["distribution"]
    assert distribution["authoritative"] is True
    assert distribution["upstream_state"] == "unknown"
    verdict = distribution["verdicts"][0]
    assert (
        verdict["state"] == "applicable" and verdict["source_kind"] == "debian_security"
    )
    assert verdict["required_version"] == "3.0.13-1~deb12u1"
    # The vendor finding itself is untouched by the record.
    assert vendor.required_version == "3.0.13-1~deb12u1"


def test_a_fixed_build_is_still_the_distributions_call(db, lab, debian_advisories):
    host = lab.host("deb", "debian", "12")
    _deb(lab, host, "libssl3", "3.0.13-1~deb12u1", source="openssl")
    load_records(db, OPENSSL)
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    match = matches(db, host)[(OPENSSL, "libssl3")]
    assert match.state == "superseded"
    assert match.evidence["distribution"]["verdicts"][0]["state"] == "fixed"


def test_a_different_package_of_the_same_source_is_not_covered_by_the_verdict(
    db, lab, debian_advisories
):
    host = lab.host("deb", "debian", "12")
    _deb(lab, host, "libssl3", "3.0.11-1~deb12u2", source="openssl")
    # Inventory that never recorded its source package has no vendor row either.
    lab.pkg(host, "openssl", "3.0.11-1~deb12u2", architecture="amd64")
    load_records(db, OPENSSL)
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    found = matches(db, host)
    assert found[(OPENSSL, "libssl3")].state == "superseded"
    unverdicted = found[(OPENSSL, "openssl")]
    assert (
        unverdicted.state == "unknown" and unverdicted.evidence["distribution"] is None
    )


def test_a_withdrawn_advisory_returns_the_upstream_evidence(db, lab, debian_advisories):
    host = lab.host("deb", "debian", "12")
    _deb(lab, host, "libssl3", "3.0.11-1~deb12u2", source="openssl")
    load_records(db, OPENSSL)
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    assert matches(db, host)[(OPENSSL, "libssl3")].state == "superseded"
    advisory = db.query(PatchAdvisory).filter_by(source_advisory_id=OPENSSL).one()
    advisory.withdrawn_at = datetime.utcnow()
    db.flush()
    recompute(db, host)
    assert matches(db, host)[(OPENSSL, "libssl3")].state == "unknown"


def test_a_verdict_awaiting_reassessment_does_not_decide_yet(
    db, lab, debian_advisories
):
    host = lab.host("deb", "debian", "12")
    _deb(lab, host, "libssl3", "3.0.11-1~deb12u2", source="openssl")
    load_records(db, OPENSSL)
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    advisory = db.query(PatchAdvisory).filter_by(source_advisory_id=OPENSSL).one()
    advisory.source_revision = "corrected-by-the-publisher"
    db.flush()
    recompute(db, host)
    match = matches(db, host)[(OPENSSL, "libssl3")]
    assert match.state == "unknown"
    assert any("decides nothing" in c for c in match.evidence["caveats"])
    [stale] = match.evidence["distribution"]["stale_verdicts"]
    assert any("revised" in why for why in stale["stale_because"])


# -- re-evaluation --------------------------------------------------------------


def test_a_corrected_record_reassesses_the_hosts_that_hold_the_package(db, lab, pub):
    holder = lab.host("holder", "debian", "12")
    _deb(lab, holder, "libc6", "2.36-9+deb12u1", source="glibc")
    other = lab.host("other", "debian", "12")
    _deb(lab, other, "curl", "7.88.1-10")
    feed_sync.configure_source(db, "cve_list_v5", enabled=True)
    assert (
        feed_sync.run_sync(
            db, "cve_list_v5", trigger="manual", fetcher=pub.fetcher()
        ).status
        == "success"
    )
    assert matches(db, holder)[(GLIBC, "libc6")].state == "in_range"
    before = matches(db, holder)[(GLIBC, "libc6")].evaluated_at

    corrected = copy.deepcopy(typed_record(GLIBC))
    corrected["cveMetadata"]["dateUpdated"] = "2026-12-01T09:00:00.000Z"
    corrected["containers"]["cna"]["affected"][0]["versions"][0]["lessThan"] = "2.35"
    pub.records[GLIBC] = corrected
    pub.deltas.append(delta("2026-12-01T09:05:00.000Z", updated=[GLIBC]))
    pub.publish_cves()
    result = feed_sync.run_sync(
        db, "cve_list_v5", trigger="manual", fetcher=pub.fetcher()
    )
    assert result.refreshed == 1
    changed = matches(db, holder)[(GLIBC, "libc6")]
    assert changed.state == "out_of_range"
    assert changed.record_revision == "2026-12-01T09:00:00.000Z"
    assert changed.evaluated_at >= before
    assert matches(db, other) == {}
    assert db.query(PatchAdvisoryRecomputeQueue).count() == 0


def test_a_rejected_record_removes_the_host_matches_built_from_it(db, lab, pub):
    host = lab.host("holder", "debian", "12")
    _deb(lab, host, "libc6", "2.36-9+deb12u1", source="glibc")
    feed_sync.configure_source(db, "cve_list_v5", enabled=True)
    feed_sync.run_sync(db, "cve_list_v5", trigger="manual", fetcher=pub.fetcher())
    assert (GLIBC, "libc6") in matches(db, host)
    pub.records[GLIBC] = {
        "cveMetadata": {
            "cveId": GLIBC,
            "state": "REJECTED",
            "dateUpdated": "2026-12-01T09:00:00.000Z",
        },
        "containers": {
            "cna": {"rejectedReasons": [{"lang": "en", "value": "invalid"}]}
        },
    }
    pub.deltas.append(delta("2026-12-01T09:05:00.000Z", updated=[GLIBC]))
    pub.publish_cves()
    feed_sync.run_sync(db, "cve_list_v5", trigger="manual", fetcher=pub.fetcher())
    assert (GLIBC, "libc6") not in matches(db, host)


def test_a_match_older_than_its_record_is_marked_pending_until_reassessed(db, lab):
    host = lab.host("holder", "debian", "12")
    _deb(lab, host, "libc6", "2.36-9+deb12u1", source="glibc")
    load_records(db, GLIBC, typed=True)
    recompute(db, host)
    record = db.query(CveRecord).filter_by(cve_id=GLIBC).one()
    record.record_revision = "2026-12-01T00:00:00.000Z"
    db.flush()
    [row] = enrich.list_host_matches(db, host.id)
    assert (
        row["pending_reassessment"] == "the record was corrected after this evaluation"
    )
    record.state = "rejected"
    db.flush()
    [row] = enrich.list_host_matches(db, host.id)
    assert row["pending_reassessment"] == "the record has been rejected"
    recompute(db, host)
    assert enrich.list_host_matches(db, host.id) == []


def test_an_inventory_change_reevaluates_the_host(db, lab):
    host = lab.host("holder", "debian", "12")
    package = _deb(lab, host, "libc6", "2.36-9+deb12u1", source="glibc")
    load_records(db, GLIBC, typed=True)
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    assert matches(db, host)[(GLIBC, "libc6")].state == "in_range"
    package.installed_version = "2.40-1"
    package.source_version = "2.40-1"
    db.flush()
    assert svc.recompute_host_after_inventory_change(db, host.id) is not None
    assert matches(db, host)[(GLIBC, "libc6")].state == "out_of_range"
    db.delete(package)
    db.flush()
    svc.recompute_host_after_inventory_change(db, host.id)
    assert matches(db, host) == {}


def test_a_repeat_evaluation_leaves_unchanged_rows_alone(db, lab):
    host = lab.host("holder", "debian", "12")
    _deb(lab, host, "libc6", "2.36-9+deb12u1", source="glibc")
    load_records(db, GLIBC, typed=True)
    # The import already queued and assessed the host that holds the package.
    stamp = matches(db, host)[(GLIBC, "libc6")].evaluated_at
    first = recompute(db, host)
    second = recompute(db, host)
    assert not first.changed and not second.changed
    assert matches(db, host)[(GLIBC, "libc6")].evaluated_at == stamp
    assert second.counts["in_range"] == 1


def test_enrichment_work_never_narrows_a_queued_vendor_recompute(db, lab):
    host = lab.host("holder", "debian", "12")
    _deb(lab, host, "libc6", "2.36-9+deb12u1", source="glibc")
    queue = lambda: db.query(PatchAdvisoryRecomputeQueue).one().reason  # noqa: E731
    svc.enqueue_hosts(db, [host.id], "catalog")
    enrich.enqueue_hosts_for_keys(db, {"glibc"})
    assert queue() == "catalog"
    db.query(PatchAdvisoryRecomputeQueue).delete()
    svc.enqueue_hosts(db, [host.id], svc.COVERAGE_REASON)
    enrich.enqueue_hosts_for_keys(db, {"glibc"})
    assert queue() == svc.COVERAGE_AND_ENRICHMENT_REASON
    svc.enqueue_hosts(db, [host.id], "import")
    assert queue() == "import"


def test_the_queue_drain_applies_enrichment_only_work(db, lab):
    host = lab.host("holder", "debian", "12")
    _deb(lab, host, "libc6", "2.36-9+deb12u1", source="glibc")
    load_records(db, GLIBC, typed=True)
    db.query(CveHostMatch).delete()
    enrich.enqueue_hosts_for_keys(db, {"glibc"})
    db.flush()
    assert matches(db, host) == {}
    svc.drain_recompute_queue(db)
    assert (GLIBC, "libc6") in matches(db, host)
    assert db.query(PatchAdvisoryRecomputeQueue).count() == 0


def test_the_per_host_bound_is_enforced_and_reported(db, lab, monkeypatch):
    host = lab.host("holder", "debian", "12")
    _deb(lab, host, "libc6", "2.36-9+deb12u1", source="glibc")
    _deb(lab, host, "libssl3", "3.0.11-1", source="openssl")
    load_records(db, GLIBC, OPENSSL, typed=True)
    monkeypatch.setattr(enrich, "MAX_MATCHES_PER_HOST", 1)
    result = recompute(db, host)
    assert result.truncated is True and db.query(CveHostMatch).count() == 1


def test_a_second_record_for_the_same_package_is_kept_separately(db, lab):
    host = lab.host("holder", "debian", "12")
    _deb(lab, host, "libc6", "2.36-9+deb12u1", source="glibc")
    other = copy.deepcopy(typed_record(GLIBC))
    other["cveMetadata"]["cveId"] = "CVE-2023-4912"
    feed_sync.run_import(db, "cve_list_v5", other)
    load_records(db, GLIBC, typed=True)
    recompute(db, host)
    assert set(matches(db, host)) == {(GLIBC, "libc6"), ("CVE-2023-4912", "libc6")}
    assert {r["cve_id"] for r in enrich.list_host_matches(db, host.id)} == {
        GLIBC,
        "CVE-2023-4912",
    }
    assert enrich.count_host_matches(db, host.id)["in_range"] == 2
    assert cve_list.key_variants("Apache HTTP Server") >= {
        "apache http server",
        "apache-http-server",
        "apache_http_server",
    }


def test_the_comparison_evidence_of_a_huge_record_is_bounded(db, lab):
    host = lab.host("holder", "debian", "12")
    _deb(lab, host, "libc6", "2.36-9+deb12u1", source="glibc")
    doc = copy.deepcopy(typed_record(GLIBC))
    versions = doc["containers"]["cna"]["affected"][0]["versions"]
    doc["containers"]["cna"]["affected"][0]["versions"] = [
        {
            "version": f"1.{n}",
            "lessThan": f"1.{n + 1}",
            "status": "affected",
            "versionType": "semver",
        }
        for n in range(200)
    ] + versions
    feed_sync.run_import(db, "cve_list_v5", doc)
    recompute(db, host)
    entry = matches(db, host)[(GLIBC, "libc6")].evidence["entries"][0]
    assert len(entry["comparison"]["statements"]) == enrich.MAX_STATEMENT_EVIDENCE
    assert entry["comparison"]["statements_omitted"] == 201 - 25
