"""PRA-192 - corrections: what a CVE record may and may not conclude about a host.

Every case goes through the normal entry points: records and catalogs arrive by
import or by the scheduled refresh, and the host's evidence comes from the real
resolver and queue drain. They pin the places a conclusion must be withheld:
a stale distribution verdict, an exclusion without a credible identity, a
version range whose scheme cannot order the package, a record that was not
stored whole, an older document that must not replace newer evidence, and a
change log that cannot be trusted.
"""

from __future__ import annotations

import copy
import json
import socket
from datetime import datetime, timedelta

import pytest

from app.db.models import (
    CisaKevEntry,
    CveHostMatch,
    CveRecord,
    PatchAdvisory,
    PatchAdvisoryFeedSource,
    PatchAdvisoryFixedPackage,
    PatchAdvisoryHostApplicability,
    PatchAdvisoryHostAssessment,
    PatchAdvisoryRecomputeQueue,
)
from app.services import cve_enrichment_service as enrich
from app.services import patch_advisory_service as svc
from app.services.advisory_feeds import cve_list, kev
from app.services.advisory_feeds import sync as feed_sync
from app.services.advisory_feeds.common import FeedParseError
from tests.helpers.advisory_publishers import Publishers
from tests.helpers.enrichment_lab import Lab, matches
from tests.helpers.enrichment_publishers import (
    DELTA_URL,
    EnrichmentPublishers,
    delta,
    load_kev,
    load_record,
    make_record,
    semver_range,
    typed_record,
)

KIND = "cve_list_v5"
OPENSSL, XZ, GLIBC = "CVE-2024-0727", "CVE-2024-3094", "CVE-2023-4911"
FAKE = "CVE-2030-1000"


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
    return EnrichmentPublishers(typed=True)


def load(db, *documents):
    for document in documents:
        result = feed_sync.run_import(db, KIND, document)
        assert result.status in ("success", "unchanged"), result.error


def recompute(db, system):
    return enrich.recompute_host_cve_matches(db, system.id)


def _source(db, kind=KIND):
    return db.query(PatchAdvisoryFeedSource).filter_by(source_kind=kind).one()


def _enable(db, kind=KIND, **kw):
    return feed_sync.configure_source(db, kind, enabled=True, **kw)


def _run(db, pub, kind=KIND):
    return feed_sync.run_sync(db, kind, trigger="manual", fetcher=pub.fetcher())


def _state(db, host, cve, package):
    return matches(db, host)[(cve, package)].state


# -- 1. a distribution verdict decides only for the build it was made for --------


@pytest.fixture
def debian_advisories(db):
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


def _openssl_host(db, lab, version="3.0.11-1~deb12u2", **kw):
    host = lab.host("deb", "debian", "12")
    package = lab.deb(host, "libssl3", version, source="openssl", **kw)
    load(db, load_record(OPENSSL))
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    assert _state(db, host, OPENSSL, "libssl3") == "superseded"
    return host, package


def _why(match):
    [stale] = match.evidence["distribution"]["stale_verdicts"]
    return " ".join(stale["stale_because"])


def test_a_verdict_made_for_another_version_stops_deciding_and_a_recompute_restores_it(
    db, lab, debian_advisories
):
    host, package = _openssl_host(db, lab)
    package.installed_version = "3.0.12-1~deb12u1"
    package.source_version = "3.0.12-1~deb12u1"
    db.flush()
    recompute(db, host)
    match = matches(db, host)[(OPENSSL, "libssl3")]
    assert match.state == "unknown"
    assert match.evidence["distribution"]["authoritative"] is False
    assert "different installed version" in _why(match)
    # The vendor path re-evaluates the new build; the verdict decides again.
    svc.recompute_host_after_inventory_change(db, host.id)
    again = matches(db, host)[(OPENSSL, "libssl3")]
    assert again.state == "superseded"
    assert again.evidence["distribution"]["verdicts"][0]["installed_version"] == (
        "3.0.12-1~deb12u1"
    )


def _binary_advisory(db, cve_id, packages, fixed, release="bookworm"):
    advisory = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id=f"DSA-{cve_id}",
        advisory_class="security",
        severity="high",
        title=f"{packages[0]} update",
        distro_family="debian",
        digest=f"d-{cve_id}",
        cve_ids=[cve_id],
        # An operator import is read in full, so a host that lacks a package
        # still gets its "not installed" row.
        origin="manual",
        source_revision="r1",
        vendor_observed_at=datetime.utcnow(),
    )
    db.add(advisory)
    db.flush()
    for package in packages:
        db.add(
            PatchAdvisoryFixedPackage(
                advisory_id=advisory.id,
                distro_id="debian",
                distro_release=release,
                package_name=package,
                fixed_version=fixed,
                package_kind="binary",
                vendor_state="fixed",
            )
        )
    db.flush()
    return advisory


def test_a_prior_package_not_installed_verdict_never_supersedes(db, lab):
    host = lab.host("deb", "debian", "12")
    _binary_advisory(db, FAKE, ["libwidget"], "2.0.0-1")
    load(db, _published())
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    absent = (
        db.query(PatchAdvisoryHostApplicability)
        .filter_by(system_id=host.id, package_name="libwidget")
        .one()
    )
    assert absent.state == "not_applicable" and absent.installed_version is None
    assert (FAKE, "libwidget") not in matches(db, host)
    # The package is installed afterwards, before the vendor path has re-run.
    lab.deb(host, "libwidget", "1.5.0-1")
    recompute(db, host)
    match = matches(db, host)[(FAKE, "libwidget")]
    assert match.state == "in_range"
    assert match.evidence["distribution"]["authoritative"] is False
    assert "package was not installed" in _why(match)
    # Once the vendor path has seen the package the verdict is current again.
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    superseded = matches(db, host)[(FAKE, "libwidget")]
    assert superseded.state == "superseded"
    assert superseded.evidence["distribution"]["verdicts"][0]["state"] == "applicable"


def test_a_verdict_for_another_architecture_does_not_decide(db, lab, debian_advisories):
    host, package = _openssl_host(db, lab)
    package.architecture = "arm64"
    db.flush()
    recompute(db, host)
    match = matches(db, host)[(OPENSSL, "libssl3")]
    assert match.state == "unknown"
    assert "different architecture" in _why(match)


def test_a_verdict_for_another_epoch_does_not_decide(db, lab, debian_advisories):
    host, package = _openssl_host(db, lab)
    package.epoch = 2
    db.flush()
    recompute(db, host)
    assert "different epoch" in _why(matches(db, host)[(OPENSSL, "libssl3")])


def test_a_verdict_whose_advisory_target_changed_does_not_decide(
    db, lab, debian_advisories
):
    host, _package = _openssl_host(db, lab)
    target = (
        db.query(PatchAdvisoryFixedPackage)
        .filter_by(package_name="openssl", distro_release="bookworm")
        .one()
    )
    target.fixed_version = "3.0.14-1~deb12u1"
    db.flush()
    recompute(db, host)
    match = matches(db, host)[(OPENSSL, "libssl3")]
    assert match.state == "unknown"
    assert "fixed version changed" in _why(match)
    db.delete(target)
    db.flush()
    recompute(db, host)
    assert "no longer carries the target" in _why(
        matches(db, host)[(OPENSSL, "libssl3")]
    )


def test_a_verdict_for_another_release_does_not_decide(db, lab, debian_advisories):
    host, _package = _openssl_host(db, lab)
    facts = host.host_facts if hasattr(host, "host_facts") else None
    from app.db.models import HostFacts

    facts = db.query(HostFacts).filter_by(system_id=host.id).one()
    facts.distro_release = "13"
    db.flush()
    recompute(db, host)
    match = matches(db, host)[(OPENSSL, "libssl3")]
    assert match.state == "unknown"
    assert "distribution or release changed" in _why(match)


def test_a_current_verdict_is_listed_and_stale_ones_are_kept_as_evidence(
    db, lab, debian_advisories
):
    host, _package = _openssl_host(db, lab)
    distribution = matches(db, host)[(OPENSSL, "libssl3")].evidence["distribution"]
    assert distribution["authoritative"] is True
    assert "stale_verdicts" not in distribution


# -- 2. an exclusion needs a credible identity; qualifiers need host facts -------


def _entry_state(db, lab, record, *, host=None, packages=()):
    host = host or lab.host("h", "debian", "12")
    for spec in packages:
        lab.deb(host, *spec[:2], **(spec[2] if len(spec) > 2 else {}))
    load(db, record)
    recompute(db, host)
    return matches(db, host)


def test_a_product_keyword_never_excludes_a_host_by_platform(db, lab):
    record = make_record(
        FAKE,
        product="libwidget",
        versions=[semver_range("1.0.0", "2.0.0")],
        platforms=["Windows"],
    )
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.5.0-1")])
    match = found[(FAKE, "libwidget")]
    assert match.state == "unknown"
    entry = match.evidence["entries"][0]
    assert entry["identity"]["credible"] is False
    assert entry["state"] == "unknown"


def test_a_product_keyword_never_excludes_a_host_by_operating_system(db, lab):
    record = make_record(
        FAKE,
        product="libwidget",
        versions=[semver_range("1.0.0", "2.0.0")],
        cpes=["cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*"],
    )
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.5.0-1")])
    assert found[(FAKE, "libwidget")].state == "unknown"


def test_a_language_ecosystem_identity_never_excludes_a_host_either(db, lab):
    record = make_record(
        FAKE,
        package="libwidget",
        versions=[semver_range("1.0.0", "2.0.0")],
        collectionURL="https://pypi.org/project/libwidget",
        platforms=["Windows"],
    )
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.5.0-1")])
    assert found[(FAKE, "libwidget")].state == "unknown"


def test_a_credible_identity_is_excluded_by_a_platform_that_is_not_this_host(db, lab):
    record = make_record(
        FAKE,
        package="libwidget",
        versions=[semver_range("1.0.0", "2.0.0")],
        platforms=["Windows"],
    )
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.5.0-1")])
    match = found[(FAKE, "libwidget")]
    assert match.state == "out_of_range"
    assert match.evidence["entries"][0]["identity"]["credible"] is True


@pytest.mark.parametrize(
    "platforms,distro,release,arch,expected",
    [
        (["Linux"], "debian", "12", "amd64", "in_range"),
        (["x86_64"], "debian", "12", "amd64", "in_range"),
        (["amd64", "arm64"], "debian", "12", "arm64", "in_range"),
        (["aarch64"], "debian", "12", "amd64", "out_of_range"),
        (["x86_64"], "debian", "12", "arm64", "out_of_range"),
        (["x86_64"], "debian", "12", "all", "unknown"),
        (["x86_64"], "debian", "12", None, "unknown"),
        (["32-bit"], "debian", "12", "amd64", "out_of_range"),
        (["32-bit"], "debian", "12", "i386", "in_range"),
        (["64-bit"], "debian", "12", "amd64", "in_range"),
        (["Debian"], "debian", "12", "amd64", "in_range"),
        (["Debian 12"], "debian", "12", "amd64", "in_range"),
        (["Debian 11"], "debian", "12", "amd64", "out_of_range"),
        (["Debian Linux x86_64"], "debian", "12", "amd64", "in_range"),
        (["Debian Linux x86_64"], "debian", "12", "arm64", "out_of_range"),
        (["Red Hat Enterprise Linux 9"], "debian", "12", "amd64", "out_of_range"),
        (["Red Hat Enterprise Linux 9"], "rhel", "9.4", "x86_64", "in_range"),
        (["Red Hat Enterprise Linux 8"], "rhel", "9.4", "x86_64", "out_of_range"),
        (["Ubuntu"], "ubuntu", "22.04", "amd64", "in_range"),
        (["Ubuntu 20.04"], "ubuntu", "22.04", "amd64", "out_of_range"),
        # A derivative is not excluded by its parent's name, nor matched by it.
        (["Ubuntu"], "debian", "12", "amd64", "unknown"),
        (["Rocky Linux"], "rhel", "9.4", "x86_64", "unknown"),
        (["Windows", "Linux"], "debian", "12", "amd64", "in_range"),
        # One statement naming both kinds of system does not say which it limits.
        (["Windows and Linux"], "debian", "12", "amd64", "unknown"),
        (["Windows/Linux"], "debian", "12", "amd64", "unknown"),
        (["Linux, Windows"], "debian", "12", "amd64", "unknown"),
        (["Windows, Debian 12"], "debian", "12", "amd64", "unknown"),
        (["Windows and macOS"], "debian", "12", "amd64", "out_of_range"),
        (["GNU/Linux"], "debian", "12", "amd64", "in_range"),
        (["Windows"], "debian", "12", "amd64", "out_of_range"),
        (["Windows", "macOS"], "debian", "12", "amd64", "out_of_range"),
        (["Solaris 11 SPARC"], "debian", "12", "amd64", "out_of_range"),
        # A qualifier nothing here can check stays unknown, never excluded.
        (["Acme Appliance"], "debian", "12", "amd64", "unknown"),
        (["Linux", "Acme Appliance"], "debian", "12", "amd64", "in_range"),
        (["Debian 12 Bookworm"], "debian", "12", "amd64", "unknown"),
        (["x86_64"], "", "", "amd64", "in_range"),
        (["Debian"], "", "", "amd64", "unknown"),
    ],
)
def test_platform_distribution_and_architecture_are_checked_against_host_facts(
    db, lab, platforms, distro, release, arch, expected
):
    host = lab.host("h", distro, release, facts=bool(distro))
    kwargs = {"architecture": arch} if arch is not None else {"architecture": None}
    if distro in ("rhel",):
        lab.rpm(host, "libwidget", "1.5.0-1", **kwargs)
    else:
        lab.deb(host, "libwidget", "1.5.0-1", **kwargs)
    record = make_record(
        FAKE,
        package="libwidget",
        versions=[semver_range("1.0.0", "2.0.0")],
        platforms=platforms,
    )
    load(db, record)
    recompute(db, host)
    assert _state(db, host, FAKE, "libwidget") == expected


def test_a_qualifier_that_cannot_be_checked_says_so(db, lab):
    record = make_record(
        FAKE,
        package="libwidget",
        versions=[semver_range("1.0.0", "2.0.0")],
        platforms=["Acme Appliance"],
    )
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.5.0-1")])
    match = found[(FAKE, "libwidget")]
    assert match.state == "unknown"
    assert any("qualifier" in m for m in match.evidence["missing_evidence"])


# -- 2b. a source-package match is compared on the source version ----------------


def test_a_source_name_match_uses_the_observed_source_version(db, lab):
    host = lab.host("h", "debian", "12")
    # The binary version is inside the range; the source version it was built
    # from is not, and the source package is what the record names.
    lab.deb(host, "libwidget1", "1.5.0-1", source="widget", source_version="2.5.0-1")
    load(
        db,
        make_record(FAKE, package="widget", versions=[semver_range("1.0.0", "2.0.0")]),
    )
    recompute(db, host)
    match = matches(db, host)[(FAKE, "libwidget1")]
    assert match.state == "out_of_range"
    comparison = match.evidence["entries"][0]["comparison"]
    assert comparison["compared_on"] == "source_name"
    assert comparison["compared_version"] == "2.5.0-1"
    assert match.installed_version == "1.5.0-1"


def test_a_source_name_match_without_a_source_version_is_unknown(db, lab):
    host = lab.host("h", "debian", "12")
    lab.deb(host, "libwidget1", "1.5.0-1", source="widget", source_version=None)
    load(
        db,
        make_record(FAKE, package="widget", versions=[semver_range("1.0.0", "2.0.0")]),
    )
    recompute(db, host)
    match = matches(db, host)[(FAKE, "libwidget1")]
    assert match.state == "unknown"
    assert "source package version is not recorded" in match.reason
    assert any(
        "source package version" in m for m in match.evidence["missing_evidence"]
    )


def test_a_binary_name_match_still_uses_the_installed_version(db, lab):
    host = lab.host("h", "debian", "12")
    lab.deb(host, "widget", "1.5.0-1", source="widget", source_version=None)
    load(
        db,
        make_record(FAKE, package="widget", versions=[semver_range("1.0.0", "2.0.0")]),
    )
    recompute(db, host)
    match = matches(db, host)[(FAKE, "widget")]
    assert match.state == "in_range"
    assert match.evidence["entries"][0]["comparison"]["compared_on"] == "name"


# -- 3. ranges that cannot be ordered, and records that were not stored whole ----


@pytest.mark.parametrize("version_type", ["git", "custom", None, "maven", "rpm"])
def test_an_open_range_without_a_justified_scheme_is_unknown_on_a_debian_host(
    db, lab, version_type
):
    statement = {"version": "0", "lessThan": "*", "status": "affected"}
    if version_type:
        statement["versionType"] = version_type
    record = make_record(FAKE, package="libwidget", versions=[statement])
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.5.0-1")])
    match = found[(FAKE, "libwidget")]
    assert match.state == "unknown"
    assert match.evidence["entries"][0]["comparison"]["statements"][0][
        "result"
    ].startswith("unsupported")


def test_a_deb_range_on_an_rpm_host_is_unknown(db, lab):
    host = lab.host("h", "rhel", "9.4")
    lab.rpm(host, "libwidget", "1.5.0-1.el9")
    record = make_record(
        FAKE,
        package="libwidget",
        versions=[
            {
                "version": "0",
                "lessThan": "*",
                "status": "affected",
                "versionType": "deb",
            }
        ],
    )
    load(db, record)
    recompute(db, host)
    assert _state(db, host, FAKE, "libwidget") == "unknown"


def test_the_real_xz_and_glibc_records_declare_no_ordering_and_stay_unknown(db, lab):
    host = lab.host("h", "debian", "12")
    lab.deb(host, "xz-utils", "5.6.1-1", source="xz")
    lab.deb(host, "libc6", "2.36-9+deb12u1", source="glibc")
    load(db, load_record(XZ), load_record(GLIBC))
    recompute(db, host)
    found = matches(db, host)
    assert found[(XZ, "xz-utils")].state == "unknown"
    assert found[(GLIBC, "libc6")].state == "unknown"
    entry = found[(GLIBC, "libc6")].evidence["entries"][0]
    assert entry["identity"]["credible"] is True
    assert entry["comparison"]["statements"][0]["result"].startswith("unsupported")


def test_a_program_routine_restriction_keeps_a_range_hit_unknown(db, lab):
    record = make_record(
        FAKE,
        package="libwidget",
        versions=[semver_range("1.0.0", "2.0.0")],
        programRoutines=[{"name": "widget_decode"}],
    )
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.5.0-1")])
    match = found[(FAKE, "libwidget")]
    assert match.state == "unknown"
    assert any("program routines" in m for m in match.evidence["missing_evidence"])
    stored = db_record(match)
    assert stored.affected[0]["program_routines"] == ["widget_decode"]


def db_record(match):
    from sqlalchemy.orm import object_session

    return object_session(match).query(CveRecord).filter_by(id=match.record_id).one()


def test_an_unreadable_restriction_list_is_kept_as_a_restriction(db, lab):
    record = make_record(
        FAKE,
        package="libwidget",
        versions=[semver_range("1.0.0", "2.0.0")],
        modules=[{"unexpected": "shape"}],
        programFiles="not-a-list",
    )
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.5.0-1")])
    assert found[(FAKE, "libwidget")].state == "unknown"


def _stored_entry(db, cve_id):
    return db.query(CveRecord).filter_by(cve_id=cve_id).one().affected


def test_more_version_statements_than_are_kept_are_stored_flagged_and_unknown(db, lab):
    versions = [
        semver_range(f"0.{n}.0", f"0.{n}.1")
        for n in range(cve_list.MAX_VERSION_STATEMENTS + 5)
    ]
    # The one range that matters is past the cut-off.
    versions.append(semver_range("1.0.0", "2.0.0"))
    record = make_record(
        FAKE, package="libwidget", versions=versions, default_status="unaffected"
    )
    found = _entry_state(db, lab, record, packages=[("libwidget", "9.9.9-1")])
    match = found[(FAKE, "libwidget")]
    assert match.state == "unknown"
    [entry] = _stored_entry(db, FAKE)
    assert len(entry["versions"]) == cve_list.MAX_VERSION_STATEMENTS
    assert any("more than" in note for note in entry["incomplete"])
    assert any(
        "not kept" in m or "more than" in m for m in match.evidence["missing_evidence"]
    )


def test_more_status_changes_than_are_kept_make_the_statement_unsupported(db, lab):
    changes = [
        {"at": f"1.{n}.0", "status": "affected" if n % 2 else "unaffected"}
        for n in range(cve_list.MAX_LIST_ITEMS + 3)
    ]
    record = make_record(
        FAKE,
        package="libwidget",
        versions=[
            {
                "version": "1.0.0",
                "lessThan": "9.0.0",
                "status": "affected",
                "versionType": "semver",
                "changes": changes,
            }
        ],
    )
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.2.0-1")])
    assert found[(FAKE, "libwidget")].state == "unknown"
    [entry] = _stored_entry(db, FAKE)
    assert "more than" in entry["versions"][0]["malformed"]


def test_more_affected_entries_than_are_kept_flag_every_entry_kept(db, lab):
    entries = [
        {"packageName": f"pkg{n}", "defaultStatus": "unaffected", "versions": []}
        for n in range(cve_list.MAX_AFFECTED_ENTRIES + 2)
    ]
    entries[0] = {
        "packageName": "libwidget",
        "defaultStatus": "unaffected",
        "versions": [semver_range("9.0.0", "10.0.0")],
    }
    record = make_record(FAKE, package="x")
    record["containers"]["cna"]["affected"] = entries
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.5.0-1")])
    assert found[(FAKE, "libwidget")].state == "unknown"
    stored = _stored_entry(db, FAKE)
    assert len(stored) == cve_list.MAX_AFFECTED_ENTRIES
    assert all(e["incomplete"] for e in stored)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda s: s.update(version="1." + "0" * 200),
        lambda s: s.update(lessThan=10),
        lambda s: s.update(version=1.1),
        lambda s: s.update(versionType=["semver"]),
        lambda s: s.update(status="bogus"),
        lambda s: s.update(changes="not-a-list"),
    ],
)
def test_a_version_value_that_would_have_been_cut_or_coerced_is_not_a_verdict(
    db, lab, mutate
):
    statement = semver_range("1.0.0", "2.0.0")
    mutate(statement)
    record = make_record(FAKE, package="libwidget", versions=[statement])
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.5.0-1")])
    assert found[(FAKE, "libwidget")].state == "unknown"


def test_an_oversized_import_is_rejected_whole_before_anything_is_stored(db):
    documents = [
        make_record(f"CVE-2031-{n:04d}", package="p")
        for n in range(cve_list.MAX_IMPORT_RECORDS + 1)
    ]
    with pytest.raises(FeedParseError):
        feed_sync.run_import(db, KIND, documents)
    assert db.query(CveRecord).count() == 0


# -- 4. KEV: the release timestamp is validated before evidence is replaced ------


def _kev_with(**changes):
    document = load_kev()
    document.update(changes)
    return document


@pytest.mark.parametrize(
    "released",
    [None, "", "not-a-date", 12345, "2999-01-01T00:00:00Z"],
)
def test_a_catalog_without_a_usable_release_timestamp_is_refused_whole(db, released):
    feed_sync.run_import(db, "cisa_kev", load_kev())
    stored = db.query(CisaKevEntry).count()
    revision = _source(db, "cisa_kev").last_revision
    document = _kev_with(catalogVersion="odd")
    if released is None:
        document.pop("dateReleased")
    else:
        document["dateReleased"] = released
    with pytest.raises(FeedParseError):
        feed_sync.run_import(db, "cisa_kev", document)
    assert db.query(CisaKevEntry).count() == stored
    assert _source(db, "cisa_kev").last_revision == revision


def test_an_older_catalog_never_brings_back_what_a_newer_one_removed(db):
    feed_sync.run_import(db, "cisa_kev", load_kev())
    full = db.query(CisaKevEntry).count()
    newer = load_kev()
    dropped = newer["vulnerabilities"].pop()["cveID"]
    newer.update(
        count=len(newer["vulnerabilities"]),
        dateReleased="2026-12-01T10:00:00Z",
        catalogVersion="newer",
    )
    assert feed_sync.run_import(db, "cisa_kev", newer).status == "success"
    row = db.query(CisaKevEntry).filter_by(cve_id=dropped).one()
    assert row.removed_at is not None
    # Replaying the older publication (an undated or stale mirror) is refused.
    replay = feed_sync.run_import(db, "cisa_kev", load_kev())
    assert replay.status == "failed" and "older" in replay.error
    db.expire_all()
    assert db.query(CisaKevEntry).filter_by(cve_id=dropped).one().removed_at is not None
    assert db.query(CisaKevEntry).count() == full
    assert _source(db, "cisa_kev").last_revision == "newer"


def test_replaying_the_same_catalog_changes_nothing(db):
    feed_sync.run_import(db, "cisa_kev", load_kev())
    before = {r.cve_id: (r.removed_at, r.digest) for r in db.query(CisaKevEntry)}
    again = feed_sync.run_import(db, "cisa_kev", load_kev())
    assert again.status == "unchanged"
    after = {r.cve_id: (r.removed_at, r.digest) for r in db.query(CisaKevEntry)}
    assert before == after


def test_a_stale_catalog_on_the_scheduled_path_does_not_advance_freshness(db):
    pub = EnrichmentPublishers()
    _enable(db, "cisa_kev")
    assert _run(db, pub, "cisa_kev").status == "success"
    source = _source(db, "cisa_kev")
    stamp, validators = source.last_success_at, dict(source.validators or {})
    older = _kev_with(dateReleased="2026-01-01T00:00:00Z", catalogVersion="old")
    pub.publish_kev(older)
    result = _run(db, pub, "cisa_kev")
    assert result.status == "failed" and "older" in result.error
    db.expire_all()
    source = _source(db, "cisa_kev")
    assert source.last_success_at == stamp
    assert dict(source.validators or {}) == validators
    assert (
        db.query(CisaKevEntry).filter(CisaKevEntry.removed_at.isnot(None)).count() == 0
    )


# -- 4b. CVE record revisions ----------------------------------------------------

REJECTION = make_record(
    FAKE,
    state="REJECTED",
    updated="2026-11-20T00:00:00.000Z",
    published="2026-10-01T00:00:00.000Z",
    rejected="2026-11-20T00:00:00.000Z",
)


def _published(**kw):
    kw.setdefault("package", "libwidget")
    kw.setdefault("versions", [semver_range("1.0.0", "2.0.0")])
    return make_record(FAKE, **kw)


def test_an_old_or_undated_publication_never_resurrects_a_newer_rejection(db, lab):
    host = lab.host("h", "debian", "12")
    lab.deb(host, "libwidget", "1.5.0-1")
    load(db, _published())
    recompute(db, host)
    assert _state(db, host, FAKE, "libwidget") == "in_range"
    load(db, REJECTION)
    assert db.query(CveRecord).filter_by(cve_id=FAKE).one().state == "rejected"
    recompute(db, host)
    assert (FAKE, "libwidget") not in matches(db, host)
    for stale in (
        _published(updated=None, published=None),
        _published(updated=None),  # only the original publication date
        _published(updated="2026-11-19T23:59:59.000Z"),
        _published(
            updated="2026-11-20T00:00:00.000Z"
        ),  # same revision as the rejection
    ):
        result = feed_sync.run_import(db, KIND, stale)
        assert result.status == "unchanged"
        db.expire_all()
        assert db.query(CveRecord).filter_by(cve_id=FAKE).one().state == "rejected"
    recompute(db, host)
    assert (FAKE, "libwidget") not in matches(db, host)
    # A genuinely later publication is accepted.
    load(db, _published(updated="2026-11-25T00:00:00.000Z"))
    recompute(db, host)
    assert _state(db, host, FAKE, "libwidget") == "in_range"


def test_an_undated_record_cannot_replace_a_stored_one_but_can_be_the_first(db):
    undated = _published(updated=None, published=None)
    load(db, undated)
    assert db.query(CveRecord).filter_by(cve_id=FAKE).count() == 1
    dated = _published(updated="2026-11-01T00:00:00.000Z")
    load(db, dated)
    assert db.query(CveRecord).one().record_revision == "2026-11-01T00:00:00.000Z"
    result = feed_sync.run_import(
        db,
        KIND,
        _published(
            updated=None, published=None, versions=[semver_range("5.0.0", "6.0.0")]
        ),
    )
    assert result.status == "unchanged"
    assert db.query(CveRecord).one().affected[0]["versions"][0]["version"] == "1.0.0"


def test_a_replayed_old_revision_through_the_refresh_does_not_undo_a_correction(
    db, pub
):
    _enable(db)
    assert _run(db, pub).status == "success"
    rejected = copy.deepcopy(pub.records[GLIBC])
    rejected["cveMetadata"].update(
        state="REJECTED",
        dateUpdated="2026-12-01T09:00:00.000Z",
        dateRejected="2026-12-01T09:00:00.000Z",
    )
    rejected["containers"] = {
        "cna": {"rejectedReasons": [{"lang": "en", "value": "bad"}]}
    }
    pub.records[GLIBC] = rejected
    pub.deltas.append(delta("2026-12-01T09:05:00.000Z", updated=[GLIBC]))
    pub.publish_cves()
    assert _run(db, pub).status == "success"
    assert db.query(CveRecord).filter_by(cve_id=GLIBC).one().state == "rejected"
    # The publisher's mirror then serves the old document again.
    pub.records[GLIBC] = typed_record(GLIBC)
    pub.deltas.append(delta("2026-12-01T09:10:00.000Z", updated=[GLIBC]))
    pub.publish_cves()
    result = _run(db, pub)
    assert result.refreshed == 0
    assert db.query(CveRecord).filter_by(cve_id=GLIBC).one().state == "rejected"


@pytest.mark.parametrize(
    "field,value",
    [
        ("dateUpdated", "not-a-date"),
        ("dateUpdated", 12),
        ("datePublished", "soon"),
        ("dateUpdated", "2999-01-01T00:00:00Z"),
    ],
)
def test_a_record_with_an_invalid_or_future_revision_timestamp_is_refused(field, value):
    document = _published()
    document["cveMetadata"][field] = value
    with pytest.raises(cve_list.CveRecordError):
        cve_list.normalize_cve_record(document)


# -- 4c. the change log ----------------------------------------------------------


def _freshness(db):
    source = _source(db)
    return (
        source.last_success_at,
        dict(source.validators or {}),
        dict(source.cursor or {}),
        source.last_source_timestamp,
        source.last_revision,
    )


BROKEN_LOGS = {
    "not json": b"{oops",
    "empty body": b"",
    "an object": b'{"fetchTime": "2026-12-01T00:00:00Z", "new": [], "updated": []}',
    "a string": b'"deltas"',
    "no fetchTime": json.dumps([{"new": [], "updated": []}]).encode(),
    "bad fetchTime": json.dumps([{"fetchTime": "yesterday", "new": []}]).encode(),
    "a delta that is not an object": json.dumps(["x"]).encode(),
    "a change without an id": json.dumps(
        [{"fetchTime": "2026-12-01T00:00:00Z", "new": [{"githubLink": "x"}]}]
    ).encode(),
    "a change with a bad id": json.dumps(
        [{"fetchTime": "2026-12-01T00:00:00Z", "updated": [{"cveId": "CVE-1"}]}]
    ).encode(),
    "a change that is not an object": json.dumps(
        [{"fetchTime": "2026-12-01T00:00:00Z", "new": ["CVE-2024-0727"]}]
    ).encode(),
    "more changes declared than listed": json.dumps(
        [
            {
                "fetchTime": "2026-12-01T00:00:00Z",
                "numberOfChanges": 2,
                "new": [{"cveId": "CVE-2024-0727"}],
                "updated": [],
                "error": [],
            }
        ]
    ).encode(),
    "changes listed but none declared": json.dumps(
        [
            {
                "fetchTime": "2026-12-01T00:00:00Z",
                "numberOfChanges": 0,
                "new": [{"cveId": "CVE-2024-0727"}],
                "updated": [],
                "error": [],
            }
        ]
    ).encode(),
    "a count that is not a number": json.dumps(
        [
            {
                "fetchTime": "2026-12-01T00:00:00Z",
                "numberOfChanges": "1",
                "new": [{"cveId": "CVE-2024-0727"}],
            }
        ]
    ).encode(),
    "a count that is a boolean": json.dumps(
        [
            {
                "fetchTime": "2026-12-01T00:00:00Z",
                "numberOfChanges": True,
                "new": [{"cveId": "CVE-2024-0727"}],
            }
        ]
    ).encode(),
    "an error list that is not a list": json.dumps(
        [
            {
                "fetchTime": "2026-12-01T00:00:00Z",
                "numberOfChanges": 0,
                "new": [],
                "updated": [],
                "error": "boom",
            }
        ]
    ).encode(),
    "a fetch time in the future": json.dumps(
        [
            {
                "fetchTime": "2999-01-01T00:00:00Z",
                "numberOfChanges": 0,
                "new": [],
                "updated": [],
            }
        ]
    ).encode(),
    "a change time in the future": json.dumps(
        [
            {
                "fetchTime": "2026-12-01T00:00:00Z",
                "numberOfChanges": 1,
                "new": [
                    {"cveId": "CVE-2024-0727", "dateUpdated": "2999-01-01T00:00:00Z"}
                ],
                "updated": [],
            }
        ]
    ).encode(),
    "a change time that is not a time": json.dumps(
        [
            {
                "fetchTime": "2026-12-01T00:00:00Z",
                "numberOfChanges": 1,
                "new": [{"cveId": "CVE-2024-0727", "dateUpdated": "soon"}],
                "updated": [],
            }
        ]
    ).encode(),
    "a record that cannot exist yet": json.dumps(
        [
            {
                "fetchTime": "2026-12-01T00:00:00Z",
                "numberOfChanges": 1,
                "new": [{"cveId": "CVE-2999-0001"}],
                "updated": [],
            }
        ]
    ).encode(),
    "a future delta among good ones": json.dumps(
        [
            {
                "fetchTime": "2026-12-01T00:00:00Z",
                "numberOfChanges": 0,
                "new": [],
                "updated": [],
            },
            {
                "fetchTime": "2999-01-01T00:00:00Z",
                "numberOfChanges": 0,
                "new": [],
                "updated": [],
            },
        ]
    ).encode(),
    "a list that is not a list": json.dumps(
        [{"fetchTime": "2026-12-01T00:00:00Z", "new": "CVE-2024-0727"}]
    ).encode(),
}


@pytest.mark.parametrize("label", sorted(BROKEN_LOGS))
def test_a_malformed_change_log_fails_without_advancing_anything(db, pub, label):
    _enable(db)
    assert _run(db, pub).status == "success"
    before = _freshness(db)
    stored = db.query(CveRecord).count()
    pub.serve(DELTA_URL, BROKEN_LOGS[label])
    result = _run(db, pub)
    assert result.status == "failed", label
    db.expire_all()
    assert _freshness(db) == before
    assert db.query(CveRecord).count() == stored
    # The next good log is read in full: nothing was skipped.
    pub.publish_cves()
    assert _run(db, pub).status in ("success", "unchanged")


def test_a_first_refresh_with_a_malformed_log_leaves_the_feed_never_synced(db, pub):
    _enable(db)
    pub.serve(DELTA_URL, b'{"nope": 1}')
    assert _run(db, pub).status == "failed"
    source = _source(db)
    assert source.last_success_at is None and not source.validators
    assert db.query(CveRecord).count() == 0


@pytest.mark.parametrize(
    "log",
    [
        [],
        [
            {
                "fetchTime": "2026-12-01T00:00:00.000Z",
                "numberOfChanges": 0,
                "new": [],
                "updated": [],
                "error": [],
            }
        ],
        [{"fetchTime": "2026-12-01T00:00:00.000Z"}],
    ],
)
def test_an_empty_or_quiet_change_log_is_valid_and_counts_as_a_refresh(db, pub, log):
    _enable(db)
    pub.serve(DELTA_URL, json.dumps(log).encode())
    result = _run(db, pub)
    assert result.status == "unchanged", result.error
    source = _source(db)
    assert source.last_success_at is not None and source.last_status == "unchanged"
    assert db.query(CveRecord).count() == 0
    if log:
        assert source.last_revision.startswith("2026-12-01T00:00:00")


def test_a_quiet_log_after_real_work_keeps_the_stored_records(db, pub):
    _enable(db)
    assert _run(db, pub).status == "success"
    stored = db.query(CveRecord).count()
    first = _source(db).last_success_at
    pub.deltas.append(delta("2026-12-01T12:00:00.000Z"))
    pub.publish_cves()
    result = _run(db, pub)
    assert result.status == "unchanged"
    db.expire_all()
    assert db.query(CveRecord).count() == stored
    assert _source(db).last_success_at >= first
    assert _source(db).last_revision.startswith("2026-12-01T12:00:00")


# -- 4d. corrections and rejections for stored IDs follow a narrowed scope -------


def test_a_correction_to_a_stored_record_outside_a_narrowed_scope_is_still_applied(
    db, lab, pub
):
    host = lab.host("h", "debian", "12")
    lab.deb(host, "libc6", "2.36-9+deb12u1", source="glibc")
    _enable(db)
    assert _run(db, pub).status == "success"
    assert _state(db, host, GLIBC, "libc6") == "in_range"
    # The scope is narrowed to recent years; the glibc record (2023) and older
    # ones fall outside it, but they remain stored.
    _enable(db, scope={"releases": [], "options": {"since_year": 2025}})
    corrected = copy.deepcopy(pub.records[GLIBC])
    corrected["cveMetadata"]["dateUpdated"] = "2026-12-01T09:00:00.000Z"
    corrected["containers"]["cna"]["affected"][0]["versions"][0]["lessThan"] = "2.35"
    pub.records[GLIBC] = corrected
    # A record that was never stored and is outside the scope is not fetched.
    pub.records["CVE-2022-0001"] = typed_record(OPENSSL)
    pub.records["CVE-2022-0001"]["cveMetadata"]["cveId"] = "CVE-2022-0001"
    pub.deltas.append(
        delta("2026-12-01T09:05:00.000Z", updated=[GLIBC, "CVE-2022-0001"])
    )
    pub.publish_cves()
    result = _run(db, pub)
    assert result.refreshed == 1
    assert db.query(CveRecord).filter_by(cve_id="CVE-2022-0001").count() == 0
    assert _state(db, host, GLIBC, "libc6") == "out_of_range"
    coverage = _source(db).coverage
    # Every stored record is followed; the one never stored is skipped.
    assert coverage["followed_outside_scope"] == 5
    assert coverage["skipped_outside_scope"] == 1


def test_a_rejection_of_a_stored_record_outside_a_narrowed_scope_retires_its_findings(
    db, lab, pub
):
    host = lab.host("h", "debian", "12")
    lab.deb(host, "libc6", "2.36-9+deb12u1", source="glibc")
    _enable(db)
    assert _run(db, pub).status == "success"
    assert (GLIBC, "libc6") in matches(db, host)
    _enable(db, scope={"releases": [], "options": {"since_year": 2026}})
    rejected = copy.deepcopy(pub.records[GLIBC])
    rejected["cveMetadata"].update(
        state="REJECTED",
        dateUpdated="2026-12-01T09:00:00.000Z",
        dateRejected="2026-12-01T09:00:00.000Z",
    )
    rejected["containers"] = {
        "cna": {"rejectedReasons": [{"lang": "en", "value": "bad"}]}
    }
    pub.records[GLIBC] = rejected
    pub.deltas.append(delta("2026-12-01T09:05:00.000Z", updated=[GLIBC]))
    pub.publish_cves()
    assert _run(db, pub).status == "success"
    assert db.query(CveRecord).filter_by(cve_id=GLIBC).one().state == "rejected"
    assert (GLIBC, "libc6") not in matches(db, host)
    assert db.query(PatchAdvisoryRecomputeQueue).count() == 0


def test_a_narrowed_scope_still_skips_unstored_records_and_moves_the_cursor(db, pub):
    _enable(db, scope={"releases": [], "options": {"since_year": 2030}})
    result = _run(db, pub)
    assert result.status == "unchanged"
    assert db.query(CveRecord).count() == 0
    cursor = _source(db).cursor
    assert cursor["changes_at"].startswith("2026-11-30T11:00:00")
    assert _source(db).coverage["skipped_outside_scope"] > 0


# -- 5. the queue keeps both requests, whichever arrives first -------------------


def _queued(db):
    return db.query(PatchAdvisoryRecomputeQueue).one().reason


@pytest.mark.parametrize(
    "order",
    [
        (svc.COVERAGE_REASON, svc.ENRICHMENT_QUEUE_REASON),
        (svc.ENRICHMENT_QUEUE_REASON, svc.COVERAGE_REASON),
    ],
)
def test_coverage_and_enrichment_requests_are_both_kept_in_either_order(db, lab, order):
    host = lab.host("h", "debian", "12")
    for reason in order:
        svc.enqueue_hosts(db, [host.id], reason)
        db.flush()
    assert _queued(db) == svc.COVERAGE_AND_ENRICHMENT_REASON
    # Repeats of either request do not lose the other.
    for reason in order:
        svc.enqueue_hosts(db, [host.id], reason)
    assert _queued(db) == svc.COVERAGE_AND_ENRICHMENT_REASON


def test_full_reasons_absorb_partial_ones_and_are_never_narrowed(db, lab):
    host = lab.host("h", "debian", "12")
    queue = db.query(PatchAdvisoryRecomputeQueue)
    for first, second, expected in (
        (svc.COVERAGE_AND_ENRICHMENT_REASON, "catalog", "catalog"),
        ("catalog", svc.COVERAGE_AND_ENRICHMENT_REASON, "catalog"),
        ("catalog", svc.COVERAGE_REASON, "catalog"),
        ("import", svc.ENRICHMENT_QUEUE_REASON, "import"),
        (svc.COVERAGE_REASON, "scope", "scope"),
        (
            svc.ENRICHMENT_QUEUE_REASON,
            svc.ENRICHMENT_QUEUE_REASON,
            svc.ENRICHMENT_QUEUE_REASON,
        ),
        (svc.COVERAGE_REASON, svc.COVERAGE_REASON, svc.COVERAGE_REASON),
    ):
        queue.delete()
        svc.enqueue_hosts(db, [host.id], first)
        svc.enqueue_hosts(db, [host.id], second)
        assert _queued(db) == expected, (first, second)


def test_draining_a_combined_request_does_both_pieces_of_work(db, lab):
    host = lab.host("h", "debian", "12")
    lab.deb(host, "libwidget", "1.5.0-1")
    load(db, _published())
    db.query(CveHostMatch).delete()
    db.query(PatchAdvisoryHostAssessment).delete()
    db.query(PatchAdvisoryRecomputeQueue).delete()
    db.flush()
    svc.enqueue_hosts(db, [host.id], svc.ENRICHMENT_QUEUE_REASON)
    svc.enqueue_hosts(db, [host.id], svc.COVERAGE_REASON)
    db.flush()
    svc.drain_recompute_queue(db)
    assert db.query(PatchAdvisoryRecomputeQueue).count() == 0
    assert _state(db, host, FAKE, "libwidget") == "in_range"
    assessment = (
        db.query(PatchAdvisoryHostAssessment).filter_by(system_id=host.id).one()
    )
    assert assessment.assessed_at is not None


def test_a_record_change_after_a_coverage_request_keeps_the_coverage_work(db, lab):
    host = lab.host("h", "debian", "12")
    lab.deb(host, "libwidget", "1.5.0-1")
    db.query(PatchAdvisoryRecomputeQueue).delete()
    svc.enqueue_hosts(db, [host.id], svc.COVERAGE_REASON)
    db.flush()
    load(db, _published())
    assert _queued_or_done(db, host)


def _queued_or_done(db, host):
    # Importing the record queued the host and drained it, coverage included.
    return (
        db.query(PatchAdvisoryRecomputeQueue).count() == 0
        and (FAKE, "libwidget") in matches(db, host)
        and db.query(PatchAdvisoryHostAssessment).filter_by(system_id=host.id).count()
        == 1
    )


# -- offline mode and replay -------------------------------------------------------


def test_offline_keeps_stored_evidence_and_imports_obey_the_same_revision_rules(
    db, lab, pub, monkeypatch
):
    host = lab.host("h", "debian", "12")
    lab.deb(host, "libc6", "2.36-9+deb12u1", source="glibc")
    for kind in (KIND, "cisa_kev"):
        _enable(db, kind)
        assert _run(db, pub, kind).status == "success"
    assert _state(db, host, GLIBC, "libc6") == "in_range"
    requests = len(pub.requests)
    stamp = _source(db).last_success_at
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    for kind in (KIND, "cisa_kev"):
        skipped = feed_sync.run_sync(
            db, kind, trigger="scheduled", fetcher=pub.fetcher()
        )
        assert skipped.status == "skipped_offline"
    assert len(pub.requests) == requests
    assert _source(db).last_success_at == stamp
    assert _state(db, host, GLIBC, "libc6") == "in_range"

    # An offline import is applied through the same path and is audited as one.
    rejection = copy.deepcopy(pub.records[GLIBC])
    rejection["cveMetadata"].update(
        state="REJECTED",
        dateUpdated="2026-12-01T09:00:00.000Z",
        dateRejected="2026-12-01T09:00:00.000Z",
    )
    rejection["containers"] = {
        "cna": {"rejectedReasons": [{"lang": "en", "value": "bad"}]}
    }
    assert feed_sync.run_import(db, KIND, rejection).status == "success"
    assert (GLIBC, "libc6") not in matches(db, host)
    # Importing the old publication offline does not bring the finding back.
    again = feed_sync.run_import(db, KIND, typed_record(GLIBC))
    assert again.status == "unchanged"
    assert (GLIBC, "libc6") not in matches(db, host)
    # Nor does an old catalog replace the newer one while offline.
    older = load_kev()
    older["dateReleased"] = "2026-01-01T00:00:00Z"
    assert feed_sync.run_import(db, "cisa_kev", older).status == "failed"
    assert _source(db, "cisa_kev").last_revision == "2026.11.30"
    assert len(pub.requests) == requests


def test_replaying_records_changes_nothing_and_queues_nothing(db, lab):
    host = lab.host("h", "debian", "12")
    lab.deb(host, "libwidget", "1.5.0-1")
    load(db, _published())
    stamp = matches(db, host)[(FAKE, "libwidget")].evaluated_at
    for _ in range(2):
        result = feed_sync.run_import(db, KIND, _published())
        assert result.status == "unchanged"
    assert db.query(PatchAdvisoryRecomputeQueue).count() == 0
    assert matches(db, host)[(FAKE, "libwidget")].evaluated_at == stamp


# -- review round 2: completeness before exclusions or overlapping decisions -------


def _platform_record(platforms, **extra):
    return make_record(
        FAKE,
        package="libwidget",
        versions=[semver_range("1.0.0", "2.0.0")],
        platforms=platforms,
        **extra,
    )


def test_linux_as_the_omitted_51st_platform_cannot_exclude_a_linux_host(db, lab):
    others = [f"Windows {n}" for n in range(cve_list.MAX_LIST_ITEMS)]
    found = _entry_state(
        db,
        lab,
        _platform_record(others + ["Linux"]),
        packages=[("libwidget", "1.5.0-1")],
    )
    match = found[(FAKE, "libwidget")]
    assert match.state == "unknown"
    assert any("not stored whole" in m for m in match.evidence["missing_evidence"])
    [entry] = _stored_entry(db, FAKE)
    assert len(entry["platforms"]) == cve_list.MAX_LIST_ITEMS
    assert entry["incomplete"]


def test_a_truncated_platform_list_cannot_include_a_host_either(db, lab):
    # Linux is kept, the range hits, but 50 more platforms were not stored.
    platforms = ["Linux"] + [f"Plan 9 {n}" for n in range(cve_list.MAX_LIST_ITEMS)]
    found = _entry_state(
        db, lab, _platform_record(platforms), packages=[("libwidget", "1.5.0-1")]
    )
    assert found[(FAKE, "libwidget")].state == "unknown"


def test_the_same_record_with_the_list_kept_whole_still_decides_both_ways(db, lab):
    excluded = _entry_state(
        db,
        lab,
        _platform_record(["Windows 10", "macOS"]),
        packages=[("libwidget", "1.5.0-1")],
    )
    assert excluded[(FAKE, "libwidget")].state == "out_of_range"
    other = lab.host("h2", "debian", "12")
    lab.deb(other, "libwidget", "1.5.0-1")
    load(
        db,
        _platform_record(["Windows 10", "Linux"], updated="2026-11-02T00:00:00.000Z"),
    )
    recompute(db, other)
    assert _state(db, other, FAKE, "libwidget") == "in_range"


def test_a_truncated_operating_system_cpe_list_cannot_exclude_a_host(db, lab):
    cpes = [
        f"cpe:2.3:o:vendor{n}:os{n}:*:*:*:*:*:*:*:*"
        for n in range(cve_list.MAX_LIST_ITEMS)
    ]
    cpes.append("cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*")
    found = _entry_state(
        db, lab, _platform_record([], cpes=cpes), packages=[("libwidget", "1.5.0-1")]
    )
    assert found[(FAKE, "libwidget")].state == "unknown"


def test_every_entry_of_a_record_with_too_many_entries_withholds_exclusions(db, lab):
    entries = [
        {
            "packageName": "libwidget",
            "defaultStatus": "unaffected",
            "platforms": ["Windows"],
            "versions": [semver_range("1.0.0", "2.0.0")],
        }
    ] + [
        {"packageName": f"pkg{n}", "defaultStatus": "unaffected", "versions": []}
        for n in range(cve_list.MAX_AFFECTED_ENTRIES + 2)
    ]
    record = make_record(FAKE, package="x")
    record["containers"]["cna"]["affected"] = entries
    found = _entry_state(db, lab, record, packages=[("libwidget", "1.5.0-1")])
    assert found[(FAKE, "libwidget")].state == "unknown"


def _overlap_record(first_changes, second_status, second_range=("1.0.0", "3.0.0")):
    affected = {
        "version": "1.0.0",
        "lessThan": "9.0.0",
        "status": "affected",
        "versionType": "semver",
        "changes": first_changes,
    }
    second = semver_range(*second_range, status=second_status)
    return make_record(FAKE, package="libwidget", versions=[affected, second])


def _many_changes():
    return [
        {"at": f"1.{n}.0", "status": "unaffected" if n % 2 else "affected"}
        for n in range(1, cve_list.MAX_LIST_ITEMS + 4)
    ]


@pytest.mark.parametrize("second_status", ["affected", "unaffected"])
def test_truncated_changes_in_overlapping_ranges_never_decide(db, lab, second_status):
    # Direction one (second says affected): the first range's own changes may
    # carve the host out. Direction two (second says unaffected): the second
    # range would clear the host, but the first range's changes are unknown.
    found = _entry_state(
        db,
        lab,
        _overlap_record(_many_changes(), second_status),
        packages=[("libwidget", "1.5.0-1")],
    )
    match = found[(FAKE, "libwidget")]
    assert match.state == "unknown", second_status
    [entry] = _stored_entry(db, FAKE)
    assert "more than" in entry["versions"][0]["malformed"]


def test_overlapping_ranges_with_readable_changes_still_decide(db, lab):
    changes = [
        {"at": "1.2.0", "status": "unaffected"},
        {"at": "1.8.0", "status": "affected"},
    ]
    found = _entry_state(
        db,
        lab,
        _overlap_record(changes, "affected", ("1.0.0", "1.1.0")),
        packages=[("libwidget", "1.5.0-1")],
    )
    # 1.5.0 lies in the first range's unaffected stretch; the second does not reach it.
    assert found[(FAKE, "libwidget")].state == "out_of_range"


# -- review round 2: source-target verdicts follow the source version ---------------


def _set_source(db, package, **fields):
    for key, value in fields.items():
        setattr(package, key, value)
    db.flush()


def test_a_source_version_moving_across_the_fix_makes_the_verdict_stale(
    db, lab, debian_advisories
):
    host, package = _openssl_host(db, lab)  # source version 3.0.11, fix is 3.0.13
    assert (
        matches(db, host)[(OPENSSL, "libssl3")].evidence["distribution"]["verdicts"][0][
            "state"
        ]
        == "applicable"
    )
    # Only the recorded source version moves, across the vendor's fix. The binary
    # package's identity is untouched.
    _set_source(db, package, source_version="3.0.13-1~deb12u1")
    recompute(db, host)  # enrichment-only re-evaluation
    stale = matches(db, host)[(OPENSSL, "libssl3")]
    assert stale.state == "unknown"
    assert "different source package version" in _why(stale)
    assert stale.installed_version == "3.0.11-1~deb12u2"
    # The vendor path then re-decides on the new source version.
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    fixed = matches(db, host)[(OPENSSL, "libssl3")]
    assert fixed.state == "superseded"
    assert fixed.evidence["distribution"]["verdicts"][0]["state"] == "fixed"


def test_a_source_version_moving_back_below_the_fix_is_also_stale(
    db, lab, debian_advisories
):
    host, package = _openssl_host(db, lab, version="3.0.13-1~deb12u1")
    assert (
        matches(db, host)[(OPENSSL, "libssl3")].evidence["distribution"]["verdicts"][0][
            "state"
        ]
        == "fixed"
    )
    _set_source(db, package, source_version="3.0.11-1~deb12u2")
    recompute(db, host)
    assert "different source package version" in _why(
        matches(db, host)[(OPENSSL, "libssl3")]
    )
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    again = matches(db, host)[(OPENSSL, "libssl3")]
    assert again.evidence["distribution"]["verdicts"][0]["state"] == "applicable"


def test_a_changed_source_package_name_makes_the_verdict_stale(
    db, lab, debian_advisories
):
    host, package = _openssl_host(db, lab)
    _set_source(db, package, source_name="openssl3")
    recompute(db, host)
    match = matches(db, host).get((OPENSSL, "libssl3"))
    # The record is nominated by the binary or source name; either way the old
    # verdict, made for the other source package, decides nothing.
    assert match is None or match.state != "superseded"


def test_a_source_verdict_for_the_same_source_version_stays_current(
    db, lab, debian_advisories
):
    host, _package = _openssl_host(db, lab)
    recompute(db, host)
    assert matches(db, host)[(OPENSSL, "libssl3")].state == "superseded"


# -- review round 2: manual CVE identifiers are normalized everywhere ---------------


MESSY = [" cve-2024-0727 ", "Cve-2000-0001\t", "CVE-2000-0002\n"]


def test_a_manual_advisory_with_untidy_identifiers_supersedes_after_normalizing(
    db, lab
):
    host = lab.host("deb", "debian", "12")
    lab.deb(host, "libwidget", "1.5.0-1")
    advisory = _binary_advisory(db, FAKE, ["libwidget"], "2.0.0-1")
    advisory.cve_ids = [f" {FAKE.lower()}\n"]
    db.flush()
    load(db, _published())
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    match = matches(db, host)[(FAKE, "libwidget")]
    assert match.state == "superseded"
    assert match.evidence["distribution"]["verdicts"][0]["state"] == "applicable"


def test_untidy_identifiers_join_filter_and_count_like_they_display(db):
    from sqlalchemy import func

    listed = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id="M-1",
        advisory_class="security",
        severity="high",
        title="listed, untidy",
        distro_family="debian",
        digest="m1",
        cve_ids=[" cve-2023-4911\n"],
        origin="manual",
    )
    clear = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id="M-2",
        advisory_class="security",
        severity="low",
        title="clear, untidy",
        distro_family="debian",
        digest="m2",
        cve_ids=["\tcve-2000-0001 "],
        origin="manual",
    )
    garbage = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id="M-3",
        advisory_class="security",
        severity="low",
        title="not an identifier",
        distro_family="debian",
        digest="m3",
        cve_ids=["cve-2000", "CVE 2000-0001", "CVE-2000-0001 extra"],
        origin="manual",
    )
    scalar = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id="M-4",
        advisory_class="security",
        severity="low",
        title="odd shape",
        distro_family="debian",
        digest="m4",
        cve_ids={"id": "CVE-2023-4911"},
        origin="manual",
    )
    db.add_all([listed, clear, garbage, scalar])
    db.flush()
    assert feed_sync.run_import(db, "cisa_kev", load_kev()).status == "success"
    standing = {
        a.source_advisory_id: kev.prioritization_for_cves(db, [a.cve_ids])[0]["kev"][
            "status"
        ]
        for a in (listed, clear, garbage)
    }
    assert standing == {"M-1": "listed", "M-2": "not_listed", "M-3": "no_cve_id"}
    ids = lambda **kw: {  # noqa: E731
        a.source_advisory_id
        for a in svc.list_advisories(db, source_kind="debian_security", **kw)
    }
    assert ids(kev_listed=True) == {"M-1"}
    assert ids(kev_listed=False) == {"M-2"}
    # Coverage joins the same normalized identifiers: the listing for CVE-2023-4911
    # is joined, and the identifiers nothing names are unmatched.
    summary = kev.join_summary(db)
    assert summary["joined_to_advisories"] == 1
    assert summary["unmatched"] == summary["active"] - 1
    assert "CVE-2023-4911" in kev.advisory_cve_ids(db)
    assert "CVE-2000-0001" in kev.advisory_cve_ids(db)
    assert not {i for i in kev.advisory_cve_ids(db) if i != i.strip().upper()}
    assert func  # imported for parity with the SQL helpers under test


_LISTED = "CVE-2023-4911"
_VT = "\x0b"

# (stored value, is it the listed identifier once normalized)
_STORED_FORMS = [
    (_LISTED, True),
    (f" {_LISTED.lower()}\n", True),
    (f"{_VT}{_LISTED}{_VT}", True),
    (f"{_VT}{_VT}{_LISTED.lower()}", True),
    (f" \t\n\r\f{_VT}{_LISTED}\f{_VT}\r\n\t ", True),
    # The letter v is not whitespace: a vertical-tab escape that SQL does not
    # know must not turn into stripping the letter.
    (f"{_LISTED}v", False),
    (f"{_LISTED}V", False),
    (f"v{_LISTED}", False),
    (f"{_VT}{_LISTED}v", False),
    (f"v{_VT}{_LISTED}", False),
    (f"{_LISTED}{_VT}v", False),
    # Neither side trims anything but the six ASCII whitespace characters.
    (f"{_LISTED}\x1c", False),
    (f"\x85{_LISTED}", False),
    (f"\u00a0{_LISTED}", False),
    (f"\u2003{_LISTED}", False),
    (f"{_LISTED} x", False),
    ("CVE-\u0662\u0660\u0662\u0663-4911", False),
    ("CVE-2023-491", False),
]


@pytest.mark.parametrize(("stored", "is_listed"), _STORED_FORMS)
def test_python_and_sql_read_a_stored_identifier_the_same_way(db, stored, is_listed):
    from app.services.advisory_feeds.common import clean_cve_ids

    other = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id="EXACT-1",
        advisory_class="security",
        severity="low",
        title="a different identifier",
        distro_family="debian",
        digest="exact",
        cve_ids=["CVE-2023-49110"],
        origin="manual",
    )
    row = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id="CASE-1",
        advisory_class="security",
        severity="high",
        title="stored form under test",
        distro_family="debian",
        digest="case",
        cve_ids=[stored],
        origin="manual",
    )
    db.add_all([other, row])
    db.flush()
    assert feed_sync.run_import(db, "cisa_kev", load_kev()).status == "success"

    parsed = clean_cve_ids([stored])
    # The identifier SQL reads is the identifier Python reads, byte for byte.
    sql_ids = kev.advisory_cve_ids(db)
    assert sql_ids - {"CVE-2023-49110"} == set(parsed)
    assert parsed == ([_LISTED] if is_listed else [])

    def seen_by(**kw):
        return {
            a.source_advisory_id
            for a in svc.list_advisories(db, source_kind="debian_security", **kw)
        }

    standing = kev.prioritization_for_cves(db, [row.cve_ids, other.cve_ids])
    # Display: the listed form is listed; anything else is not an identifier
    # at all, and never the lookalike that a loose strip would have produced.
    assert standing[0]["kev"]["status"] == ("listed" if is_listed else "no_cve_id")
    assert standing[1]["kev"]["status"] == "not_listed"
    # Filters agree with the display, and membership stays exact: the longer
    # identifier CVE-2023-49110 is never confused with CVE-2023-4911.
    assert seen_by(kev_listed=True) == ({"CASE-1"} if is_listed else set())
    assert seen_by(kev_listed=False) == {"EXACT-1"}
    # Coverage joins the same rows.
    assert kev.join_summary(db)["joined_to_advisories"] == (1 if is_listed else 0)


def test_the_two_normalizers_cannot_drift_apart(db):
    from app.services.advisory_feeds.common import (
        CVE_ID_WHITESPACE,
        clean_cve_ids,
        normalize_cve_id,
    )

    assert CVE_ID_WHITESPACE == " \t\n\r\f\x0b"
    assert "v" not in CVE_ID_WHITESPACE.lower()
    for stored, is_listed in _STORED_FORMS:
        assert normalize_cve_id(stored) == (_LISTED if is_listed else None)
        assert clean_cve_ids([stored]) == ([_LISTED] if is_listed else [])
    assert normalize_cve_id(None) is None and normalize_cve_id(2023) is None
    # The SQL trims with the same characters, spelled as chr() codes.
    sql = kev._NORMALIZED  # noqa: SLF001
    assert all(f"chr({ord(c)})" in sql for c in CVE_ID_WHITESPACE)
    assert "\\v" not in sql and "E'" not in sql


# -- review round 2: the change log's counts and clocks ------------------------------


def test_a_log_with_matching_counts_and_publisher_errors_is_read_and_counted(db, pub):
    _enable(db)
    pub.serve(
        DELTA_URL,
        json.dumps(
            [
                {
                    "fetchTime": "2026-12-01T00:00:00.000Z",
                    "numberOfChanges": 1,
                    "new": [
                        {
                            "cveId": "CVE-2024-0727",
                            "dateUpdated": "2026-11-30T00:00:00Z",
                        }
                    ],
                    "updated": [],
                    "error": [
                        {"cveId": "CVE-2024-3094", "error": "could not be built"}
                    ],
                }
            ]
        ).encode(),
    )
    result = _run(db, pub)
    assert result.status == "success", result.error
    assert _source(db).coverage["publisher_reported_errors"] == 1
    assert db.query(CveRecord).filter_by(cve_id=OPENSSL).count() == 1


def test_a_genuine_quiet_delta_still_advances_after_the_stricter_checks(db, pub):
    _enable(db)
    assert _run(db, pub).status == "success"
    pub.deltas.append(delta("2026-12-01T12:00:00.000Z"))
    pub.publish_cves()
    assert _run(db, pub).status == "unchanged"
    assert _source(db).last_revision.startswith("2026-12-01T12:00:00")
