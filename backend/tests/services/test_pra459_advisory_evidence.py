"""PRA-459 - publisher advisories joined to hosts, with separated evidence.

Hosts are evaluated against advisories that arrived through the real refresh
path (publisher-format fixtures), so a result here proves the whole chain:
format adaptation, source-to-binary mapping, native version ordering (epochs,
tildes, revisions), architecture and release selection, and the distinction
between fixed, vendor-confirmed affected with no fix, and unknown.
"""

from __future__ import annotations

import itertools
import socket
from datetime import datetime, timedelta
from typing import Optional

import pytest

from app.db.models import (
    HostFacts,
    Package,
    PackageUpdate,
    PatchAdvisory,
    PatchAdvisoryFixedPackage,
    PatchAdvisoryHostApplicability,
    System,
)
from app.services import facts_service
from app.services import patch_advisory_service as svc
from app.services.advisory_feeds import sync as feed_sync
from app.services.patch_advisory_service import (
    SOURCE_KIND_DEBIAN_SECURITY,
    SOURCE_KIND_REDHAT_UPDATEINFO,
    SOURCE_KIND_UBUNTU_USN,
)
from tests.conftest import unique_test_ip
from tests.helpers.advisory_publishers import MUTT, OPENSSL, Publishers

SCOPES = {
    SOURCE_KIND_DEBIAN_SECURITY: {
        "releases": ["bookworm", "trixie"],
        "options": {"resolved_since_year": 2023},
    },
    SOURCE_KIND_UBUNTU_USN: {"releases": ["noble"], "options": {}},
    SOURCE_KIND_REDHAT_UPDATEINFO: {
        "releases": ["8", "9"],
        "options": {"since_year": 2023, "types": ["rhsa"]},
    },
}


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
def pub():
    return Publishers()


@pytest.fixture
def lab(db, seed_distro):
    from app.db.models import Credential, Group

    group = Group(name="pra459-evidence", description="t")
    cred = Credential(
        name="pra459-cred", auth_method="password", username="root", vault_path="x"
    )
    db.add_all([group, cred])
    db.flush()

    class Lab:
        @staticmethod
        def host(name, distro, release, *, facts=True, inventoried=True):
            system = System(
                hostname=f"{name}.example",
                ip_address=unique_test_ip(),
                distro_id=seed_distro.id,
                os_version=release,
                # the completed package scan stamps ``last_audited``
                last_audited=datetime.utcnow() if inventoried else None,
                status="Active",
                group_id=group.id,
                credentials_id=cred.id,
            )
            db.add(system)
            db.flush()
            if facts:
                db.add(
                    HostFacts(
                        system_id=system.id,
                        schema_version=1,
                        collected_at=datetime.utcnow(),
                        source_transport="agent",
                        distro_id_facts=distro,
                        distro_release=release,
                    )
                )
            db.flush()
            return system

        @staticmethod
        def pkg(system, name, version, **kw):
            row = Package(
                system_id=system.id,
                name=name,
                installed_version=version,
                package_type=kw.pop("package_type", "deb"),
                last_audited=kw.pop("audited", datetime.utcnow()),
                **kw,
            )
            db.add(row)
            db.flush()
            return row

    return Lab()


def sync(db, pub, kind, **cfg):
    feed_sync.configure_source(
        db, kind, enabled=True, scope=cfg.pop("scope", SCOPES[kind])
    )
    result = feed_sync.run_sync(db, kind, trigger="manual", fetcher=pub.fetcher())
    assert result.status in ("success", "unchanged"), result.error
    return result


def rows(db, system, advisory_id: Optional[str] = None):
    q = (
        db.query(PatchAdvisoryHostApplicability, PatchAdvisory)
        .join(
            PatchAdvisory,
            PatchAdvisory.id == PatchAdvisoryHostApplicability.advisory_id,
        )
        .filter(PatchAdvisoryHostApplicability.system_id == system.id)
    )
    if advisory_id:
        q = q.filter(PatchAdvisory.source_advisory_id == advisory_id)
    return {(a.source_advisory_id, r.package_name): r for r, a in q}


def recompute(db, system):
    return svc.compute_host_applicability(db, system.id, emit_audit=False)


# -- Debian: source package targets joined through the recorded source -------


def test_debian_binary_is_joined_to_the_vendor_source_package(db, pub, lab):
    older = lab.host("deb-old", "debian", "12")
    lab.pkg(
        older,
        "libssl3",
        "3.0.11-1~deb12u2",
        architecture="amd64",
        source_name="openssl",
        source_version="3.0.11-1~deb12u2",
    )
    current = lab.host("deb-current", "debian", "12")
    lab.pkg(
        current,
        "libssl3",
        "3.0.13-1~deb12u1",
        architecture="amd64",
        source_name="openssl",
        source_version="3.0.13-1~deb12u1",
    )
    legacy = lab.host("deb-legacy", "debian", "12")
    lab.pkg(legacy, "openssl", "3.0.11-1~deb12u2")  # inventory without source info
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)

    old_row = rows(db, older, "CVE-2024-0727")[("CVE-2024-0727", "libssl3")]
    assert old_row.state == "applicable"
    assert old_row.required_version == "3.0.13-1~deb12u1"
    vendor = old_row.evidence["vendor"]
    assert vendor["package_kind"] == "source" and vendor["package_name"] == "openssl"
    # The tracker publishes no backport statement, so none is claimed.
    assert vendor["release"] == "bookworm" and vendor["backport"] is None
    assert vendor["state"] == "fixed" and vendor["release_exact"] is True
    assert old_row.evidence["installed"]["source_name"] == "openssl"
    assert old_row.evidence["installed"]["compared_revision"] == "3.0.11-1~deb12u2"
    assert old_row.advisory_revision  # the publisher snapshot revision

    assert (
        rows(db, current, "CVE-2024-0727")[("CVE-2024-0727", "libssl3")].state
        == "fixed"
    )

    # Without a recorded source package the mapping is unknown, not a guess.
    unknown = rows(db, legacy, "CVE-2024-0727")[("CVE-2024-0727", "openssl")]
    assert unknown.state == "unknown"
    assert "source package mapping not recorded" in unknown.reason


def test_binary_name_differing_from_source_name_is_still_reached(db, pub, lab):
    host = lab.host("deb-glibc", "debian", "12")
    lab.pkg(
        host,
        "libc6",
        "2.36-9+deb12u4",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u4",
    )
    lab.pkg(
        host,
        "unrelated",
        "1.0",
        architecture="amd64",
        source_name="unrelated",
        source_version="1.0",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    result = rows(db, host)
    assert result[("CVE-2024-2961", "libc6")].state == "applicable"
    assert not any(name == "unrelated" for (_adv, name) in result)


def test_binnmu_source_version_is_compared_not_the_binary_version(db, pub, lab):
    host = lab.host("deb-binnmu", "debian", "12")
    # The binary carries a +b1 rebuild suffix; the vendor fix is for the source.
    lab.pkg(
        host,
        "libc6",
        "2.36-9+deb12u6+b1",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u6",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert rows(db, host)[("CVE-2024-2961", "libc6")].state == "fixed"


def test_the_vendor_fix_is_compared_with_the_source_version_not_the_binary_version(
    db, pub, lab
):
    host = lab.host("deb-srcver", "debian", "12")
    # The binary's own version sorts below the fix, but it was built from a
    # source revision that already carries it.
    lab.pkg(
        host,
        "libc6",
        "2.36-9+deb12u3",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u6",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    row = rows(db, host)[("CVE-2024-2961", "libc6")]
    assert row.state == "fixed"
    assert row.evidence["installed"]["compared_revision"] == "2.36-9+deb12u6"


def test_epoch_dominates_debian_ordering(db, pub, lab):
    host = lab.host("deb-epoch", "debian", "12")
    lab.pkg(
        host,
        "libc6",
        "1:2.0-1",
        architecture="amd64",
        source_name="glibc",
        source_version="1:2.0-1",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert rows(db, host)[("CVE-2024-2961", "libc6")].state == "fixed"


def test_tilde_sorts_before_the_fixed_release_so_prerelease_is_still_affected(
    db, pub, lab
):
    host = lab.host("deb-tilde", "debian", "12")
    lab.pkg(
        host,
        "libc6",
        "2.36-9+deb12u6~rc1",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u6~rc1",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert rows(db, host)[("CVE-2024-2961", "libc6")].state == "applicable"


def test_testing_release_uses_its_own_fix_without_claiming_a_backport(db, pub, lab):
    host = lab.host("deb-trixie", "debian", "13")
    lab.pkg(
        host,
        "libssl3t64",
        "3.0.0-1",
        architecture="amd64",
        source_name="openssl",
        source_version="3.0.0-1",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    row = rows(db, host, "CVE-2024-0727")[("CVE-2024-0727", "libssl3t64")]
    assert row.required_version == "3.1.5-1" and row.state == "applicable"
    assert row.evidence["vendor"]["backport"] is None
    assert row.evidence["vendor"]["release"] == "trixie"


# -- vendor-confirmed affected, then a later fix -------------------------------


def test_vendor_confirmed_affected_stays_visible_and_a_later_fix_applies_without_import(
    db, pub, lab
):
    host = lab.host("deb-pending", "debian", "12")
    lab.pkg(
        host,
        "389-ds-base",
        "1.4.4.11-2",
        architecture="amd64",
        source_name="389-ds-base",
        source_version="1.4.4.11-2",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)

    pending = rows(db, host, "CVE-2025-14905")[("CVE-2025-14905", "389-ds-base")]
    # Confirmed affected with no published fix: applicable, not unknown, not fixed.
    assert pending.state == "applicable" and pending.required_version is None
    assert pending.reason == "no published fix"
    assert pending.evidence["vendor"]["state"] == "affected"
    evidence = svc.build_host_evidence(db, host.id, [pending])[pending.id]
    assert evidence["eligibility"] == "awaiting_vendor_fix"

    # The vendor later publishes the fix; one refresh, no manual import.
    pub.debian["389-ds-base"]["CVE-2025-14905"]["releases"]["bookworm"] = {
        "status": "resolved",
        "fixed_version": "1.4.4.17-2+deb12u1",
        "urgency": "not yet assigned",
    }
    pub.publish_debian()
    result = feed_sync.run_sync(
        db, SOURCE_KIND_DEBIAN_SECURITY, trigger="scheduled", fetcher=pub.fetcher()
    )
    assert result.refreshed == 1

    db.refresh(pending)
    assert pending.state == "applicable"
    assert pending.required_version == "1.4.4.17-2+deb12u1"
    assert pending.evidence["vendor"]["state"] == "fixed"
    # The repository now offers the fixed version, so the finding is eligible.
    system = db.get(System, host.id)
    system.update_listing_state = "fresh"
    system.update_listing_observed_at = datetime.utcnow()
    package = db.query(Package).filter_by(system_id=host.id, name="389-ds-base").one()
    db.add(
        PackageUpdate(
            package_id=package.id,
            system_id=host.id,
            available_version="1.4.4.17-2+deb12u1",
            observed_at=datetime.utcnow(),
            listing_state="fresh",
            source="listing",
            update_type="security",
            discovered_on=datetime.utcnow(),
        )
    )
    db.flush()
    again = svc.build_host_evidence(db, host.id, [pending])[pending.id]
    assert again["eligibility"] == "eligible"


def test_withdrawal_removes_host_findings_and_restore_brings_them_back(db, pub, lab):
    host = lab.host("deb-withdraw", "debian", "12")
    lab.pkg(
        host,
        "libc6",
        "2.36-9+deb12u4",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u4",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert ("CVE-2024-2961", "libc6") in rows(db, host)
    removed = pub.debian["glibc"].pop("CVE-2024-2961")
    pub.publish_debian()
    feed_sync.run_sync(
        db, SOURCE_KIND_DEBIAN_SECURITY, trigger="scheduled", fetcher=pub.fetcher()
    )
    assert ("CVE-2024-2961", "libc6") not in rows(db, host)
    assert svc.count_host_advisories_by_state(db, host.id)["applicable"] == 0
    pub.debian["glibc"]["CVE-2024-2961"] = removed
    pub.publish_debian()
    feed_sync.run_sync(
        db, SOURCE_KIND_DEBIAN_SECURITY, trigger="scheduled", fetcher=pub.fetcher()
    )
    assert rows(db, host)[("CVE-2024-2961", "libc6")].state == "applicable"


# -- Ubuntu OVAL ----------------------------------------------------------------


def test_ubuntu_hosts_applicable_fixed_and_unknown(db, pub, lab):
    older = lab.host("ubu-old", "ubuntu", "24.04")
    lab.pkg(older, "openssl", "3.0.13-0ubuntu3", architecture="amd64")
    lab.pkg(older, "libssl3t64", "3.0.13-0ubuntu3.1", architecture="amd64")
    lab.pkg(older, "google-osconfig-agent", "20240320.00-0ubuntu1~24.04.0")
    broken = lab.host("ubu-broken", "ubuntu", "noble")
    lab.pkg(broken, "openssl", "not a version!")
    sync(db, pub, SOURCE_KIND_UBUNTU_USN)

    result = rows(db, older, "USN-6663-3")
    assert result[("USN-6663-3", "openssl")].state == "applicable"
    assert result[("USN-6663-3", "libssl3t64")].state == "fixed"
    agent = rows(db, older, "USN-6746-2")[("USN-6746-2", "google-osconfig-agent")]
    assert agent.state == "applicable"  # ...~24.04.0 < ...~24.04.1
    assert rows(db, broken, "USN-6663-3")[("USN-6663-3", "openssl")].state == "unknown"
    assert (
        rows(db, broken, "USN-6663-3")[("USN-6663-3", "openssl")].reason
        == "version compare failed"
    )
    # The codename in host facts matches the publisher's release.
    assert rows(db, broken, "USN-6663-3")


def test_ubuntu_release_not_covered_by_the_publisher_gets_no_finding(db, pub, lab):
    host = lab.host("ubu-jammy", "ubuntu", "22.04")
    lab.pkg(host, "openssl", "3.0.2-0ubuntu1.1")
    sync(db, pub, SOURCE_KIND_UBUNTU_USN)  # noble only
    assert rows(db, host) == {}  # not covered: neither flagged nor cleared


# -- Red Hat CSAF ---------------------------------------------------------------


def _rpm(lab, host, name, version, *, epoch, arch="x86_64"):
    return lab.pkg(
        host, name, version, package_type="rpm", epoch=epoch, architecture=arch
    )


def test_rhel_epoch_arch_and_release_selection(db, pub, lab):
    older = lab.host("rhel-old", "rhel", "9.4")
    _rpm(lab, older, "mutt", "2.2.6-1.el9", epoch=5)
    fixed = lab.host("rhel-fixed", "rhel", "9.4")
    _rpm(lab, fixed, "mutt", "2.2.6-2.el9", epoch=5)
    higher_epoch = lab.host("rhel-epoch", "rhel", "9.4")
    _rpm(lab, higher_epoch, "mutt", "1.0-1.el9", epoch=6)  # epoch outranks version
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)

    row = rows(db, older, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    assert row.state == "applicable" and row.required_version == "5:2.2.6-2.el9"
    vendor = row.evidence["vendor"]
    assert vendor["release"] == "9.4" and vendor["arch"] == "x86_64"
    assert row.evidence["installed"]["epoch"] == 5
    assert (
        rows(db, fixed, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")].state == "fixed"
    )
    assert (
        rows(db, higher_epoch, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")].state
        == "fixed"
    )


@pytest.mark.parametrize("release", ["9.2", "9"])
def test_rhel_minor_stream_needs_an_affirmative_match(db, pub, lab, release):
    host = lab.host(f"rhel-{release}", "rhel", release)
    _rpm(lab, host, "mutt", "2.2.6-1.el9", epoch=5)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    # The publisher lists a fix only for the 9.4 stream: a 9.2 host, or one that
    # reports only the major release, has no affirmative match and stays unknown.
    row = rows(db, host, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    assert row.state == "unknown"
    assert f"release 9.4 but none for {release}" in row.reason
    assert row.required_version is None


def test_rhel_unknown_when_epoch_architecture_or_coverage_is_missing(db, pub, lab):
    host = lab.host("rhel-unknown", "rhel", "9.4")
    _rpm(lab, host, "mutt", "2.2.6-1.el9", epoch=None)  # inventory predates epoch
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    row = rows(db, host, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    assert row.state == "unknown" and "epoch not recorded" in row.reason

    other = lab.host("rhel-riscv", "rhel", "9.4")
    _rpm(lab, other, "mutt", "2.2.6-1.el9", epoch=5, arch="riscv64")
    noarch = lab.host("rhel-noarch-missing", "rhel", "9.4")
    _rpm(lab, noarch, "mutt", "2.2.6-1.el9", epoch=5, arch=None)
    recompute(db, other)
    recompute(db, noarch)
    r1 = rows(db, other, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    assert r1.state == "unknown" and "no fix for architecture riscv64" in r1.reason
    r2 = rows(db, noarch, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    assert r2.state == "unknown" and "architecture not recorded" in r2.reason


def test_rhel_el8_advisory_does_not_apply_to_el9_host(db, pub, lab):
    host = lab.host("rhel-9-vs-8", "rhel", "9.4")
    _rpm(lab, host, "openssl", "1.1.1k-1.el9", epoch=1)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert ("RHSA-2023:7877", "openssl") not in rows(db, host)


def test_rhel_el8_host_matches_the_el8_advisory(db, pub, lab):
    host = lab.host("rhel-8-9", "rhel", "8.9")
    _rpm(lab, host, "openssl", "1.1.1k-9.el8_9", epoch=1)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    row = rows(db, host, "RHSA-2023:7877")[("RHSA-2023:7877", "openssl")]
    assert row.state == "applicable" and row.evidence["vendor"]["release_exact"] is True


# -- repository evidence ---------------------------------------------------------


def _applicable_mutt(db, pub, lab):
    host = lab.host("rhel-repo", "rhel", "9.4")
    package = _rpm(lab, host, "mutt", "2.2.6-1.el9", epoch=5)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    row = rows(db, host, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    return host, package, row


def _listing(db, host, state, observed_at):
    system = db.get(System, host.id)
    system.update_listing_state = state
    system.update_listing_observed_at = observed_at
    db.flush()


def _candidate(
    db,
    host,
    package,
    version,
    *,
    epoch=5,
    listing_state="fresh",
    source="listing",
    arch="x86_64",
):
    row = PackageUpdate(
        package_id=package.id,
        system_id=host.id,
        available_version=version,
        available_epoch=epoch,
        available_arch=arch,
        observed_at=datetime.utcnow(),
        listing_state=listing_state,
        source=source,
        update_type="security",
        discovered_on=datetime.utcnow(),
    )
    db.add(row)
    db.flush()
    return row


def test_repository_state_is_unknown_without_an_observation(db, pub, lab):
    host, _package, row = _applicable_mutt(db, pub, lab)
    ev = svc.build_host_evidence(db, host.id, [row])[row.id]
    assert ev["repository"]["state"] == "unknown"
    assert "no repository observation" in ev["repository"]["reason"]
    assert ev["eligibility"] == "repository_unknown"
    assert row.state == "applicable"  # the host finding itself is unaffected


def test_fresh_candidate_that_meets_the_fix_is_eligible(db, pub, lab):
    host, package, row = _applicable_mutt(db, pub, lab)
    now = datetime.utcnow()
    _listing(db, host, "fresh", now)
    _candidate(db, host, package, "2.2.6-2.el9")  # yum check-update omits epoch 5
    ev = svc.build_host_evidence(db, host.id, [row], now=now)[row.id]
    assert ev["repository"]["state"] == "candidate"
    assert ev["repository"]["candidate_version"] == "2.2.6-2.el9"
    assert ev["repository"]["candidate_epoch"] == 5
    assert ev["repository"]["candidate_arch"] == "x86_64"
    assert ev["repository"]["observed_at"].endswith("Z")
    assert ev["eligibility"] == "eligible"
    assert ev["host"]["distro_id"] == "rhel" and ev["host"]["release"] == "9.4"
    assert ev["installed"]["architecture"] == "x86_64"
    assert ev["installed"]["observed_at"]


def test_candidate_older_than_the_fix_or_absent_is_repository_behind(db, pub, lab):
    host, package, row = _applicable_mutt(db, pub, lab)
    now = datetime.utcnow()
    _listing(db, host, "fresh", now)
    behind = svc.build_host_evidence(db, host.id, [row], now=now)[row.id]
    assert behind["repository"]["state"] == "none"
    assert behind["eligibility"] == "repository_behind"
    _candidate(db, host, package, "2.2.6-1.el9_1")
    older = svc.build_host_evidence(db, host.id, [row], now=now)[row.id]
    assert older["eligibility"] == "repository_behind"


@pytest.mark.parametrize(
    "state,age_hours,expected_reason",
    [
        ("failed", 1, "latest repository listing was failed"),
        ("unverified", 1, "latest repository listing was unverified"),
        ("fresh", 100, "older than 72h"),
    ],
)
def test_failed_unverified_or_stale_repository_observation_stays_unknown(
    db, pub, lab, state, age_hours, expected_reason
):
    host, package, row = _applicable_mutt(db, pub, lab)
    now = datetime.utcnow()
    _listing(db, host, state, now - timedelta(hours=age_hours))
    _candidate(db, host, package, "2.2.6-2.el9")  # present, but cannot be trusted
    ev = svc.build_host_evidence(db, host.id, [row], now=now)[row.id]
    assert ev["repository"]["state"] == "unknown"
    assert expected_reason in ev["repository"]["reason"]
    assert ev["repository"]["candidate_version"] is None
    assert ev["eligibility"] == "repository_unknown"


# -- recompute triggers -----------------------------------------------------------


def test_inventory_change_recomputes_the_host(db, pub, lab):
    host = lab.host("deb-inventory", "debian", "12")
    package = lab.pkg(
        host,
        "libc6",
        "2.36-9+deb12u4",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u4",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert rows(db, host)[("CVE-2024-2961", "libc6")].state == "applicable"
    package.installed_version = "2.36-9+deb12u7"
    package.source_version = "2.36-9+deb12u7"
    db.flush()
    svc.recompute_host_after_inventory_change(db, host.id)
    assert rows(db, host)[("CVE-2024-2961", "libc6")].state == "fixed"


def test_newly_enrolled_host_is_assessed_when_its_facts_arrive(db, pub, lab):
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)  # advisories first, host later
    host = lab.host("deb-new", "debian", "12", facts=False)
    lab.pkg(
        host,
        "libc6",
        "2.36-9+deb12u4",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u4",
    )
    assert rows(db, host) == {}
    facts_service.ingest(
        db,
        system_id=host.id,
        payload={
            "schema_version": 1,
            "collected_at": (datetime.utcnow() + timedelta(minutes=1)).isoformat(),
            "distro_id": "debian",
            "distro_release": "12",
        },
        source_transport="agent",
    )
    assert rows(db, host)[("CVE-2024-2961", "libc6")].state == "applicable"


def test_release_upgrade_through_facts_reassesses_against_the_new_release(db, pub, lab):
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    host = lab.host("deb-upgrade", "debian", "12")
    lab.pkg(
        host,
        "libssl3",
        "3.0.11-1~deb12u2",
        architecture="amd64",
        source_name="openssl",
        source_version="3.0.11-1~deb12u2",
    )
    recompute(db, host)
    assert rows(db, host, "CVE-2024-0727")[
        ("CVE-2024-0727", "libssl3")
    ].required_version == ("3.0.13-1~deb12u1")
    facts_service.ingest(
        db,
        system_id=host.id,
        payload={
            "schema_version": 1,
            "collected_at": (datetime.utcnow() + timedelta(minutes=1)).isoformat(),
            "distro_id": "debian",
            "distro_release": "13",
        },
        source_transport="agent",
    )
    assert (
        rows(db, host, "CVE-2024-0727")[("CVE-2024-0727", "libssl3")].required_version
        == "3.1.5-1"
    )


def test_feed_advisories_write_rows_only_for_installed_packages(
    db, pub, lab, admin_user
):
    host = lab.host("deb-noise", "debian", "12")
    lab.pkg(
        host,
        "nothing-relevant",
        "1.0",
        architecture="amd64",
        source_name="nothing-relevant",
        source_version="1.0",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert rows(db, host) == {}


def test_operator_imported_advisories_keep_their_not_installed_rows(
    db, pub, lab, admin_user
):
    payload = svc.normalize_ubuntu_usn(
        {
            "id": "USN-1-1",
            "title": "t",
            "release_packages": {"noble": [{"name": "absent", "version": "2"}]},
        }
    )
    svc.import_advisories(
        db,
        source_kind=SOURCE_KIND_UBUNTU_USN,
        payloads=[payload],
        actor_user_id=admin_user.id,
    )
    host = lab.host("ubu-manual", "ubuntu", "24.04")
    lab.pkg(host, "present", "1")
    recompute(db, host)
    row = rows(db, host, "USN-1-1")[("USN-1-1", "absent")]
    assert row.state == "not_applicable" and row.reason == "package not installed"


def test_unchanged_recompute_does_not_churn_rows(db, pub, lab):
    host = lab.host("deb-stable", "debian", "12")
    lab.pkg(
        host,
        "libc6",
        "2.36-9+deb12u4",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u4",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    result = recompute(db, host)
    assert not result.changed


# -- fleet summary ----------------------------------------------------------------


def test_assessment_summary_reports_coverage_and_last_assessment(db, pub, lab):
    affected = lab.host("sum-affected", "debian", "12")
    lab.pkg(
        affected,
        "libc6",
        "2.36-9+deb12u4",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u4",
    )
    pending = lab.host("sum-pending", "debian", "12")
    lab.pkg(
        pending,
        "389-ds-base",
        "1.0",
        architecture="amd64",
        source_name="389-ds-base",
        source_version="1.0",
    )
    lab.host("sum-nofacts", "debian", "12", facts=False)
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)

    summary = svc.assessment_summary(db)
    assert summary["hosts_total"] >= 3
    assert summary["hosts_assessed"] == summary["hosts_total"] - 1
    assert summary["hosts_affected"] == 2
    assert summary["awaiting_vendor_fix"] == 1
    assert summary["findings"]["applicable"] >= 2
    assert 0 < summary["coverage_ratio"] < 1
    assert summary["last_assessment_at"] is not None
    assert svc.assessment_summary(db, scope_system_ids=set())["hosts_total"] == 0
    only = svc.assessment_summary(db, scope_system_ids={affected.id})
    assert only["hosts_total"] == 1 and only["hosts_affected"] == 1


def test_hosts_are_reassessed_for_batches_committed_before_a_later_failure(
    db, pub, lab, monkeypatch
):
    from app.services.advisory_feeds import redhat_csaf
    from tests.helpers.advisory_publishers import RH_BASE

    monkeypatch.setattr(redhat_csaf, "BATCH_SIZE", 1)
    host = lab.host("rhel-partial", "rhel", "8.9")
    _rpm(lab, host, "openssl", "1.1.1k-9.el8_9", epoch=1)
    pub.changes = [
        (OPENSSL, "2026-01-01T00:00:00+00:00"),
        (MUTT, "2026-02-01T00:00:00+00:00"),
    ]
    pub.publish_rh()
    pub.script_statuses(f"{RH_BASE}/{MUTT}", [503, 503, 503])
    feed_sync.configure_source(
        db,
        SOURCE_KIND_REDHAT_UPDATEINFO,
        enabled=True,
        scope=SCOPES[SOURCE_KIND_REDHAT_UPDATEINFO],
    )
    result = feed_sync.run_sync(
        db, SOURCE_KIND_REDHAT_UPDATEINFO, trigger="manual", fetcher=pub.fetcher()
    )
    assert result.status == "failed" and result.imported == 1
    # The advisory that did commit already produced the host's finding; it does
    # not wait for a later run, which would see that advisory as unchanged.
    assert (
        rows(db, host, "RHSA-2023:7877")[("RHSA-2023:7877", "openssl")].state
        == "applicable"
    )


def test_an_unchanged_refresh_does_not_claim_a_new_assessment(db, pub, lab):
    host = lab.host("deb-assess", "debian", "12")
    lab.pkg(
        host,
        "libc6",
        "2.36-9+deb12u4",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u4",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    first = svc.get_last_assessment_at(db)
    assert first is not None
    result = feed_sync.run_sync(
        db, SOURCE_KIND_DEBIAN_SECURITY, trigger="scheduled", fetcher=pub.fetcher()
    )
    assert result.status == "unchanged"
    assert svc.get_last_assessment_at(db) == first


# -- per-architecture inventory --------------------------------------------------


def test_multilib_host_keeps_one_finding_per_architecture(db, pub, lab):
    import json as _json

    from app.services.advisory_feeds import redhat_csaf
    from tests.helpers.advisory_publishers import FIX

    payload = redhat_csaf.normalize_csaf(
        _json.loads((FIX / "rhsa-2023_7877.csaf.json").read_text()),
        redhat_csaf.default_scope(),
    )
    by_name = {}
    for t in payload.fixed_packages:
        by_name.setdefault(t["package_name"], set()).add(t["arch"])
    name = next(n for n, a in sorted(by_name.items()) if {"x86_64", "i686"} <= a)
    host = lab.host("rhel-multilib", "rhel", "8.9")
    _rpm(lab, host, name, "1.0-1.el8", epoch=1, arch="x86_64")
    _rpm(lab, host, name, "1.0-1.el8", epoch=1, arch="i686")
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    got = [
        r
        for r in db.query(PatchAdvisoryHostApplicability).filter_by(system_id=host.id)
        if r.package_name == name
    ]
    assert sorted(r.package_arch for r in got) == ["i686", "x86_64"]
    assert {r.evidence["vendor"]["arch"] for r in got} == {"i686", "x86_64"}
    assert {r.evidence["installed"]["architecture"] for r in got} == {"i686", "x86_64"}


def test_inventory_architecture_selects_the_vendor_architecture_target(db, pub, lab):
    host = lab.host("rhel-s390", "rhel", "9.4")
    _rpm(lab, host, "mutt", "2.2.6-1.el9", epoch=5, arch="s390x")
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    row = rows(db, host, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    assert row.package_arch == "s390x" and row.state == "applicable"
    assert row.evidence["vendor"]["arch"] == "s390x"


# -- candidate identity and provenance ------------------------------------------------


def test_candidate_epoch_is_never_borrowed_from_the_installed_package(db, pub, lab):
    host, package, row = _applicable_mutt(db, pub, lab)  # installed epoch 5
    now = datetime.utcnow()
    _listing(db, host, "fresh", now)
    candidate = _candidate(db, host, package, "2.2.6-2.el9", epoch=None)
    unreported = svc.build_host_evidence(db, host.id, [row], now=now)[row.id]
    assert unreported["repository"]["candidate_epoch"] is None
    assert unreported["eligibility"] == "repository_unknown"
    candidate.available_epoch = 0  # the candidate's own epoch is lower than the fix's
    lower = svc.build_host_evidence(db, host.id, [row], now=now)[row.id]
    assert lower["eligibility"] == "repository_behind"
    candidate.available_epoch = 5
    equal = svc.build_host_evidence(db, host.id, [row], now=now)[row.id]
    assert equal["eligibility"] == "eligible"


@pytest.mark.parametrize("listing_state", ["unverified", "failed", None])
def test_a_candidate_from_an_unverified_listing_is_unknown_even_beside_a_fresh_host(
    db, pub, lab, listing_state
):
    host, package, row = _applicable_mutt(db, pub, lab)
    now = datetime.utcnow()
    _listing(db, host, "fresh", now)  # the host's last full listing was fine...
    _candidate(
        db,
        host,
        package,
        "2.2.6-2.el9",
        listing_state=listing_state,
        source="security_scan",
    )
    ev = svc.build_host_evidence(db, host.id, [row], now=now)[row.id]
    # ...but this row came from a partial scan that could not vouch for it.
    assert ev["repository"]["state"] == "unknown"
    assert ev["repository"]["candidate_version"] is None
    assert ev["eligibility"] == "repository_unknown"


# -- strict matching ------------------------------------------------------------------


def test_modular_fix_is_not_matched_to_a_host_without_module_inventory(db, pub, lab):
    doc = pub.docs[MUTT]

    def tag(branches):
        for branch in branches:
            product = branch.get("product")
            if product and product["product_id"].startswith("mutt-5:"):
                helper = product["product_identification_helper"]
                if "rpmmod" not in helper["purl"]:
                    helper["purl"] += "&rpmmod=mutt:3:8100020240101:abcdef12"
            tag(branch.get("branches", []))

    tag(doc["product_tree"]["branches"])
    pub.publish_rh()
    host = lab.host("rhel-module", "rhel", "9.4")
    _rpm(lab, host, "mutt", "2.2.6-1.el9", epoch=5)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    row = rows(db, host, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    assert row.state == "unknown"
    assert "module stream" in row.reason
    assert row.evidence["installed"]["compared_revision"] is None


def test_ubuntu_hosts_on_other_releases_are_not_matched_to_the_noble_catalog(
    db, pub, lab
):
    host = lab.host("ubu-focal", "ubuntu", "20.04")
    lab.pkg(host, "openssl", "1.1.1f-1ubuntu2")
    sync(db, pub, SOURCE_KIND_UBUNTU_USN)
    assert rows(db, host) == {}


# -- durable recomputation ---------------------------------------------------------------


def _queued(db):
    from app.db.models import PatchAdvisoryRecomputeQueue

    return {r.system_id for r in db.query(PatchAdvisoryRecomputeQueue)}


def _two_debian_hosts(lab):
    out = []
    for n in ("a", "b"):
        host = lab.host(f"deb-q-{n}", "debian", "12")
        lab.pkg(
            host,
            "libc6",
            "2.36-9+deb12u4",
            architecture="amd64",
            source_name="glibc",
            source_version="2.36-9+deb12u4",
        )
        out.append(host)
    return out


def test_an_unchanged_fetch_resumes_an_interrupted_catalog_recompute(
    db, pub, lab, monkeypatch
):
    hosts = _two_debian_hosts(lab)
    feed_sync.configure_source(
        db,
        SOURCE_KIND_DEBIAN_SECURITY,
        enabled=True,
        scope=SCOPES[SOURCE_KIND_DEBIAN_SECURITY],
    )
    # The process dies after the catalog committed, before any host is recomputed.
    monkeypatch.setattr(feed_sync, "drain_recompute_queue", lambda *a, **k: [])
    first = feed_sync.run_sync(
        db, SOURCE_KIND_DEBIAN_SECURITY, trigger="manual", fetcher=pub.fetcher()
    )
    assert first.status == "success"
    assert _queued(db) == {h.id for h in hosts}  # recorded with the catalog commit
    assert all(rows(db, h) == {} for h in hosts)  # nothing was reassessed yet

    monkeypatch.undo()
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    monkeypatch.setattr(feed_sync, "safe_emit", lambda **kw: None)
    pub.requests.clear()
    second = feed_sync.run_sync(
        db, SOURCE_KIND_DEBIAN_SECURITY, trigger="scheduled", fetcher=pub.fetcher()
    )
    assert second.status == "unchanged"  # the publisher had nothing new...
    assert _queued(db) == set()  # ...but the interrupted work was resumed
    for h in hosts:
        assert rows(db, h)[("CVE-2024-2961", "libc6")].state == "applicable"


def test_a_partial_fanout_leaves_exactly_the_unfinished_hosts_queued(
    db, pub, lab, monkeypatch
):
    hosts = _two_debian_hosts(lab)
    first, second = sorted(hosts, key=lambda h: h.id)
    real = svc.compute_host_applicability
    calls = {"n": 0}

    def flaky(session, system_id, **kw):
        if system_id == second.id and calls["n"] == 0:
            calls["n"] += 1
            raise RuntimeError("database went away")
        return real(session, system_id, **kw)

    monkeypatch.setattr(svc, "compute_host_applicability", flaky)
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert rows(db, first)  # finished
    assert not rows(db, second)  # did not
    assert _queued(db) == {second.id}
    from app.db.models import PatchAdvisoryRecomputeQueue

    db.expire_all()
    item = db.query(PatchAdvisoryRecomputeQueue).one()
    assert item.attempts == 1 and "database went away" in item.last_error

    monkeypatch.setattr(svc, "compute_host_applicability", real)
    svc.drain_recompute_queue(db)
    assert _queued(db) == set()
    assert rows(db, second)[("CVE-2024-2961", "libc6")].state == "applicable"


def test_a_crash_during_the_drain_keeps_the_remaining_hosts_queued(
    db, pub, lab, monkeypatch
):
    hosts = sorted(_two_debian_hosts(lab), key=lambda h: h.id)
    feed_sync.configure_source(
        db,
        SOURCE_KIND_DEBIAN_SECURITY,
        enabled=True,
        scope=SCOPES[SOURCE_KIND_DEBIAN_SECURITY],
    )
    monkeypatch.setattr(feed_sync, "drain_recompute_queue", lambda *a, **k: [])
    feed_sync.run_sync(
        db, SOURCE_KIND_DEBIAN_SECURITY, trigger="manual", fetcher=pub.fetcher()
    )
    monkeypatch.undo()
    monkeypatch.setattr(feed_sync, "safe_emit", lambda **kw: None)
    monkeypatch.setattr(svc, "safe_emit", lambda **kw: None)
    real = svc.compute_host_applicability

    def dies(session, system_id, **kw):
        if system_id == hosts[1].id:
            raise KeyboardInterrupt  # not an Exception: the worker is killed
        return real(session, system_id, **kw)

    monkeypatch.setattr(svc, "compute_host_applicability", dies)
    with pytest.raises(KeyboardInterrupt):
        svc.drain_recompute_queue(db)
    db.rollback()
    assert _queued(db) == {
        hosts[1].id
    }  # the finished host left the queue, the other did not
    monkeypatch.setattr(svc, "compute_host_applicability", real)
    svc.drain_recompute_queue(db)
    assert _queued(db) == set()


def test_a_rolled_back_snapshot_queues_nothing(db, pub, lab, monkeypatch):
    _two_debian_hosts(lab)
    monkeypatch.setattr(feed_sync, "SHRINK_GUARD_MIN_EXISTING", 2)
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert _queued(db) == set()
    for pkg in ("glibc", "389-ds-base"):
        pub.debian.pop(pkg)
    pub.debian["openssl"]["CVE-2024-0727"]["releases"]["bookworm"][
        "fixed_version"
    ] = "9:9"
    pub.publish_debian()
    result = feed_sync.run_sync(
        db, SOURCE_KIND_DEBIAN_SECURITY, trigger="manual", fetcher=pub.fetcher()
    )
    assert result.status == "failed"
    assert _queued(db) == set()
    row = (
        db.query(PatchAdvisoryFixedPackage)
        .join(PatchAdvisory)
        .filter(
            PatchAdvisory.source_advisory_id == "CVE-2024-0727",
            PatchAdvisoryFixedPackage.distro_release == "bookworm",
        )
        .one()
    )
    assert row.fixed_version == "3.0.13-1~deb12u1"  # the last good snapshot is intact


def test_manual_import_queues_hosts_with_the_catalog_commit(
    db, lab, admin_user, monkeypatch
):
    hosts = _two_debian_hosts(lab)
    monkeypatch.setattr(
        svc,
        "drain_recompute_queue",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down")),
    )
    payload = svc.normalize_debian_security(
        {
            "id": "DSA-1-1",
            "title": "t",
            "releases": {"bookworm": {"fixed_version": "9:9", "packages": ["libc6"]}},
        }
    )
    svc.import_advisories(
        db,
        source_kind=SOURCE_KIND_DEBIAN_SECURITY,
        payloads=[payload],
        actor_user_id=admin_user.id,
    )
    assert _queued(db) == {h.id for h in hosts}
    monkeypatch.undo()
    monkeypatch.setattr(svc, "safe_emit", lambda **kw: None)
    svc.drain_recompute_queue(db)
    assert _queued(db) == set()
    assert rows(db, hosts[0], "DSA-1-1")


def test_scope_correction_queues_the_hosts_it_affects(db, pub, lab):
    host = lab.host("deb-scope", "debian", "12")
    lab.pkg(
        host,
        "libc6",
        "2.36-9+deb12u4",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u4",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert rows(db, host, "CVE-2024-2961")
    feed_sync.configure_source(
        db, SOURCE_KIND_DEBIAN_SECURITY, scope={"releases": ["trixie"]}
    )
    assert _queued(db) == {host.id}
    svc.drain_recompute_queue(db)
    assert not rows(db, host, "CVE-2024-2961")  # the bookworm finding is gone


# -- completed assessments ---------------------------------------------------------------


def test_zero_findings_on_a_covered_release_still_counts_as_assessed(db, pub, lab):
    clean = lab.host("deb-clean", "debian", "12")
    lab.pkg(
        clean,
        "nothing-relevant",
        "1.0",
        architecture="amd64",
        source_name="nothing-relevant",
        source_version="1.0",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert rows(db, clean) == {}
    summary = svc.assessment_summary(db, scope_system_ids={clean.id})
    assert summary["hosts_assessed"] == 1 and summary["hosts_affected"] == 0
    assert summary["last_assessment_at"] is not None


def test_hosts_on_uncovered_releases_or_without_facts_are_not_assessed(db, pub, lab):
    covered = lab.host("deb-covered", "debian", "12")
    uncovered = lab.host(
        "deb-bullseye", "debian", "11"
    )  # the feed covers bookworm/trixie
    nofacts = lab.host("deb-nofacts", "debian", "12", facts=False)
    rhel92 = lab.host("rhel-92-cov", "rhel", "9.2")
    for h in (covered, uncovered):
        lab.pkg(
            h,
            "libc6",
            "2.36-9",
            architecture="amd64",
            source_name="glibc",
            source_version="2.36-9",
        )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    for h in (nofacts, rhel92):
        svc.compute_host_applicability(db, h.id, emit_audit=False)
    ids = {covered.id, uncovered.id, nofacts.id, rhel92.id}
    summary = svc.assessment_summary(db, scope_system_ids=ids)
    assert summary["hosts_total"] == 4
    # Only the host whose release the catalog affirmatively covers is assessed;
    # the 9.2 host is not (the catalog holds only a 9.4 stream for RHEL 9).
    assert summary["hosts_assessed"] == 1


def test_assessment_numbers_and_timestamp_stay_inside_the_callers_scope(db, pub, lab):
    mine = lab.host("deb-mine", "debian", "12")
    theirs = lab.host("deb-theirs", "debian", "12")
    for h in (mine, theirs):
        lab.pkg(
            h,
            "libc6",
            "2.36-9+deb12u4",
            architecture="amd64",
            source_name="glibc",
            source_version="2.36-9+deb12u4",
        )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    from app.db.models import PatchAdvisoryHostAssessment

    stamp = datetime(2026, 1, 1, 12, 0, 0)
    db.query(PatchAdvisoryHostAssessment).filter_by(system_id=mine.id).update(
        {"assessed_at": stamp}
    )
    db.query(PatchAdvisoryHostAssessment).filter_by(system_id=theirs.id).update(
        {"assessed_at": stamp + timedelta(days=30)}
    )
    db.flush()
    scoped = svc.assessment_summary(db, scope_system_ids={mine.id})
    assert scoped["hosts_total"] == 1 and scoped["hosts_affected"] == 1
    assert scoped["last_assessment_at"] == stamp  # not the other tenant's later time
    both = svc.assessment_summary(db, scope_system_ids={mine.id, theirs.id})
    assert both["last_assessment_at"] == stamp + timedelta(days=30)
    empty = svc.assessment_summary(db, scope_system_ids=set())
    assert empty["hosts_total"] == 0 and empty["last_assessment_at"] is None
    assert svc.get_last_assessment_at(db, set()) is None


def test_a_host_without_the_touched_packages_is_assessed_but_gets_no_rows(
    db, lab, admin_user
):
    from app.db.models import PatchAdvisoryHostAssessment

    host = lab.host("ubu-narrow", "ubuntu", "22.04")
    lab.pkg(host, "curl", "7.81.0-1ubuntu1.15")
    mine = lab.host("ubu-hit", "ubuntu", "22.04")
    lab.pkg(mine, "openssl", "3.0.2-0ubuntu1.10")
    payload = svc.normalize_ubuntu_usn(
        {
            "id": "USN-NARROW-1",
            "title": "t",
            "release_packages": {
                "jammy": [{"name": "openssl", "version": "3.0.2-0ubuntu1.15"}]
            },
        }
    )
    svc.import_advisories(
        db,
        source_kind=SOURCE_KIND_UBUNTU_USN,
        payloads=[payload],
        actor_user_id=admin_user.id,
    )
    # The fanout stays narrow: no applicability rows for a host with no touched package...
    assert rows(db, host) == {}
    assert rows(db, mine, "USN-NARROW-1")
    # ...but the clean result is still a recorded, covered assessment.
    record = db.query(PatchAdvisoryHostAssessment).filter_by(system_id=host.id).one()
    assert record.covered is True and record.release == "22.04"
    assert svc.assessment_summary(db, scope_system_ids={host.id})["hosts_assessed"] == 1


# -- a corrected Red Hat document that loses every supported target -----------------------


def _correct_mutt_to_nothing(pub, when="2026-09-10T00:00:00+00:00"):
    for vuln in pub.docs[MUTT]["vulnerabilities"]:
        vuln["product_status"] = {}
    pub.changes = [(p, w) if p != MUTT else (p, when) for p, w in pub.changes]
    pub.publish_rh()


def test_correction_without_supported_targets_withdraws_targets_and_findings(
    db, pub, lab, monkeypatch
):

    host = lab.host("rhel-corrected", "rhel", "9.4")
    _rpm(lab, host, "mutt", "2.2.6-1.el9", epoch=5)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    svc.drain_recompute_queue(db)
    assert rows(db, host, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")].state == (
        "applicable"
    )
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    before = dict(source.cursor or {})

    _correct_mutt_to_nothing(pub)

    # Atomic: a failure before the commit leaves the old targets, the findings
    # and the cursor exactly as they were.
    real = feed_sync.enqueue_hosts_for_targets
    monkeypatch.setattr(
        feed_sync,
        "enqueue_hosts_for_targets",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("died before the commit")),
    )
    failed = feed_sync.run_sync(
        db, SOURCE_KIND_REDHAT_UPDATEINFO, trigger="manual", fetcher=pub.fetcher()
    )
    assert failed.status == "failed"
    db.expire_all()
    advisory = (
        db.query(PatchAdvisory).filter_by(source_advisory_id="RHSA-2024:2290").one()
    )
    assert advisory.withdrawn_at is None and advisory.fixed_packages
    assert (
        dict(feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO).cursor or {})
        == before
    )
    assert rows(db, host, "RHSA-2024:2290")

    monkeypatch.setattr(feed_sync, "enqueue_hosts_for_targets", real)
    ok = feed_sync.run_sync(
        db, SOURCE_KIND_REDHAT_UPDATEINFO, trigger="manual", fetcher=pub.fetcher()
    )
    assert ok.status == "success" and ok.withdrawn == 1
    db.expire_all()
    advisory = (
        db.query(PatchAdvisory).filter_by(source_advisory_id="RHSA-2024:2290").one()
    )
    assert advisory.withdrawn_at is not None
    assert "no supported target" in advisory.withdrawn_reason
    cursor = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO).cursor
    assert cursor["changes_path"] == MUTT  # progress was recorded with the withdrawal
    # The host findings built from the old targets are recomputed away.
    svc.drain_recompute_queue(db)
    assert not rows(db, host, "RHSA-2024:2290")

    # Replay: a repeated refresh and a rewound cursor both converge, with no
    # duplicate withdrawal or resurrected target.
    again = feed_sync.run_sync(
        db, SOURCE_KIND_REDHAT_UPDATEINFO, trigger="manual", fetcher=pub.fetcher()
    )
    assert again.withdrawn == 0
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    source.cursor = {}
    source.validators = {}
    db.commit()
    replay = feed_sync.run_sync(
        db, SOURCE_KIND_REDHAT_UPDATEINFO, trigger="manual", fetcher=pub.fetcher()
    )
    assert replay.status in ("success", "unchanged") and replay.withdrawn == 0
    db.expire_all()
    assert (
        db.query(PatchAdvisory)
        .filter_by(source_advisory_id="RHSA-2024:2290")
        .one()
        .withdrawn_at
        is not None
    )
    assert not rows(db, host, "RHSA-2024:2290")


# -- generation-safe acknowledgment of queued recomputation --------------------------------


def _queue_row(db, system):
    from app.db.models import PatchAdvisoryRecomputeQueue

    db.expire_all()
    return (
        db.query(PatchAdvisoryRecomputeQueue)
        .filter_by(system_id=system.id)
        .one_or_none()
    )


def test_work_queued_while_a_host_is_recomputed_is_not_acknowledged(
    db, lab, monkeypatch
):
    host = lab.host("deb-race", "debian", "12")
    svc.enqueue_hosts(db, [host.id], "catalog")
    db.commit()
    first = _queue_row(db, host)
    assert first.generation == 1
    real = svc.compute_host_applicability

    def racing(session, system_id, **kw):
        # another worker commits a newer catalog change while this one computes
        svc.enqueue_hosts(session, [system_id], "catalog")
        session.commit()
        return real(session, system_id, **kw)

    monkeypatch.setattr(svc, "compute_host_applicability", racing)
    svc.drain_recompute_queue(db)
    kept = _queue_row(db, host)
    assert kept is not None and kept.generation == 2  # the later work survived

    monkeypatch.setattr(svc, "compute_host_applicability", real)
    svc.drain_recompute_queue(db)
    assert _queue_row(db, host) is None  # and is done by the next drain


def test_a_coverage_enqueue_during_a_catalog_recompute_survives_without_downgrade(
    db, lab, monkeypatch
):
    host = lab.host("deb-cov", "debian", "12")
    svc.enqueue_hosts(db, [host.id], "catalog")
    db.commit()
    real = svc.compute_host_applicability

    def racing(session, system_id, **kw):
        svc.enqueue_hosts(session, [system_id], "coverage")
        session.commit()
        return real(session, system_id, **kw)

    monkeypatch.setattr(svc, "compute_host_applicability", racing)
    svc.drain_recompute_queue(db)
    kept = _queue_row(db, host)
    assert kept is not None and kept.reason == "catalog"  # not downgraded
    assert kept.generation == 2

    # the reverse order upgrades a waiting coverage entry to a full recompute
    other = lab.host("deb-cov-2", "debian", "12")
    svc.enqueue_hosts(db, [other.id], "coverage")
    svc.enqueue_hosts(db, [other.id], "catalog")
    db.commit()
    again = _queue_row(db, other)
    assert again.reason == "catalog" and again.generation == 2


def test_a_failed_older_generation_does_not_mark_newer_work_failed(
    db, lab, monkeypatch
):
    host = lab.host("deb-fail", "debian", "12")
    svc.enqueue_hosts(db, [host.id], "catalog")
    db.commit()
    real = svc.compute_host_applicability

    def failing(session, system_id, **kw):
        svc.enqueue_hosts(session, [system_id], "catalog")
        session.commit()
        raise RuntimeError("older recompute failed")

    monkeypatch.setattr(svc, "compute_host_applicability", failing)
    svc.drain_recompute_queue(db)
    kept = _queue_row(db, host)
    assert kept.generation == 2
    assert kept.attempts == 0 and kept.last_error is None  # the new work is clean
    monkeypatch.setattr(svc, "compute_host_applicability", real)
    svc.drain_recompute_queue(db)
    assert _queue_row(db, host) is None


def test_host_computations_are_serialized_until_their_rows_commit(db, lab):
    import os

    from sqlalchemy import create_engine, text

    host = lab.host("deb-lock", "debian", "12")
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    engine = create_engine(os.environ["DATABASE_URL"])
    try:
        with engine.connect() as other:
            held = other.execute(
                text("SELECT pg_try_advisory_xact_lock(:ns, :sid)"),
                {"ns": svc._HOST_ASSESSMENT_LOCK_NAMESPACE, "sid": host.id},
            ).scalar()
            # The computing transaction still holds the host, so a second,
            # older computation cannot interleave its rows or assessment.
            assert held is False
            free = other.execute(
                text("SELECT pg_try_advisory_xact_lock(:ns, :sid)"),
                {"ns": svc._HOST_ASSESSMENT_LOCK_NAMESPACE, "sid": host.id + 100000},
            ).scalar()
            assert free is True  # other hosts are not blocked
    finally:
        engine.dispose()


def test_a_withdrawn_advisory_leaves_the_host_findings_before_any_recompute(
    db, pub, lab
):
    host = lab.host("deb-withdrawn", "debian", "12")
    lab.pkg(
        host,
        "libssl3",
        "3.0.11-1~deb12u2",
        architecture="amd64",
        source_name="openssl",
        source_version="3.0.11-1~deb12u2",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    svc.drain_recompute_queue(db)
    assert [r.advisory_id for r in svc.list_host_advisories(db, host.id)]
    advisory = (
        db.query(PatchAdvisory).filter_by(source_advisory_id="CVE-2024-0727").one()
    )
    advisory.withdrawn_at = datetime.utcnow()
    db.flush()
    # The stale applicability rows are still stored, but are no longer reported.
    assert rows(db, host, "CVE-2024-0727")
    assert advisory.id not in [
        r.advisory_id for r in svc.list_host_advisories(db, host.id)
    ]


# -- a host counts only with a completed inventory and a completed covered assessment -------


def _debian_host_with_libc(lab, name, **kw):
    host = lab.host(name, "debian", "12", **kw)
    lab.pkg(
        host,
        "libc6",
        "2.36-9+deb12u4",
        architecture="amd64",
        source_name="glibc",
        source_version="2.36-9+deb12u4",
    )
    return host


def test_a_facts_only_host_is_not_counted_even_though_it_was_assessed(db, pub, lab):
    from app.db.models import PatchAdvisoryHostAssessment

    facts_only = _debian_host_with_libc(lab, "sum-facts-only", inventoried=False)
    inventoried = _debian_host_with_libc(lab, "sum-inventoried")
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    svc.drain_recompute_queue(db)
    record = (
        db.query(PatchAdvisoryHostAssessment).filter_by(system_id=facts_only.id).one()
    )
    assert record.covered is True and record.inventory_at is None  # nothing scanned
    both = {facts_only.id, inventoried.id}
    summary = svc.assessment_summary(db, scope_system_ids=both)
    assert summary["hosts_total"] == 2 and summary["hosts_assessed"] == 1
    # Findings and timestamps come only from the host that has an inventory.
    assert summary["hosts_affected"] == 1
    assert summary["coverage_ratio"] == 0.5
    only_facts = svc.assessment_summary(db, scope_system_ids={facts_only.id})
    assert only_facts["hosts_assessed"] == 0 and only_facts["hosts_affected"] == 0
    assert only_facts["last_assessment_at"] is None
    assert sum(only_facts["findings"].values()) == 0


def test_an_empty_but_successful_inventory_is_a_completed_inventory(db, pub, lab):
    empty = lab.host("sum-empty", "debian", "12")  # scanned, nothing installed
    assert db.query(Package).filter_by(system_id=empty.id).count() == 0
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    svc.drain_recompute_queue(db)
    summary = svc.assessment_summary(db, scope_system_ids={empty.id})
    assert summary["hosts_assessed"] == 1  # a clean, completed assessment
    assert summary["hosts_affected"] == 0 and summary["last_assessment_at"]


def test_a_pending_recompute_does_not_count_a_host_with_a_prior_uncovered_assessment(
    db, pub, lab
):
    from app.db.models import PatchAdvisoryHostAssessment

    host = _debian_host_with_libc(lab, "sum-prior-uncovered")
    svc.compute_host_applicability(db, host.id, emit_audit=False)  # empty catalog
    prior = db.query(PatchAdvisoryHostAssessment).filter_by(system_id=host.id).one()
    assert prior.covered is False
    assert svc.assessment_summary(db, scope_system_ids={host.id})["hosts_assessed"] == 0

    # The publisher's snapshot arrives and covers the release, but the host's
    # recompute is still queued: its assessment is the old, uncovered one.
    feed_sync.configure_source(
        db,
        SOURCE_KIND_DEBIAN_SECURITY,
        enabled=True,
        scope=SCOPES[SOURCE_KIND_DEBIAN_SECURITY],
    )
    real_drain = feed_sync.drain_recompute_queue
    feed_sync.drain_recompute_queue = lambda *a, **k: []
    try:
        feed_sync.run_sync(
            db, SOURCE_KIND_DEBIAN_SECURITY, trigger="manual", fetcher=pub.fetcher()
        )
    finally:
        feed_sync.drain_recompute_queue = real_drain
    assert _queued(db) == {host.id}
    pending = svc.assessment_summary(db, scope_system_ids={host.id})
    assert pending["hosts_assessed"] == 0 and pending["hosts_affected"] == 0

    svc.drain_recompute_queue(db)  # the recompute completes
    done = svc.assessment_summary(db, scope_system_ids={host.id})
    assert done["hosts_assessed"] == 1 and done["hosts_affected"] == 1


def test_a_covered_assessment_stops_counting_when_the_release_loses_coverage(
    db, pub, lab
):
    host = _debian_host_with_libc(lab, "sum-coverage-lost")
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    svc.drain_recompute_queue(db)
    assert svc.assessment_summary(db, scope_system_ids={host.id})["hosts_assessed"] == 1
    db.query(PatchAdvisory).update({"withdrawn_at": datetime.utcnow()})
    db.flush()
    assert svc.assessment_summary(db, scope_system_ids={host.id})["hosts_assessed"] == 0


# -- vendor observation time, separate from revision, installed and repository times -------


def test_vendor_observation_time_is_independent_of_the_other_times(db, pub, lab):
    from app.db.models import PatchAdvisoryFeedSource

    host = lab.host("deb-vendor-time", "debian", "12")
    lab.pkg(
        host,
        "libssl3",
        "3.0.11-1~deb12u2",
        architecture="amd64",
        source_name="openssl",
        source_version="3.0.11-1~deb12u2",
        audited=datetime(2026, 1, 2, 3, 4, 5),
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    svc.drain_recompute_queue(db)
    row = rows(db, host, "CVE-2024-0727")[("CVE-2024-0727", "libssl3")]
    first = svc.build_host_evidence(db, host.id, [row])[row.id]
    advisory = (
        db.query(PatchAdvisory).filter_by(source_advisory_id="CVE-2024-0727").one()
    )
    assert advisory.vendor_observed_at is not None
    assert (
        first["vendor"]["observed_at"] == advisory.vendor_observed_at.isoformat() + "Z"
    )
    assert first["installed"]["observed_at"] == "2026-01-02T03:04:05Z"
    assert first["vendor"]["observed_at"] != first["installed"]["observed_at"]
    assert first["vendor"]["source_revision"]
    revision = first["vendor"]["source_revision"]

    # The feed's source-wide freshness is a different thing: moving it changes
    # neither the statement's observation time, nor revision, nor the others.
    source = (
        db.query(PatchAdvisoryFeedSource)
        .filter_by(source_kind=SOURCE_KIND_DEBIAN_SECURITY)
        .one()
    )
    source.last_success_at = datetime(2026, 11, 20, 12, 0, 0)
    db.flush()
    again = svc.build_host_evidence(db, host.id, [row])[row.id]
    assert again["vendor"]["observed_at"] == first["vendor"]["observed_at"]
    assert again["vendor"]["source_revision"] == revision
    assert again["installed"]["observed_at"] == first["installed"]["observed_at"]
    assert again["repository"]["observed_at"] == first["repository"]["observed_at"]

    # A statement that no refresh has committed has no observation to report.
    advisory.vendor_observed_at = None
    db.flush()
    never = svc.build_host_evidence(db, host.id, [row])[row.id]
    assert never["vendor"]["observed_at"] is None


# -- queue reasons and row identity (round 3) -----------------------------------------


@pytest.mark.parametrize(
    "first,second,expected",
    [
        ("coverage", "scope", "scope"),
        ("scope", "coverage", "scope"),
        ("import", "coverage", "import"),
        ("catalog", "coverage", "catalog"),
        ("coverage", "import", "import"),
        ("scope", "import", "import"),
        ("import", "scope", "scope"),
        ("catalog", "scope", "scope"),
        ("coverage", "coverage", "coverage"),
    ],
)
def test_a_full_reason_is_never_replaced_by_coverage(db, lab, first, second, expected):
    host = lab.host("deb-reason", "debian", "12")
    svc.enqueue_hosts(db, [host.id], first)
    svc.enqueue_hosts(db, [host.id], second)
    db.commit()
    row = _queue_row(db, host)
    assert row.reason == expected and row.generation == 2


def test_an_old_drainer_cannot_delete_a_freshly_reinserted_job(db, lab, monkeypatch):
    from app.db.models import PatchAdvisoryRecomputeQueue

    host = lab.host("deb-reinsert", "debian", "12")
    svc.enqueue_hosts(db, [host.id], "catalog")
    db.commit()
    old = _queue_row(db, host)
    real = svc.compute_host_applicability

    def other_drainer(session, system_id, **kw):
        # A second drainer finished this very job, and a later catalog change
        # queued the host again: a new row, which starts at generation 1 too.
        session.query(PatchAdvisoryRecomputeQueue).filter_by(
            system_id=system_id
        ).delete()
        session.commit()
        svc.enqueue_hosts(session, [system_id], "import")
        session.commit()
        return real(session, system_id, **kw)

    monkeypatch.setattr(svc, "compute_host_applicability", other_drainer)
    svc.drain_recompute_queue(db)
    kept = _queue_row(db, host)
    assert kept is not None and kept.id != old.id
    assert kept.generation == old.generation == 1  # generation alone would match
    assert kept.reason == "import"  # the new job is untouched


def test_an_old_drainers_failure_cannot_alter_a_reinserted_job(db, lab, monkeypatch):
    from app.db.models import PatchAdvisoryRecomputeQueue

    host = lab.host("deb-reinsert-fail", "debian", "12")
    svc.enqueue_hosts(db, [host.id], "catalog")
    db.commit()

    def other_drainer_then_fail(session, system_id, **kw):
        session.query(PatchAdvisoryRecomputeQueue).filter_by(
            system_id=system_id
        ).delete()
        session.commit()
        svc.enqueue_hosts(session, [system_id], "scope")
        session.commit()
        raise RuntimeError("the old drainer failed")

    monkeypatch.setattr(svc, "compute_host_applicability", other_drainer_then_fail)
    svc.drain_recompute_queue(db)
    kept = _queue_row(db, host)
    assert kept.reason == "scope"
    assert kept.attempts == 0 and kept.last_error is None  # not blamed for it


def test_two_drainers_on_one_job_leave_it_acknowledged_once(db, lab, monkeypatch):
    host = lab.host("deb-two-drainers", "debian", "12")
    svc.enqueue_hosts(db, [host.id], "catalog")
    db.commit()
    real = svc.compute_host_applicability

    def second_drainer_runs_first(session, system_id, **kw):
        monkeypatch.setattr(svc, "compute_host_applicability", real)
        svc.drain_recompute_queue(session)  # drains and acknowledges the job
        return real(session, system_id, **kw)

    monkeypatch.setattr(svc, "compute_host_applicability", second_drainer_runs_first)
    svc.drain_recompute_queue(db)
    assert _queue_row(db, host) is None  # one acknowledgment, nothing resurrected


# -- withdrawn findings in every count (round 3) ---------------------------------------


def test_counts_and_lists_agree_when_a_withdrawn_advisory_awaits_recompute(
    db, pub, lab
):
    both = _debian_host_with_libc(lab, "cnt-both")
    lab.pkg(
        both,
        "libssl3",
        "3.0.11-1~deb12u2",
        architecture="amd64",
        source_name="openssl",
        source_version="3.0.11-1~deb12u2",
    )
    only_openssl = lab.host("cnt-openssl-only", "debian", "12")
    lab.pkg(
        only_openssl,
        "libssl3",
        "3.0.11-1~deb12u2",
        architecture="amd64",
        source_name="openssl",
        source_version="3.0.11-1~deb12u2",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    svc.drain_recompute_queue(db)
    scope = {both.id, only_openssl.id}

    def snapshot():
        return {
            "host_both": svc.count_host_advisories_by_state(db, both.id),
            "list_both": sorted({a.source_advisory_id for a in _advisories(db, both)}),
            "host_openssl": svc.count_host_advisories_by_state(db, only_openssl.id),
            "fleet": svc.count_fleet_applicable_by_severity(db, scope),
            "summary": svc.assessment_summary(db, scope),
        }

    before = snapshot()
    assert before["host_both"]["applicable"] == 2
    assert before["summary"]["hosts_affected"] == 2

    # CVE-2024-0727 (openssl) is withdrawn; CVE-2024-2961 (glibc) stays active,
    # which keeps the release covered. Nothing is recomputed.
    withdrawn = (
        db.query(PatchAdvisory).filter_by(source_advisory_id="CVE-2024-0727").one()
    )
    withdrawn.withdrawn_at = datetime.utcnow()
    db.flush()
    assert rows(db, only_openssl, "CVE-2024-0727")  # the stored rows are still there

    after = snapshot()
    assert after["host_both"]["applicable"] == 1  # the glibc finding only
    assert after["list_both"] == ["CVE-2024-2961"]
    assert after["host_openssl"]["applicable"] == 0
    assert after["fleet"]["total"] == 1
    assert after["summary"]["findings"]["applicable"] == 1
    assert after["summary"]["hosts_affected"] == 1  # not the openssl-only host
    # coverage is preserved by the other active advisory
    assert after["summary"]["hosts_assessed"] == 2
    # every number agrees with the list
    assert after["host_both"]["applicable"] == len(after["list_both"])


def _advisories(db, host):
    return [
        db.get(PatchAdvisory, r.advisory_id)
        for r in svc.list_host_advisories(db, host.id)
        if r.state == "applicable"
    ]


def test_coverage_only_assessment_counts_exclude_withdrawn_advisories(db, pub, lab):
    from app.db.models import PatchAdvisoryHostAssessment

    host = _debian_host_with_libc(lab, "cnt-coverage-only")
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    svc.drain_recompute_queue(db)
    db.query(PatchAdvisory).filter_by(source_advisory_id="CVE-2024-2961").update(
        {"withdrawn_at": datetime.utcnow()}
    )
    db.flush()
    svc.assess_coverage_only(db, host.id)
    record = db.query(PatchAdvisoryHostAssessment).filter_by(system_id=host.id).one()
    assert record.counts["applicable"] == 0


# -- the observation time of the statement actually committed (round 3) -----------------


def _advisory(db, advisory_id):
    db.expire_all()
    return db.query(PatchAdvisory).filter_by(source_advisory_id=advisory_id).one()


def test_a_partial_batch_dates_only_the_statements_it_committed(
    db, pub, lab, monkeypatch
):
    from app.services.advisory_feeds import redhat_csaf
    from tests.helpers.advisory_publishers import RH_BASE

    monkeypatch.setattr(redhat_csaf, "BATCH_SIZE", 1)
    host = lab.host("rhel-observed", "rhel", "8.9")
    _rpm(lab, host, "openssl", "1.1.1k-9.el8_9", epoch=1)
    pub.changes = [
        (OPENSSL, "2026-01-01T00:00:00+00:00"),
        (MUTT, "2026-02-01T00:00:00+00:00"),
    ]
    pub.publish_rh()
    pub.script_statuses(f"{RH_BASE}/{MUTT}", [503, 503, 503])
    feed_sync.configure_source(
        db,
        SOURCE_KIND_REDHAT_UPDATEINFO,
        enabled=True,
        scope=SCOPES[SOURCE_KIND_REDHAT_UPDATEINFO],
    )
    first_run = datetime(2026, 3, 1, 10, 0, 0)
    failed = feed_sync.run_sync(
        db,
        SOURCE_KIND_REDHAT_UPDATEINFO,
        trigger="manual",
        fetcher=pub.fetcher(),
        now_fn=lambda: first_run,
    )
    assert failed.status == "failed" and failed.imported == 1
    committed = _advisory(db, "RHSA-2023:7877")
    assert committed.vendor_observed_at == first_run  # the batch that did commit
    assert (
        db.query(PatchAdvisory)
        .filter_by(source_advisory_id="RHSA-2024:2290")
        .one_or_none()
        is None
    )  # the failed document was never committed or dated
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert source.last_success_at is None  # source-wide freshness is separate

    # The host's evidence carries the statement's own time, although the feed as
    # a whole never succeeded.
    svc.drain_recompute_queue(db)
    row = rows(db, host, "RHSA-2023:7877")[("RHSA-2023:7877", "openssl")]
    vendor = svc.build_host_evidence(db, host.id, [row])[row.id]["vendor"]
    assert vendor["observed_at"] == "2026-03-01T10:00:00Z"

    # A later run reads the remaining, unrelated document in a new batch. It
    # must not move the timestamp of the statement committed earlier.
    pub.script_statuses(f"{RH_BASE}/{MUTT}", [])
    second_run = datetime(2026, 3, 2, 10, 0, 0)
    ok = feed_sync.run_sync(
        db,
        SOURCE_KIND_REDHAT_UPDATEINFO,
        trigger="manual",
        fetcher=pub.fetcher(),
        now_fn=lambda: second_run,
    )
    assert ok.status == "success"
    assert _advisory(db, "RHSA-2023:7877").vendor_observed_at == first_run
    assert _advisory(db, "RHSA-2024:2290").vendor_observed_at == second_run
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert source.last_success_at == second_run
    row = rows(db, host, "RHSA-2023:7877")[("RHSA-2023:7877", "openssl")]
    assert (
        svc.build_host_evidence(db, host.id, [row])[row.id]["vendor"]["observed_at"]
        == "2026-03-01T10:00:00Z"
    )


def test_batches_of_one_run_keep_their_own_commit_times(db, pub, lab, monkeypatch):
    from app.services.advisory_feeds import redhat_csaf

    monkeypatch.setattr(redhat_csaf, "BATCH_SIZE", 1)
    pub.changes = [
        (OPENSSL, "2026-01-01T00:00:00+00:00"),
        (MUTT, "2026-02-01T00:00:00+00:00"),
    ]
    pub.publish_rh()
    ticks = itertools.count()
    base = datetime(2026, 4, 1, 0, 0, 0)
    feed_sync.configure_source(
        db,
        SOURCE_KIND_REDHAT_UPDATEINFO,
        enabled=True,
        scope=SCOPES[SOURCE_KIND_REDHAT_UPDATEINFO],
    )
    feed_sync.run_sync(
        db,
        SOURCE_KIND_REDHAT_UPDATEINFO,
        trigger="manual",
        fetcher=pub.fetcher(),
        now_fn=lambda: base + timedelta(minutes=next(ticks)),
    )
    first = _advisory(db, "RHSA-2023:7877").vendor_observed_at
    second = _advisory(db, "RHSA-2024:2290").vendor_observed_at
    assert first is not None and second is not None and first < second


def test_a_snapshot_dates_every_active_statement_and_not_manual_or_withdrawn_ones(
    db, pub, lab, admin_user
):
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    stamp1 = _advisory(db, "CVE-2024-0727").vendor_observed_at
    assert stamp1 is not None
    # an unchanged snapshot still confirms the statement as observed again
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    source.validators = None
    db.commit()
    later = datetime.utcnow() + timedelta(minutes=5)
    feed_sync.run_sync(
        db,
        SOURCE_KIND_DEBIAN_SECURITY,
        trigger="manual",
        fetcher=pub.fetcher(),
        now_fn=lambda: later,
    )
    assert _advisory(db, "CVE-2024-0727").vendor_observed_at == later
    # a withdrawn advisory keeps the last time it was observed
    del pub.debian["openssl"]
    pub.publish_debian()
    withdrawn_at = later + timedelta(minutes=5)
    feed_sync.run_sync(
        db,
        SOURCE_KIND_DEBIAN_SECURITY,
        trigger="manual",
        fetcher=pub.fetcher(),
        now_fn=lambda: withdrawn_at,
    )
    gone = _advisory(db, "CVE-2024-0727")
    assert gone.withdrawn_at is not None and gone.vendor_observed_at == later
    assert _advisory(db, "CVE-2024-2961").vendor_observed_at == withdrawn_at


# -- the statement a finding was evaluated against (round 4) ----------------------------


def test_reobserving_an_unchanged_statement_does_not_rewrite_the_finding(db, pub, lab):
    host = lab.host("deb-reobserve", "debian", "12")
    lab.pkg(
        host,
        "libssl3",
        "3.0.11-1~deb12u2",
        architecture="amd64",
        source_name="openssl",
        source_version="3.0.11-1~deb12u2",
    )
    sync(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    svc.drain_recompute_queue(db)
    row = rows(db, host, "CVE-2024-0727")[("CVE-2024-0727", "libssl3")]
    stored_observed = row.evidence["vendor"]["observed_at"]
    assert stored_observed  # captured with the revision when it was evaluated

    advisory = (
        db.query(PatchAdvisory).filter_by(source_advisory_id="CVE-2024-0727").one()
    )
    advisory.vendor_observed_at = advisory.vendor_observed_at + timedelta(days=1)
    db.flush()
    result = svc.compute_host_applicability(db, host.id, emit_audit=False)
    assert result.rows_updated == 0 and not result.changed  # nothing to audit
    db.expire_all()
    row = rows(db, host, "CVE-2024-0727")[("CVE-2024-0727", "libssl3")]
    assert row.evidence["vendor"]["observed_at"] == stored_observed
    # the live view still reports the new observation for a current finding
    vendor = svc.build_host_evidence(db, host.id, [row])[row.id]["vendor"]
    assert vendor["observed_at"] == advisory.vendor_observed_at.isoformat() + "Z"


# -- coverage gaps are not "superseded" (round 5) ----------------------------------------


def _endpoint_row(client, host, advisory_id, package="mutt"):
    rows_ = client.get(f"/systems/{host.id}/patch-advisories").json()
    mine = [
        r
        for r in rows_
        if r["advisory"]["source_advisory_id"] == advisory_id
        and r["package_name"] == package
    ]
    assert len(mine) == 1, rows_
    return mine[0]


def _assert_unknown_with_reason(
    client, host, reason_part, advisory_id="RHSA-2024:2290"
):
    # read twice: the decision must be the same on every read, not just the first
    for _ in range(2):
        row = _endpoint_row(client, host, advisory_id)
        assert row["state"] == "unknown"
        assert reason_part in row["reason"]
        evidence = row["evidence"]
        assert evidence["eligibility"] == "unknown"
        assert "pending" not in evidence
        assert not (evidence["vendor"] or {}).get("superseded")


@pytest.mark.parametrize(
    "release,reason",
    [
        ("9.0", "release 9.4 but none for 9.0"),  # release gap
        ("9", "release 9.4 but none for 9"),  # major release only
    ],
)
def test_a_release_gap_stays_unknown_with_its_reason_on_the_host_endpoint(
    db, pub, lab, authed_client, release, reason
):
    host = lab.host(f"rhel-gap-{release}", "rhel", release)
    _rpm(lab, host, "mutt", "2.2.6-1.el9", epoch=5)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    recompute(db, host)  # a normal reassessment, then ordinary reads
    stored = rows(db, host, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    assert stored.fixed_package_id is None  # no target matched, so none is recorded
    assert (stored.evidence or {}).get("vendor") is None
    _assert_unknown_with_reason(authed_client, host, reason)


def test_architecture_gaps_stay_unknown_with_their_reason_on_the_host_endpoint(
    db, pub, lab, authed_client
):
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    other = lab.host("rhel-gap-riscv", "rhel", "9.4")
    _rpm(lab, other, "mutt", "2.2.6-1.el9", epoch=5, arch="riscv64")
    noarch = lab.host("rhel-gap-noarch", "rhel", "9.4")
    _rpm(lab, noarch, "mutt", "2.2.6-1.el9", epoch=5, arch=None)
    recompute(db, other)
    recompute(db, noarch)
    _assert_unknown_with_reason(authed_client, other, "no fix for architecture riscv64")
    _assert_unknown_with_reason(authed_client, noarch, "architecture not recorded")


def test_a_module_gap_stays_unknown_with_its_reason_on_the_host_endpoint(
    db, pub, lab, authed_client
):
    doc = pub.docs[MUTT]

    def tag(branches):
        for branch in branches:
            product = branch.get("product")
            if product and product["product_id"].startswith("mutt-5:"):
                helper = product["product_identification_helper"]
                if "rpmmod" not in helper["purl"]:
                    helper["purl"] += "&rpmmod=mutt:3:8100020240101:abcdef12"
            tag(branch.get("branches", []))

    tag(doc["product_tree"]["branches"])
    pub.publish_rh()
    host = lab.host("rhel-gap-module", "rhel", "9.4")
    _rpm(lab, host, "mutt", "2.2.6-1.el9", epoch=5)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    recompute(db, host)
    _assert_unknown_with_reason(authed_client, host, "module stream")


def test_a_matched_but_unrecorded_epoch_stays_unknown_and_is_not_pending(
    db, pub, lab, authed_client
):
    host = lab.host("rhel-no-epoch", "rhel", "9.4")
    _rpm(lab, host, "mutt", "2.2.6-1.el9", epoch=None)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    recompute(db, host)
    stored = rows(db, host, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    assert stored.fixed_package_id is not None  # a target matched
    _assert_unknown_with_reason(authed_client, host, "epoch not recorded")


# -- legacy rows and real supersession are preserved ---------------------------------------


def test_legacy_rows_without_evidence_or_observation_are_not_pending(
    db, pub, lab, authed_client
):
    host = lab.host("rhel-legacy", "rhel", "9.4")
    _rpm(lab, host, "mutt", "2.2.6-1.el9", epoch=5)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    recompute(db, host)
    row = rows(db, host, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    assert row.state == "applicable"

    # a finding stored before observation times were recorded: still current,
    # and the live observation is reported
    evidence = dict(row.evidence)
    evidence["vendor"] = {
        k: v for k, v in evidence["vendor"].items() if k != "observed_at"
    }
    row.evidence = evidence
    db.flush()
    current = _endpoint_row(authed_client, host, "RHSA-2024:2290")["evidence"]
    assert "pending" not in current and current["eligibility"] != "pending_reassessment"
    assert current["vendor"]["observed_at"]  # the live statement time

    # a finding stored before evidence existed at all, with no target recorded
    row.evidence = None
    row.fixed_package_id = None
    db.flush()
    legacy = _endpoint_row(authed_client, host, "RHSA-2024:2290")
    assert legacy["evidence"]["eligibility"] != "pending_reassessment"
    assert "pending" not in legacy["evidence"]


def test_a_removed_or_replaced_target_is_still_pending(db, pub, lab, authed_client):

    host = lab.host("rhel-superseded", "rhel", "9.4")
    _rpm(lab, host, "mutt", "2.2.6-1.el9", epoch=5)
    sync(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    recompute(db, host)
    before = _endpoint_row(authed_client, host, "RHSA-2024:2290")
    assert before["evidence"]["eligibility"] != "pending_reassessment"
    old_revision = before["evidence"]["vendor"]["source_revision"]

    # a correction replaces the advisory's targets (the stored id becomes null,
    # exactly as it does for a finding that never matched a target)
    advisory = (
        db.query(PatchAdvisory).filter_by(source_advisory_id="RHSA-2024:2290").one()
    )
    db.query(PatchAdvisoryFixedPackage).filter_by(advisory_id=advisory.id).delete()
    db.expire_all()
    stored = rows(db, host, "RHSA-2024:2290")[("RHSA-2024:2290", "mutt")]
    assert stored.fixed_package_id is None
    after = _endpoint_row(authed_client, host, "RHSA-2024:2290")["evidence"]
    assert after["eligibility"] == "pending_reassessment"
    assert after["vendor"]["superseded"] is True
    assert after["vendor"]["source_revision"] == old_revision
    assert "reassessed" in after["pending"]["reason"]
