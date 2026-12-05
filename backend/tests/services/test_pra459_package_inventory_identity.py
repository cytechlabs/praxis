"""PRA-459 - installed-package identity and repository observation.

The inventory scan records what vendor advisories are matched against:
architecture, the Debian source package (and its version when it differs from
the binary), the RPM epoch, and whether the available-updates listing can vouch
for the host's repository candidates.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from app.db.models import Credential, Group, Package, System
from app.services.package_service import PKG_COMMANDS, PackageService
from tests.conftest import unique_test_ip


@pytest.fixture
def host(db, seed_distro):
    group = Group(name="pra459-inventory", description="t")
    cred = Credential(
        name="pra459-inv-cred", auth_method="password", username="root", vault_path="x"
    )
    db.add_all([group, cred])
    db.flush()
    system = System(
        hostname="inventory.example",
        ip_address=unique_test_ip(),
        distro_id=seed_distro.id,
        os_version="12",
        status="Active",
        group_id=group.id,
        credentials_id=cred.id,
    )
    db.add(system)
    db.flush()
    return system


def _svc(
    db,
    *,
    installed,
    updates="",
    update_exit=0,
    update_status="success",
    pkg_manager="apt",
):
    svc = PackageService(db)
    svc._get_pkg_manager = lambda system: pkg_manager

    def fake(system_id, command, timeout=None, user_id=None):
        if "dpkg-query" in command or "rpm -qa" in command:
            return {
                "status": "success",
                "stdout": installed,
                "stderr": "",
                "exit_code": 0,
            }
        return {
            "status": update_status,
            "stdout": updates,
            "stderr": "",
            "exit_code": update_exit,
        }

    svc.ssh_service.execute_command = MagicMock(side_effect=fake)
    svc.ssh_service.execute_privileged_command = MagicMock(
        return_value={
            "status": "success",
            "stdout": "Hit:1 http://deb.debian.org/debian bookworm InRelease\nReading package lists... Done\n",
            "stderr": "",
            "exit_code": 0,
        }
    )
    return svc


def _pkgs(db, system):
    return {p.name: p for p in db.query(Package).filter_by(system_id=system.id)}


def test_commands_collect_the_identity_fields():
    assert "${Architecture}" in PKG_COMMANDS["apt"]["list_installed"]
    assert "${Source}" in PKG_COMMANDS["apt"]["list_installed"]
    for manager in ("yum", "dnf"):
        command = PKG_COMMANDS[manager]["list_installed"]
        assert (
            "%{EPOCH}" in command and "%{ARCH}" in command and "%{SOURCERPM}" in command
        )
        # check-update exit 100 means "updates available" and is success; any
        # other nonzero exit must surface as a failed listing.
        assert "-eq 100" in PKG_COMMANDS[manager]["check_updates"]
        assert "|| true" not in PKG_COMMANDS[manager]["check_updates"]


def test_dpkg_rows_record_architecture_and_source_package(db, host):
    out = "\n".join(
        [
            "libssl3\t3.0.11-1~deb12u2\tinstall ok installed\tamd64\topenssl",
            "openssl\t3.0.11-1~deb12u2\tinstall ok installed\tamd64\t",
            "libc6\t2.36-9+deb12u6+b1\tinstall ok installed\tamd64\tglibc (2.36-9+deb12u6)",
            "tzdata\t2024a-0+deb12u1\tinstall ok installed\tall\t",
        ]
    )
    _svc(db, installed=out).scan_packages(host.id)
    p = _pkgs(db, host)
    assert (
        p["libssl3"].architecture,
        p["libssl3"].source_name,
        p["libssl3"].source_version,
    ) == (
        "amd64",
        "openssl",
        "3.0.11-1~deb12u2",
    )
    # An empty ${Source} means the source shares the binary's name and version,
    # including on the last line where the trailing empty field is stripped.
    assert (p["openssl"].source_name, p["openssl"].source_version) == (
        "openssl",
        "3.0.11-1~deb12u2",
    )
    assert (p["tzdata"].source_name, p["tzdata"].source_version) == (
        "tzdata",
        "2024a-0+deb12u1",
    )
    assert p["tzdata"].architecture == "all"
    # A binNMU records the source version, not the +b1 binary version.
    assert (p["libc6"].source_name, p["libc6"].source_version) == (
        "glibc",
        "2.36-9+deb12u6",
    )
    assert p["libc6"].installed_version == "2.36-9+deb12u6+b1"


def test_rpm_rows_record_epoch_architecture_and_source_rpm(db, host):
    out = "\n".join(
        [
            "mutt\t2.2.6-1.el9\tMon 01 Jan 2024 10:00:00 AM UTC\t5\tx86_64\tmutt-2.2.6-1.el9.src.rpm",
            "bash\t5.1.8-9.el9\tMon 01 Jan 2024 10:00:00 AM UTC\t(none)\tx86_64\tbash-5.1.8-9.el9.src.rpm",
            "gpg-pubkey\t1\tMon 01 Jan 2024 10:00:00 AM UTC\t(none)\t(none)\t(none)",
        ]
    )
    _svc(db, installed=out, pkg_manager="dnf").scan_packages(host.id)
    p = _pkgs(db, host)
    assert (p["mutt"].epoch, p["mutt"].architecture, p["mutt"].source_name) == (
        5,
        "x86_64",
        "mutt",
    )
    assert p["mutt"].installed_version == "2.2.6-1.el9"  # version-release, no epoch
    assert p["bash"].epoch == 0  # "(none)" is an explicit epoch of zero
    assert p["gpg-pubkey"].source_name is None


def test_a_scan_that_omits_identity_does_not_erase_what_was_recorded(db, host):
    first = "libssl3\t3.0.11-1\tinstall ok installed\tamd64\topenssl"
    _svc(db, installed=first).scan_packages(host.id)
    # An older collector (three columns) reports the same package.
    _svc(db, installed="libssl3\t3.0.11-1\tinstall ok installed").scan_packages(host.id)
    pkg = _pkgs(db, host)["libssl3"]
    assert (pkg.architecture, pkg.source_name) == ("amd64", "openssl")


def test_fresh_apt_listing_is_recorded_as_a_fresh_observation(db, host):
    _svc(db, installed="a\t1\tinstall ok installed\tamd64\t").scan_packages(host.id)
    db.refresh(host)
    assert host.update_listing_state == "fresh"
    assert host.update_listing_observed_at is not None
    assert host.update_listing_checked_at == host.update_listing_observed_at


def test_failed_apt_listing_is_recorded_failed_and_keeps_the_last_fresh_time(db, host):
    _svc(db, installed="a\t1\tinstall ok installed\tamd64\t").scan_packages(host.id)
    db.refresh(host)
    fresh_at = host.update_listing_observed_at
    _svc(
        db,
        installed="a\t1\tinstall ok installed\tamd64\t",
        update_exit=100,
        update_status="warning",
    ).scan_packages(host.id)
    db.refresh(host)
    assert host.update_listing_state == "failed"
    assert host.update_listing_observed_at == fresh_at  # only fresh advances it


def test_cached_apt_metadata_is_unverified_not_fresh(db, host):
    svc = _svc(db, installed="a\t1\tinstall ok installed\tamd64\t")
    svc.scan_packages(host.id, refresh=False)
    db.refresh(host)
    assert host.update_listing_state == "unverified"
    assert host.update_listing_observed_at is None


def test_rpm_listing_success_and_failure_are_distinguished_by_exit_status(db, host):
    out = "mutt\t2.2.6-1.el9\tMon 01 Jan 2024\t5\tx86_64\tmutt-2.2.6-1.el9.src.rpm"
    _svc(db, installed=out, pkg_manager="dnf", update_exit=0).scan_packages(host.id)
    db.refresh(host)
    assert host.update_listing_state == "fresh"
    # dnf could not reach its repositories: exit 1, no output.
    _svc(
        db, installed=out, pkg_manager="dnf", update_exit=1, update_status="warning"
    ).scan_packages(host.id)
    db.refresh(host)
    assert host.update_listing_state == "failed"


def test_scan_triggers_applicability_recompute(db, host, monkeypatch):
    calls = []
    from app.services import patch_advisory_service

    monkeypatch.setattr(
        patch_advisory_service,
        "recompute_host_after_inventory_change",
        lambda session, system_id: calls.append(system_id),
    )
    _svc(db, installed="a\t1\tinstall ok installed\tamd64\t").scan_packages(host.id)
    assert calls == [host.id]


def test_recompute_failure_never_fails_the_scan(db, host, monkeypatch):
    from app.services import patch_advisory_service

    def boom(db_, system_id):
        raise RuntimeError("resolver exploded")

    monkeypatch.setattr(patch_advisory_service, "compute_host_applicability", boom)
    result = _svc(db, installed="a\t1\tinstall ok installed\tamd64\t").scan_packages(
        host.id
    )
    assert result["status"] == "success"


# -- per-architecture inventory and candidate identity ---------------------------------

from app.db.models import PackageUpdate  # noqa: E402  (grouped with the new tests)


def _updates(db, system):
    rows = {}
    for upd in db.query(PackageUpdate).filter_by(system_id=system.id):
        pkg = db.get(Package, upd.package_id)
        rows[(pkg.name, pkg.architecture)] = upd
    return rows


def test_a_multiarch_dpkg_host_keeps_one_row_per_architecture(db, host):
    out = "\n".join(
        [
            "libc6\t2.36-9\tinstall ok installed\tamd64\tglibc",
            "libc6\t2.36-9\tinstall ok installed\ti386\tglibc",
        ]
    )
    result = _svc(db, installed=out).scan_packages(host.id)
    assert result["packages_found"] == 2 and result["packages_added"] == 2
    rows = db.query(Package).filter_by(system_id=host.id, name="libc6").all()
    assert sorted(r.architecture for r in rows) == ["amd64", "i386"]
    # A rescan updates both in place and does not duplicate or drop either.
    again = _svc(db, installed=out.replace("2.36-9", "2.36-10")).scan_packages(host.id)
    assert again["packages_added"] == 0 and again["packages_updated"] == 2
    assert db.query(Package).filter_by(system_id=host.id, name="libc6").count() == 2


def test_a_multilib_rpm_host_keeps_both_builds_and_their_epochs(db, host):
    out = "\n".join(
        [
            "openssl-libs\t3.0.7-1.el9\tMon 01 Jan 2024\t1\tx86_64\topenssl-3.0.7-1.el9.src.rpm",
            "openssl-libs\t3.0.7-1.el9\tMon 01 Jan 2024\t1\ti686\topenssl-3.0.7-1.el9.src.rpm",
        ]
    )
    _svc(db, installed=out, pkg_manager="dnf").scan_packages(host.id)
    rows = {r.architecture: r for r in db.query(Package).filter_by(system_id=host.id)}
    assert set(rows) == {"x86_64", "i686"}
    assert {r.epoch for r in rows.values()} == {1}


def test_rpm_candidates_record_their_own_epoch_and_architecture(db, host):
    installed = "\n".join(
        [
            "openssl-libs\t3.0.7-1.el9\tMon 01 Jan 2024\t1\tx86_64\topenssl-3.0.7-1.el9.src.rpm",
            "openssl-libs\t3.0.7-1.el9\tMon 01 Jan 2024\t1\ti686\topenssl-3.0.7-1.el9.src.rpm",
            "bash\t5.1-1.el9\tMon 01 Jan 2024\t0\tx86_64\tbash-5.1-1.el9.src.rpm",
        ]
    )
    listing = (
        "openssl-libs.x86_64   1:3.0.7-27.el9   baseos\n"
        "openssl-libs.i686     1:3.0.7-27.el9   baseos\n"
        "bash.x86_64           5.1-9.el9        baseos\n"
    )
    _svc(db, installed=installed, updates=listing, pkg_manager="dnf").scan_packages(
        host.id
    )
    rows = _updates(db, host)
    x86 = rows[("openssl-libs", "x86_64")]
    assert (x86.available_epoch, x86.available_arch, x86.available_version) == (
        1,
        "x86_64",
        "3.0.7-27.el9",
    )
    assert rows[("openssl-libs", "i686")].available_arch == "i686"
    # The listing omits a zero epoch; that is the candidate's own epoch, not a
    # value copied from the installed row.
    assert rows[("bash", "x86_64")].available_epoch == 0
    for row in rows.values():
        assert (row.listing_state, row.source) == ("fresh", "listing")
        assert row.observed_at is not None


def test_apt_candidates_record_architecture_and_no_synthetic_epoch(db, host):
    installed = "libssl3\t3.0.2-0ubuntu1.12\tinstall ok installed\tamd64\topenssl"
    listing = (
        "Listing...\n"
        "libssl3/jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.12]\n"
    )
    _svc(db, installed=installed, updates=listing).scan_packages(host.id)
    row = _updates(db, host)[("libssl3", "amd64")]
    assert row.available_arch == "amd64" and row.available_epoch is None
    assert (row.listing_state, row.source) == ("fresh", "listing")


def test_a_security_scan_cannot_overwrite_a_verified_full_listing_candidate(db, host):
    installed = "libssl3\t3.0.2-0ubuntu1.12\tinstall ok installed\tamd64\topenssl"
    full = "libssl3/jammy-updates 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.12]\n"
    svc = _svc(db, installed=installed, updates=full)
    svc.scan_packages(host.id)
    verified = _updates(db, host)[("libssl3", "amd64")]
    observed = verified.observed_at

    partial = "libssl3/jammy-security 3.0.2-0ubuntu1.99 amd64 [upgradable from: 3.0.2-0ubuntu1.12]\n"
    _svc(db, installed=installed, updates=partial).scan_security_updates(host.id)
    db.refresh(verified)
    assert (
        verified.available_version == "3.0.2-0ubuntu1.15"
    )  # the verified candidate stands
    assert verified.source == "listing" and verified.observed_at == observed
    assert verified.update_type == "security"  # it is only annotated


def test_a_security_scan_on_cached_metadata_records_an_unverified_candidate(db, host):
    installed = "libssl3\t3.0.2-0ubuntu1.12\tinstall ok installed\tamd64\topenssl"
    _svc(db, installed=installed).scan_packages(host.id)  # no candidates yet
    sec = "libssl3/jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.12]\n"
    _svc(db, installed=installed, updates=sec).scan_security_updates(
        host.id, refresh=False
    )
    row = _updates(db, host)[("libssl3", "amd64")]
    assert (row.source, row.listing_state) == ("security_scan", "unverified")


def test_a_failed_rpm_listing_keeps_the_last_known_candidates_and_marks_the_observation(
    db, host
):
    installed = "bash\t5.1-1.el9\tMon 01 Jan 2024\t0\tx86_64\tbash-5.1-1.el9.src.rpm"
    listing = "bash.x86_64   5.1-9.el9   baseos\n"
    _svc(db, installed=installed, updates=listing, pkg_manager="dnf").scan_packages(
        host.id
    )
    good = _updates(db, host)[("bash", "x86_64")]
    assert good.listing_state == "fresh"
    # dnf cannot reach its repositories: exit 1 and no output.
    _svc(
        db,
        installed=installed,
        updates="",
        update_exit=1,
        update_status="warning",
        pkg_manager="dnf",
    ).scan_packages(host.id)
    db.refresh(host)
    assert host.update_listing_state == "failed"
    kept = _updates(db, host)[("bash", "x86_64")]  # not erased by the failure
    assert kept.available_version == "5.1-9.el9" and kept.listing_state == "fresh"


def test_later_cached_or_failed_scans_make_the_stored_candidate_unknown_in_evidence(
    db, host
):
    from datetime import datetime

    from app.db.models import PatchAdvisoryHostApplicability
    from app.services import patch_advisory_service as advisory

    installed = "bash\t5.1-1.el9\tMon 01 Jan 2024\t0\tx86_64\tbash-5.1-1.el9.src.rpm"
    _svc(
        db,
        installed=installed,
        updates="bash.x86_64   5.1-9.el9   baseos\n",
        pkg_manager="dnf",
    ).scan_packages(host.id)
    row = PatchAdvisoryHostApplicability(
        system_id=host.id,
        advisory_id=_advisory_id(db),
        package_name="bash",
        package_arch="x86_64",
        state="applicable",
        required_version="0:5.1-9.el9",
        evaluated_at=datetime.utcnow(),
    )
    db.add(row)
    db.flush()
    db.refresh(host)
    fresh = advisory.build_host_evidence(db, host.id, [row])[row.id]
    assert (
        fresh["repository"]["state"] == "candidate"
        and fresh["eligibility"] == "eligible"
    )
    _svc(
        db,
        installed=installed,
        updates="",
        update_exit=1,
        update_status="warning",
        pkg_manager="dnf",
    ).scan_packages(host.id)
    db.expire_all()  # the scan updated the observation with a core UPDATE
    later = advisory.build_host_evidence(db, host.id, [row])[row.id]
    assert later["repository"]["state"] == "unknown"
    assert later["repository"]["candidate_version"] is None
    assert later["eligibility"] == "repository_unknown"


def _advisory_id(db) -> int:
    from app.db.models import PatchAdvisory

    adv = PatchAdvisory(
        source_kind="redhat_updateinfo",
        source_advisory_id="RHSA-9999:1",
        advisory_class="security",
        severity="high",
        title="t",
        distro_family="rhel",
        digest="d",
    )
    db.add(adv)
    db.flush()
    return adv.id
