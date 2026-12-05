"""PRA-463 - the Grafana server from the vendor's stable package repositories.

Covers edition mapping and excluded components, the vendor evidence (cross
edition, repository lag, unsettled records), release identity (unknown origin,
beta channel, pre-release, unobserved installation types), the route an update
takes, the read-only host checks before an install, the governed dispatch and
installation record, and verification of the running service.
"""

from __future__ import annotations

import json
import os
import subprocess
from datetime import date, datetime, timedelta

import pytest
from sqlalchemy.orm import sessionmaker

from app.db.models import (
    AuditEvent,
    Credential,
    Distro,
    Group,
    HostFacts,
    Package,
    PackageUpdate,
    PatchUpdatePlanSelectedPackage,
    System,
    UpdateOriginTrust,
    User,
)
from app.services import application_mapping_service as mappings
from app.services import governed_application_service as governed
from app.services import grafana_update_service as grafana
from app.services import patch_execution_dispatch_service as dispatch
from app.services import third_party_update_service as discovery
from app.services import update_origin_service as origins
from app.services.audit_event_service import emit
from tests.conftest import unique_test_ip
from tests.helpers.grafana import (  # noqa: F401; pylint: disable=unused-import
    CFG,
    DOC,
    INSTALLED,
    OFFERED,
    OFFERED_RELEASE,
    STABLE,
    GrafanaHost,
    backups_text,
    candidate,
    check_host,
    config_text,
    declare_instances,
    grafana_answer,
    health_text,
    host_for,
    import_records,
    plugin_line,
    plugins_text,
    refusals_in_test_transaction,
    rpm_candidate,
    server_rows,
    service_text,
    vendor_repository,
    verification_outputs,
)
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    GRAFANA_REPO,
    HOST_NOW,
    cred,
    group,
    make_host,
    policy_text,
    trust,
)
from tests.services.test_pra189_third_party_discovery import _scan_service
from tests.services.test_pra189_third_party_dispatch import execute, run, start


@pytest.fixture
def grafana_host(db, make_host, admin_user):
    def make(manager="apt", shape="single"):
        host = make_host(manager)
        declare_instances(db, host, admin_user, shape)
        return host

    return make


def view(db, pkg, upd, host, origin=GRAFANA_REPO, manager="apt", **kw):
    if not origins.list_trusts(db):
        trust(db, origin=origin, manager=manager, **kw)
    return discovery.assess_candidate(origins.list_trusts(db), pkg, upd, system=host)


def assessed(db, pkg, upd, host, **kw):
    return view(db, pkg, upd, host, **kw)["application"]["assessment"]


def official(db, host, answers=None, **kw):
    """A candidate whose installed origin dnf recorded and whose host check has
    run: the way a package that was never installed through Praxis is
    established."""
    pkg, upd = rpm_candidate(db, host, **kw)
    if not origins.list_trusts(db):
        trust(db, origin="grafana", manager="rpm")
    check_host(db, host, **(answers or {}))
    return pkg, upd


def _again(db, host):
    return server_rows(db, host)


def rpm_assessed(db, pkg, upd, host):
    return assessed(db, pkg, upd, host, origin="grafana", manager="rpm")


def cves(items):
    return sorted(i["cve_id"] for i in items)


# -- mapping and host classification ----------------------------------------------


def test_the_two_server_editions_are_mapped_separately():
    for manager in ("apt", "rpm"):
        for name, edition in (("grafana", "oss"), ("grafana-enterprise", "enterprise")):
            doc, found = mappings.find_mapping_for_package(manager, name)
            assert (doc["id"], found["id"]) == ("grafana", edition)


@pytest.mark.parametrize("name", ["alloy", "grafana-agent", "grafana-agent-flow"])
def test_collectors_and_agents_are_not_the_server(name):
    for manager in ("apt", "rpm"):
        assert mappings.find_mapping_for_package(manager, name) is None
        doc, component = mappings.find_component_for_package(manager, name)
        assert doc["id"] == "grafana" and component["name"] == name


def test_a_host_with_only_alloy_is_excluded_and_unobserved_installs_stay_unknown(
    db, grafana_host
):
    host = grafana_host()
    db.add(
        Package(
            system_id=host.id,
            name="alloy",
            installed_version="1.5.0-1",
            package_type="deb",
            architecture="amd64",
        )
    )
    db.flush()
    report = discovery.fleet_applications(db, "grafana")
    assert report["servers"] == []
    assert [h["system_id"] for h in report["excluded_hosts"]] == [host.id]
    unknown = {u["type"]: u["status"] for u in report["coverage"]["unknown"]}
    assert unknown == {
        "container": "unknown",
        "binary_archive": "unknown",
        "helm": "unknown",
    }
    assert "release_notices" not in report or report["release_notices"] is None


# -- vendor evidence ---------------------------------------------------------------


def test_each_edition_gets_only_the_records_that_name_it(db, grafana_host):
    import_records(
        db, "CVE-2099-20001", "CVE-2099-20002", "CVE-2099-20003", "CVE-2099-20004"
    )
    oss_host, ent_host = grafana_host("dnf"), grafana_host("dnf")
    oss = rpm_assessed(db, *official(db, oss_host), oss_host)["vendor"]
    ent = rpm_assessed(db, *official(db, ent_host, edition="enterprise"), ent_host)[
        "vendor"
    ]
    assert cves(oss["findings"]) == ["CVE-2099-20001", "CVE-2099-20003"]
    assert cves(ent["findings"]) == ["CVE-2099-20001", "CVE-2099-20002"]
    assert "name only another edition" in oss["reason"]
    # Alloy, Loki and a plugin are not the server and are never findings.
    for result in (oss, ent):
        assert "CVE-2099-20004" not in cves(result["findings"] + result["unresolved"])
        assert result["records_considered"] == 3


def test_an_oss_only_record_never_makes_an_enterprise_finding(db, grafana_host):
    import_records(db, "CVE-2026-33380")
    host = grafana_host("dnf")
    got = rpm_assessed(db, *official(db, host, edition="enterprise"), host)["vendor"]
    assert got["findings"] == [] and got["unresolved"] == []
    assert got["state"] == grafana.NO_VENDOR_FINDING and got["claimed"] is False
    assert "name only another edition" in got["reason"]


def test_an_enterprise_only_record_never_makes_an_oss_finding(db, grafana_host):
    import_records(db, "CVE-2025-41115")
    host = grafana_host("dnf")
    pkg, upd = official(db, host, installed="12.1.0-1", offered="12.1.0^security_01-1")
    got = rpm_assessed(db, pkg, upd, host)["vendor"]
    assert got["findings"] == [] and got["claimed"] is False
    other = grafana_host("dnf")
    pkg, upd = official(
        db,
        other,
        edition="enterprise",
        installed="12.1.0-1",
        offered="12.1.0^security_01-1",
    )
    got = rpm_assessed(db, pkg, upd, other)["vendor"]
    assert cves(got["findings"]) == ["CVE-2025-41115"]
    # The record's only fix is in a later series.
    assert got["state"] == grafana.NO_BRANCH_FIX and got["claimed"] is False
    assert got["findings"][0]["fixed_in"] is None
    assert got["findings"][0]["fixed_branches"] == [
        {"branch": "12.2", "fixed": "12.2.1"}
    ]


def test_the_product_named_without_an_edition_is_unsettled_for_enterprise(
    db, grafana_host
):
    import_records(db, "CVE-2099-20005")
    host = grafana_host("dnf")
    got = rpm_assessed(db, *official(db, host, edition="enterprise"), host)["vendor"]
    assert got["findings"] == [] and cves(got["unresolved"]) == ["CVE-2099-20005"]
    assert got["state"] == grafana.INSUFFICIENT
    other = grafana_host("dnf")
    got = rpm_assessed(db, *official(db, other), other)["vendor"]
    assert cves(got["findings"]) == ["CVE-2099-20005"]


def test_a_fix_is_claimed_for_the_offered_security_build(db, grafana_host):
    import_records(db, "CVE-2026-33380")
    host = grafana_host("dnf")
    got = rpm_assessed(db, *official(db, host), host)
    vendor = got["vendor"]
    assert vendor["state"] == grafana.FIX_OFFERED and vendor["claimed"] is True
    assert vendor["required_fixed_version"] == OFFERED_RELEASE
    assert got["versions"]["fixed"] == OFFERED_RELEASE
    assert got["fix_claim"] == {
        "claimed": True,
        "basis": "vendor_cve_record",
        "fixed_version": OFFERED_RELEASE,
        "cves": ["CVE-2026-33380"],
    }
    assert got["route"] == grafana.ROUTE_PACKAGE and got["blockers"] == []


def test_a_repository_behind_the_vendor_fix_is_lag_not_a_fix(db, grafana_host):
    import_records(db, "CVE-2026-33380")
    host = grafana_host("dnf")
    got = rpm_assessed(db, *official(db, host, offered="11.6.14^security_01-1"), host)
    assert got["vendor"]["state"] == grafana.REPOSITORY_LAG
    assert got["vendor"]["required_fixed_version"] == OFFERED_RELEASE
    assert got["fix_claim"] is None
    # The offered release is still a qualified patch update; it just fixes nothing.
    assert got["route"] == grafana.ROUTE_PACKAGE


def test_lag_is_reported_without_any_offer(db, grafana_host):
    import_records(db, "CVE-2026-33380")
    host = grafana_host()
    _, upd = candidate(db, host)
    db.delete(upd)
    db.flush()
    item = discovery.describe_applications(db, host)[0]
    assert item["assessment"]["route"] == grafana.ROUTE_NONE
    vendor = item["assessment"]["vendor"]
    # An APT installation nothing has recorded an origin for stays unconfirmed,
    # while what the records say about the version is still listed.
    assert vendor["state"] == grafana.INSUFFICIENT
    assert cves(vendor["findings"]) == ["CVE-2026-33380"]
    assert vendor["required_fixed_version"] == OFFERED_RELEASE


def test_an_unsettled_record_withholds_the_claim(db, grafana_host):
    import_records(db, "CVE-2026-33380", "CVE-2026-21720")
    host = grafana_host("dnf")
    got = rpm_assessed(db, *official(db, host), host)
    vendor = got["vendor"]
    assert vendor["state"] == grafana.INSUFFICIENT and vendor["claimed"] is False
    assert cves(vendor["unresolved"]) == ["CVE-2026-21720"]
    # No common fixed version is established while one record does not settle
    # the release, and what each record does say stays listed with it.
    assert vendor["required_fixed_version"] is None
    assert got["versions"]["fixed"] is None and got["fix_claim"] is None
    assert [(f["cve_id"], f["fixed_in"]) for f in vendor["findings"]] == [
        ("CVE-2026-33380", OFFERED_RELEASE)
    ]
    assert "no release of this series is clear" in vendor["reason"]


def test_an_uploaded_record_shows_findings_but_claims_nothing(db, grafana_host):
    import_records(db, "CVE-2026-33380", origin="import")
    host = grafana_host("dnf")
    got = rpm_assessed(db, *official(db, host), host)["vendor"]
    assert cves(got["findings"]) == ["CVE-2026-33380"]
    assert got["claimed"] is False and got["state"] == grafana.INSUFFICIENT
    assert "uploaded by hand" in got["reason"]


def test_an_offer_in_another_series_is_guided_and_claims_nothing(db, grafana_host):
    import_records(db, "CVE-2026-33380")
    host = grafana_host("dnf")
    got = rpm_assessed(db, *official(db, host, offered="13.3.2-1"), host)
    assert got["vendor"]["claimed"] is False
    assert "another series" in got["vendor"]["reason"]
    assert got["route"] == grafana.ROUTE_GUIDED
    assert got["guided_upgrade"]["target"] == "13.3.2"
    assert got["guided_upgrade"]["required_stops"] == []
    assert got["guided_upgrade"]["reference"].startswith("https://grafana.com/")


def test_without_vendor_records_nothing_is_called_clean(db, grafana_host):
    host = grafana_host("dnf")
    got = rpm_assessed(db, *official(db, host), host)["vendor"]
    assert got["state"] == grafana.INSUFFICIENT and got["records_considered"] == 0
    import_records(db, "CVE-2099-20004", "CVE-2099-20006")
    got = rpm_assessed(db, *_again(db, host), host)["vendor"]
    assert got["state"] == grafana.INSUFFICIENT and got["records_considered"] == 0


# -- release identity and route ----------------------------------------------------


def modified(held):
    """One file of the installed server changed."""
    held["/usr/share/grafana/bin/grafana"] = b"patched"


@pytest.mark.parametrize("evidence", ["unavailable", "mismatch"])
@pytest.mark.parametrize("accepted", [False, True])
def test_an_unidentified_installation_stays_guided_whatever_the_origin_gate_accepts(
    db, grafana_host, vendor_repository, accepted, evidence
):
    import_records(db, "CVE-2026-33380")
    host = grafana_host()
    pkg, upd = candidate(db, host)
    trust(db, origin=GRAFANA_REPO, allow_installed_origin_change=accepted)
    # Every other host requirement passes; what is installed is not identified.
    if evidence == "unavailable":
        vendor_repository.down = True
        assert check_host(db, host)["state"] == "unknown"
    else:
        assert check_host(db, host, files=modified)["state"] == "failed"
    got = view(db, pkg, upd, host)
    assessment = got["application"]["assessment"]
    assert assessment["vendor"]["identity"]["installed"]["status"] == "unknown"
    assert assessment["vendor"]["claimed"] is False
    assert assessment["fix_claim"] is None
    assert assessment["route"] == grafana.ROUTE_GUIDED
    reasons = assessment["guided_upgrade"]["reasons"]
    assert [r["code"] for r in reasons] == [
        "installed_origin_unknown",
        "host_check_artifact_identity",
    ]
    assert "does not identify it" in reasons[0]["message"]
    assert assessment["guided_upgrade"]["steps"]
    assert got["eligible"] is False
    assert ("installed_origin_unknown" in [b["code"] for b in got["blockers"]]) is (
        not accepted
    )
    checked = discovery.validate_candidate(
        db, system_id=host.id, name="grafana", version=OFFERED
    )
    assert checked["valid"] is False
    # Recovery guidance and the running-version check remain available.
    states = {p["id"]: p["status"] for p in assessment["prerequisites"]}
    assert states["recovery_readiness"] == grafana.MET


def test_an_rpm_repository_id_alone_neither_claims_nor_plans(db, grafana_host):
    import_records(db, "CVE-2026-33380")
    host = grafana_host("dnf")
    got = rpm_assessed(db, *rpm_candidate(db, host), host)
    identity = got["vendor"]["identity"]
    assert identity["offered"]["status"] == "unconfirmed"
    assert identity["installed"]["status"] == "unknown"
    assert identity["verified"] is False
    assert got["vendor"]["claimed"] is False and got["fix_claim"] is None
    assert got["host_check"]["state"] == "required"
    assert got["route"] == grafana.ROUTE_GUIDED


def test_current_vendor_locations_never_identify_the_installed_package(
    db, grafana_host, vendor_repository
):
    import_records(db, "CVE-2026-33380")
    host = grafana_host("dnf")
    vendor_repository.down = True
    pkg, upd = official(db, host)
    got = rpm_assessed(db, pkg, upd, host)
    # dnf recorded the vendor's repository id and that repository resolves both
    # revisions to the vendor today, but the official artifact is out of reach.
    assert got["host_check"]["state"] == "unknown"
    assert pkg.install_origin_repo == "grafana"
    installed = got["vendor"]["identity"]["installed"]
    assert installed["status"] == "unknown"
    assert "no authenticated official artifact" in installed["reason"]
    assert cves(got["vendor"]["findings"]) == ["CVE-2026-33380"]
    assert got["vendor"]["claimed"] is False and got["fix_claim"] is None
    assert got["route"] == grafana.ROUTE_GUIDED
    assert [r["code"] for r in got["guided_upgrade"]["reasons"]] == [
        "installed_origin_unknown",
        "host_check_artifact_identity",
    ]
    assert (
        discovery.validate_candidate(
            db, system_id=host.id, name="grafana", version=upd.available_version
        )["valid"]
        is False
    )


@pytest.mark.parametrize(
    "answers,route,status",
    [
        (dict(locations="1 1"), "blocked", "unofficial"),
        (dict(installed_location="1 1"), "blocked", "official"),
        (dict(locations="0 0"), "guided_upgrade", "unconfirmed"),
        (dict(installed_location="0 0"), "guided_upgrade", "official"),
    ],
)
def test_an_rpm_location_that_is_not_the_vendors_never_claims(
    db, grafana_host, answers, route, status
):
    import_records(db, "CVE-2026-33380")
    host = grafana_host("dnf")
    got = rpm_assessed(db, *official(db, host, answers=answers), host)
    assert got["route"] == route, got["blockers"]
    assert got["vendor"]["identity"]["offered"]["status"] == status
    assert got["vendor"]["identity"]["verified"] is False
    assert got["vendor"]["claimed"] is False


@pytest.mark.parametrize(
    "answers,ident,state",
    [
        (
            dict(plugins=plugins_text(plugin_line("old", "<11"))),
            "plugin_compatibility",
            "failed",
        ),
        (dict(plugins=plugins_text(complete=False)), "plugin_compatibility", "unknown"),
        (dict(backups=backups_text(data_age=None)), "recovery_readiness", "failed"),
        (dict(backups=""), "recovery_readiness", "unknown"),
        (
            dict(configuration=config_text(env=["database.path /srv/db/other.sqlite"])),
            "database",
            "failed",
        ),
        (dict(configuration=""), "database", "unknown"),
        (dict(service=""), "service_health", "unknown"),
    ],
)
def test_a_failed_or_unestablished_host_check_shows_guided_steps(
    db, admin_user, grafana_host, answers, ident, state
):
    host = grafana_host("dnf")
    pkg, upd = official(db, host, answers=answers)
    got = rpm_assessed(db, pkg, upd, host)
    assert got["host_check"]["state"] == state
    assert got["route"] == grafana.ROUTE_GUIDED
    assert [r["code"] for r in got["guided_upgrade"]["reasons"]] == [
        f"host_check_{ident}"
    ]
    assert got["guided_upgrade"]["steps"]
    item = {p["id"]: p for p in got["prerequisites"]}[ident]
    assert item["status"] == (grafana.UNMET if state == "failed" else grafana.UNKNOWN)
    event = (
        db.query(AuditEvent)
        .filter(AuditEvent.action == "third_party_application.host_check_recorded")
        .one()
    )
    assert event.outcome == "failure" and event.target_system_id == host.id
    assert (
        discovery.validate_candidate(
            db, system_id=host.id, name="grafana", version=upd.available_version
        )["valid"]
        is False
    )


def _age_checks(db, delta):
    for event in db.query(AuditEvent).filter(
        AuditEvent.action == "third_party_application.host_check_recorded"
    ):
        event.timestamp = event.timestamp + delta
    db.flush()


@pytest.mark.parametrize(
    "change",
    [
        "offered",
        "installed",
        "architecture",
        "edition",
        "sources",
        "expired",
        "future",
        "host",
        "superseded",
    ],
)
def test_a_host_check_counts_only_for_exactly_what_it_looked_at(
    db, grafana_host, change
):
    import_records(db, "CVE-2099-20001")
    host = grafana_host("dnf")
    pkg, upd = official(db, host)
    before = rpm_assessed(db, pkg, upd, host)
    assert before["route"] == grafana.ROUTE_PACKAGE and before["fix_claim"]
    if change == "offered":
        upd.available_version = "11.6.15-1"
    elif change == "installed":
        pkg.installed_version = "11.6.13-1"
    elif change == "architecture":
        pkg.architecture = upd.available_arch = "aarch64"
    elif change == "edition":
        db.delete(upd)
        db.delete(pkg)
        db.flush()
        pkg, upd = rpm_candidate(db, host, edition="enterprise")
    elif change == "sources":
        upd.origin_sources = [{"repo": "grafana", "channel": "other"}]
    elif change == "expired":
        _age_checks(db, -timedelta(hours=25))
    elif change == "future":
        _age_checks(db, timedelta(hours=1))
    elif change == "host":
        other = grafana_host("dnf")
        pkg, upd = rpm_candidate(db, other)
        host = other
    else:
        check_host(db, host, backups=backups_text(data_age=None))
    db.flush()
    got = rpm_assessed(db, pkg, upd, host)
    assert got["route"] != grafana.ROUTE_PACKAGE
    expected = "failed" if change == "superseded" else "required"
    assert got["host_check"]["state"] == expected
    # A check that no longer applies takes its repository locations with it. A
    # newer failed one still says where both revisions come from.
    assert bool(got["fix_claim"]) == (change == "superseded")


def test_the_host_check_needs_an_offer_and_one_server_package(db, grafana_host):
    host = grafana_host("dnf")
    _, upd = rpm_candidate(db, host)
    trust(db, origin="grafana", manager="rpm")
    transport = host_for(db, host)
    db.delete(upd)
    db.flush()
    with pytest.raises(discovery.VerificationError) as refused:
        check_host(db, host, transport=transport)
    assert refused.value.code == "no_offer"
    rpm_candidate(db, host, edition="enterprise")
    with pytest.raises(discovery.VerificationError) as refused:
        check_host(db, host, transport=transport)
    assert refused.value.code == "ambiguous"
    assert transport.calls == []


def test_a_package_manager_that_does_not_confirm_the_offer_fails_the_check(
    db, grafana_host
):
    host = grafana_host("dnf")
    rpm_candidate(db, host)
    trust(db, origin="grafana", manager="rpm")
    transport = host_for(db, host)
    transport.rpm_offered = ""
    got = check_host(db, host, transport=transport)
    assert got["state"] == "failed"
    assert {c["id"]: c["status"] for c in got["checks"]}[
        "package_manager_offer"
    ] == "fail"
    other = grafana_host("dnf")
    rpm_candidate(db, other)
    silent = host_for(db, other)
    silent.probe_exit = 1
    got = check_host(db, other, transport=silent)
    assert {c["id"]: c["status"] for c in got["checks"]}[
        "package_manager_offer"
    ] == "unknown"
    assert got["state"] != "passed"


@pytest.mark.parametrize(
    "kwargs,needle",
    [
        (dict(offered="11.6.15~beta1", channel="beta/main"), "not a stable release"),
        (dict(offered="11.6.15", channel="beta/main"), "not the stable channel"),
        (dict(offered="11.6.15", channel=None), "not the stable channel"),
        (
            dict(offered="11.6.15", repo="https://mirror.example.com/grafana"),
            "not the vendor's stable repository",
        ),
        (
            dict(
                offered="11.6.15",
                sources=[
                    {"repo": GRAFANA_REPO, "channel": STABLE},
                    {"repo": GRAFANA_REPO, "channel": "beta/main"},
                ],
            ),
            "not the stable channel",
        ),
    ],
)
def test_beta_channels_and_other_repositories_are_blocked(
    db, grafana_host, kwargs, needle
):
    host = grafana_host()
    pkg, upd = candidate(db, host, **kwargs)
    got = assessed(db, pkg, upd, host)
    assert got["route"] == grafana.ROUTE_BLOCKED
    assert any(needle in b["message"] for b in got["blockers"]), got["blockers"]


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(installed="11.6.14~beta1"),
        dict(installed="11.6.14-1", install_origin="grafana-beta", rpm=True),
        dict(installed="11.6.14-1", install_origin="@commandline", rpm=True),
    ],
)
def test_a_prerelease_beta_or_file_installation_is_not_updated(
    db, grafana_host, kwargs
):
    rpm = kwargs.pop("rpm", False)
    host = grafana_host("dnf" if rpm else "apt")
    if rpm:
        pkg, upd = rpm_candidate(db, host, **kwargs)
        got = rpm_assessed(db, pkg, upd, host)
    else:
        pkg, upd = candidate(db, host, **kwargs)
        got = assessed(db, pkg, upd, host)
    assert got["vendor"]["identity"]["installed"]["status"] == "unofficial"
    assert got["vendor"]["claimed"] is False
    assert got["route"] == grafana.ROUTE_BLOCKED


@pytest.mark.parametrize("shape", [None, "clustered", "both"])
def test_only_a_declared_single_instance_is_a_package_update(db, grafana_host, shape):
    host = grafana_host("dnf", shape=shape)
    got = rpm_assessed(db, *official(db, host), host)
    assert got["route"] == grafana.ROUTE_GUIDED
    assert got["guided_upgrade"]["reasons"][0]["code"].startswith("topology_")
    assert all("guided upgrade required" in b["message"] for b in got["blockers"])


def test_the_prerequisites_are_surfaced_with_what_each_needs(db, grafana_host):
    host = grafana_host()
    got = assessed(db, *candidate(db, host), host)
    items = {p["id"]: p for p in got["prerequisites"]}
    assert set(items) == {
        "single_instance",
        "upgrade_path",
        "free_space",
        "artifact_identity",
        "package_manager_offer",
        "service_health",
        "database",
        "plugin_compatibility",
        "recovery_readiness",
    }
    assert "/var/backups/grafana" in items["recovery_readiness"]["detail"]
    for ident in ("database", "plugin_compatibility", "recovery_readiness"):
        assert items[ident]["status"] == grafana.UNKNOWN
        assert items[ident]["detail"].startswith("not checked for this offer")
    other = grafana_host("dnf")
    got = rpm_assessed(db, *rpm_candidate(db, other), other)
    assert "repository_location" in {p["id"] for p in got["prerequisites"]}


def test_too_little_free_space_blocks_the_update(db, grafana_host):
    host = grafana_host("dnf")
    facts = db.query(HostFacts).filter_by(system_id=host.id).one()
    facts.disks = [{"mountpoint": "/", "free_bytes": 1024}]
    db.flush()
    got = rpm_assessed(db, *official(db, host), host)
    assert got["route"] == grafana.ROUTE_BLOCKED
    assert "Free disk space" in got["blockers"][0]["message"]


# -- the checks before an install ---------------------------------------------------


RPM_CANDIDATE = {
    "name": "grafana",
    "architecture": "x86_64",
    "installed_version": "11.6.14-1",
    "installed_epoch": 0,
    "offered_version": "11.6.14^security_04-1",
    "offered_epoch": 0,
}


def commands(manager="apt", cfg=CFG, **candidate_fields):
    return grafana.pre_install_argvs(
        cfg, manager=manager, candidate={**RPM_CANDIDATE, **candidate_fields}
    )


def pre(manager="apt", **answers):
    argvs = commands(manager)
    outputs = [grafana_answer(a, **answers) for a in argvs]
    assert None not in outputs
    return grafana.evaluate_pre_install(
        CFG,
        outputs,
        installed_version="11.6.14-1" if manager == "rpm" else INSTALLED,
        manager=manager,
        name="grafana",
        offered_version="11.6.14^security_04-1" if manager == "rpm" else OFFERED,
    )


def test_a_healthy_single_instance_with_backups_passes():
    assert pre() == []
    assert pre("rpm") == []
    assert len(commands("apt")) == 6
    assert len(commands("rpm")) == 7


@pytest.mark.parametrize(
    "answers,needle",
    [
        (dict(service=service_text(active="inactive")), "service is inactive"),
        (dict(service=service_text(listen=())), "does not listen"),
        (dict(service=service_text(listen=("owned", "foreign"))), "another process"),
        (
            dict(service=service_text(exe="/opt/grafana/bin/grafana")),
            "not the packaged",
        ),
        (dict(service=""), "could not report the service state"),
        (dict(configuration=config_text(ini=["database.type mysql"])), "SQLite"),
        (dict(configuration=config_text(env=["database.type postgres"])), "SQLite"),
        (
            dict(configuration=config_text(ini=["database.url set"])),
            "connection string",
        ),
        (
            dict(configuration=config_text(env=["database.url set"])),
            "connection string",
        ),
        (
            dict(configuration=config_text(ini=["paths.plugins /srv/p"])),
            "plugins directory",
        ),
        (dict(configuration=config_text(env=["paths.data /srv/d"])), "data directory"),
        (dict(configuration=config_text(ini=["ha set"])), "several instances"),
        (dict(configuration=config_text(env=["ha set"])), "several instances"),
        (
            dict(configuration=config_text(cmd=["config /etc/other.ini"])),
            "packaged configuration",
        ),
        (dict(configuration=config_text(read=("ini", "cmd"))), "could not all be read"),
        (
            dict(configuration=config_text(read=("ini", "env", "cmd"))),
            "open files could not all be read",
        ),
        (
            dict(configuration=config_text(ini=["database.path live.db"])),
            "configured database file is /var/lib/grafana/live.db",
        ),
        (
            dict(configuration=config_text(env=["database.path /srv/db/other.sqlite"])),
            "configured database file is /srv/db/other.sqlite",
        ),
        # The environment wins over the file, whichever of the two is packaged.
        (
            dict(
                configuration=config_text(
                    ini=["database.path grafana.db"],
                    env=["database.path ../x/grafana.db"],
                )
            ),
            "configured database file is /var/lib/x/grafana.db",
        ),
        # Configured as packaged, but the running process holds something else.
        (
            dict(
                configuration=config_text(
                    opened=[("other", "/var/lib/grafana/live.db")]
                )
            ),
            "holds /var/lib/grafana/live.db open",
        ),
        (
            dict(
                configuration=config_text(
                    opened=[("other", "/var/lib/grafana/grafana.db (deleted)")]
                )
            ),
            "not solely the packaged database file",
        ),
        (
            dict(
                configuration=config_text(
                    opened=[
                        ("same", "/var/lib/grafana/grafana.db"),
                        ("other", "/srv/second.db"),
                    ]
                )
            ),
            "not solely the packaged database file",
        ),
        (
            dict(configuration=config_text(opened=[])),
            "could not be seen holding a database file open",
        ),
        (dict(configuration=""), "could not all be read"),
        (dict(plugins=plugins_text(plugin_line("old", "<11"))), "do not support"),
        (dict(plugins=plugins_text(plugin_line("quiet", None))), "not established"),
        (dict(plugins=plugins_text(plugin_line("bad", raw="{"))), "not established"),
        (dict(plugins=plugins_text("unreadable broken")), "not established"),
        (dict(plugins=plugins_text(complete=False)), "could not be listed"),
        (dict(plugins=plugins_text("toomany -")), "could not be listed"),
        (dict(plugins=""), "could not be listed"),
        (dict(backups=backups_text(data_age=None)), "no nonempty regular database"),
        (
            dict(backups=backups_text(config_age=None)),
            "no nonempty regular configuration",
        ),
        (dict(backups=backups_text(data_age=90000)), "older than 24 hours"),
        (dict(backups=backups_text(version="11.6.13")), "installed version"),
        (dict(backups=backups_text(data_age=-3600)), "implausible"),
        (dict(backups=""), "could not be compared"),
        (dict(free_kib=1024), "bytes free"),
        (dict(free_kib=None), "could not report free space"),
        (dict(health=health_text(code="000")), "did not answer"),
        (dict(health=health_text(code="503", database="failing")), "not healthy"),
        (dict(health=health_text("11.6.13")), "not the installed release"),
        (dict(health=health_text(None)), "not the installed release"),
    ],
)
def test_anything_not_established_refuses_the_package_update(answers, needle):
    blockers = pre(**answers)
    assert any(needle in b["message"] for b in blockers), blockers


@pytest.mark.parametrize(
    "answers,needle",
    [
        (dict(locations="0 0"), "could not report where the repository resolves"),
        (dict(locations="3 1"), "resolves the offered revision outside"),
        (dict(installed_location="1 1"), "resolves the installed revision outside"),
        (
            dict(installed_location="0 0"),
            "could not report where the repository resolves the installed revision",
        ),
    ],
)
def test_an_rpm_repository_that_points_elsewhere_is_refused(answers, needle):
    blockers = pre("rpm", **answers)
    assert any(needle in b["message"] for b in blockers), blockers


def test_the_locations_asked_for_are_the_exact_installed_and_offered_revisions():
    script = commands("rpm")[6][2]
    assert "--location grafana-0:11.6.14-1.x86_64 " in script
    assert "--location 'grafana-0:11.6.14^security_04-1.x86_64' " in script
    for broken in (
        dict(installed_epoch=None),
        dict(offered_version="1;reboot"),
        dict(name="alloy"),
        dict(architecture=None),
    ):
        with pytest.raises(ValueError):
            commands("rpm", **broken)


def test_missing_checks_and_unreadable_versions_refuse():
    got = grafana.evaluate_pre_install(
        CFG,
        [],
        installed_version=INSTALLED,
        manager="apt",
        name="grafana",
        offered_version=OFFERED,
    )
    assert got[0]["code"] == grafana.CODE_PROBE_FAILED
    got = grafana.evaluate_pre_install(
        CFG,
        [""] * 6,
        installed_version=INSTALLED,
        manager="apt",
        name="grafana",
        offered_version="11.7.0~beta1",
    )
    assert "stable releases" in got[0]["message"]


def test_the_commands_are_read_only_and_print_no_secret():
    scripts = [a[2] for a in commands("rpm")]
    scripts += [
        a[2] for a in grafana.verification_argvs(CFG, manager="rpm", name="grafana")
    ]
    text = "\n".join(scripts)
    for word in (" rm ", " mv ", "systemctl start", "systemctl restart", "install "):
        assert word not in text
    assert "password" not in text.lower()


def test_a_runtime_path_that_is_not_plain_is_refused():
    broken = {**CFG, "runtime": {**CFG["runtime"], "config_file": "/etc/a b;c"}}
    with pytest.raises(ValueError):
        grafana.pre_install_argvs(broken, manager="apt")
    broken = {
        **CFG,
        "runtime": {**CFG["runtime"], "health_url": "http://example.com/x"},
    }
    with pytest.raises(ValueError):
        grafana.pre_install_argvs(broken, manager="apt")


# -- governed dispatch, installation record and verification ----------------------


def listing(installed=INSTALLED, offered=OFFERED, channel=STABLE):
    return policy_text("grafana", offered, GRAFANA_REPO, channel, installed=installed)


def checked_rpm(db, host):
    """An RPM server whose host check passed, ready to plan."""
    _, _ = official(db, host)
    return host_for(db, host)


def test_dispatch_checks_the_host_again_then_installs_the_exact_security_build(
    db, admin_user, grafana_host
):
    host = grafana_host("dnf")
    rec = checked_rpm(db, host)
    summary, row = execute(db, admin_user, host, "graf-ok", rec)
    assert summary.succeeded_count == 1 and row.state == "succeeded", row.error_details
    assert rec.installs == [
        ["dnf", "install", "-y", "grafana-0:11.6.14^security_04-1.x86_64"]
    ]
    # The artifact listing and seven more read-only checks ran again before the
    # one install.
    assert len([c for c in rec.calls if c[0] == "sh"]) == 8


def test_no_plan_can_be_made_before_the_host_check(db, admin_user, grafana_host):
    host = grafana_host("dnf")
    rpm_candidate(db, host)
    trust(db, origin="grafana", manager="rpm")
    got = discovery.validate_candidate(
        db, system_id=host.id, name="grafana", version="11.6.14^security_04-1"
    )
    assert got["valid"] is False
    assert any("host check" in b["message"] for b in got["blockers"])


@pytest.mark.parametrize(
    "answers",
    [
        dict(service=service_text(active="inactive"), health=health_text(code="000")),
        dict(plugins=plugins_text(plugin_line("old", "<11"))),
        dict(configuration=config_text(ini=["database.type mysql"])),
        dict(configuration=config_text(env=["database.path /srv/db/other.sqlite"])),
        dict(backups=backups_text(data_age=None)),
        dict(locations="1 1"),
        dict(installed_location="0 0"),
    ],
)
def test_dispatch_installs_nothing_when_a_requirement_no_longer_holds(
    db, admin_user, grafana_host, answers
):
    host = grafana_host("dnf")
    rec = checked_rpm(db, host)
    execution = start(db, admin_user, host, "graf-no")
    rec.answers = answers
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.installs == []


def test_dispatch_refuses_once_the_host_check_no_longer_counts(
    db, admin_user, grafana_host
):
    host = grafana_host("dnf")
    rec = checked_rpm(db, host)
    execution = start(db, admin_user, host, "graf-old")
    _age_checks(db, -timedelta(hours=25))
    rec.calls.clear()
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.calls == []
    assert row.error_details["code"] == "candidate_revalidation_failed"


def test_apt_dispatch_pins_the_exact_security_build(db, admin_user, grafana_host):
    host = grafana_host()
    candidate(db, host)
    rec = GrafanaHost(policy=listing())

    def update():
        check_host(db, host, transport=rec)
        rec.calls.clear()
        return execute(db, admin_user, host, "graf-apt", rec)

    trust(db, origin=GRAFANA_REPO)
    summary, row = update()
    assert summary.succeeded_count == 1, row.error_details
    # The installed files are listed first, then the package manager is asked.
    assert "PRAXIS_ARTIFACT_END" in rec.calls[0][2]
    assert rec.calls[1] == ["apt-cache", "policy", "--", "grafana:amd64"]
    assert rec.installs == [
        [
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            f"grafana:amd64={OFFERED}",
        ]
    ]
    assert len([c for c in rec.calls if c[0] == "sh"]) == 7


def test_dispatch_refuses_when_the_series_pin_is_gone(db, admin_user, grafana_host):
    host = grafana_host()
    candidate(db, host)
    trust(db, origin=GRAFANA_REPO)
    rec = GrafanaHost(policy=listing())

    def update():
        check_host(db, host, transport=rec)
        execution = start(db, admin_user, host, "graf-pin")
        rec.policy = policy_text(
            "grafana",
            OFFERED,
            GRAFANA_REPO,
            STABLE,
            installed=INSTALLED,
            candidate="13.3.2",
        )
        return run(db, admin_user, execution, rec)

    _, row = update()
    assert row.state == "failed" and rec.installs == []


@pytest.mark.parametrize(
    "locations,installs",
    [
        ("1 0", [["dnf", "install", "-y", "grafana-0:11.6.14^security_04-1.x86_64"]]),
        ("1 1", []),
    ],
)
def test_rpm_dispatch_installs_only_from_the_vendor_locations(
    db, admin_user, grafana_host, locations, installs
):
    host = grafana_host("dnf")
    rec = checked_rpm(db, host)
    execution = start(db, admin_user, host, "graf-rpm")
    rec.answers = dict(locations=locations)
    _, row = run(db, admin_user, execution, rec)
    assert rec.installs == installs, row.error_details
    assert row.state == ("succeeded" if installs else "failed")


@pytest.mark.parametrize(
    "progress",
    [
        "grafana                                         4.1 kB/s | 810  B     00:00    ",
        "grafana                                          12 MB/s |  38 MB     00:03",
        "grafana                                         ---  B/s |   0  B     00:00",
    ],
)
def test_a_repository_progress_line_is_never_read_as_a_server_update(
    db, grafana_host, progress
):
    """The vendor's repository id is the package name, and DNF can print its
    download progress inside the update listing."""
    host = grafana_host("dnf")
    inventory = "grafana\t11.6.14-1\tThu Dec  3 05:29:11 2026\t(none)\tx86_64\tgrafana-11.6.14-1.src.rpm\n"
    listing_text = (
        f"{progress}\nLast metadata expiration check: 0:00:49 ago.\n\n"
        "grafana.x86_64                  11.6.14^security_04-1             grafana\n"
    )
    svc, _ = _scan_service(
        db,
        inventory,
        listing_text,
        manager="dnf",
        origin="grafana\tx86_64\t0:11.6.14-1\tgrafana\n",
    )
    assert svc.scan_packages(host.id)["status"] == "success"
    pkg = db.query(Package).filter_by(system_id=host.id, name="grafana").one()
    rows = db.query(PackageUpdate).filter_by(package_id=pkg.id).all()
    assert [(r.available_version, r.origin_repo) for r in rows] == [
        ("11.6.14^security_04-1", "grafana")
    ]


def scan(db, host, installed, offered=None, policy=None):
    inventory = f"grafana\t{installed}\tinstall ok installed\tamd64\t\n"
    updates = (
        f"Listing...\ngrafana/stable {offered} amd64 [upgradable from: {installed}]\n"
        if offered
        else "Listing...\n"
    )
    svc, _ = _scan_service(db, inventory, updates, policy)
    assert svc.scan_packages(host.id)["status"] == "success"
    return db.query(Package).filter_by(system_id=host.id, name="grafana").one()


class _Answer:
    error = None
    exit_code = 0

    def __init__(self, stdout):
        self.stdout = stdout


def verify(db, host, outputs):
    answers = list(outputs)
    assert len(answers) == 4
    ran = []

    def run(_system, argv):
        ran.append(argv)
        return _Answer(answers.pop(0))

    result = discovery.verify_application(db, host, "grafana", run=run, actor={})
    # The verifier treats a runner error as an unanswered command, so the calls
    # are counted here.
    assert len(ran) == 4 and not answers
    return result


def governed_upgrade(db, admin_user, host):
    trust(db, origin=GRAFANA_REPO)
    scan(db, host, INSTALLED, OFFERED, listing())
    rec = GrafanaHost(policy=listing())

    def update():
        check_host(db, host, transport=rec)
        return execute(db, admin_user, host, "graf-gov", rec)

    summary, row = update()
    assert summary.succeeded_count == 1, row.error_details
    return scan(db, host, OFFERED)


def test_a_governed_upgrade_is_verified_and_records_the_installed_origin(
    db, admin_user, grafana_host
):
    import_records(db, "CVE-2026-33380")
    host = grafana_host()
    pkg = governed_upgrade(db, admin_user, host)
    assert pkg.install_origin_evidence is None
    before = discovery.describe_applications(db, host)[0]
    assert before["verification"]["state"] == "pending"
    verdict = verify(db, host, verification_outputs())
    assert verdict["state"] == "verified", verdict["checks"]
    assert verdict["running_version"] == OFFERED_RELEASE
    assert verdict["acquisition"] == {"state": "recorded", "repository": GRAFANA_REPO}
    assert pkg.install_origin_evidence == grafana.ACQUISITION_EVIDENCE
    item = discovery.describe_applications(db, host)[0]
    assert item["verification"]["state"] == "verified"
    identity = item["assessment"]["vendor"]["identity"]["installed"]
    assert identity["status"] == "official"
    assert identity["evidence"] == grafana.ACQUISITION_EVIDENCE
    event = (
        db.query(AuditEvent)
        .filter(AuditEvent.action == "third_party_application.verification_recorded")
        .order_by(AuditEvent.id.desc())
        .first()
    )
    assert event.target_id == "grafana"


def test_a_later_scan_at_another_revision_withdraws_the_record_for_good(
    db, admin_user, grafana_host
):
    host = grafana_host()
    governed_upgrade(db, admin_user, host)
    assert (
        verify(db, host, verification_outputs())["acquisition"]["state"] == "recorded"
    )
    scan(db, host, "11.6.14-03")
    scan(db, host, OFFERED)
    verdict = verify(db, host, verification_outputs())
    assert verdict["acquisition"]["state"] == "not_recorded"
    assert "at a later scan" in verdict["acquisition"]["reason"]


def test_verifying_a_hand_upgraded_apt_server_establishes_no_origin(db, grafana_host):
    host = grafana_host()
    trust(db, origin=GRAFANA_REPO)
    scan(db, host, INSTALLED, OFFERED, listing())
    pkg = scan(db, host, OFFERED)
    verdict = verify(db, host, verification_outputs())
    assert verdict["state"] == "verified", verdict["checks"]
    assert verdict["acquisition"]["state"] == "not_recorded"
    assert pkg.install_origin_evidence is None
    item = discovery.describe_applications(db, host)[0]
    assert item["assessment"]["vendor"]["identity"]["installed"]["status"] == "unknown"


# -- verification history belongs to one installation ------------------------------


def _verified(db, host, **kw):
    kw.setdefault("revision", INSTALLED)
    kw.setdefault("code", INSTALLED)
    got = verify(db, host, verification_outputs(**kw))
    assert got["state"] == "verified", got["checks"]


def _status(db, host):
    return discovery.describe_applications(db, host)[0]["verification"]


def _swap_edition(db, host, edition):
    pkg, upd = server_rows(db, host)
    db.delete(upd)
    db.delete(pkg)
    db.flush()
    candidate(db, host, edition=edition)


def test_a_change_of_edition_at_the_same_version_is_not_verified(db, grafana_host):
    host = grafana_host()
    candidate(db, host)
    _verified(db, host)
    assert _status(db, host)["state"] == "verified"
    _swap_edition(db, host, "enterprise")
    got = _status(db, host)
    assert got["state"] == "pending"
    assert "installed package changed" in got["reason"]
    # Returning to the earlier edition is a new installation too.
    _swap_edition(db, host, "oss")
    assert _status(db, host)["state"] == "pending"
    _verified(db, host)
    assert _status(db, host)["state"] == "verified"


def test_other_applications_checks_never_displace_or_stand_in(db, grafana_host):
    host = grafana_host()
    candidate(db, host)
    _verified(db, host)
    for index in range(25):
        emit(
            db,
            action="third_party_application.verification_recorded",
            target_system_id=host.id,
            target_kind="application",
            target_id="gitlab",
            context={"mapping_id": "gitlab", "state": "failed", "index": index},
        )
    assert _status(db, host)["state"] == "verified"
    other = grafana_host()
    candidate(db, other)
    assert _status(db, other)["state"] == "pending"


@pytest.mark.parametrize("missing", ["package", "package_id", "architecture"])
def test_a_record_that_does_not_name_the_installation_counts_for_nothing(
    db, grafana_host, missing
):
    host = grafana_host()
    candidate(db, host)
    _verified(db, host)
    event = (
        db.query(AuditEvent)
        .filter(AuditEvent.action == "third_party_application.verification_recorded")
        .one()
    )
    context = json.loads(event.context_json)
    del context[missing]
    event.context_json = json.dumps(context)
    db.flush()
    assert _status(db, host)["state"] == "pending"


def test_a_deployment_of_the_other_edition_is_what_has_to_be_checked(
    db, grafana_host, monkeypatch
):
    host = grafana_host()
    pkg, _ = candidate(db, host)
    _verified(db, host)
    deployed = {
        "package": "grafana-enterprise",
        "target": INSTALLED,
        "epoch": None,
        "architecture": "amd64",
        "at": datetime.utcnow(),
    }
    monkeypatch.setattr(
        grafana._APPLICATION,  # pylint: disable=protected-access
        "deployments",
        lambda *_a: deployed,
    )
    pkg.last_audited = deployed["at"] - timedelta(hours=1)
    db.flush()
    got = _status(db, host)
    assert got["state"] == "pending" and "was deployed after" in got["reason"]
    asked = []

    def answer(_system, argv):
        asked.append(argv[2])
        return _Answer("")

    result = discovery.verify_application(db, host, "grafana", run=answer, actor={})
    assert "grafana-enterprise" in asked[3]
    assert result["acquisition"]["state"] == "not_recorded"


def checks(result):
    return {c["id"]: c["status"] for c in result["checks"]}


def verdict(outputs, expected=OFFERED, manager="apt", **kw):
    return grafana.evaluate_verification(
        CFG, "11.6.14", outputs, expected_revision=expected, manager=manager, **kw
    )


def test_a_restarted_healthy_server_reporting_the_release_is_verified():
    got = verdict(verification_outputs())
    assert got["state"] == "verified", checks(got)
    assert got["running_version"] == OFFERED_RELEASE
    rpm = verdict(
        verification_outputs(revision="0:11.6.14^security_04-1", arch="x86_64"),
        expected="11.6.14^security_04-1",
        manager="rpm",
        expected_epoch=0,
    )
    assert rpm["state"] == "verified", checks(rpm)


def test_an_installed_package_that_is_not_running_fails():
    got = verdict(
        verification_outputs(
            service=service_text(active="inactive"), health=health_text(code="000")
        )
    )
    seen = checks(got)
    assert got["state"] == "failed"
    assert (
        seen["package_revision"] == "pass" and seen["installed_code_version"] == "pass"
    )
    assert seen["service_running"] == "fail" and seen["listener"] == "fail"
    assert seen["running_version"] == "unknown"


@pytest.mark.parametrize(
    "kwargs,failed",
    [
        (dict(health=health_text(INSTALLED)), "running_version"),
        (dict(started=999), "restarted_after_install"),
        (dict(health=health_text(OFFERED_RELEASE, "503", "failing")), "health"),
        (dict(code=INSTALLED, health=health_text(INSTALLED)), "installed_code_version"),
        (dict(revision=INSTALLED), "package_revision"),
        (dict(service=service_text(listen=("foreign",))), "listener"),
        (
            dict(service=service_text(exe="/usr/share/grafana/bin/grafana (deleted)")),
            "service_running",
        ),
    ],
)
def test_each_verification_failure_is_named(kwargs, failed):
    got = verdict(verification_outputs(**kwargs))
    assert got["state"] == "failed" and checks(got)[failed] == "fail", checks(got)


@pytest.mark.parametrize(
    "index,unknown",
    [
        (0, "service_running"),
        (1, "installed_code_version"),
        (2, "running_version"),
        (3, "package_revision"),
    ],
)
def test_a_check_that_could_not_run_leaves_verification_pending(index, unknown):
    outputs = verification_outputs()
    outputs[index] = ""
    got = verdict(outputs)
    assert got["state"] == "pending" and checks(got)[unknown] == "unknown", checks(got)


def test_a_file_version_alone_never_verifies():
    outputs = ["", verification_outputs()[1], "", ""]
    got = verdict(outputs)
    assert checks(got)["installed_code_version"] == "pass"
    assert got["state"] == "pending"


def test_verification_starts_pending_and_names_the_product(db, grafana_host):
    host = grafana_host()
    candidate(db, host)
    item = discovery.describe_applications(db, host)[0]
    assert item["verification"]["state"] == "pending"
    assert item["role"] == "server" and item["mapping_id"] == "grafana"
    empty = grafana.verification_status(db, host.id, None)
    assert empty == {
        "state": "not_applicable",
        "reason": "no Grafana server package is installed",
    }


def test_the_mapping_declares_what_the_assessor_does():
    summary = mappings.mapping_summary(DOC)
    assert summary["assessed"] is True
    assert DOC["upgrade_constraints"]["cross_series"] == "guided_only"
    assert {c: DOC["capabilities"][c]["status"] for c in mappings.CAPABILITIES} == {
        "detection": "supported",
        "guided_upgrade": "partial",
        "package_update": "partial",
        "verification": "partial",
    }


# -- the package manager's answer and refusals at dispatch ------------------------


def _unanswered(transport, matches):
    """``transport``, except that the commands ``matches`` names do not run."""

    class Unanswered:
        installs = property(lambda _self: transport.installs)

        def __call__(self, system, cmd):
            if matches(cmd):
                return dispatch.DispatchResult(exit_code=1, transport_name="fake")
            return transport(system, cmd)

    return Unanswered()


def _asks_offer(cmd):
    return cmd[:4] == ["dnf", "-q", "repoquery", "--upgrades"]


def _asks_backups(cmd):
    return any("PRAXIS_DATA" in part for part in cmd)


def _drifted(db, host, case):
    """The healthy host of the inventory with one thing changed on it."""
    answers = {
        "location_moved": dict(locations="1 1"),
        "backup_stale": dict(backups=backups_text(data_age=None)),
        "plugin": dict(plugins=plugins_text(plugin_line("old", "<11"))),
    }.get(case, {})
    transport = host_for(db, host, **answers)
    pkg, upd = server_rows(db, host)
    head = f"{pkg.name}\t{pkg.architecture}\t"
    offered = f"{head}0:{upd.available_version}"
    if case == "ambiguous":
        transport.rpm_offered = f"{offered}\tgrafana\n\n{offered}\tmirror\n\n"
    elif case == "cut_off":
        transport.rpm_offered = transport.rpm_offered.rstrip("\n")
    elif case == "unnamed_source":
        transport.rpm_offered += f"{offered}\t\n"
    elif case == "not_offered":
        transport.rpm_offered = ""
    elif case == "offered_elsewhere":
        transport.rpm_offered = f"{offered}\tmirror\n\n"
    elif case == "installed_origin_moved":
        transport.rpm_origin = f"{head}0:{pkg.installed_version}\tmirror\n\n"
    elif case == "installed_changed":
        transport.rpm_installed = f"{head}(none)\t11.6.13-1\n"
    elif case == "offer_unanswered":
        return _unanswered(transport, _asks_offer)
    elif case == "backup_unanswered":
        return _unanswered(transport, _asks_backups)
    return transport


def _claimable(db, grafana_host):
    """An RPM host that, with its first installation's origin stood in, is claimed
    and planned for CVE-2026-33380."""
    import_records(db, "CVE-2026-33380")
    host = grafana_host("dnf")
    pkg, upd = official(db, host)
    got = rpm_assessed(db, pkg, upd, host)
    assert got["fix_claim"]["cves"] == ["CVE-2026-33380"]
    assert got["route"] == grafana.ROUTE_PACKAGE
    return host, pkg, upd


def _answers_of(assessment):
    return {c["id"]: c["status"] for c in assessment["host_check"]["checks"]}


def _planable(db, host, upd):
    return discovery.validate_candidate(
        db, system_id=host.id, name="grafana", version=upd.available_version
    )["valid"]


@pytest.mark.parametrize(
    "case,answer",
    [
        ("ambiguous", "fail"),
        ("cut_off", "unknown"),
        ("unnamed_source", "unknown"),
        ("not_offered", "fail"),
        ("offer_unanswered", "unknown"),
        ("offered_elsewhere", "fail"),
        ("installed_origin_moved", "fail"),
        ("installed_changed", "fail"),
    ],
)
def test_an_unconfirmed_offer_withdraws_the_claim_whatever_the_locations_show(
    db, grafana_host, case, answer
):
    host, pkg, upd = _claimable(db, grafana_host)
    check_host(db, host, transport=_drifted(db, host, case))
    got = rpm_assessed(db, pkg, upd, host)
    seen = _answers_of(got)
    assert seen["package_manager_offer"] == answer, got["host_check"]
    assert seen["installed_location"] == seen["offered_location"] == "pass"
    assert got["vendor"]["identity"]["offered"]["status"] == "unconfirmed"
    assert got["vendor"]["claimed"] is False and got["fix_claim"] is None
    assert cves(got["vendor"]["findings"]) == ["CVE-2026-33380"]
    assert got["route"] == grafana.ROUTE_GUIDED
    assert _planable(db, host, upd) is False


@pytest.mark.parametrize("case", ["backup_stale", "backup_unanswered", "plugin"])
def test_another_unmet_requirement_leaves_established_provenance_its_claim(
    db, grafana_host, case
):
    host, pkg, upd = _claimable(db, grafana_host)
    check_host(db, host, transport=_drifted(db, host, case))
    got = rpm_assessed(db, pkg, upd, host)
    assert got["host_check"]["state"] != "passed"
    seen = _answers_of(got)
    assert seen["package_manager_offer"] == "pass", got["host_check"]
    assert seen["installed_location"] == seen["offered_location"] == "pass"
    assert got["fix_claim"]["cves"] == ["CVE-2026-33380"]
    assert got["route"] == grafana.ROUTE_GUIDED
    assert _planable(db, host, upd) is False


@pytest.mark.parametrize(
    "case,claim_kept,route",
    [
        ("ambiguous", False, "guided_upgrade"),
        ("cut_off", False, "guided_upgrade"),
        ("offer_unanswered", False, "guided_upgrade"),
        ("installed_origin_moved", False, "guided_upgrade"),
        ("location_moved", False, "blocked"),
        ("backup_stale", True, "guided_upgrade"),
        ("backup_unanswered", True, "guided_upgrade"),
        ("plugin", True, "guided_upgrade"),
    ],
)
def test_what_dispatch_refused_stands_until_a_fresh_check_passes(
    db, admin_user, grafana_host, case, claim_kept, route
):
    host, pkg, upd = _claimable(db, grafana_host)
    execution = start(db, admin_user, host, f"graf-drift-{case}")
    transport = _drifted(db, host, case)
    summary, row = run(db, admin_user, execution, transport)
    assert summary.failed_count == 1 and row.state == "failed", row.error_details
    assert row.error_details["code"] == "candidate_revalidation_failed"
    assert transport.installs == []

    got = rpm_assessed(db, pkg, upd, host)
    assert got["host_check"]["state"] in ("failed", "unknown"), got["host_check"]
    assert got["route"] == route, got["blockers"]
    assert bool(got["fix_claim"]) is claim_kept, got["vendor"]["reason"]
    assert _planable(db, host, upd) is False
    latest = (
        db.query(AuditEvent)
        .filter(AuditEvent.action == "third_party_application.host_check_recorded")
        .order_by(AuditEvent.id.desc())
        .first()
    )
    context = json.loads(latest.context_json)
    assert context["source"] == "dispatch" and latest.outcome == "failure"
    assert latest.actor_user_id == admin_user.id

    assert check_host(db, host)["state"] == "passed"
    after = rpm_assessed(db, pkg, upd, host)
    assert after["route"] == grafana.ROUTE_PACKAGE and after["fix_claim"]
    assert _planable(db, host, upd) is True


def test_an_old_refusal_still_stands_but_is_no_evidence_of_provenance(
    db, admin_user, grafana_host
):
    host, pkg, upd = _claimable(db, grafana_host)
    execution = start(db, admin_user, host, "graf-old-refusal")
    run(db, admin_user, execution, _drifted(db, host, "backup_stale"))
    _age_checks(db, -timedelta(hours=25))
    got = rpm_assessed(db, pkg, upd, host)
    check = got["host_check"]
    assert check["state"] == "failed" and "older than" in check["reason"]
    assert check["expires_at"] is None
    seen = _answers_of(got)
    assert seen["recovery_readiness"] == "fail"
    assert seen["package_manager_offer"] == "unknown"
    assert seen["offered_location"] == "unknown"
    assert got["fix_claim"] is None and got["route"] == grafana.ROUTE_GUIDED


def test_a_check_that_began_before_a_refusal_does_not_clear_it(db, grafana_host):
    host, pkg, upd = _claimable(db, grafana_host)
    transport = host_for(db, host)
    refused = []

    def while_dispatch_refuses(system, cmd):
        if not refused:
            refused.append(True)
            grafana.record_dispatch_refusal(
                system=host,
                binding=grafana.host_check_binding(
                    pkg, upd, manager="rpm", edition_id="oss"
                ),
                state="failed",
                checks=[{"id": "database", "status": "fail", "detail": "moved"}],
                actor={},
            )
        return transport(system, cmd)

    checked = check_host(db, host, transport=while_dispatch_refuses)
    assert checked["state"] == "passed"
    got = rpm_assessed(db, pkg, upd, host)
    assert got["host_check"]["state"] == "failed"
    assert got["route"] == grafana.ROUTE_GUIDED and got["fix_claim"] is None
    assert checked["assessment"]["host_check"]["state"] == "failed"
    assert check_host(db, host)["state"] == "passed"
    assert rpm_assessed(db, pkg, upd, host)["route"] == grafana.ROUTE_PACKAGE


def test_an_apt_refusal_at_dispatch_is_recorded_too(db, admin_user, grafana_host):
    host = grafana_host()
    pkg, upd = candidate(db, host)
    trust(db, origin=GRAFANA_REPO)

    def refused():
        check_host(db, host)
        execution = start(db, admin_user, host, "graf-apt-refused")
        return run(db, admin_user, execution, _drifted(db, host, "backup_stale"))

    _, row = refused()
    assert row.state == "failed", row.error_details
    got = assessed(db, pkg, upd, host)
    assert got["host_check"]["state"] == "failed"
    assert _answers_of(got)["recovery_readiness"] == "fail"
    assert _answers_of(got)["package_manager_offer"] == "pass"


@pytest.fixture
def committed_host(test_engine, monkeypatch):
    """A committed RPM host on connections of its own, removed afterwards, so that
    what survives a rollback can be observed."""
    sessions = sessionmaker(bind=test_engine, autoflush=False, expire_on_commit=False)
    monkeypatch.setattr(governed, "SessionLocal", sessions)
    setup = sessions()
    made = []

    def add(row):
        setup.add(row)
        setup.flush()
        made.append(row)
        return row

    user = add(
        User(
            username="pra463-committed",
            email="pra463-committed@example.com",
            hashed_password="x",
        )
    )
    distro = add(
        Distro(
            name="PRA463 committed",
            version="9",
            release_date=date(2022, 5, 17),
            end_of_life_date=date(2099, 5, 31),
        )
    )
    group = add(Group(name="pra463 committed", description="t"))
    cred = add(
        Credential(
            name="pra463-committed-cred",
            auth_method="password",
            username="root",
            vault_path="x",
        )
    )
    host = add(
        System(
            hostname="pra463-committed.example.com",
            ip_address=unique_test_ip(),
            distro_id=distro.id,
            os_version="9",
            status="Active",
            group_id=group.id,
            credentials_id=cred.id,
        )
    )
    declare_instances(setup, host, user)
    rpm_candidate(setup, host)
    entry = trust(setup, origin="grafana", manager="rpm")
    setup.commit()
    try:
        yield sessions, host.id
    finally:
        setup.rollback()
        for model in (PackageUpdate, Package):
            setup.query(model).filter(model.system_id == host.id).delete()
        setup.query(AuditEvent).filter(AuditEvent.target_system_id == host.id).delete()
        tags = list(host.tags)
        host.tags[:] = []
        setup.flush()
        for row in tags:
            setup.delete(row)
        setup.query(AuditEvent).filter(
            AuditEvent.target_kind == "update_origin_trust",
            AuditEvent.target_id == str(entry.id),
        ).delete()
        setup.query(UpdateOriginTrust).filter(UpdateOriginTrust.id == entry.id).delete()
        for row in reversed(made):
            setup.delete(row)
            setup.flush()
        setup.commit()
        setup.close()


def test_a_refusal_survives_the_rollback_of_its_dispatch(committed_host):
    sessions, host_id = committed_host
    working = sessions()
    host = working.get(System, host_id)
    assert check_host(working, host)["state"] == "passed"
    pkg, upd = server_rows(working, host)
    snap = discovery.candidate_snapshot(
        discovery.assess_candidate(origins.list_trusts(working), pkg, upd, system=host)
    )
    row = PatchUpdatePlanSelectedPackage(
        package_name=pkg.name,
        available_version_snapshot=upd.available_version,
        details={"policy_path": "repository", "candidates": [snap]},
    )
    # Work of the dispatch that is lost with its transaction.
    host.os_version = "lost"
    working.flush()
    failures, _ = dispatch._revalidate_candidates(
        working,
        system=host,
        selected_packages=[row],
        dispatch_callable=_drifted(working, host, "backup_stale"),
        actor={},
    )
    assert failures, "the stale backup must refuse the install"
    working.rollback()
    working.close()

    fresh = sessions()
    try:
        host = fresh.get(System, host_id)
        assert host.os_version == "9"
        pkg, upd = server_rows(fresh, host)
        got = discovery.assess_candidate(
            origins.list_trusts(fresh), pkg, upd, system=host
        )["application"]["assessment"]
        assert got["host_check"]["state"] == "failed"
        assert _answers_of(got)["recovery_readiness"] == "fail"
        assert got["route"] == grafana.ROUTE_GUIDED
        assert (
            discovery.validate_candidate(
                fresh, system_id=host_id, name=pkg.name, version=upd.available_version
            )["valid"]
            is False
        )
    finally:
        fresh.close()


# -- RPM answers that are only partly whole ---------------------------------------

# Stands in for dnf on PATH: it prints the address of the file asked for and then
# exits as told, as a lookup that fails part way does.
_FAKE_DNF = """#!/bin/sh
for last; do :; done
case "$last" in
  *security_04*) status=${OFFERED_EXIT:-0}; base=${OFFERED_BASE:-$VENDOR} ;;
  *) status=${INSTALLED_EXIT:-0}; base=$VENDOR ;;
esac
echo 'grafana                          12 MB/s |  38 MB     00:03'
echo "${base}RPMS/$last.rpm"
exit "$status"
"""


def _real_lookup(tmp_path, transport, **dnf):
    """``transport``, except that the location lookup the product builds really
    runs in a shell, against a dnf that behaves as ``dnf`` says."""
    fake = tmp_path / "dnf"
    fake.write_text(_FAKE_DNF)
    fake.chmod(0o755)
    env = {
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "VENDOR": CFG["rpm_location_base"],
        **{key.upper(): str(value) for key, value in dnf.items()},
    }

    class Lookup:
        installs = property(lambda _self: transport.installs)

        def __call__(self, system, cmd):
            if not any("PRAXIS_LOCATIONS" in part for part in cmd):
                return transport(system, cmd)
            done = subprocess.run(
                cmd, env=env, capture_output=True, text=True, timeout=30, check=False
            )
            return dispatch.DispatchResult(
                exit_code=done.returncode, stdout=done.stdout, transport_name="fake"
            )

    return Lookup()


_FAILED_LOOKUPS = [
    (dict(installed_exit=1), ["installed_location"]),
    (dict(offered_exit=1), ["offered_location"]),
    (
        dict(installed_exit=1, offered_exit=1),
        ["installed_location", "offered_location"],
    ),
    (dict(offered_exit=137), ["offered_location"]),
]


def _assert_no_claim_or_plan(db, host, pkg, upd):
    got = rpm_assessed(db, pkg, upd, host)
    assert got["vendor"]["claimed"] is False and got["fix_claim"] is None
    assert got["vendor"]["identity"]["verified"] is False
    assert cves(got["vendor"]["findings"]) == ["CVE-2026-33380"]
    assert got["route"] == grafana.ROUTE_GUIDED, got["blockers"]
    assert _planable(db, host, upd) is False
    return got


def _assert_claimed_and_planable(db, host, pkg, upd):
    got = rpm_assessed(db, pkg, upd, host)
    assert got["host_check"]["state"] == "passed", got["host_check"]
    assert got["fix_claim"]["cves"] == ["CVE-2026-33380"]
    assert got["route"] == grafana.ROUTE_PACKAGE
    assert _planable(db, host, upd) is True


@pytest.mark.parametrize("dnf,failed", _FAILED_LOOKUPS)
def test_a_failed_location_lookup_that_named_the_vendor_is_no_answer(
    db, grafana_host, tmp_path, dnf, failed
):
    host, pkg, upd = _claimable(db, grafana_host)
    checked = check_host(
        db, host, transport=_real_lookup(tmp_path, host_for(db, host), **dnf)
    )
    assert checked["state"] == "unknown", checked["checks"]
    got = _assert_no_claim_or_plan(db, host, pkg, upd)
    seen = _answers_of(got)
    for ident in ("installed_location", "offered_location"):
        assert seen[ident] == ("unknown" if ident in failed else "pass"), seen
    assert seen["package_manager_offer"] == "pass"


def test_a_successful_location_lookup_is_claimed_and_planable(
    db, grafana_host, tmp_path
):
    host, pkg, upd = _claimable(db, grafana_host)
    check_host(db, host, transport=_real_lookup(tmp_path, host_for(db, host)))
    _assert_claimed_and_planable(db, host, pkg, upd)


def test_an_address_elsewhere_blocks_even_when_the_lookup_failed(
    db, grafana_host, tmp_path
):
    host, pkg, upd = _claimable(db, grafana_host)
    transport = _real_lookup(
        tmp_path,
        host_for(db, host),
        offered_exit=1,
        offered_base="https://mirror.example.com/",
    )
    check_host(db, host, transport=transport)
    got = rpm_assessed(db, pkg, upd, host)
    assert _answers_of(got)["offered_location"] == "fail"
    assert got["route"] == grafana.ROUTE_BLOCKED and got["fix_claim"] is None
    assert _planable(db, host, upd) is False


@pytest.mark.parametrize("dnf,failed", _FAILED_LOOKUPS)
def test_dispatch_refuses_a_failed_location_lookup_until_a_fresh_one_succeeds(
    db, admin_user, grafana_host, tmp_path, dnf, failed
):
    host, pkg, upd = _claimable(db, grafana_host)
    execution = start(db, admin_user, host, "graf-lookup-failed")
    transport = _real_lookup(tmp_path, host_for(db, host), **dnf)
    _, row = run(db, admin_user, execution, transport)
    assert row.state == "failed" and transport.installs == [], row.error_details
    got = _assert_no_claim_or_plan(db, host, pkg, upd)
    assert {k for k, v in _answers_of(got).items() if v == "unknown"} == set(failed)
    check_host(db, host, transport=_real_lookup(tmp_path, host_for(db, host)))
    _assert_claimed_and_planable(db, host, pkg, upd)


def test_dispatch_installs_after_a_successful_real_location_lookup(
    db, admin_user, grafana_host, tmp_path
):
    host, _pkg, _upd = _claimable(db, grafana_host)
    execution = start(db, admin_user, host, "graf-lookup-ok")
    transport = _real_lookup(tmp_path, host_for(db, host))
    _, row = run(db, admin_user, execution, transport)
    assert row.state == "succeeded", row.error_details
    assert len(transport.installs) == 1


def _also_offered(db, host, *rows):
    """The healthy host whose upgrade listing carries further rows, each given as
    ``(name, architecture, epoch and version, repository)``; None keeps the
    installed package's name or architecture and the offered version."""
    transport = host_for(db, host)
    pkg, upd = server_rows(db, host)
    for name, arch, revision, repo in rows:
        transport.rpm_offered += "\t".join(
            (
                name or pkg.name,
                arch or pkg.architecture,
                revision.format(upd.available_version),
                repo,
            )
        )
        transport.rpm_offered += "\n"
    return transport


_UNREADABLE_EPOCHS = [
    "(none):{}",
    "?:{}",
    ":{}",
    "{}",
    "0x:{}",
    "-1:{}",
    "0:0:{}",
]


@pytest.mark.parametrize("revision", _UNREADABLE_EPOCHS)
@pytest.mark.parametrize("repo", ["mirror", "grafana", ""])
def test_an_unreadable_epoch_on_a_possible_other_source_is_no_answer(
    db, grafana_host, revision, repo
):
    host, pkg, upd = _claimable(db, grafana_host)
    transport = _also_offered(db, host, (None, None, revision, repo))
    checked = check_host(db, host, transport=transport)
    assert checked["state"] == "unknown", checked["checks"]
    got = _assert_no_claim_or_plan(db, host, pkg, upd)
    seen = _answers_of(got)
    assert seen["package_manager_offer"] == "unknown", got["host_check"]
    assert seen["installed_location"] == seen["offered_location"] == "pass"


@pytest.mark.parametrize("revision", _UNREADABLE_EPOCHS)
def test_dispatch_refuses_an_unreadable_epoch_until_a_fresh_whole_answer(
    db, admin_user, grafana_host, revision
):
    host, pkg, upd = _claimable(db, grafana_host)
    execution = start(db, admin_user, host, "graf-epoch")
    transport = _also_offered(db, host, (None, None, revision, "mirror"))
    _, row = run(db, admin_user, execution, transport)
    assert row.state == "failed" and transport.installs == [], row.error_details
    got = _assert_no_claim_or_plan(db, host, pkg, upd)
    assert _answers_of(got)["package_manager_offer"] == "unknown"
    check_host(db, host)
    _assert_claimed_and_planable(db, host, pkg, upd)


@pytest.mark.parametrize(
    "row",
    [
        # The same source listed twice.
        (None, None, "0:{}", "grafana"),
        # Readably another revision.
        (None, None, "1:{}", "mirror"),
        # Unreadable, but not about this name, architecture and version.
        (None, "aarch64", "(none):{}", "mirror"),
        (None, None, "(none):11.6.13-1", "mirror"),
        ("grafana-enterprise", None, "(none):{}", "mirror"),
    ],
)
def test_rows_that_cannot_be_another_source_leave_a_whole_answer(
    db, admin_user, grafana_host, row
):
    host, pkg, upd = _claimable(db, grafana_host)
    check_host(db, host, transport=_also_offered(db, host, row))
    _assert_claimed_and_planable(db, host, pkg, upd)
    execution = start(db, admin_user, host, "graf-whole")
    transport = _also_offered(db, host, row)
    _, done = run(db, admin_user, execution, transport)
    assert done.state == "succeeded", done.error_details
    assert len(transport.installs) == 1
