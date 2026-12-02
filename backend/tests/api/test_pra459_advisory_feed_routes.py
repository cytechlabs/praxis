"""PRA-459 - advisory feed routes.

Covers authorization (admin configures, admin/maintainer syncs, authenticated
users read), route ordering against ``/{advisory_id}``, the background "Sync
now" contract (accepted, already running, disabled, offline), the activity-menu
assessment summary, operator-visible freshness, and offline import of a real
CSAF document.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from app.api.routes import patch_advisory_feeds as feed_routes
from app.db.models import PatchAdvisoryFeedRun
from app.services.advisory_feeds import sync as feed_sync
from app.services.patch_advisory_service import SOURCE_KIND_REDHAT_UPDATEINFO

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "advisory_feeds"
BASE = "/patch/advisories/feeds"


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE", raising=False)
    monkeypatch.setattr(feed_sync, "safe_emit", lambda **kw: None)


@pytest.fixture
def queued(monkeypatch):
    calls = []
    monkeypatch.setattr(
        feed_routes,
        "start_background_sync",
        lambda kind, **kw: calls.append((kind, kw)),
    )
    return calls


def _login(client, user):
    res = client.post(
        "/auth/login", data={"username": user.username, "password": "testpass123"}
    )
    assert res.status_code == 200, res.text
    client.headers.update({"Authorization": f"Bearer {res.json()['access_token']}"})
    return client


def test_feed_routes_are_not_shadowed_by_the_advisory_id_route(authed_client):
    res = authed_client.get(BASE)
    assert res.status_code == 200, res.text
    kinds = {s["source_kind"] for s in res.json()["sources"]}
    assert kinds == {
        "debian_security",
        "ubuntu_usn",
        "redhat_updateinfo",
        "cisa_kev",
        "cve_list_v5",
    }
    # The literal segments still reach their own handlers, never a 422 on int().
    assert authed_client.get(f"{BASE}/runs").status_code == 200
    assert authed_client.get("/patch/advisories/assessment").status_code == 200
    assert authed_client.get("/patch/advisories/counts").status_code == 200
    assert authed_client.get("/patch/advisories/999999").status_code == 404


def test_list_reports_disabled_defaults_and_expected_schedule(authed_client):
    body = authed_client.get(BASE).json()
    assert body["offline"] is False
    source = {s["source_kind"]: s for s in body["sources"]}["debian_security"]
    assert source["enabled"] is False and source["freshness"]["state"] == "disabled"
    assert source["schedule"]["expected_every_hours"] == 24
    assert source["freshness"]["stale_after_hours"] == 48
    assert source["last_success_at"] is None and source["last_error"] is None
    assert source["scope"]["releases"] == ["bookworm", "trixie"]
    assert source["counts"] == {"advisories": 0, "withdrawn": 0}


def test_admin_enables_and_scopes_a_feed(authed_client):
    res = authed_client.put(
        f"{BASE}/ubuntu_usn",
        json={"enabled": True, "interval_hours": 6, "scope": {"releases": ["noble"]}},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["enabled"] is True and body["interval_hours"] == 6
    assert body["scope"]["releases"] == ["noble"]
    assert body["freshness"]["state"] == "never"
    assert body["freshness"]["stale_after_hours"] == 12
    assert body["freshness"]["deadline_at"] is not None


@pytest.mark.parametrize(
    "payload",
    [
        {"interval_hours": 0},
        {"interval_hours": 500},
        {"scope": {"releases": ["../x"]}},
        {"scope": {"options": {"base_url": "http://plain.example"}}},
        {"scope": {"unknown": 1}},
    ],
)
def test_invalid_configuration_is_rejected(authed_client, payload):
    res = authed_client.put(f"{BASE}/ubuntu_usn", json=payload)
    assert res.status_code == 422


def test_unknown_feed_is_404(authed_client):
    assert authed_client.get(f"{BASE}/nope").status_code == 404
    assert authed_client.put(f"{BASE}/nope", json={"enabled": True}).status_code == 404
    assert authed_client.post(f"{BASE}/nope/sync").status_code == 404


def test_only_admin_may_configure_but_maintainer_may_sync(
    client, db, admin_user, maintainer_user, auditor_user, queued
):
    _login(client, admin_user)
    client.put(f"{BASE}/debian_security", json={"enabled": True})

    _login(client, maintainer_user)
    assert (
        client.put(f"{BASE}/debian_security", json={"enabled": False}).status_code
        == 403
    )
    sync = client.post(f"{BASE}/debian_security/sync")
    assert sync.status_code == 202 and sync.json()["accepted"] is True
    assert client.get(BASE).status_code == 200

    _login(client, auditor_user)
    assert client.post(f"{BASE}/debian_security/sync").status_code == 403
    assert (
        client.put(f"{BASE}/debian_security", json={"enabled": False}).status_code
        == 403
    )
    assert client.get(BASE).status_code == 200  # read-only access


def test_unauthenticated_requests_are_refused(client):
    for method, path in (
        ("get", BASE),
        ("get", f"{BASE}/runs"),
        ("put", f"{BASE}/ubuntu_usn"),
        ("post", f"{BASE}/ubuntu_usn/sync"),
        ("get", "/patch/advisories/assessment"),
    ):
        assert getattr(client, method)(path).status_code == 401, (method, path)


def test_sync_now_queues_a_background_refresh_with_the_actor(
    authed_client, admin_user, queued
):
    authed_client.put(f"{BASE}/debian_security", json={"enabled": True})
    res = authed_client.post(f"{BASE}/debian_security/sync")
    assert res.status_code == 202
    assert res.json() == {
        "accepted": True,
        "already_running": False,
        "source_kind": "debian_security",
        "run_id": None,
    }
    kind, kwargs = queued[0]
    assert kind == "debian_security"
    assert kwargs["trigger"] == "manual"
    assert kwargs["actor_user_id"] == admin_user.id


def test_sync_now_reports_a_refresh_already_running_without_queuing(
    authed_client, db, queued
):
    authed_client.put(f"{BASE}/debian_security", json={"enabled": True})
    source = feed_sync.get_source(db, "debian_security")
    now = datetime.utcnow()
    run = PatchAdvisoryFeedRun(
        source_id=source.id,
        trigger="scheduled",
        status="running",
        started_at=now,
        heartbeat_at=now,
    )
    db.add(run)
    db.commit()
    res = authed_client.post(f"{BASE}/debian_security/sync")
    assert res.status_code == 202
    assert res.json()["already_running"] is True and res.json()["accepted"] is False
    assert res.json()["run_id"] == run.id
    assert queued == []
    listing = {s["source_kind"]: s for s in authed_client.get(BASE).json()["sources"]}
    assert listing["debian_security"]["running_run_id"] == run.id


def test_sync_now_is_refused_for_a_disabled_feed(authed_client, queued):
    res = authed_client.post(f"{BASE}/ubuntu_usn/sync")
    assert res.status_code == 409 and "disabled" in res.json()["detail"]
    assert queued == []


def test_sync_now_in_offline_mode_is_refused_and_recorded(
    authed_client, monkeypatch, queued
):
    authed_client.put(f"{BASE}/ubuntu_usn", json={"enabled": True})
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    res = authed_client.post(f"{BASE}/ubuntu_usn/sync")
    assert res.status_code == 409 and "offline" in res.json()["detail"]
    assert queued == []
    runs = authed_client.get(
        f"{BASE}/runs", params={"source_kind": "ubuntu_usn"}
    ).json()
    assert [r["status"] for r in runs] == ["skipped_offline"]
    assert authed_client.get(BASE).json()["offline"] is True


def test_runs_endpoint_validates_filters(authed_client):
    assert (
        authed_client.get(f"{BASE}/runs", params={"source_kind": "x"}).status_code
        == 404
    )
    assert authed_client.get(f"{BASE}/runs", params={"limit": 0}).status_code == 422
    assert authed_client.get(f"{BASE}/runs", params={"limit": 201}).status_code == 422


def test_status_exposes_last_success_staleness_and_errors(authed_client, db):
    authed_client.put(f"{BASE}/ubuntu_usn", json={"enabled": True, "interval_hours": 1})
    source = feed_sync.get_source(db, "ubuntu_usn")
    source.last_success_at = datetime.utcnow() - timedelta(hours=5)
    source.last_source_timestamp = datetime(2026, 11, 30, 13, 17, 59)
    source.last_revision = "noble=2026-11-30T13:17:59"
    source.last_status = "failed"
    source.last_error = "publisher answered HTTP 503 after 3 attempts"
    source.advisory_count = 7
    db.commit()
    body = authed_client.get(f"{BASE}/ubuntu_usn").json()
    assert (
        body["freshness"]["state"] == "stale" and body["freshness"]["overdue"] is True
    )
    assert body["last_error"].startswith("publisher answered HTTP 503")
    assert body["last_revision"] == "noble=2026-11-30T13:17:59"
    assert body["last_source_timestamp"].startswith("2026-11-30T13:17:59")
    assert body["counts"]["advisories"] == 7


def test_assessment_summary_for_the_activity_menu(authed_client, db):
    authed_client.put(f"{BASE}/redhat_updateinfo", json={"enabled": True})
    body = authed_client.get("/patch/advisories/assessment").json()
    assert set(body) >= {
        "hosts_total",
        "hosts_assessed",
        "hosts_affected",
        "hosts_unknown",
        "findings",
        "awaiting_vendor_fix",
        "coverage_ratio",
        "last_assessment_at",
        "feeds",
    }
    assert set(body["findings"]) == {"applicable", "fixed", "not_applicable", "unknown"}
    feeds = {f["source_kind"]: f for f in body["feeds"]}
    assert feeds["redhat_updateinfo"]["enabled"] is True
    assert feeds["redhat_updateinfo"]["freshness_state"] == "never"
    assert feeds["debian_security"]["freshness_state"] == "disabled"


# -- offline import of a real publisher document ---------------------------------


def test_offline_import_accepts_a_real_csaf_document(authed_client, monkeypatch):
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    doc = json.loads((FIX / "rhsa-2024_2290.csaf.json").read_text())
    res = authed_client.post(
        "/patch/advisories/imports",
        json={"source_kind": SOURCE_KIND_REDHAT_UPDATEINFO, "payload": doc},
    )
    assert res.status_code == 201, res.text
    assert res.json()["outcomes"][0]["action"] == "imported"
    listing = authed_client.get(
        "/patch/advisories", params={"source_kind": "redhat_updateinfo"}
    ).json()
    row = [a for a in listing if a["source_advisory_id"] == "RHSA-2024:2290"][0]
    assert row["origin"] == "manual" and row["source_revision"] == "3"
    detail = authed_client.get(f"/patch/advisories/{row['id']}").json()
    mutt = [
        f
        for f in detail["fixed_packages"]
        if f["arch"] == "x86_64" and f["package_name"] == "mutt"
    ][0]
    assert mutt["fixed_version"] == "5:2.2.6-2.el9" and mutt["distro_release"] == "9.4"
    assert mutt["vendor_state"] == "fixed" and mutt["package_kind"] == "binary"


def test_import_of_a_csaf_document_without_rhel_targets_is_a_422(authed_client):
    doc = json.loads((FIX / "rhsa-2023_0540_non_rhel.csaf.json").read_text())
    res = authed_client.post(
        "/patch/advisories/imports",
        json={"source_kind": SOURCE_KIND_REDHAT_UPDATEINFO, "payload": doc},
    )
    assert (
        res.status_code == 422
        and "no standard RHEL package target" in res.json()["detail"]
    )


def test_legacy_updateinfo_import_shape_still_works(authed_client):
    res = authed_client.post(
        "/patch/advisories/imports",
        json={
            "source_kind": SOURCE_KIND_REDHAT_UPDATEINFO,
            "payload": {
                "id": "RHSA-2024:1234",
                "type": "security",
                "severity": "Important",
                "title": "legacy",
                "release": "9",
                "packages": [{"name": "openssl", "version": "3.0.7-25.el9_3"}],
            },
        },
    )
    assert res.status_code == 201, res.text


def test_withdrawn_advisories_are_hidden_unless_requested(authed_client, db):
    authed_client.post(
        "/patch/advisories/imports",
        json={
            "source_kind": "ubuntu_usn",
            "payload": {
                "id": "USN-5-1",
                "title": "t",
                "release_packages": {"noble": [{"name": "a", "version": "1"}]},
            },
        },
    )
    from app.db.models import PatchAdvisory

    row = db.query(PatchAdvisory).filter_by(source_advisory_id="USN-5-1").one()
    row.withdrawn_at = datetime.utcnow()
    row.withdrawn_reason = "withdrawn by the publisher"
    db.commit()
    ids = lambda **p: {
        a["source_advisory_id"]
        for a in authed_client.get("/patch/advisories", params=p).json()
    }  # noqa: E731
    assert "USN-5-1" not in ids()
    assert "USN-5-1" in ids(status="withdrawn")
    assert "USN-5-1" in ids(status="all")
    assert (
        authed_client.get("/patch/advisories", params={"status": "bogus"}).status_code
        == 422
    )


# -- per-host evidence ---------------------------------------------------------------


def test_host_advisory_rows_carry_separate_vendor_repository_and_installed_evidence(
    authed_client, db, seed_distro
):
    from app.db.models import (
        Credential,
        Group,
        HostFacts,
        Package,
        PackageUpdate,
        System,
    )
    from tests.conftest import unique_test_ip

    group = Group(name="pra459-host-evidence", description="t")
    cred = Credential(
        name="pra459-host-cred", auth_method="password", username="root", vault_path="x"
    )
    db.add_all([group, cred])
    db.commit()
    system = System(
        hostname="evidence.example",
        ip_address=unique_test_ip(),
        distro_id=seed_distro.id,
        os_version="9.4",
        status="Active",
        group_id=group.id,
        credentials_id=cred.id,
        update_listing_state="fresh",
        update_listing_observed_at=datetime.utcnow(),
    )
    db.add(system)
    db.commit()
    db.add(
        HostFacts(
            system_id=system.id,
            schema_version=1,
            collected_at=datetime.utcnow(),
            source_transport="agent",
            distro_id_facts="rhel",
            distro_release="9.4",
        )
    )
    package = Package(
        system_id=system.id,
        name="mutt",
        installed_version="2.2.6-1.el9",
        package_type="rpm",
        epoch=5,
        architecture="x86_64",
        last_audited=datetime.utcnow(),
    )
    db.add(package)
    db.commit()
    doc = json.loads((FIX / "rhsa-2024_2290.csaf.json").read_text())
    assert (
        authed_client.post(
            "/patch/advisories/imports",
            json={"source_kind": SOURCE_KIND_REDHAT_UPDATEINFO, "payload": doc},
        ).status_code
        == 201
    )
    db.add(
        PackageUpdate(
            package_id=package.id,
            system_id=system.id,
            available_version="2.2.6-2.el9",
            available_epoch=5,
            available_arch="x86_64",
            observed_at=datetime.utcnow(),
            listing_state="fresh",
            source="listing",
            update_type="security",
            discovered_on=datetime.utcnow(),
        )
    )
    db.commit()

    rows = authed_client.get(f"/systems/{system.id}/patch-advisories").json()
    row = [r for r in rows if r["package_name"] == "mutt"][0]
    assert row["state"] == "applicable" and row["required_version"] == "5:2.2.6-2.el9"
    evidence = row["evidence"]
    assert evidence["vendor"]["release"] == "9.4"
    assert evidence["vendor"]["arch"] == "x86_64"
    assert evidence["vendor"]["state"] == "fixed"
    assert (
        evidence["installed"]["epoch"] == 5
        and evidence["installed"]["version"] == "2.2.6-1.el9"
    )
    assert evidence["repository"]["state"] == "candidate"
    assert evidence["repository"]["candidate_version"] == "2.2.6-2.el9"
    assert evidence["repository"]["observed_at"].endswith("Z")
    # The vendor statement carries its own observation time (an operator import
    # is observed when it was imported), beside the revision.
    assert evidence["vendor"]["observed_at"].endswith("Z")
    assert (
        "observed_at" in evidence["vendor"] and "source_revision" in evidence["vendor"]
    )
    assert evidence["host"] == {
        "distro_id": "rhel",
        "release": "9.4",
        "facts_collected_at": evidence["host"]["facts_collected_at"],
    }
    assert evidence["eligibility"] == "eligible"


# -- partial scope edits and unsafe mirror URLs --------------------------------------


def test_editing_only_the_releases_through_the_api_keeps_advanced_options(
    authed_client,
):
    authed_client.put(
        f"{BASE}/redhat_updateinfo",
        json={
            "enabled": True,
            "scope": {
                "releases": ["8", "9"],
                "options": {"since_year": 2024, "max_documents_per_run": 300},
            },
        },
    )
    res = authed_client.put(
        f"{BASE}/redhat_updateinfo", json={"scope": {"releases": ["9"]}}
    )
    assert res.status_code == 200, res.text
    scope = res.json()["scope"]
    assert scope["releases"] == ["9"]
    assert scope["options"]["since_year"] == 2024
    assert scope["options"]["max_documents_per_run"] == 300


@pytest.mark.parametrize(
    "url",
    [
        "https://operator:s3cret@mirror.example/csaf",
        "https://mirror.example/csaf?access_token=s3cret",
        "https://mirror.example/csaf#s3cret",
    ],
)
def test_auth_bearing_mirror_urls_are_refused_and_never_stored_or_echoed(
    authed_client, db, url
):
    res = authed_client.put(
        f"{BASE}/redhat_updateinfo", json={"scope": {"options": {"base_url": url}}}
    )
    assert res.status_code == 422
    assert "s3cret" not in res.text
    source = feed_sync.get_source(db, "redhat_updateinfo")
    assert source.scope is None
    shown = authed_client.get(f"{BASE}/redhat_updateinfo").text
    assert "s3cret" not in shown


# -- scoped assessment -------------------------------------------------------------------


def test_assessment_is_limited_to_the_callers_fleet_scope(
    client, db, admin_user, maintainer_user, seed_distro
):
    from app.db.models import (
        AccessGrant,
        Credential,
        FleetRole,
        Group,
        HostFacts,
        PatchAdvisoryHostAssessment,
        System,
    )
    from tests.conftest import unique_test_ip

    group = Group(name="pra459-scope", description="t")
    cred = Credential(
        name="pra459-scope-cred",
        auth_method="password",
        username="root",
        vault_path="x",
    )
    role = FleetRole(
        name="pra459-scope-role",
        login_mode="per_user",
        allowed_actions_json="[]",
        os_groups_json="[]",
    )
    db.add_all([group, cred, role])
    db.flush()
    systems = []
    for n in range(2):
        s = System(
            hostname=f"scope{n}.example",
            ip_address=unique_test_ip(),
            distro_id=seed_distro.id,
            os_version="12",
            last_audited=datetime.utcnow(),
            status="Active",
            group_id=group.id,
            credentials_id=cred.id,
        )
        db.add(s)
        db.flush()
        db.add(
            HostFacts(
                system_id=s.id,
                schema_version=1,
                collected_at=datetime.utcnow(),
                source_transport="agent",
                distro_id_facts="debian",
                distro_release="12",
            )
        )
        systems.append(s)
    db.flush()
    mine, theirs = systems
    stamp = datetime(2026, 1, 1, 12, 0, 0)
    db.add_all(
        [
            PatchAdvisoryHostAssessment(
                system_id=mine.id,
                assessed_at=stamp,
                inventory_at=stamp,
                distro_id="debian",
                release="12",
                covered=True,
                counts={},
            ),
            PatchAdvisoryHostAssessment(
                system_id=theirs.id,
                assessed_at=stamp + timedelta(days=9),
                inventory_at=stamp,
                distro_id="debian",
                release="12",
                covered=True,
                counts={},
            ),
        ]
    )
    # the catalog covers Debian 12, which is what makes an assessment count
    from app.db.models import PatchAdvisory, PatchAdvisoryFixedPackage

    covering = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id="CVE-2026-0001",
        advisory_class="security",
        severity="low",
        title="covering",
        distro_family="debian",
        digest="c",
        origin="feed",
    )
    db.add(covering)
    db.flush()
    db.add(
        PatchAdvisoryFixedPackage(
            advisory_id=covering.id,
            distro_id="debian",
            distro_release="12",
            package_name="x",
            package_kind="source",
            vendor_state="affected",
        )
    )
    db.add(
        AccessGrant(
            user_id=maintainer_user.id,
            system_id=mine.id,
            fleet_role_id=role.id,
            login=maintainer_user.username,
        )
    )
    db.commit()

    _login(client, admin_user)
    everyone = client.get("/patch/advisories/assessment").json()
    assert everyone["hosts_total"] >= 2
    assert everyone["last_assessment_at"].startswith("2026-01-10")

    _login(client, maintainer_user)
    scoped = client.get("/patch/advisories/assessment").json()
    assert scoped["hosts_total"] == 1  # only the granted host
    assert scoped["last_assessment_at"].startswith(
        "2026-01-01"
    )  # never the other host's time


def test_a_caller_with_no_grants_sees_an_empty_assessment(client, db, auditor_user):
    _login(client, auditor_user)
    body = client.get("/patch/advisories/assessment").json()
    assert body["hosts_total"] == 0 and body["hosts_assessed"] == 0
    assert body["last_assessment_at"] is None
    assert body["coverage_ratio"] is None


# -- the statement's own observation time (round 3) ---------------------------------------


def test_advisory_detail_reports_the_statement_observation_time(authed_client, db):
    from app.db.models import PatchAdvisory

    stamp = datetime(2026, 5, 6, 7, 8, 9)
    advisory = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id="CVE-2026-5555",
        advisory_class="security",
        severity="low",
        title="observed",
        distro_family="debian",
        digest="o",
        origin="feed",
        vendor_observed_at=stamp,
    )
    db.add(advisory)
    db.commit()
    body = authed_client.get(f"/patch/advisories/{advisory.id}").json()
    assert body["vendor_observed_at"].startswith("2026-05-06T07:08:09")
    # it is the advisory's own time, not the feed's freshness
    assert "last_success_at" not in body
