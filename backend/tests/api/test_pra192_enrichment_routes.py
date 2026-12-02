"""PRA-192 - CISA KEV and CVE record enrichment through the normal entry points.

Covers the feed routes (configure, sync, offline import), the read routes, and
the places an operator meets prioritization: the advisory list and detail, the
host's findings, the host's CVE matches and the activity-menu summary. The
documents are real-format samples; applicability comes from the real resolver.
"""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from app.api.routes import patch_advisory_feeds as feed_routes
from app.db.models import (
    AccessGrant,
    CisaKevEntry,
    Credential,
    FleetRole,
    Group,
    HostFacts,
    Package,
    PatchAdvisory,
    PatchAdvisoryFixedPackage,
    PatchAdvisoryHostAssessment,
    System,
)
from app.services import patch_advisory_service as svc
from app.services.advisory_feeds import sync as feed_sync
from tests.conftest import unique_test_ip
from tests.helpers.enrichment_publishers import load_kev, load_record, typed_record

FEEDS = "/patch/advisories/feeds"
ENRICH = "/patch/advisories/enrichment"
GLIBC, POLKIT, OPENSSL = "CVE-2023-4911", "CVE-2021-4034", "CVE-2024-0727"


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE", raising=False)
    monkeypatch.setattr(feed_sync, "safe_emit", lambda **kw: None)
    monkeypatch.setattr(svc, "safe_emit", lambda **kw: None)


def _login(client, user):
    res = client.post(
        "/auth/login", data={"username": user.username, "password": "testpass123"}
    )
    assert res.status_code == 200, res.text
    client.headers.update({"Authorization": f"Bearer {res.json()['access_token']}"})
    return client


def _post(client, kind, document, **kw):
    return client.post(f"{FEEDS}/{kind}/import", content=json.dumps(document), **kw)


def _host(db, seed_distro, name="kev-host", release="12"):
    group = Group(name=f"{name}-group", description="t")
    cred = Credential(
        name=f"{name}-cred", auth_method="password", username="root", vault_path="x"
    )
    db.add_all([group, cred])
    db.flush()
    system = System(
        hostname=f"{name}.example",
        ip_address=unique_test_ip(),
        distro_id=seed_distro.id,
        os_version=release,
        last_audited=datetime.utcnow(),
        status="Active",
        group_id=group.id,
        credentials_id=cred.id,
    )
    db.add(system)
    db.flush()
    db.add(
        HostFacts(
            system_id=system.id,
            schema_version=1,
            collected_at=datetime.utcnow(),
            source_transport="agent",
            distro_id_facts="debian",
            distro_release=release,
        )
    )
    db.add(
        Package(
            system_id=system.id,
            name="libc6",
            installed_version="2.36-9+deb12u1",
            package_type="deb",
            architecture="amd64",
            source_name="glibc",
            source_version="2.36-9+deb12u1",
            last_audited=datetime.utcnow(),
        )
    )
    db.flush()
    return system


def _debian_glibc_advisory(db):
    advisory = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id=GLIBC,
        advisory_class="security",
        severity="high",
        title="glibc: Looney Tunables",
        distro_family="debian",
        digest="glibc",
        cve_ids=[GLIBC],
        origin="feed",
        source_revision="r1",
        vendor_observed_at=datetime.utcnow(),
    )
    db.add(advisory)
    db.flush()
    db.add(
        PatchAdvisoryFixedPackage(
            advisory_id=advisory.id,
            distro_id="debian",
            distro_release="bookworm",
            package_name="glibc",
            fixed_version="2.36-9+deb12u3",
            package_kind="source",
            vendor_state="fixed",
        )
    )
    db.flush()
    return advisory


# -- sources, authorization -------------------------------------------------------


def test_the_two_sources_are_listed_with_their_provenance_fields(authed_client):
    res = authed_client.get(FEEDS)
    assert res.status_code == 200
    by_kind = {s["source_kind"]: s for s in res.json()["sources"]}
    kev = by_kind["cisa_kev"]
    assert kev["publisher"] == "www.cisa.gov" and kev["enabled"] is False
    assert kev["freshness"]["state"] == "disabled"
    assert kev["scope"] == {"releases": [], "options": {}}
    assert kev["interval_hours"] == 12 and by_kind["cve_list_v5"]["interval_hours"] == 6


def test_admin_enables_schedules_and_scopes_the_sources(authed_client):
    res = authed_client.put(
        f"{FEEDS}/cve_list_v5",
        json={
            "enabled": True,
            "interval_hours": 3,
            "scope": {"options": {"since_year": 2024, "max_documents_per_run": 200}},
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["enabled"] and body["interval_hours"] == 3
    assert body["scope"]["options"]["since_year"] == 2024
    assert body["scope"]["options"]["max_documents_per_run"] == 200
    assert body["freshness"]["state"] == "never"
    bad = authed_client.put(f"{FEEDS}/cisa_kev", json={"scope": {"releases": ["12"]}})
    assert bad.status_code == 422 and "no release scope" in bad.json()["detail"]
    bad = authed_client.put(
        f"{FEEDS}/cve_list_v5", json={"scope": {"options": {"base_url": "http://x"}}}
    )
    assert bad.status_code == 422


def test_import_authorization(client, db, admin_user, maintainer_user, auditor_user):
    sample = load_kev()
    assert _post(client, "cisa_kev", sample).status_code == 401
    _login(client, auditor_user)
    assert _post(client, "cisa_kev", sample).status_code == 403
    _login(client, maintainer_user)
    assert _post(client, "cisa_kev", sample).status_code == 200
    _login(client, admin_user)
    assert _post(client, "cisa_kev", sample).json()["status"] == "unchanged"


def test_sync_now_is_available_for_the_new_sources(client, admin_user, monkeypatch):
    calls = []
    monkeypatch.setattr(
        feed_routes, "start_background_sync", lambda kind, **kw: calls.append(kind)
    )
    _login(client, admin_user)
    client.put(f"{FEEDS}/cisa_kev", json={"enabled": True})
    res = client.post(f"{FEEDS}/cisa_kev/sync")
    assert res.status_code == 202 and res.json()["accepted"] is True
    assert calls == ["cisa_kev"]
    assert client.post(f"{FEEDS}/cve_list_v5/sync").status_code == 409  # disabled


# -- offline import ---------------------------------------------------------------


def test_the_kev_catalog_is_imported_offline_and_read_back(authed_client, monkeypatch):
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    res = _post(authed_client, "cisa_kev", load_kev())
    assert res.status_code == 200, res.text
    assert res.json() | {"run_id": None} == {
        "source_kind": "cisa_kev",
        "status": "success",
        "run_id": None,
        "imported": 4,
        "refreshed": 0,
        "unchanged": 0,
        "withdrawn": 0,
        "errors": 0,
    }
    listing = authed_client.get(f"{ENRICH}/kev").json()
    assert {e["cve_id"] for e in listing["entries"]} == {
        "CVE-2014-6271",
        POLKIT,
        GLIBC,
        "CVE-2026-125160",
    }
    assert listing["catalog"]["known"] is True
    assert listing["catalog"]["revision"] == "2026.11.30"
    assert listing["catalog"]["offline"] is True
    feed = authed_client.get(f"{FEEDS}/cisa_kev").json()
    assert feed["last_revision"] == "2026.11.30" and feed["last_status"] == "success"
    assert feed["counts"] == {"advisories": 4, "withdrawn": 0}


@pytest.mark.parametrize(
    "document,status,message",
    [
        ({"vulnerabilities": []}, 422, "no vulnerabilities"),
        ([1, 2], 422, "no vulnerabilities list"),
        ({**load_kev(), "count": 99}, 422, "count does not match"),
        ({**load_kev(), "dateReleased": "2001-01-01T00:00:00Z"}, None, None),
    ],
)
def test_an_unusable_catalog_is_refused_and_stores_nothing_new(
    authed_client, db, document, status, message
):
    if status is None:
        assert _post(authed_client, "cisa_kev", load_kev()).status_code == 200
        res = _post(authed_client, "cisa_kev", document)
        assert res.status_code == 422 and "older" in res.json()["detail"]
        return
    res = _post(authed_client, "cisa_kev", document)
    assert res.status_code == status and message in res.json()["detail"]
    assert db.query(CisaKevEntry).count() == 0


def test_an_import_that_is_not_json_or_too_large_is_refused(authed_client, monkeypatch):
    res = authed_client.post(f"{FEEDS}/cisa_kev/import", content=b"not json")
    assert res.status_code == 422 and "not valid JSON" in res.json()["detail"]
    monkeypatch.setitem(feed_routes.IMPORT_LIMITS, "cisa_kev", 100)
    res = _post(authed_client, "cisa_kev", load_kev())
    assert res.status_code == 413
    # Advisory feeds are imported through their own entry point.
    assert _post(authed_client, "debian_security", {}).status_code == 422
    assert _post(authed_client, "nonsense", {}).status_code == 404


def test_cve_records_are_imported_and_browsed(authed_client):
    res = _post(
        authed_client,
        "cve_list_v5",
        [load_record(OPENSSL), load_record("CVE-2025-33851")],
    )
    assert res.status_code == 200 and res.json()["imported"] == 2
    records = authed_client.get(f"{ENRICH}/cve-records").json()
    assert {r["cve_id"]: r["state"] for r in records} == {
        OPENSSL: "published",
        "CVE-2025-33851": "rejected",
    }
    rejected = authed_client.get(f"{ENRICH}/cve-records?state=rejected").json()
    assert [r["cve_id"] for r in rejected] == ["CVE-2025-33851"]
    assert rejected[0]["rejected_reason"] == "Rejected via bulk action"
    detail = authed_client.get(f"{ENRICH}/cve-records/{OPENSSL.lower()}").json()
    assert detail["record"]["record_revision"].startswith("2026-10-15")
    assert detail["record"]["affected"][0]["versions"][0]["version_type"] == "semver"
    assert detail["prioritization"]["kev"]["status"] == "unknown"
    assert authed_client.get(f"{ENRICH}/cve-records/CVE-1999-0001").status_code == 404
    assert authed_client.get(f"{ENRICH}/cve-records/nonsense").status_code == 422
    assert authed_client.get(f"{ENRICH}/cve-records?state=bogus").status_code == 422


def test_a_partly_usable_record_import_reports_its_errors(authed_client):
    res = _post(authed_client, "cve_list_v5", [load_record(OPENSSL), {"nope": 1}])
    assert res.status_code == 200 and res.json()["errors"] == 1
    assert _post(authed_client, "cve_list_v5", [{"nope": 1}]).status_code == 422


# -- reading the catalog -------------------------------------------------------------


def test_kev_listing_filters_and_the_join_to_advisories(authed_client, db):
    _debian_glibc_advisory(db)
    db.commit()
    _post(authed_client, "cisa_kev", load_kev())
    summary = authed_client.get(f"{ENRICH}/summary").json()
    assert summary["kev"]["active"] == 4
    assert summary["kev"]["joined_to_advisories"] == 1
    assert summary["kev"]["unmatched"] == 3
    joined = authed_client.get(f"{ENRICH}/kev?joined=true").json()["entries"]
    assert [e["cve_id"] for e in joined] == [GLIBC]
    unmatched = authed_client.get(f"{ENRICH}/kev?joined=false").json()["entries"]
    assert GLIBC not in {e["cve_id"] for e in unmatched} and len(unmatched) == 3
    detail = authed_client.get(f"{ENRICH}/kev/{GLIBC}").json()
    assert detail["entry"]["known_ransomware_use"]
    assert [a["source_advisory_id"] for a in detail["advisories"]] == [GLIBC]
    assert authed_client.get(f"{ENRICH}/kev/CVE-1999-0001").status_code == 404
    assert authed_client.get(f"{ENRICH}/kev?status=bogus").status_code == 422
    assert authed_client.get(f"{ENRICH}/kev?limit=0").status_code == 422


# -- where prioritization is met -----------------------------------------------------


def test_advisories_carry_their_kev_standing_and_can_be_filtered(authed_client, db):
    _debian_glibc_advisory(db)
    other = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id="CVE-2000-0001",
        advisory_class="security",
        severity="low",
        title="not exploited",
        distro_family="debian",
        digest="o",
        cve_ids=["CVE-2000-0001"],
        origin="feed",
    )
    nocve = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id="DSA-1",
        advisory_class="security",
        severity="low",
        title="no cve",
        distro_family="debian",
        digest="n",
        origin="feed",
    )
    db.add_all([other, nocve])
    db.commit()
    before = authed_client.get("/patch/advisories").json()
    assert {a["prioritization"]["kev"]["status"] for a in before} == {
        "unknown",
        "no_cve_id",
    }
    _post(authed_client, "cisa_kev", load_kev())
    rows = {
        a["source_advisory_id"]: a["prioritization"]["kev"]["status"]
        for a in authed_client.get("/patch/advisories").json()
    }
    assert rows == {
        GLIBC: "listed",
        "CVE-2000-0001": "not_listed",
        "DSA-1": "no_cve_id",
    }
    listed = authed_client.get("/patch/advisories?kev=true").json()
    assert [a["source_advisory_id"] for a in listed] == [GLIBC]
    detail = authed_client.get(f"/patch/advisories/{listed[0]['id']}").json()
    entry = detail["prioritization"]["kev"]["entries"][0]
    assert entry["cve_id"] == GLIBC and entry["required_action"]
    # "Not listed" is that exact standing: a loaded catalog and a CVE that is
    # neither listed nor removed. An advisory with no CVE identifier is not in it.
    clear = authed_client.get("/patch/advisories?kev=false").json()
    assert {a["source_advisory_id"] for a in clear} == {"CVE-2000-0001"}
    # The catalog then drops the listing: the advisory is "removed", which is
    # neither listed nor not listed, and the filters agree with the standing.
    newer = load_kev()
    newer["vulnerabilities"] = [
        v for v in newer["vulnerabilities"] if v["cveID"] != GLIBC
    ]
    newer["count"] = len(newer["vulnerabilities"])
    newer["dateReleased"] = "2026-12-01T10:00:00.000Z"
    newer["catalogVersion"] = "2026.12.01"
    assert _post(authed_client, "cisa_kev", newer).status_code == 200
    rows = {
        a["source_advisory_id"]: a["prioritization"]["kev"]["status"]
        for a in authed_client.get("/patch/advisories").json()
    }
    assert rows[GLIBC] == "removed"
    assert authed_client.get("/patch/advisories?kev=true").json() == []
    again = authed_client.get("/patch/advisories?kev=false").json()
    assert {a["source_advisory_id"] for a in again} == {"CVE-2000-0001"}
    # The filter and the standing shown on each row never disagree.
    for flag, status in (("true", "listed"), ("false", "not_listed")):
        for row in authed_client.get(f"/patch/advisories?kev={flag}").json():
            assert row["prioritization"]["kev"]["status"] == status


def test_a_catalog_without_a_release_timestamp_is_refused_and_the_loaded_one_kept(
    authed_client, db
):
    assert _post(authed_client, "cisa_kev", load_kev()).status_code == 200
    stored = db.query(CisaKevEntry).count()
    for released in (None, "garbage", "2999-01-01T00:00:00Z"):
        document = load_kev()
        document["catalogVersion"] = "other"
        if released is None:
            document.pop("dateReleased")
        else:
            document["dateReleased"] = released
        res = _post(authed_client, "cisa_kev", document)
        assert res.status_code == 422, released
        assert "release" in res.json()["detail"]
    older = load_kev()
    older["dateReleased"] = "2026-01-01T00:00:00Z"
    assert _post(authed_client, "cisa_kev", older).status_code == 422
    db.expire_all()
    assert db.query(CisaKevEntry).count() == stored
    feed = authed_client.get(f"{FEEDS}/cisa_kev").json()
    assert feed["last_revision"] == "2026.11.30"


def test_replaying_an_old_publication_over_a_rejection_through_the_import_route(
    authed_client, db
):
    from tests.helpers.enrichment_publishers import make_record

    published = make_record("CVE-2030-2000", package="libwidget")
    rejected = make_record(
        "CVE-2030-2000",
        state="REJECTED",
        updated="2026-11-20T00:00:00.000Z",
        rejected="2026-11-20T00:00:00.000Z",
    )
    undated = make_record(
        "CVE-2030-2000", package="libwidget", updated=None, published=None
    )
    assert _post(authed_client, "cve_list_v5", published).status_code == 200
    assert _post(authed_client, "cve_list_v5", rejected).json()["status"] == "success"
    replay = _post(authed_client, "cve_list_v5", undated)
    assert replay.status_code == 200 and replay.json()["status"] == "unchanged"
    detail = authed_client.get(f"{ENRICH}/cve-records/CVE-2030-2000").json()
    assert detail["record"]["state"] == "rejected"


def test_kev_filter_is_empty_before_any_catalog_exists(authed_client, db):
    _debian_glibc_advisory(db)
    db.commit()
    # No catalog has been loaded: nothing is "not listed", only unknown.
    assert authed_client.get("/patch/advisories?kev=true").json() == []
    assert authed_client.get("/patch/advisories?kev=false").json() == []
    [row] = authed_client.get("/patch/advisories").json()
    assert row["prioritization"]["kev"]["status"] == "unknown"


def test_a_listing_informs_priority_but_never_the_host_verdict(
    authed_client, db, seed_distro
):
    _debian_glibc_advisory(db)
    host = _host(db, seed_distro)
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    db.commit()
    before = authed_client.get(f"/systems/{host.id}/patch-advisories").json()
    assert [r["state"] for r in before] == ["applicable"]
    assert before[0]["prioritization"]["kev"]["status"] == "unknown"
    _post(authed_client, "cisa_kev", load_kev())
    after = authed_client.get(f"/systems/{host.id}/patch-advisories").json()
    assert [r["state"] for r in after] == ["applicable"]
    assert after[0]["required_version"] == before[0]["required_version"]
    standing = after[0]["prioritization"]["kev"]
    assert standing["status"] == "listed"
    assert standing["entries"][0]["cve_id"] == GLIBC
    assert standing["catalog"]["revision"] == "2026.11.30"


def test_a_host_that_is_already_fixed_is_still_fixed_when_the_cve_is_listed(
    authed_client, db, seed_distro
):
    _debian_glibc_advisory(db)
    host = _host(db, seed_distro)
    package = db.query(Package).filter_by(system_id=host.id).one()
    package.installed_version = package.source_version = "2.36-9+deb12u4"
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    db.commit()
    _post(authed_client, "cisa_kev", load_kev())
    [row] = authed_client.get(f"/systems/{host.id}/patch-advisories").json()
    assert row["state"] == "fixed"
    assert row["prioritization"]["kev"]["status"] == "listed"


def test_the_activity_summary_counts_listed_findings_and_names_the_catalog(
    authed_client, db, seed_distro
):
    advisory = _debian_glibc_advisory(db)
    host = _host(db, seed_distro)
    stamp = datetime.utcnow()
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    db.query(PatchAdvisoryHostAssessment).filter_by(system_id=host.id).update(
        {"inventory_at": stamp}
    )
    db.commit()
    assert advisory.id
    empty = authed_client.get("/patch/advisories/assessment").json()
    assert empty["kev"]["findings"] == 0
    assert empty["kev"]["catalog"]["known"] is False
    _post(authed_client, "cisa_kev", load_kev())
    summary = authed_client.get("/patch/advisories/assessment").json()
    assert summary["kev"]["findings"] == 1 and summary["kev"]["hosts"] == 1
    assert summary["kev"]["catalog"]["revision"] == "2026.11.30"
    kinds = {f["source_kind"] for f in summary["feeds"]}
    assert {"cisa_kev", "cve_list_v5"} <= kinds


def test_host_cve_matches_carry_evidence_and_prioritization(
    authed_client, db, seed_distro
):
    host = _host(db, seed_distro)
    db.commit()
    _post(authed_client, "cve_list_v5", typed_record(GLIBC))
    _post(authed_client, "cisa_kev", load_kev())
    rows = authed_client.get(f"/systems/{host.id}/cve-matches").json()
    assert [(r["cve_id"], r["package_name"], r["state"]) for r in rows] == [
        (GLIBC, "libc6", "in_range")
    ]
    row = rows[0]
    assert row["pending_reassessment"] is None
    assert row["prioritization"]["kev"]["status"] == "listed"
    assert row["evidence"]["entries"][0]["identity"]["credible"] is True
    assert row["evidence"]["record"]["cve_id"] == GLIBC
    assert row["record"]["state"] == "published"
    counts = authed_client.get(f"/systems/{host.id}/cve-matches/counts").json()
    assert counts["counts"]["in_range"] == 1
    only = authed_client.get(f"/systems/{host.id}/cve-matches?state=out_of_range")
    assert only.json() == []
    assert (
        authed_client.get(f"/systems/{host.id}/cve-matches?state=bogus").status_code
        == 422
    )
    assert (
        authed_client.get(f"/systems/{host.id}/cve-matches?limit=0").status_code == 422
    )
    assert authed_client.get("/systems/999999/cve-matches").status_code in (403, 404)


def test_host_cve_matches_follow_the_callers_fleet_scope(
    client, db, admin_user, maintainer_user, seed_distro
):
    mine = _host(db, seed_distro, "mine")
    theirs = _host(db, seed_distro, "theirs")
    role = FleetRole(
        name="pra192-scope-role",
        login_mode="per_user",
        allowed_actions_json="[]",
        os_groups_json="[]",
    )
    db.add(role)
    db.flush()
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
    _post(client, "cve_list_v5", load_record(GLIBC))
    _login(client, maintainer_user)
    assert client.get(f"/systems/{mine.id}/cve-matches").status_code == 200
    assert client.get(f"/systems/{theirs.id}/cve-matches").status_code in (403, 404)
    assert client.get(f"/systems/{theirs.id}/cve-matches/counts").status_code in (
        403,
        404,
    )


# -- manual identifiers are normalized the same way everywhere -------------------------


def _manual(db, advisory_id, cve_ids, severity="low"):
    row = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id=advisory_id,
        advisory_class="security",
        severity=severity,
        title=f"manual {advisory_id}",
        distro_family="debian",
        digest=advisory_id,
        cve_ids=cve_ids,
        origin="manual",
    )
    db.add(row)
    db.flush()
    return row


def test_untidy_manual_identifiers_display_filter_join_and_count_alike(
    authed_client, db
):
    _manual(db, "M-LISTED", [f" {GLIBC.lower()}\n"], "high")
    _manual(db, "M-CLEAR", ["\tcve-2000-0001 "])
    _manual(db, "M-JUNK", ["cve-2000", "CVE-2000-0001 extra"])
    db.commit()
    assert _post(authed_client, "cisa_kev", load_kev()).status_code == 200
    rows = {
        r["source_advisory_id"]: r
        for r in authed_client.get("/patch/advisories").json()
    }
    assert rows["M-LISTED"]["prioritization"]["kev"]["status"] == "listed"
    assert rows["M-CLEAR"]["prioritization"]["kev"]["status"] == "not_listed"
    assert rows["M-JUNK"]["prioritization"]["kev"]["status"] == "no_cve_id"
    listed = authed_client.get("/patch/advisories?kev=true").json()
    assert {r["source_advisory_id"] for r in listed} == {"M-LISTED"}
    clear = authed_client.get("/patch/advisories?kev=false").json()
    assert {r["source_advisory_id"] for r in clear} == {"M-CLEAR"}
    summary = authed_client.get(f"{ENRICH}/summary").json()
    assert summary["kev"]["joined_to_advisories"] == 1
    joined = authed_client.get(f"{ENRICH}/kev?joined=true").json()["entries"]
    assert [e["cve_id"] for e in joined] == [GLIBC]
    detail = authed_client.get(f"{ENRICH}/kev/{GLIBC}").json()
    assert [a["source_advisory_id"] for a in detail["advisories"]] == ["M-LISTED"]


def test_an_untidy_identifier_still_counts_in_the_activity_summary(
    authed_client, db, seed_distro
):
    advisory = _debian_glibc_advisory(db)
    advisory.cve_ids = [f"  {GLIBC.lower()} "]
    host = _host(db, seed_distro)
    svc.compute_host_applicability(db, host.id, emit_audit=False)
    db.query(PatchAdvisoryHostAssessment).filter_by(system_id=host.id).update(
        {"inventory_at": datetime.utcnow()}
    )
    db.commit()
    _post(authed_client, "cisa_kev", load_kev())
    summary = authed_client.get("/patch/advisories/assessment").json()
    assert summary["kev"]["findings"] == 1 and summary["kev"]["hosts"] == 1


def test_a_record_dated_in_the_future_is_refused_and_stores_nothing(authed_client):
    record = typed_record(GLIBC)
    record["cveMetadata"]["datePublished"] = "2999-01-01T00:00:00.000Z"
    assert _post(authed_client, "cve_list_v5", [record]).status_code == 422
    assert authed_client.get(f"{ENRICH}/cve-records/{GLIBC}").status_code == 404
    mixed = _post(authed_client, "cve_list_v5", [record, load_record(OPENSSL)])
    assert mixed.status_code == 200 and mixed.json()["errors"] == 1
    assert authed_client.get(f"{ENRICH}/cve-records/{GLIBC}").status_code == 404
