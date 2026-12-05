"""PRA-207 - patch priorities through the normal entry points.

Fleet and host views, the CVE lookup, the inventory recheck and the potential
match review, with real authentication, fleet scope and audit. Evidence comes
from the real importers and the real resolver.
"""

from __future__ import annotations

import socket
from datetime import datetime, timedelta

import pytest

from app.api.routes import system_patch_findings as host_routes
from app.db.access_models import AuditEvent
from app.db.models import (
    AccessGrant,
    FleetRole,
    Package,
    PatchAdvisory,
    PatchAdvisoryFixedPackage,
    PatchAdvisoryHostApplicability,
    PatchFindingReview,
    PatchPolicy,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionHostPackage,
    PatchUpdatePlan,
    PatchUpdatePlanHost,
    PatchUpdatePlanSelectedPackage,
)
from app.services import patch_advisory_service as svc
from app.services.advisory_feeds import sync as feed_sync
from app.services.ssh_service import SSHConnectionError
from tests.helpers.enrichment_lab import Lab
from tests.helpers.enrichment_publishers import load_kev, make_record, semver_range

FINDINGS = "/patch/findings"
LISTED = "CVE-2023-4911"
PLAIN = "CVE-2099-0001"
POTENTIAL = "CVE-2099-0100"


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


def _login(client, user):
    res = client.post(
        "/auth/login", data={"username": user.username, "password": "testpass123"}
    )
    assert res.status_code == 200, res.text
    client.headers.update({"Authorization": f"Bearer {res.json()['access_token']}"})
    return client


def _advisory(db, cve, source_id, package, fixed, severity="high"):
    row = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id=source_id,
        advisory_class="security",
        severity=severity,
        title=f"{source_id}: {package}",
        distro_family="debian",
        digest=source_id,
        cve_ids=[cve],
        origin="feed",
        source_revision="r1",
        vendor_observed_at=datetime.utcnow(),
    )
    db.add(row)
    db.flush()
    db.add(
        PatchAdvisoryFixedPackage(
            advisory_id=row.id,
            distro_id="debian",
            distro_release="bookworm",
            package_name=package,
            fixed_version=fixed,
            package_kind="binary",
            vendor_state="fixed",
        )
    )
    db.flush()


@pytest.fixture
def fleet(db, seed_distro):
    """Three hosts: one affected by a KEV-listed CVE, one affected by an
    unlisted one, and one with a potential match only."""
    lab = Lab(db, seed_distro)
    listed = lab.host("listed", "debian", "12")
    plain = lab.host("plain", "debian", "12")
    maybe = lab.host("maybe", "debian", "12")
    lab.deb(listed, "libc6", "2.36-9+deb12u1", source="glibc")
    lab.deb(plain, "openssl", "3.0.9-1")
    lab.deb(maybe, "widget", "1.5.0-1")
    _advisory(db, LISTED, "DSA-1", "libc6", "2.36-9+deb12u3", severity="medium")
    _advisory(db, PLAIN, "DSA-2", "openssl", "3.0.11-1", severity="high")
    feed_sync.run_import(db, "cisa_kev", load_kev())
    feed_sync.run_import(
        db,
        "cve_list_v5",
        make_record(
            POTENTIAL,
            package="widget",
            versions=[semver_range("1.0.0", "2.0.0")],
        ),
    )
    for host in (listed, plain, maybe):
        svc.compute_host_applicability(db, host.id, emit_audit=False)
    db.commit()
    return {"listed": listed, "plain": plain, "maybe": maybe, "lab": lab}


def _grant(db, user, host, name="pra207-role"):
    role = db.query(FleetRole).filter_by(name=name).one_or_none()
    if role is None:
        role = FleetRole(
            name=name,
            login_mode="per_user",
            allowed_actions_json="[]",
            os_groups_json="[]",
        )
        db.add(role)
        db.flush()
    grant = AccessGrant(
        user_id=user.id, system_id=host.id, fleet_role_id=role.id, login=user.username
    )
    db.add(grant)
    db.commit()
    return grant


# -- fleet priorities ---------------------------------------------------------------------


def test_priorities_require_authentication(client):
    assert client.get(FINDINGS).status_code == 401
    assert client.get(f"{FINDINGS}/hosts").status_code == 401
    assert client.get(f"{FINDINGS}/cve/{LISTED}").status_code == 401


def test_the_fleet_is_ranked_with_each_ranking_explained(authed_client, fleet):
    body = authed_client.get(FINDINGS).json()
    items = body["items"]
    assert [i["cve_id"] for i in items] == [LISTED, PLAIN, POTENTIAL]
    top = items[0]
    assert top["exploitation"]["status"] == "listed"
    keys = [c["key"] for c in top["priority"]["components"]]
    assert keys == [
        "severity",
        "exploitation",
        "applicability",
        "criticality",
        "age",
        "activation",
    ]
    assert top["priority"]["score"] > items[1]["priority"]["score"]
    assert all(c["detail"] for c in top["priority"]["components"])
    # Missing inputs are explicit, not dropped.
    assert "criticality" in top["priority"]["missing_inputs"]
    assert body["counts"]["findings"]["confirmed_affected"] == 2
    assert body["counts"]["findings"]["potentially_vulnerable"] == 1
    assert "priority score descending" in body["order"]


def test_responses_are_never_cached_across_viewers(authed_client, fleet):
    for path in (FINDINGS, f"{FINDINGS}/hosts", f"{FINDINGS}/coverage"):
        assert "no-store" in authed_client.get(path).headers["cache-control"]
    assert (
        "no-store"
        in authed_client.get(f"{FINDINGS}/cve/{LISTED}").headers["cache-control"]
    )


def test_filters_narrow_the_ranked_list(authed_client, fleet):
    def cves(query):
        res = authed_client.get(f"{FINDINGS}?{query}")
        assert res.status_code == 200, res.text
        return [i["cve_id"] for i in res.json()["items"]]

    assert cves("kev=true") == [LISTED]
    assert cves("kev=false") == [PLAIN, POTENTIAL]
    assert cves("verdict=potentially_vulnerable") == [POTENTIAL]
    assert cves("verdict=confirmed_affected") == [LISTED, PLAIN]
    assert cves(f"cve_id={PLAIN.lower()}") == [PLAIN]
    assert cves("severity=medium") == [LISTED]
    assert cves("next_action=pending_repository_update") == []
    assert cves(f"system_id={fleet['plain'].id}") == [PLAIN]
    assert cves("limit=1") == [LISTED]
    assert cves("limit=1&offset=1") == [PLAIN]
    assert cves("review_status=none") == [LISTED, PLAIN, POTENTIAL]


@pytest.mark.parametrize(
    "query",
    [
        "verdict=bogus",
        "next_action=bogus",
        "severity=bogus",
        "band=bogus",
        "review_status=bogus",
        "remediation=bogus",
        "cve_id=CVE-2024",
        "offset=-1",
        "limit=0",
        "limit=501",
    ],
)
def test_invalid_filters_are_refused_before_any_work(authed_client, fleet, query):
    assert authed_client.get(f"{FINDINGS}?{query}").status_code == 422


def test_closed_findings_are_listed_only_when_asked_for(authed_client, db, fleet):
    db.query(Package).filter_by(system_id=fleet["plain"].id).update(
        {"installed_version": "3.0.11-1"}
    )
    db.commit()
    svc.compute_host_applicability(db, fleet["plain"].id, emit_audit=False)
    assert [i["cve_id"] for i in authed_client.get(FINDINGS).json()["items"]] == [
        LISTED,
        POTENTIAL,
    ]
    closed = authed_client.get(f"{FINDINGS}?verdict=fixed").json()["items"]
    assert [(i["cve_id"], i["verdict"]) for i in closed] == [(PLAIN, "fixed")]


def test_hosts_are_ranked_by_their_top_finding(authed_client, fleet):
    body = authed_client.get(f"{FINDINGS}/hosts").json()
    assert [h["hostname"] for h in body["items"]] == [
        fleet["listed"].hostname,
        fleet["plain"].hostname,
        fleet["maybe"].hostname,
    ]
    first = body["items"][0]
    assert first["kev_findings"] == 1 and first["top_finding"]["cve_id"] == LISTED
    assert first["counts"]["host_findings"]["confirmed_affected"] == 1


def test_outcomes_and_coverage_report_the_fleet_state(authed_client, fleet):
    outcomes = authed_client.get(f"{FINDINGS}/outcomes").json()
    states = {g["state"]: g for g in outcomes["groups"]}
    assert set(states) == {
        "pending_vendor_fix",
        "pending_repository_update",
        "update_available",
        "fixed",
        "stale_evidence",
        "unassessed",
        "potentially_vulnerable",
        "pending_verification",
        "not_applicable",
    }
    assert states["potentially_vulnerable"]["hosts"] == 1
    coverage = authed_client.get(f"{FINDINGS}/coverage").json()
    assert coverage["hosts_total"] == 3
    assert coverage["inventory"]["fresh"] == 3
    assert "distro_id" in coverage["supported_distributions"][0]
    assert "last_feed_refresh_at" in coverage


# -- CVE lookup and fleet scope ---------------------------------------------------------------


def test_cve_lookup_returns_counts_and_evidence_for_a_bookmarkable_link(
    authed_client, fleet
):
    res = authed_client.get(f"{FINDINGS}/cve/{LISTED.lower()}")
    assert res.status_code == 200
    body = res.json()
    assert body["cve_id"] == LISTED and body["status"] == "affected_hosts"
    assert body["counts"]["hosts"]["confirmed_affected"] == 1
    assert body["known_exploited"]["status"] == "listed"
    item = body["items"][0]
    assert item["hostname"] == fleet["listed"].hostname
    assert item["package"]["installed_version"] == "2.36-9+deb12u1"
    assert item["links"]["cve"].endswith(LISTED)
    assert body["coverage"]["hosts_in_scope"] == 3
    again = authed_client.get(f"{FINDINGS}/cve/{LISTED}?verdict=fixed").json()
    assert again["items"] == [] and again["total"] == 0
    assert (
        authed_client.get(f"{FINDINGS}/cve/CVE-2099-7777").json()["status"]
        == "not_in_catalog"
    )
    assert authed_client.get(f"{FINDINGS}/cve/not-a-cve").status_code == 422


def test_a_shared_link_is_rechecked_against_each_viewers_fleet_scope(
    client, db, admin_user, maintainer_user, fleet
):
    grant = _grant(db, maintainer_user, fleet["plain"])
    url = f"{FINDINGS}/cve/{PLAIN}"
    _login(client, admin_user)
    admin_view = client.get(url).json()
    _login(client, maintainer_user)
    scoped = client.get(url).json()
    other = client.get(f"{FINDINGS}/cve/{LISTED}").json()
    assert admin_view["counts"]["hosts"]["confirmed_affected"] == 1
    assert scoped["counts"]["hosts"]["confirmed_affected"] == 1
    # The same link shows nothing of a host the viewer cannot see.
    assert other["counts"]["hosts"]["confirmed_affected"] == 0
    assert other["items"] == [] and other["coverage"]["hosts_in_scope"] == 1
    listing = client.get(FINDINGS).json()
    assert [i["cve_id"] for i in listing["items"]] == [PLAIN]
    hosts = client.get(f"{FINDINGS}/hosts").json()
    assert [h["hostname"] for h in hosts["items"]] == [fleet["plain"].hostname]
    # Revoking the grant takes effect on the very next request to the same link.
    db.delete(grant)
    db.commit()
    revoked = client.get(url).json()
    assert revoked["counts"]["hosts"]["confirmed_affected"] == 0
    assert revoked["coverage"]["hosts_in_scope"] == 0
    assert client.get(FINDINGS).json()["items"] == []


def test_a_system_filter_cannot_widen_the_scope(client, db, maintainer_user, fleet):
    _grant(db, maintainer_user, fleet["plain"])
    _login(client, maintainer_user)
    res = client.get(f"{FINDINGS}?system_id={fleet['listed'].id}")
    assert res.status_code == 200 and res.json()["items"] == []


# -- host view --------------------------------------------------------------------------------


def test_the_host_view_is_ranked_and_scoped(
    client, db, admin_user, maintainer_user, fleet
):
    _grant(db, maintainer_user, fleet["plain"])
    _login(client, maintainer_user)
    mine = client.get(f"/systems/{fleet['plain'].id}/patch-findings")
    assert mine.status_code == 200
    body = mine.json()
    assert body["host"]["assessed"] is True
    assert [i["cve_id"] for i in body["items"]] == [PLAIN]
    assert body["items"][0]["vendor"]["source_advisory_id"] == "DSA-2"
    assert "no-store" in mine.headers["cache-control"]
    assert (
        client.get(f"/systems/{fleet['listed'].id}/patch-findings").status_code == 404
    )
    assert client.get("/systems/999999/patch-findings").status_code == 404


# -- review ----------------------------------------------------------------------------------------


def _review_body(**kw):
    body = {
        "finding_key": POTENTIAL,
        "package_name": "widget",
        "package_arch": "amd64",
        "decision": "likely_not_affected",
        "reason": "The deployed build vendors a patched copy of the library.",
        "evidence_basis": "0" * 64,
        "previous_event_id": None,
    }
    body.update(kw)
    return body


def _shown_body(client, host, **kw):
    """A review body bound to what the operator was shown for the finding."""
    items = client.get(f"/systems/{host.id}/patch-findings").json()["items"]
    shown = next(i for i in items if i["cve_id"] == POTENTIAL)
    return _review_body(
        evidence_basis=shown["review_basis"],
        previous_event_id=shown["review"].get("event_id"),
        **kw,
    )


def test_a_review_is_audited_and_changes_neither_verdict_nor_remediation(
    authed_client, db, fleet
):
    url = f"/systems/{fleet['maybe'].id}/patch-findings/reviews"
    before_rows = db.query(PatchAdvisoryHostApplicability).count()
    res = authed_client.post(url, json=_shown_body(authed_client, fleet["maybe"]))
    assert res.status_code == 200, res.text
    assert res.json()["review"]["status"] == "current"
    listed = authed_client.get(f"{FINDINGS}?verdict=potentially_vulnerable").json()[
        "items"
    ]
    assert [i["cve_id"] for i in listed] == [POTENTIAL]
    item = listed[0]
    assert item["review"]["decision"] == "likely_not_affected"
    assert item["verdict"] == "potentially_vulnerable"
    assert item["remediation"]["status"] == "none"
    assert item["package"]["fixed_version"] is None
    assert item["priority"] is not None
    # No plan or execution was created, and no vendor verdict moved.
    assert db.query(PatchUpdatePlan).count() == 0
    assert db.query(PatchUpdateExecution).count() == 0
    assert db.query(PatchAdvisoryHostApplicability).count() == before_rows
    event = (
        db.query(AuditEvent).filter(AuditEvent.action == "patch_finding.reviewed").one()
    )
    assert event.target_system_id == fleet["maybe"].id
    assert event.actor_username == "admintest"
    assert '"decision":"likely_not_affected"' in event.context_json
    assert "patched copy" not in event.context_json  # free text stays in the review
    assert authed_client.get(f"{FINDINGS}?review_status=current").json()["total"] == 1


@pytest.mark.parametrize(
    "body, status",
    [
        (_review_body(reason="short"), 422),
        (_review_body(decision="fixed"), 422),
        (_review_body(package_name="nope"), 404),
        (_review_body(finding_key="CVE-2099-5555"), 404),
        ({"finding_key": POTENTIAL}, 422),
    ],
)
def test_a_malformed_review_is_refused(authed_client, db, fleet, body, status):
    res = authed_client.post(
        f"/systems/{fleet['maybe'].id}/patch-findings/reviews", json=body
    )
    assert res.status_code == status, res.text
    assert db.query(PatchFindingReview).count() == 0
    assert db.query(AuditEvent).filter_by(action="patch_finding.reviewed").count() == 0


def test_a_confirmed_finding_cannot_be_reviewed_into_anything(authed_client, db, fleet):
    res = authed_client.post(
        f"/systems/{fleet['plain'].id}/patch-findings/reviews",
        json=_review_body(finding_key=PLAIN, package_name="openssl"),
    )
    assert res.status_code == 409
    assert "potentially vulnerable" in res.json()["detail"]


def test_review_and_recheck_need_the_right_role_and_fleet_scope(
    client, db, admin_user, maintainer_user, auditor_user, fleet, monkeypatch
):
    monkeypatch.setattr(
        host_routes,
        "PackageService",
        lambda _db: type(
            "S", (), {"scan_packages": lambda *a, **k: {"status": "success"}}
        )(),
    )
    maybe = fleet["maybe"]
    _grant(db, maintainer_user, maybe)
    _grant(db, auditor_user, maybe, name="pra207-auditor-role")
    urls = (
        (f"/systems/{maybe.id}/patch-findings/reviews", _review_body()),
        (f"/systems/{maybe.id}/patch-findings/recheck", None),
    )
    assert client.post(urls[0][0], json=urls[0][1]).status_code == 401
    _login(client, auditor_user)
    for url, body in urls:
        assert client.post(url, json=body).status_code == 403
        assert client.get(f"/systems/{maybe.id}/patch-findings").status_code == 200
    assert db.query(PatchFindingReview).count() == 0
    _login(client, maintainer_user)
    outside = fleet["plain"]
    assert (
        client.post(
            f"/systems/{outside.id}/patch-findings/recheck",
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/systems/{outside.id}/patch-findings/reviews", json=_review_body()
        ).status_code
        == 404
    )
    assert client.post(urls[1][0]).status_code == 200
    assert client.post(urls[0][0], json=_shown_body(client, maybe)).status_code == 200


# -- recheck ------------------------------------------------------------------------------------------


def test_a_recheck_asks_for_a_fresh_inventory_and_is_audited(
    authed_client, db, fleet, monkeypatch
):
    calls = []

    class FakeService:
        def __init__(self, session):
            self.db = session

        def scan_packages(self, system_id, refresh=True):
            calls.append((system_id, refresh))
            return {
                "status": "success",
                "scanned_at": datetime.utcnow().isoformat(),
                "scan_state": "complete",
            }

    monkeypatch.setattr(host_routes, "PackageService", FakeService)
    res = authed_client.post(f"/systems/{fleet['maybe'].id}/patch-findings/recheck")
    assert res.status_code == 200, res.text
    body = res.json()
    assert calls == [(fleet["maybe"].id, True)]
    assert body["scan"]["status"] == "success"
    assert body["counts"]["findings"]["potentially_vulnerable"] == 1
    event = (
        db.query(AuditEvent).filter_by(action="patch_finding.recheck_requested").one()
    )
    assert event.outcome == "success" and event.target_system_id == fleet["maybe"].id


def test_a_recheck_that_cannot_reach_the_host_says_so_and_changes_nothing(
    authed_client, db, fleet, monkeypatch
):
    class Unreachable:
        def __init__(self, session):
            """Accepts the session the real service takes."""

        def scan_packages(self, system_id, refresh=True):
            raise SSHConnectionError("connection refused")

    monkeypatch.setattr(host_routes, "PackageService", Unreachable)
    before = authed_client.get(f"/systems/{fleet['maybe'].id}/patch-findings").json()
    res = authed_client.post(f"/systems/{fleet['maybe'].id}/patch-findings/recheck")
    assert res.status_code == 400
    after = authed_client.get(f"/systems/{fleet['maybe'].id}/patch-findings").json()
    assert after["items"][0]["id"] == before["items"][0]["id"]
    assert after["items"][0]["evidence"] == before["items"][0]["evidence"]
    event = (
        db.query(AuditEvent).filter_by(action="patch_finding.recheck_requested").one()
    )
    assert event.outcome == "failure"


# -- timelines through the real recompute path ---------------------------------------------------------


def test_first_detection_is_visible_and_stable_through_the_api(
    authed_client, db, fleet
):
    first = authed_client.get(f"/systems/{fleet['plain'].id}/patch-findings").json()
    detected = first["items"][0]["timeline"]["first_detected"]["at"]
    assert detected
    for _ in range(2):
        svc.compute_host_applicability(db, fleet["plain"].id, emit_audit=False)
    again = authed_client.get(f"/systems/{fleet['plain'].id}/patch-findings").json()
    assert again["items"][0]["timeline"]["first_detected"]["at"] == detected
    assert again["items"][0]["timeline"]["fix_first_available"]["at"] is None
    assert again["items"][0]["timeline"]["fix_first_available"]["missing"]
    elapsed = again["items"][0]["timeline"]["first_detected"]["elapsed_seconds"]
    assert 0 <= elapsed < timedelta(minutes=5).total_seconds()


# -- corrections: plan and execution metadata follow whole-plan visibility ----------------------------------


def _mixed_plan(db, admin_user, hosts, *, executed=None, detached_snapshot=None):
    """One plan that selects the plain host's openssl update, targeting every
    host in ``hosts``. ``executed`` is the execution state of the plain host's
    run; ``detached_snapshot`` adds an execution row for a host that has since
    left the plan, whose snapshot still names it."""
    policy = PatchPolicy(
        slug="pra207-mixed",
        name="pra207-mixed",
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
    plan = PatchUpdatePlan(
        policy_id=policy.id,
        name="mixed-fleet-plan",
        state="approved",
        policy_snapshot={},
        ring_sequence_snapshot=[],
        request_snapshot={},
        block_reasons=[],
        created_by=admin_user.id,
    )
    db.add(plan)
    db.flush()
    plan_hosts = {}
    for host in hosts:
        plan_hosts[host.id] = PatchUpdatePlanHost(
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
        db.add(plan_hosts[host.id])
    db.flush()
    return plan, plan_hosts


def _plan_for(db, admin_user, fleet, *, hosts, executed=None, detached=None):
    plain = fleet["plain"]
    plan, plan_hosts = _mixed_plan(db, admin_user, hosts)
    stored = (
        db.query(PatchAdvisoryHostApplicability)
        .filter_by(system_id=plain.id, package_name="openssl")
        .one()
    )
    package = db.query(Package).filter_by(system_id=plain.id, name="openssl").one()
    db.add(
        PatchUpdatePlanSelectedPackage(
            plan_host_id=plan_hosts[plain.id].id,
            package_name="openssl",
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
    if executed:
        run = PatchUpdateExecution(
            plan_id=plan.id,
            state="running",
            started_by=admin_user.id,
            started_at=datetime.utcnow(),
            max_parallel_per_wave=1,
            plan_state_snapshot=plan.state,
            policy_snapshot={},
            execution_config_snapshot={},
            progress_summary={},
        )
        db.add(run)
        db.flush()
        db.add(
            PatchUpdateExecutionHost(
                execution_id=run.id,
                plan_host_id=plan_hosts[plain.id].id,
                system_id_snapshot=plain.id,
                system_hostname_snapshot=plain.hostname,
                wave_index=0,
                state=executed,
                selected_package_count=1,
                skip_reasons=[],
                error_details={},
            )
        )
        if detached:
            other = (
                db.query(PatchUpdatePlanHost)
                .filter_by(plan_id=plan.id, system_id=detached.id)
                .one()
            )
            db.add(
                PatchUpdateExecutionHost(
                    execution_id=run.id,
                    plan_host_id=other.id,
                    system_id_snapshot=detached.id,
                    system_hostname_snapshot=detached.hostname,
                    wave_index=0,
                    state="pending",
                    selected_package_count=0,
                    skip_reasons=[],
                    error_details={},
                )
            )
    db.commit()
    return plan


def _remediation_of(client, host, cve=PLAIN):
    items = client.get(f"/systems/{host.id}/patch-findings").json()["items"]
    return next(i for i in items if i["cve_id"] == cve)["remediation"]


def test_a_plan_spanning_hosts_the_viewer_cannot_see_is_hidden_whole(
    client, db, admin_user, maintainer_user, fleet
):
    plan = _plan_for(db, admin_user, fleet, hosts=[fleet["plain"], fleet["listed"]])
    _grant(db, maintainer_user, fleet["plain"])
    plain = fleet["plain"]
    _login(client, admin_user)
    seen = _remediation_of(client, plain)
    assert seen["plan_id"] == plan.id and seen["status"] == "awaiting_window"
    # A tenant administrator keeps the plan on every read that names a host.
    listed = client.get(f"{FINDINGS}?system_id={plain.id}").json()["items"]
    assert [i["remediation"]["plan_id"] for i in listed] == [plan.id]
    assert client.get(f"{FINDINGS}?remediation=awaiting_window").json()["total"] == 1
    _login(client, maintainer_user)
    hidden = _remediation_of(client, plain)
    assert hidden["status"] == "none" and hidden["plan_id"] is None
    assert (
        "mixed-fleet-plan" not in client.get(f"/systems/{plain.id}/patch-findings").text
    )
    for url in (
        f"{FINDINGS}?system_id={plain.id}",
        f"{FINDINGS}/cve/{PLAIN}",
        FINDINGS,
    ):
        body = client.get(url).text
        assert "mixed-fleet-plan" not in body and f'"plan_id":{plan.id}' not in body
    assert client.get(f"{FINDINGS}?remediation=awaiting_window").json()["total"] == 0


def test_a_plan_entirely_inside_the_viewers_scope_is_shown(
    client, db, admin_user, maintainer_user, fleet
):
    plan = _plan_for(db, admin_user, fleet, hosts=[fleet["plain"]])
    _grant(db, maintainer_user, fleet["plain"])
    _login(client, maintainer_user)
    assert _remediation_of(client, fleet["plain"])["plan_id"] == plan.id


def test_an_execution_that_names_a_hidden_host_is_hidden_with_its_plan(
    client, db, admin_user, maintainer_user, fleet
):
    # The plan's hosts are only the plain host, but its execution also carries a
    # row naming a host the viewer cannot see.
    plan = _plan_for(
        db,
        admin_user,
        fleet,
        hosts=[fleet["plain"], fleet["listed"]],
        executed="running",
        detached=fleet["listed"],
    )
    db.query(PatchUpdatePlanHost).filter_by(
        plan_id=plan.id, system_id=fleet["listed"].id
    ).update({"system_id": None})
    db.commit()
    _grant(db, maintainer_user, fleet["plain"])
    _login(client, admin_user)
    shown = _remediation_of(client, fleet["plain"])
    assert shown["status"] == "in_progress" and shown["execution_id"]
    _login(client, maintainer_user)
    hidden = _remediation_of(client, fleet["plain"])
    assert hidden["status"] == "none" and not hidden.get("execution_id")


def test_write_responses_carry_no_plan_metadata_outside_the_viewers_scope(
    client, db, admin_user, maintainer_user, fleet, monkeypatch
):
    monkeypatch.setattr(
        host_routes,
        "PackageService",
        lambda _db: type(
            "S", (), {"scan_packages": lambda *a, **k: {"status": "success"}}
        )(),
    )
    _plan_for(db, admin_user, fleet, hosts=[fleet["plain"], fleet["maybe"]])
    _grant(db, maintainer_user, fleet["maybe"])
    _grant(db, maintainer_user, fleet["plain"], name="pra207-second")
    _login(client, maintainer_user)
    review = client.post(
        f"/systems/{fleet['maybe'].id}/patch-findings/reviews",
        json=_shown_body(client, fleet["maybe"]),
    )
    assert review.status_code == 200
    recheck = client.post(f"/systems/{fleet['plain'].id}/patch-findings/recheck")
    assert recheck.status_code == 200
    for text in (review.text, recheck.text):
        assert "mixed-fleet-plan" not in text


# -- corrections: reviews bound to the evidence shown, lookup drill-down ---------------------------------------


def test_a_review_for_evidence_that_changed_is_refused_and_leaves_the_prior_one(
    authed_client, db, fleet
):
    maybe = fleet["maybe"]
    url = f"/systems/{maybe.id}/patch-findings/reviews"
    first = _shown_body(authed_client, maybe)
    assert authed_client.post(url, json=first).status_code == 200
    # The same form submitted again after the review was recorded: stale.
    again = authed_client.post(url, json={**first, "decision": "likely_affected"})
    assert again.status_code == 409 and "reviewed after you loaded" in again.text
    # The evidence moves on: a request built from the old digest is stale.
    shown = _shown_body(authed_client, maybe)
    feed_sync.run_import(
        db,
        "cve_list_v5",
        make_record(
            POTENTIAL,
            package="widget",
            versions=[semver_range("1.0.0", "2.0.0")],
            updated="2026-11-25T00:00:00.000Z",
        ),
    )
    svc.compute_host_applicability(db, maybe.id, emit_audit=False)
    db.commit()
    changed = authed_client.post(url, json={**shown, "reason": "A later opinion."})
    assert changed.status_code == 409 and "evidence changed" in changed.text
    row = db.query(PatchFindingReview).one()
    assert row.decision == "likely_not_affected"
    reviewed = db.query(AuditEvent).filter_by(action="patch_finding.reviewed").all()
    assert len(reviewed) == 1


def test_the_review_history_keeps_every_decision_with_its_reason(
    authed_client, db, fleet
):
    maybe = fleet["maybe"]
    url = f"/systems/{maybe.id}/patch-findings/reviews"
    assert (
        authed_client.post(url, json=_shown_body(authed_client, maybe)).status_code
        == 200
    )
    second = authed_client.post(
        url,
        json=_shown_body(
            authed_client,
            maybe,
            decision="needs_investigation",
            reason="Waiting for the vendor to answer for the forked build.",
        ),
    )
    assert second.status_code == 200
    history = second.json()["review"]["history"]
    assert [h["decision"] for h in history] == [
        "needs_investigation",
        "likely_not_affected",
    ]
    assert "patched copy" in history[1]["reason"]
    context = [
        e.context_json
        for e in db.query(AuditEvent).filter_by(action="patch_finding.reviewed")
    ]
    assert '"replaced_review":true' in context[-1]
    assert '"previous_decision":"likely_not_affected"' in context[-1]


def test_the_lookup_pages_every_group_through_the_api(
    authed_client, db, fleet, maintainer_user
):
    lookup = f"{FINDINGS}/cve/{PLAIN}"
    body = authed_client.get(lookup).json()
    assert body["status"] == "affected_hosts" and body["item_kind"] == "finding"
    quiet_hosts = authed_client.get(f"{lookup}?host_group=assessed_no_finding").json()
    assert quiet_hosts["item_kind"] == "host"
    assert {i["hostname"] for i in quiet_hosts["items"]} == {
        fleet["listed"].hostname,
        fleet["maybe"].hostname,
    }
    page = authed_client.get(
        f"{lookup}?host_group=assessed_no_finding&limit=1&offset=1"
    )
    assert page.json()["total"] == 2 and len(page.json()["items"]) == 1
    by_outcome = authed_client.get(f"{lookup}?outcome=update_available").json()
    assert by_outcome["total"] == len(by_outcome["items"])
    for query in (
        "outcome=nope",
        "host_group=nope",
        "host_group=unassessed&verdict=fixed",
        "limit=0",
        "offset=-1",
    ):
        assert authed_client.get(f"{lookup}?{query}").status_code == 422


def test_a_lookup_with_a_host_that_is_not_assessed_is_never_reported_clear(
    authed_client, db, fleet
):
    never = fleet["lab"].host("never-assessed", "debian", "12")
    never.last_audited = None
    db.commit()
    body = authed_client.get(f"{FINDINGS}/cve/CVE-2099-0300").json()
    assert body["status"] == "not_in_catalog"
    _advisory(db, "CVE-2099-0300", "DSA-clear", "nothere", "1.0")
    db.commit()
    body = authed_client.get(f"{FINDINGS}/cve/CVE-2099-0300").json()
    assert body["status"] == "incomplete_assessment"
    unassessed = authed_client.get(
        f"{FINDINGS}/cve/CVE-2099-0300?host_group=unassessed"
    ).json()
    assert [i["hostname"] for i in unassessed["items"]] == [never.hostname]


# -- round 2: outcome groups, lookup currency, stale review ---------------------------------------


def _rich_fleet(db, fleet):
    """The base fleet plus a host that is fixed, one the vendor says is not
    affected, and one that was never inventoried."""
    lab = fleet["lab"]
    fixed = lab.host("fixedhost", "debian", "12")
    lab.deb(fixed, "openssl", "3.0.12-1")
    na = lab.host("notapplicable", "debian", "12")
    lab.deb(na, "zlib1g", "1:1.2.13-1")
    row = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id="DSA-na",
        advisory_class="security",
        severity="low",
        title="DSA-na: zlib1g",
        distro_family="debian",
        digest="DSA-na",
        cve_ids=["CVE-2099-0777"],
        origin="feed",
        source_revision="r1",
        vendor_observed_at=datetime.utcnow(),
    )
    db.add(row)
    db.flush()
    db.add(
        PatchAdvisoryFixedPackage(
            advisory_id=row.id,
            distro_id="debian",
            distro_release="bookworm",
            package_name="zlib1g",
            fixed_version=None,
            package_kind="binary",
            vendor_state="not_affected",
        )
    )
    never = lab.host("neverinventoried", "debian", "12")
    never.last_audited = None
    db.flush()
    for host in (fixed, na, never):
        svc.compute_host_applicability(db, host.id, emit_audit=False)
    db.commit()
    return {"fixed": fixed, "na": na, "never": never}


def _assert_groups_list_what_they_count(client):
    groups = client.get(f"{FINDINGS}/outcomes").json()["groups"]
    seen = {}
    for group in groups:
        if not group["findings"]:
            continue
        body = client.get(f"{FINDINGS}?next_action={group['state']}&limit=500").json()
        assert body["total"] == group["findings"], group
        assert {i["next_action"]["state"] for i in body["items"]} == {group["state"]}
        assert len({i["system_id"] for i in body["items"]}) == group["hosts"], group
        seen[group["state"]] = body["total"]
    return seen


def test_every_outcome_group_lists_what_it_counts_including_closed_ones(
    authed_client, db, fleet
):
    _rich_fleet(db, fleet)
    seen = _assert_groups_list_what_they_count(authed_client)
    # The closed groups are not vacuous, and Fixed alone lists its findings
    # without include_closed or a verdict filter.
    assert seen.get("fixed", 0) >= 1 and seen.get("not_applicable", 0) >= 1
    only_fixed = authed_client.get(f"{FINDINGS}?next_action=fixed").json()
    assert only_fixed["total"] == seen["fixed"]
    assert {i["verdict"] for i in only_fixed["items"]} == {"fixed"}
    # The default list still shows open work first and alone.
    default = authed_client.get(f"{FINDINGS}?limit=500").json()["items"]
    assert "fixed" not in {i["next_action"]["state"] for i in default}


def test_outcome_groups_list_what_they_count_for_a_scoped_viewer(
    client, db, admin_user, maintainer_user, fleet
):
    hosts = _rich_fleet(db, fleet)
    _grant(db, maintainer_user, hosts["fixed"])
    _grant(db, maintainer_user, hosts["na"], name="pra207-second")
    _login(client, maintainer_user)
    seen = _assert_groups_list_what_they_count(client)
    assert set(seen) >= {"fixed", "not_applicable"}
    assert client.get(f"{FINDINGS}?next_action=update_available").json()["total"] == 0


def test_the_lookup_status_coverage_and_groups_agree_on_a_queued_host(
    authed_client, db, fleet
):
    _advisory(db, "CVE-2099-0501", "DSA-q", "nothere", "1.0")
    db.commit()
    url = f"{FINDINGS}/cve/CVE-2099-0501"
    for host in (fleet["listed"], fleet["plain"], fleet["maybe"]):
        svc.compute_host_applicability(db, host.id, emit_audit=False)
    db.commit()
    assert authed_client.get(url).json()["status"] in (
        "assessed_no_affected_hosts",
        "incomplete_assessment",
    )
    # Queue a recompute for the plain host, which has no finding for this CVE.
    svc.enqueue_hosts(db, [fleet["plain"].id], "catalog")
    db.commit()
    body = authed_client.get(url).json()
    assert body["status"] == "incomplete_assessment"
    assert body["coverage"]["complete"] is False
    assert body["coverage"]["hosts_not_current"] >= 1
    group = authed_client.get(f"{url}?host_group=not_current").json()
    assert fleet["plain"].hostname in {i["hostname"] for i in group["items"]}
    assert group["total"] == body["counts"]["not_current_hosts_without_finding"]
    quiet = authed_client.get(f"{url}?host_group=assessed_no_finding").json()
    assert fleet["plain"].hostname not in {i["hostname"] for i in quiet["items"]}
    assert (
        authed_client.get(f"{url}?host_group=not_current&verdict=fixed").status_code
        == 422
    )
    assert authed_client.get(f"{FINDINGS}/coverage").json()["hosts_not_current"] >= 1


def test_a_stale_conclusion_cannot_be_reviewed_until_reassessed(
    authed_client, db, fleet
):
    maybe = fleet["maybe"]
    url = f"/systems/{maybe.id}/patch-findings/reviews"
    shown = _shown_body(authed_client, maybe)
    # Only the source package version moves; the binary version and the record
    # revision are unchanged.
    db.query(Package).filter_by(system_id=maybe.id, name="widget").update(
        {"source_version": "9.9.9-1"}
    )
    db.commit()
    refused = authed_client.post(url, json=shown)
    assert refused.status_code == 409
    assert db.query(PatchFindingReview).count() == 0
    assert db.query(AuditEvent).filter_by(action="patch_finding.reviewed").count() == 0
    listed = authed_client.get(f"/systems/{maybe.id}/patch-findings").json()["items"]
    item = next(i for i in listed if i["cve_id"] == POTENTIAL)
    assert item["verdict"] == "unknown" and item["evaluation"]["current"] is False
    # After the host is reassessed against what it has now, review works again.
    svc.compute_host_applicability(db, maybe.id, emit_audit=False)
    db.commit()
    fresh = _shown_body(authed_client, maybe)
    assert authed_client.post(url, json=fresh).status_code == 200


def test_a_dispatched_update_is_not_reported_fixed_or_active_through_the_api(
    authed_client, db, admin_user, fleet
):
    plain = fleet["plain"]
    _plan_for(db, admin_user, fleet, hosts=[plain], executed="succeeded")
    run_host = (
        db.query(PatchUpdateExecutionHost).filter_by(system_id_snapshot=plain.id).one()
    )
    run_host.completed_at = datetime.utcnow()
    run_host.state = "succeeded"
    db.add(
        PatchUpdateExecutionHostPackage(
            execution_host_id=run_host.id,
            package_name="openssl",
            package_manager_family_snapshot="apt",
            outcome="succeeded",
            details={},
        )
    )
    db.query(Package).filter_by(system_id=plain.id, name="openssl").update(
        {"last_audited": datetime.utcnow() - timedelta(hours=3)}
    )
    db.commit()
    items = authed_client.get(f"/systems/{plain.id}/patch-findings").json()["items"]
    item = next(i for i in items if i["cve_id"] == PLAIN)
    assert item["remediation"]["status"] == "verification_pending"
    assert item["activation"]["installed"] is None
    assert item["activation"]["active"] is None
    assert item["next_action"]["state"] != "fixed"
    assert item["verdict"] == "confirmed_affected"


def _widget_item(client, host):
    items = client.get(f"/systems/{host.id}/patch-findings").json()["items"]
    return next(i for i in items if i["cve_id"] == POTENTIAL)


@pytest.mark.parametrize(
    "change",
    [
        {"package_type": "rpm"},
        {"epoch": 0},
    ],
    ids=["package_type", "epoch_absent_to_zero"],
)
def test_a_package_identity_change_reopens_the_review_and_stales_old_submissions(
    authed_client, db, fleet, change
):
    maybe = fleet["maybe"]
    url = f"/systems/{maybe.id}/patch-findings/reviews"
    shown = _shown_body(authed_client, maybe)
    assert authed_client.post(url, json=shown).status_code == 200
    assert _widget_item(authed_client, maybe)["review"]["status"] == "current"
    # The operator opens the finding, then the identity changes and the host is
    # reassessed before they submit.
    stale_body = _shown_body(
        authed_client, maybe, decision="needs_investigation", reason="Checking now."
    )
    db.query(Package).filter_by(system_id=maybe.id, name="widget").update(change)
    db.commit()
    svc.compute_host_applicability(db, maybe.id, emit_audit=False)
    db.commit()
    reopened = _widget_item(authed_client, maybe)
    assert reopened["verdict"] == "potentially_vulnerable"
    assert reopened["review"]["status"] == "reopened"
    refused = authed_client.post(url, json=stale_body)
    assert refused.status_code == 409
    assert db.query(AuditEvent).filter_by(action="patch_finding.reviewed").count() == 1
    # A submission built from what is shown now is accepted.
    fresh = _shown_body(authed_client, maybe, reason="Reviewed against the new build.")
    assert authed_client.post(url, json=fresh).status_code == 200
    assert _widget_item(authed_client, maybe)["review"]["status"] == "current"


def test_epoch_zero_to_absent_reopens_the_review_and_stales_old_submissions(
    authed_client, db, fleet
):
    maybe = fleet["maybe"]
    url = f"/systems/{maybe.id}/patch-findings/reviews"
    package = db.query(Package).filter_by(system_id=maybe.id, name="widget").one()
    package.epoch = 0
    db.commit()
    svc.compute_host_applicability(db, maybe.id, emit_audit=False)
    db.commit()
    assert (
        authed_client.post(url, json=_shown_body(authed_client, maybe)).status_code
        == 200
    )
    stale_body = _shown_body(
        authed_client, maybe, decision="likely_affected", reason="A second opinion."
    )
    package.epoch = None
    db.commit()
    svc.compute_host_applicability(db, maybe.id, emit_audit=False)
    db.commit()
    assert _widget_item(authed_client, maybe)["review"]["status"] == "reopened"
    assert authed_client.post(url, json=stale_body).status_code == 409
    assert db.query(PatchFindingReview).one().decision == "likely_not_affected"
