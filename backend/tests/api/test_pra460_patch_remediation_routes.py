"""PRA-460 - governed remediation through the normal entry points.

Real authentication, fleet scope, roles and audit. Evidence comes from the real
importers and resolver; nothing is dispatched to a host.
"""

from __future__ import annotations

import socket

import pytest

from app.db.models import (
    AccessGrant,
    FleetRole,
    Group,
    PatchRemediationItem,
    PatchRemediationRule,
    PatchUpdateExecutionHost,
    PatchUpdatePlan,
    PatchUpdatePlanSelectedPackage,
)
from app.services import patch_advisory_service as svc
from app.services import patch_remediation_rules_service as rules
from app.services import patch_remediation_service as rem
from app.services import patch_update_plan_service as plans
from app.services.advisory_feeds import sync as feed_sync
from tests.helpers.enrichment_lab import Lab
from tests.helpers.probe_session import (  # noqa: F401; pylint: disable=unused-import
    probes_on_the_fixture_connection,
)
from tests.services.test_pra207_patch_findings import GLIBC, load_catalog
from tests.services.test_pra460_remediation_rules import host_with_cve, make_policy

BASE = "/patch/remediation"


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
    # Audit rows are written on their own connection, which cannot see the
    # test's uncommitted users; the emitted events are captured instead.
    captured = []
    for module in (rem, rules, plans):
        monkeypatch.setattr(module, "safe_emit", lambda **kw: captured.append(kw))
    return captured


@pytest.fixture
def events(quiet):
    return quiet


@pytest.fixture
def fleet(db, seed_distro, admin_user):
    lab = Lab(db, seed_distro)
    load_catalog(db)
    make_policy(db, admin_user)
    one, _ = host_with_cve(db, lab, "one", GLIBC)
    two, _ = host_with_cve(
        db,
        lab,
        "two",
        "CVE-2099-2002",
        pkg="openssl",
        installed="3.0.9-1",
        fixed="3.0.11-1",
    )
    db.commit()
    return {"one": one, "two": two}


def _login(client, user):
    res = client.post(
        "/auth/login", data={"username": user.username, "password": "testpass123"}
    )
    assert res.status_code == 200, res.text
    client.headers.update({"Authorization": f"Bearer {res.json()['access_token']}"})
    return client


def _grant(db, user, host, name="pra460-role"):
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
    db.add(
        AccessGrant(
            user_id=user.id,
            system_id=host.id,
            fleet_role_id=role.id,
            login=user.username,
        )
    )
    db.commit()


def test_every_route_requires_authentication(client):
    for method, path in (
        ("get", "/proposals?cve_id=CVE-2023-4911"),
        ("post", "/preview"),
        ("post", "/plans"),
        ("get", "/items"),
        ("get", "/waiting?system_id=1&finding_key=x&package=y"),
        ("get", "/rules"),
        ("post", "/rules"),
        ("post", "/rules/1/enable"),
    ):
        assert getattr(client, method)(BASE + path).status_code == 401, path


def test_proposals_describe_the_change_and_never_cache(authed_client, fleet):
    res = authed_client.get(f"{BASE}/proposals?cve_id={GLIBC}")
    assert res.status_code == 200, res.text
    assert "no-store" in res.headers["cache-control"]
    (change,) = res.json()["items"]
    assert change["hostname"] == fleet["one"].hostname
    assert change["package_name"] == "libc6"
    assert change["state"] == "proposable"
    assert change["cves"][0]["expected"] == "fixed"
    assert change["candidate_version"] == "2.36-9+deb12u3"


def test_proposals_need_a_cve_or_a_host(authed_client, fleet):
    assert authed_client.get(f"{BASE}/proposals").status_code == 422
    assert authed_client.get(f"{BASE}/proposals?cve_id=nope").status_code == 422


def test_a_scoped_caller_sees_and_names_only_hosts_in_scope(
    client, db, maintainer_user, fleet
):
    _grant(db, maintainer_user, fleet["two"])
    _login(client, maintainer_user)
    seen = client.get(f"{BASE}/proposals?cve_id={GLIBC}").json()["items"]
    assert seen == []  # the host carrying that CVE is outside scope
    other = client.get(f"{BASE}/proposals?system_id={fleet['one'].id}")
    assert other.status_code == 404
    missing = client.get(f"{BASE}/proposals?system_id=999999")
    assert missing.status_code == 404  # indistinguishable from out of scope
    own = client.get(f"{BASE}/proposals?system_id={fleet['two'].id}")
    assert own.status_code == 200 and len(own.json()["items"]) == 1


def test_creating_plans_needs_an_operator_role_and_scope(
    client, db, auditor_user, maintainer_user, fleet
):
    body = {"selections": [{"system_id": fleet["one"].id, "package_name": "libc6"}]}
    _login(client, auditor_user)
    assert client.post(f"{BASE}/plans", json=body).status_code == 403
    _grant(db, maintainer_user, fleet["two"])
    _login(client, maintainer_user)
    res = client.post(f"{BASE}/plans", json=body)
    assert res.status_code == 404
    assert db.query(PatchUpdatePlan).count() == 0


def test_manual_plans_are_governed_deduplicated_and_audited(
    authed_client, db, fleet, admin_user, events
):
    body = {"selections": [{"system_id": fleet["one"].id, "package_name": "libc6"}]}
    res = authed_client.post(f"{BASE}/plans", json=body)
    assert res.status_code == 201, res.text
    out = res.json()
    plan = db.query(PatchUpdatePlan).one()
    assert plan.state == "draft"  # nothing is approved or started by creating it
    assert [p["id"] for p in out["plans"]] == [plan.id]
    (item,) = out["items"]
    assert item["status"] == "staged" and item["origin"] == "manual"
    assert item["plan_id"] == plan.id
    assert item["cves"][0]["cve_id"] == GLIBC
    selected = db.query(PatchUpdatePlanSelectedPackage).one()
    assert selected.package_name == "libc6"
    assert selected.details["remediation"]["cves"][0]["cve_id"] == GLIBC

    again = authed_client.post(f"{BASE}/plans", json=body)
    assert again.status_code == 409
    assert again.json()["detail"]["refused"][0]["existing_item"]["id"] == item["id"]
    assert db.query(PatchUpdatePlan).count() == 1
    assert db.query(PatchRemediationItem).count() == 1

    (event,) = [e for e in events if e["action"] == "patch_remediation.staged"]
    assert event["actor_user_id"] == admin_user.id
    assert event["target_system_id"] == fleet["one"].id
    assert event["context"]["plan_id"] == plan.id
    assert event["context"]["cves"][0]["cve_id"] == GLIBC


def test_the_client_cannot_choose_the_version_or_the_cves(authed_client, db, fleet):
    body = {
        "selections": [
            {
                "system_id": fleet["one"].id,
                "package_name": "libc6",
                "target_version": "9.9-1",
                "cve_ids": ["CVE-2000-0001"],
            }
        ]
    }
    assert authed_client.post(f"{BASE}/plans", json=body).status_code == 201
    item = db.query(PatchRemediationItem).one()
    assert item.candidate_version == "2.36-9+deb12u3"
    assert [c["cve_id"] for c in item.cves] == [GLIBC]


def test_a_change_that_is_not_proposable_is_refused_without_creating_anything(
    authed_client, db, fleet
):
    body = {
        "selections": [
            {"system_id": fleet["one"].id, "package_name": "libc6"},
            {"system_id": fleet["one"].id, "package_name": "no-such-package"},
        ]
    }
    res = authed_client.post(f"{BASE}/plans", json=body)
    assert res.status_code == 409
    assert res.json()["detail"]["refused"][0]["package_name"] == "no-such-package"
    assert db.query(PatchUpdatePlan).count() == 0


def test_the_waiting_view_explains_a_finding_and_respects_scope(
    client, db, admin_user, maintainer_user, fleet
):
    _grant(db, maintainer_user, fleet["two"])
    _login(client, admin_user)
    finding_id = client.get(f"{BASE}/proposals?cve_id={GLIBC}").json()["items"][0][
        "cves"
    ][0]["finding_ids"][0]
    system_id, key, package, arch = finding_id.split("|")
    query = f"?system_id={system_id}&finding_key={key}&package={package}&arch={arch}"
    res = client.get(f"{BASE}/waiting{query}")
    assert res.status_code == 200, res.text
    assert "no-store" in res.headers["cache-control"]
    assert res.json()["state"]
    _login(client, maintainer_user)
    assert client.get(f"{BASE}/waiting{query}").status_code == 404


RULE = {
    "name": "kev",
    "mode": "dispatch",
    "scope_kind": "all",
    "criteria": {"kev_only": True},
}


def test_rule_management_is_restricted_to_operators(
    client, db, auditor_user, maintainer_user, admin_user, fleet
):
    _login(client, auditor_user)
    assert client.post(f"{BASE}/rules", json=RULE).status_code == 403
    assert client.get(f"{BASE}/rules").status_code == 200  # reading is allowed
    _grant(db, maintainer_user, fleet["one"])
    _login(client, maintainer_user)
    # A fleet-wide rule is outside a scoped operator's authority.
    assert client.post(f"{BASE}/rules", json=RULE).status_code == 404
    own = client.post(
        f"{BASE}/rules",
        json={**RULE, "scope_kind": "system", "scope_id": fleet["one"].id},
    )
    assert own.status_code == 201, own.text
    rule_id = own.json()["id"]
    _login(client, admin_user)
    assert client.get(f"{BASE}/rules/{rule_id}").status_code == 200
    _login(client, maintainer_user)
    gone = client.post(
        f"{BASE}/rules",
        json={
            **RULE,
            "name": "two",
            "scope_kind": "system",
            "scope_id": fleet["two"].id,
        },
    )
    assert gone.status_code == 404


def test_a_scoped_caller_never_sees_rules_beyond_scope(
    client, db, admin_user, maintainer_user, fleet
):
    _grant(db, maintainer_user, fleet["one"])
    _login(client, admin_user)
    wide = client.post(f"{BASE}/rules", json=RULE).json()
    _login(client, maintainer_user)
    assert client.get(f"{BASE}/rules").json()["items"] == []
    for method, path in (
        ("get", f"/rules/{wide['id']}"),
        ("post", f"/rules/{wide['id']}/preview"),
        ("post", f"/rules/{wide['id']}/disable"),
        ("delete", f"/rules/{wide['id']}"),
    ):
        assert getattr(client, method)(BASE + path).status_code == 404, path


def test_a_rule_is_created_disabled_and_enabled_only_from_its_preview(
    authed_client, db, fleet, admin_user, events
):
    draft = authed_client.post(f"{BASE}/rules/draft-preview", json=RULE)
    assert draft.status_code == 200, draft.text
    assert draft.json()["counts"] == {"dispatch": 1}
    created = authed_client.post(f"{BASE}/rules", json=RULE)
    assert created.status_code == 201
    rule = created.json()
    assert rule["enabled"] is False
    assert db.query(PatchRemediationItem).count() == 0  # a disabled rule does nothing

    # Nothing the rule's own representation returns can enable it.
    assert "definition_digest" not in rule and "confirmation" not in rule
    for blind in ("stale", "a.b"):
        refused = authed_client.post(
            f"{BASE}/rules/{rule['id']}/enable", json={"confirmation": blind}
        )
        assert refused.status_code == 409, blind
    empty = authed_client.post(
        f"{BASE}/rules/{rule['id']}/enable", json={"confirmation": ""}
    )
    assert empty.status_code == 422
    for view in (
        authed_client.get(f"{BASE}/rules").json()["items"][0],
        authed_client.get(f"{BASE}/rules/{rule['id']}").json(),
    ):
        assert "definition_digest" not in view and "confirmation" not in view
    draft_body = draft.json()
    assert draft_body["confirmation"] is None  # a draft cannot be enabled
    preview = authed_client.post(f"{BASE}/rules/{rule['id']}/preview").json()
    assert preview["confirmation"] and "definition_digest" not in preview
    enabled = authed_client.post(
        f"{BASE}/rules/{rule['id']}/enable",
        json={"confirmation": preview["confirmation"]},
    )
    assert enabled.status_code == 200 and enabled.json()["enabled"] is True
    assert enabled.json()["enabled_by"] == admin_user.id

    edited = authed_client.patch(
        f"{BASE}/rules/{rule['id']}", json={"criteria": {"min_severity": "high"}}
    )
    assert edited.status_code == 200
    assert edited.json()["enabled"] is False  # a changed definition is previewed again
    again = authed_client.post(
        f"{BASE}/rules/{rule['id']}/enable",
        json={"confirmation": preview["confirmation"]},
    )
    assert again.status_code == 409  # the earlier preview does not cover the edit
    actions = {e["action"] for e in events}
    assert {
        "patch_remediation_rule.created",
        "patch_remediation_rule.enabled",
        "patch_remediation_rule.updated",
    } <= actions


def test_rule_requests_are_validated(authed_client, fleet):
    for body in (
        {**RULE, "criteria": {}},
        {**RULE, "criteria": {"kev_only": True, "min_severity": "urgent"}},
        {**RULE, "criteria": {"cve_ids": ["nope"]}},
        {**RULE, "mode": "yolo"},
        {**RULE, "scope_kind": "group"},
        {**RULE, "scope_kind": "system", "scope_id": 999999},
    ):
        assert authed_client.post(f"{BASE}/rules", json=body).status_code == 422, body
    assert authed_client.post(f"{BASE}/rules", json=RULE).status_code == 201
    assert authed_client.post(f"{BASE}/rules", json=RULE).status_code == 409


def test_deleting_a_rule_keeps_the_work_it_staged(authed_client, db, fleet):
    rule = authed_client.post(f"{BASE}/rules", json={**RULE, "mode": "stage"}).json()
    confirmation = authed_client.post(f"{BASE}/rules/{rule['id']}/preview").json()[
        "confirmation"
    ]
    authed_client.post(
        f"{BASE}/rules/{rule['id']}/enable", json={"confirmation": confirmation}
    )
    assert authed_client.post(f"{BASE}/rules/{rule['id']}/evaluate").status_code == 200
    assert db.query(PatchRemediationItem).count() == 1
    assert authed_client.delete(f"{BASE}/rules/{rule['id']}").status_code == 204
    assert db.query(PatchRemediationRule).count() == 0
    item = db.query(PatchRemediationItem).one()
    assert item.status == "staged"
    listed = authed_client.get(f"{BASE}/items").json()
    assert listed["total"] == 1


def test_a_scoped_maintainer_creates_previews_and_enables_a_group_rule(
    client, db, maintainer_user, auditor_user, fleet
):
    group = Group(name="pra460-group")
    db.add(group)
    db.flush()
    fleet["one"].group_id = group.id
    db.commit()
    _grant(db, maintainer_user, fleet["one"])
    _login(client, maintainer_user)
    visible = client.get("/groups").json()
    assert [g["id"] for g in visible] == [group.id]
    body = {**RULE, "name": "group rule", "scope_kind": "group", "scope_id": group.id}
    preview = client.post(f"{BASE}/rules/draft-preview", json=body)
    assert preview.status_code == 200, preview.text
    assert preview.json()["confirmation"] is None
    created = client.post(f"{BASE}/rules", json=body)
    assert created.status_code == 201, created.text
    rule = created.json()
    assert (rule["scope_kind"], rule["scope_id"], rule["enabled"]) == (
        "group",
        group.id,
        False,
    )
    issued = client.post(f"{BASE}/rules/{rule['id']}/preview").json()
    assert issued["confirmation"]
    # A confirmation the preview did not issue is refused.
    other = client.post(
        f"{BASE}/rules/{rule['id']}/enable", json={"confirmation": "x.y"}
    )
    assert other.status_code == 409
    enabled = client.post(
        f"{BASE}/rules/{rule['id']}/enable",
        json={"confirmation": issued["confirmation"]},
    )
    assert enabled.status_code == 200, enabled.text
    assert enabled.json()["enabled_by"] == maintainer_user.id
    # A group that reaches a host outside the maintainer's scope is out of reach.
    fleet["two"].group_id = group.id
    db.commit()
    assert client.get("/groups").json() == []
    assert (
        client.post(f"{BASE}/rules", json={**body, "name": "wide"}).status_code == 404
    )
    assert client.post(f"{BASE}/rules/draft-preview", json=body).status_code == 404
    # A reader is never issued a confirmation.
    _grant(db, auditor_user, fleet["one"], name="pra460-reader")
    _grant(db, auditor_user, fleet["two"], name="pra460-reader")
    _login(client, auditor_user)
    read_only = client.post(f"{BASE}/rules/{rule['id']}/preview")
    assert read_only.status_code == 200 and read_only.json()["confirmation"] is None


def test_a_rule_preview_groups_cves_per_change_with_candidates_and_outcomes(
    authed_client, fleet
):
    rule = authed_client.post(f"{BASE}/rules", json={**RULE, "mode": "stage"}).json()
    preview = authed_client.post(f"{BASE}/rules/{rule['id']}/preview").json()
    change = next((m for m in preview["matches"] if m["package_name"] == "libc6"), None)
    assert change is not None
    assert change["candidate_version"]
    assert change["architectures"] == [
        {
            "arch": change["architectures"][0]["arch"],
            "installed_epoch": change["architectures"][0]["installed_epoch"],
            "installed_version": change["installed_version"],
            "candidate_version": change["candidate_version"],
        }
    ]
    assert change["matched_cves"] == [GLIBC]
    cve = change["cves"][0]
    assert cve["cve_id"] == GLIBC and cve["expected"] == "fixed"
    assert change["would"] == "stage" and change["addressed_count"] == 1


_RUN_KEYS = {
    "execution_id",
    "execution_host_id",
    "selected_package_id",
    "plan_id",
    "plan_host_id",
    "approval_id",
}


def _run_numbers_in(node):
    """Every ``(key, number)`` under a run key, at any depth."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k in _RUN_KEYS and isinstance(v, int):
                yield k, v
            yield from _run_numbers_in(v)
    elif isinstance(node, list):
        for v in node:
            yield from _run_numbers_in(v)


def _run_over_both_hosts(client, db, admin_user, fleet, monkeypatch):
    """One approved run covering both hosts, dispatched to the end and read back
    into the items. Returns the numbers of the run and of its plan rows."""
    from app.services import patch_execution_dispatch_service as dispatch
    from app.services import patch_execution_service as executions
    from tests.helpers.pra460_apt import AptHost

    monkeypatch.setattr(dispatch, "default_dispatch", AptHost(db))
    monkeypatch.setattr(dispatch, "safe_emit", lambda **kw: None)
    monkeypatch.setattr(executions, "safe_emit", lambda **kw: None)
    _login(client, admin_user)
    made = client.post(
        f"{BASE}/plans",
        json={
            "selections": [
                {"system_id": fleet["one"].id, "package_name": "libc6"},
                {"system_id": fleet["two"].id, "package_name": "openssl"},
            ]
        },
    )
    assert made.status_code == 201, made.text
    plan_id = made.json()["plans"][0]["id"]
    plans.approve_directly(db, plan_id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan_id, actor_user_id=admin_user.id
    )
    for _ in range(4):
        db.refresh(execution)
        if execution.state != executions.EXECUTION_STATE_RUNNING:
            break
        dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    for item in db.query(PatchRemediationItem):
        rem.refresh_item(db, item)
    db.commit()
    run_numbers = {r.id for r in db.query(PatchUpdateExecutionHost)} | {
        execution.id,
        plan_id,
    }
    selected = {r.id for r in db.query(PatchUpdatePlanSelectedPackage)}
    return run_numbers, selected


def test_a_scoped_viewer_gets_no_run_numbers_from_a_mixed_fleet_item(
    client, db, admin_user, maintainer_user, fleet, monkeypatch
):
    """One run covered a host the viewer can see and one they cannot. The item
    on the visible host must not carry the execution, execution-host or plan-row
    numbers of that run, nested in its verification or anywhere else."""
    import json

    run_numbers, selected = _run_over_both_hosts(
        client, db, admin_user, fleet, monkeypatch
    )

    admin_items = client.get(f"{BASE}/items").json()["items"]
    assert all(i["verification"]["run"]["execution_id"] for i in admin_items)

    _grant(db, maintainer_user, fleet["one"])
    _login(client, maintainer_user)
    res = client.get(f"{BASE}/items")
    assert res.status_code == 200
    items = res.json()["items"]
    assert [i["system_id"] for i in items] == [fleet["one"].id]
    view = items[0]
    assert view["plan_id"] is None and view["execution_id"] is None
    assert view["verification"] is not None and "run" not in view["verification"]
    nested_text = json.dumps(view["verification"])
    for key in ("execution_id", "execution_host_id", "selected_package_id"):
        assert key not in nested_text, key
    text = json.dumps(view)
    # The number itself is nowhere in the item, whatever the key is called.
    nested = json.loads(text)

    leaked = [
        (k, v) for k, v in _run_numbers_in(nested) if v in (run_numbers | selected)
    ]
    assert leaked == [], leaked
