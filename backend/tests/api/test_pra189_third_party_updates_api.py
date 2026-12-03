"""PRA-189 - third-party update discovery routes.

Covers authorization (administrators manage trusted origins, signed-in users
read), fleet scope on every host-derived answer, route ordering, validation
errors, audit of trust changes and the read-only candidate check.
"""

from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from app.db.access_models import AuditEvent
from app.db.models import (
    AccessGrant,
    Credential,
    FleetRole,
    Group,
    Package,
    PackageUpdate,
    System,
    Tag,
)

BASE = "/third-party-updates"
REPO = "https://packages.gitlab.com/gitlab/gitlab-ce/ubuntu"


@pytest.fixture
def hosts(db, seed_distro, admin_user):
    group = Group(name="pra189-api-group", description="x")
    declared = Tag(name="gitlab-single-node", created_by=admin_user.id)
    db.add(declared)
    cred = Credential(name="pra189-api-cred", auth_method="ssh_key", username="root")
    db.add_all([group, cred])
    db.flush()
    made = []
    for i in (1, 2):
        s = System(
            hostname=f"pra189-api-{i}",
            ip_address=f"10.89.0.{i}",
            distro_id=seed_distro.id,
            os_version="22.04",
            status="Active",
            group_id=group.id,
            credentials_id=cred.id,
        )
        db.add(s)
        db.flush()
        s.tags.append(declared)
        pkg = Package(
            system_id=s.id,
            name="gitlab-ce",
            installed_version="17.5.1-ce.0",
            package_type="deb",
            architecture="amd64",
        )
        db.add(pkg)
        db.flush()
        db.add(
            PackageUpdate(
                package_id=pkg.id,
                system_id=s.id,
                available_version="17.5.4-ce.0",
                available_arch="amd64",
                update_type="normal",
                discovered_on=datetime.utcnow(),
                observed_at=datetime.utcnow(),
                listing_state="fresh",
                source="listing",
                origin_repo=REPO,
                origin_channel="jammy/main",
                origin_priority=500,
            )
        )
        made.append(s)
    db.commit()
    return made


def _login(client, user):
    res = client.post(
        "/auth/login", data={"username": user.username, "password": "testpass123"}
    )
    assert res.status_code == 200, res.text
    client.headers.update({"Authorization": f"Bearer {res.json()['access_token']}"})


def _grant(db, user, system):
    role = FleetRole(
        name=f"pra189-role-{system.id}",
        login_mode="per_user",
        allowed_actions_json="[]",
        os_groups_json="[]",
    )
    db.add(role)
    db.flush()
    db.add(
        AccessGrant(
            user_id=user.id,
            system_id=system.id,
            fleet_role_id=role.id,
            login=user.username,
        )
    )
    db.commit()


def test_literal_routes_are_reachable_and_unauthenticated_is_refused(
    authed_client, client
):
    assert authed_client.get(f"{BASE}/candidates").status_code == 200
    assert authed_client.get(f"{BASE}/origins/observed").status_code == 200
    assert authed_client.get(f"{BASE}/origins/trusted").json() == []
    assert authed_client.get(f"{BASE}/mappings/nope").status_code == 404
    anon = TestClient(client.app)
    assert anon.get(f"{BASE}/candidates").status_code == 401
    assert anon.post(f"{BASE}/origins/trusted", json={}).status_code == 401


def test_only_administrators_manage_trusted_origins(
    client, authed_client, maintainer_user, auditor_user, admin_user
):
    body = {"label": "GitLab", "package_manager": "apt", "origin": REPO}
    created = authed_client.post(f"{BASE}/origins/trusted", json=body)
    assert created.status_code == 201, created.text
    trust_id = created.json()["id"]

    for user in (maintainer_user, auditor_user):
        _login(client, user)
        assert client.get(f"{BASE}/origins/trusted").status_code == 200
        assert client.post(f"{BASE}/origins/trusted", json=body).status_code == 403
        assert (
            client.patch(
                f"{BASE}/origins/trusted/{trust_id}", json={"enabled": False}
            ).status_code
            == 403
        )
        assert client.delete(f"{BASE}/origins/trusted/{trust_id}").status_code == 403
    _login(client, admin_user)
    assert client.get(f"{BASE}/origins/trusted").json()[0]["enabled"] is True


def test_trusted_origin_lifecycle_validation_and_audit(authed_client, db):
    ok = authed_client.post(
        f"{BASE}/origins/trusted",
        json={
            "label": "GitLab",
            "package_manager": "apt",
            "origin": "https://u:p@Packages.gitlab.com/gitlab/gitlab-ce/ubuntu/",
            "channels": ["jammy"],
        },
    )
    assert ok.status_code == 201
    row = ok.json()
    assert row["origin"] == REPO and row["channels"] == ["jammy"]
    assert "p@" not in ok.text

    again = authed_client.post(
        f"{BASE}/origins/trusted",
        json={"label": "x", "package_manager": "apt", "origin": REPO},
    )
    assert again.status_code == 409
    for bad in (
        {"label": "x", "package_manager": "apt", "origin": "ftp://x"},
        {"label": "x", "package_manager": "zypper", "origin": "x"},
        {"label": "", "package_manager": "rpm", "origin": "x"},
        {"label": "x", "package_manager": "rpm", "origin": "x", "extra": 1},
    ):
        assert (
            authed_client.post(f"{BASE}/origins/trusted", json=bad).status_code == 422
        )

    patched = authed_client.patch(
        f"{BASE}/origins/trusted/{row['id']}", json={"enabled": False, "channels": []}
    )
    assert patched.status_code == 200
    assert patched.json()["enabled"] is False and patched.json()["channels"] == []
    assert (
        authed_client.patch(
            f"{BASE}/origins/trusted/9999", json={"enabled": True}
        ).status_code
        == 404
    )
    assert (
        authed_client.delete(f"{BASE}/origins/trusted/{row['id']}").status_code == 204
    )
    assert (
        authed_client.delete(f"{BASE}/origins/trusted/{row['id']}").status_code == 404
    )

    events = [
        e
        for e in db.query(AuditEvent)
        .filter(AuditEvent.action.like("update_origin_trust.%"))
        .order_by(AuditEvent.id)
    ]
    assert [e.action for e in events] == [
        "update_origin_trust.created",
        "update_origin_trust.updated",
        "update_origin_trust.deleted",
    ]
    assert events[0].actor_username == "admintest"
    assert all("p@" not in e.context_json for e in events)


def test_candidates_show_origin_trust_and_blockers(authed_client, hosts):
    first = authed_client.get(f"{BASE}/candidates").json()
    assert first["total"] == 2
    item = first["items"][0]
    assert (
        item["origin"]["repository"] == REPO
        and item["origin"]["channel"] == "jammy/main"
    )
    assert item["origin"]["trust"] == "untrusted" and item["eligible"] is False
    assert item["application"]["mapping_id"] == "gitlab"
    assert item["installed_version"] == "17.5.1-ce.0"
    assert item["offered_version"] == "17.5.4-ce.0"
    assert item["observed_at"].endswith("Z") and item["metadata"]["state"] == "fresh"

    authed_client.post(
        f"{BASE}/origins/trusted",
        json={
            "label": "GitLab",
            "package_manager": "apt",
            "origin": REPO,
            "allow_installed_origin_change": True,
        },
    )
    after = authed_client.get(f"{BASE}/candidates").json()
    assert all(i["eligible"] for i in after["items"])
    observed = authed_client.get(f"{BASE}/origins/observed").json()
    assert observed[0]["trust"] == "trusted" and observed[0]["system_count"] == 2


def test_the_installed_origin_review_is_visible_and_blocks_until_accepted(
    authed_client, hosts
):
    created = authed_client.post(
        f"{BASE}/origins/trusted",
        json={"label": "GitLab", "package_manager": "apt", "origin": REPO},
    ).json()
    assert created["allow_installed_origin_change"] is False
    items = authed_client.get(f"{BASE}/candidates").json()["items"]
    first = items[0]
    assert first["installed_origin"] == {
        "repository": None,
        "evidence": None,
        "state": "unknown",
    }
    assert first["eligible"] is False
    assert [b["code"] for b in first["blockers"]] == ["installed_origin_unknown"]
    res = authed_client.patch(
        f"{BASE}/origins/trusted/{created['id']}",
        json={"allow_installed_origin_change": True},
    )
    assert res.json()["allow_installed_origin_change"] is True
    assert all(
        i["eligible"] for i in authed_client.get(f"{BASE}/candidates").json()["items"]
    )


def test_candidates_page_beyond_one_hundred_through_the_route(authed_client, db, hosts):
    host = hosts[0]
    for i in range(130):
        pkg = Package(
            system_id=host.id,
            name=f"bulk{i:03d}",
            installed_version="1",
            package_type="deb",
            architecture="amd64",
        )
        db.add(pkg)
        db.flush()
        db.add(
            PackageUpdate(
                package_id=pkg.id,
                system_id=host.id,
                available_version="2",
                available_arch="amd64",
                update_type="normal",
                discovered_on=datetime.utcnow(),
                observed_at=datetime.utcnow(),
                listing_state="fresh",
                source="listing",
            )
        )
    db.commit()
    first = authed_client.get(f"{BASE}/candidates?limit=100&offset=0").json()
    second = authed_client.get(f"{BASE}/candidates?limit=100&offset=100").json()
    assert first["total"] == second["total"] == 132  # 130 plus one per host
    assert len(first["items"]) == 100 and len(second["items"]) == 32
    names = [i["name"] for i in first["items"] + second["items"]]
    assert (
        len(set((i["system_id"], i["name"]) for i in first["items"] + second["items"]))
        == 132
    )
    assert authed_client.get(f"{BASE}/candidates?limit=501").status_code == 422
    assert authed_client.get(f"{BASE}/candidates?offset=-1").status_code == 422
    assert names


def test_candidates_are_limited_to_the_callers_hosts(
    client, db, hosts, maintainer_user, admin_user
):
    a, b = hosts
    _grant(db, maintainer_user, a)
    _login(client, maintainer_user)
    scoped = client.get(f"{BASE}/candidates").json()
    assert {i["system_id"] for i in scoped["items"]} == {a.id}
    assert b.hostname not in str(scoped)
    assert {
        o["system_count"] for o in client.get(f"{BASE}/origins/observed").json()
    } == {1}
    assert client.get(f"{BASE}/systems/{a.id}/candidates").status_code == 200
    # Outside scope: a non-disclosing 404 on every host route.
    assert client.get(f"{BASE}/systems/{b.id}/candidates").status_code == 404
    assert client.get(f"{BASE}/systems/{b.id}/applications").status_code == 404
    assert (
        client.post(
            f"{BASE}/systems/{b.id}/validate",
            json={"package": "gitlab-ce", "version": "17.5.4-ce.0"},
        ).status_code
        == 404
    )
    assert client.get(f"{BASE}/candidates?scope_type=bogus").status_code == 400


def test_host_applications_and_validation(authed_client, hosts):
    a = hosts[0]
    apps = authed_client.get(f"{BASE}/systems/{a.id}/applications").json()
    assert len(apps) == 1 and apps[0]["edition"] == "Community Edition"
    assert apps[0]["capabilities"]["package_update"] == "partial"

    refused = authed_client.post(
        f"{BASE}/systems/{a.id}/validate",
        json={"package": "gitlab-ce", "version": "17.5.4-ce.0"},
    ).json()
    assert refused["valid"] is False
    assert refused["blockers"][0]["code"] == "untrusted_origin"

    authed_client.post(
        f"{BASE}/origins/trusted",
        json={
            "label": "GitLab",
            "package_manager": "apt",
            "origin": REPO,
            "allow_installed_origin_change": True,
        },
    )
    ok = authed_client.post(
        f"{BASE}/systems/{a.id}/validate",
        json={"package": "gitlab-ce", "version": "17.5.4-ce.0"},
    ).json()
    assert ok["valid"] is True and ok["candidate"]["eligible"] is True
    drift = authed_client.post(
        f"{BASE}/systems/{a.id}/validate",
        json={"package": "gitlab-ce", "version": "17.5.9-ce.0"},
    ).json()
    assert drift["blockers"][0]["code"] == "candidate_changed"
    assert (
        authed_client.post(
            f"{BASE}/systems/999999/validate", json={"package": "x", "version": "1"}
        ).status_code
        == 404
    )
    assert (
        authed_client.post(
            f"{BASE}/systems/{a.id}/validate", json={"package": "x"}
        ).status_code
        == 422
    )


def test_mappings_report_each_capability_separately(authed_client):
    listing = authed_client.get(f"{BASE}/mappings").json()
    assert {m["id"] for m in listing} >= {"gitlab", "grafana"}
    gitlab = authed_client.get(f"{BASE}/mappings/gitlab").json()
    assert set(gitlab["capabilities"]) == {
        "detection",
        "guided_upgrade",
        "package_update",
        "verification",
    }
    assert gitlab["capabilities"]["package_update"]["reason"]
    assert gitlab["upgrade_constraints"]["required_stops"][0]["series"] == "17.1"
    assert "upstream_pattern" not in str(gitlab)
