"""PRA-483: notifications about a host follow the reader's current fleet scope,
and a broadcast is read per reader.

Covers the list, unread count, read-one, read-all and the activity feed for a
tenant-wide administrator, scoped operators, a reader with no grants, a revoked
grant, a deleted host and a legacy row that names no host; recipient-specific
read state, repeat and concurrent marks; and that producers record the host
without changing which alert channels match.
"""

from __future__ import annotations

import json
from datetime import datetime
from types import SimpleNamespace

import pytest

from app.db.access_models import AccessGrant, FleetRole
from app.db.models import (
    Credential,
    Group,
    Notification,
    NotificationHost,
    NotificationRead,
    System,
)
from app.services import notification_access_service as access
from app.services import notification_service
from tests.conftest import _make_user


@pytest.fixture
def hosts(db, seed_distro):
    grp = Group(name="pra483-grp", description="x")
    cred = Credential(name="pra483-cred", auth_method="ssh_key", username="root")
    db.add_all([grp, cred])
    db.flush()
    out = []
    for i in (1, 2):
        s = System(
            hostname=f"pra483-host-{i}",
            ip_address=f"10.48.3.{i}",
            distro_id=seed_distro.id,
            os_version="22.04",
            status="Active",
            group_id=grp.id,
            credentials_id=cred.id,
        )
        db.add(s)
        out.append(s)
    db.flush()
    return out


@pytest.fixture
def role(db):
    r = FleetRole(
        name="pra483-role",
        login_mode="per_user",
        allowed_actions_json="[]",
        os_groups_json="[]",
    )
    db.add(r)
    db.flush()
    return r


@pytest.fixture
def ops(db, seed_roles, hosts, role):
    """Two scoped maintainers (one grant each), one with no grants."""
    a = _make_user(db, seed_roles, "pra483_a", ["maintainer"])
    b = _make_user(db, seed_roles, "pra483_b", ["maintainer"])
    none = _make_user(db, seed_roles, "pra483_none", ["maintainer"])
    for user, system in ((a, hosts[0]), (b, hosts[1])):
        db.add(
            AccessGrant(
                user_id=user.id,
                system_id=system.id,
                fleet_role_id=role.id,
                login=user.username,
            )
        )
    db.commit()
    return SimpleNamespace(a=a, b=b, none=none)


def _headers(client, user):
    res = client.post(
        "/auth/login", data={"username": user.username, "password": "testpass123"}
    )
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _note(db, title, *, system=None, user=None, host_scoped=False, **kw):
    n = Notification(
        type=kw.pop("type", "system_unreachable"),
        title=title,
        message=title,
        severity="info",
        user_id=user.id if user else None,
        system_id=system.id if system else None,
        host_scoped=host_scoped or system is not None,
        **kw,
    )
    db.add(n)
    db.commit()
    return n


@pytest.fixture
def rows(db, hosts, ops):
    return SimpleNamespace(
        h1=_note(db, "h1", system=hosts[0]),
        h2=_note(db, "h2", system=hosts[1]),
        wide=_note(db, "wide", type="bulk_operation_complete"),
        mine=_note(db, "mine-a", user=ops.a, type="job_completed"),
        # An older row that names no host (or whose host was deleted).
        orphan=_note(db, "orphan", host_scoped=True),
    )


def _titles(client, headers, **params):
    res = client.get("/notifications", headers=headers, params=params)
    assert res.status_code == 200, res.text
    body = res.json()
    return {n["title"] for n in body["notifications"]}, body["total"]


def _unread(client, headers):
    res = client.get("/notifications/unread-count", headers=headers)
    return res.json()["unread_count"]


def test_list_and_count_follow_scope(client, db, admin_user, ops, rows):
    admin = _headers(client, admin_user)
    titles, total = _titles(client, admin)
    assert {"h1", "h2", "wide", "orphan"} <= titles
    assert "mine-a" not in titles  # personal row of another operator
    assert total == len(titles)

    a = _headers(client, ops.a)
    titles, total = _titles(client, a)
    assert titles == {"h1", "wide", "mine-a"}
    assert total == 3
    assert _unread(client, a) == 3

    none = _headers(client, ops.none)
    titles, total = _titles(client, none)
    assert titles == {"wide"}
    assert total == 1
    assert _unread(client, none) == 1
    assert _unread(client, admin) == 4


def test_pagination_counts_exclude_hidden_rows(client, ops, rows):
    a = _headers(client, ops.a)
    res = client.get("/notifications", headers=a, params={"limit": 2, "offset": 0})
    body = res.json()
    assert body["total"] == 3 and len(body["notifications"]) == 2
    res = client.get("/notifications", headers=a, params={"limit": 2, "offset": 2})
    assert len(res.json()["notifications"]) == 1


def test_read_one_out_of_scope_is_not_found_and_unchanged(client, db, ops, rows):
    a = _headers(client, ops.a)
    res = client.put(f"/notifications/{rows.h2.id}/read", headers=a)
    assert res.status_code == 404
    res = client.put(f"/notifications/{rows.orphan.id}/read", headers=a)
    assert res.status_code == 404
    db.expire_all()
    assert db.query(NotificationRead).count() == 0
    assert not db.get(Notification, rows.h2.id).is_read


def test_read_all_skips_what_the_reader_cannot_see(client, db, admin_user, ops, rows):
    a = _headers(client, ops.a)
    res = client.put("/notifications/read-all", headers=a)
    assert res.json()["updated_count"] == 3
    assert _unread(client, a) == 0
    db.expire_all()
    marked = {r.notification_id for r in db.query(NotificationRead)}
    assert marked == {rows.h1.id, rows.wide.id}
    assert db.get(Notification, rows.mine.id).is_read
    assert not db.get(Notification, rows.h2.id).is_read
    assert not db.get(Notification, rows.orphan.id).is_read
    # Nothing left to change, so a repeat marks nothing.
    assert client.put("/notifications/read-all", headers=a).json()["updated_count"] == 0

    admin = _headers(client, admin_user)
    assert _unread(client, admin) == 4


def test_broadcast_read_state_is_per_reader(client, db, admin_user, ops, rows):
    a = _headers(client, ops.a)
    admin = _headers(client, admin_user)
    res = client.put(f"/notifications/{rows.wide.id}/read", headers=a)
    assert res.status_code == 200
    assert res.json()["notification"]["is_read"] is True

    res = client.get("/notifications", headers=a, params={"is_read": True})
    assert {n["title"] for n in res.json()["notifications"]} == {"wide"}
    res = client.get("/notifications", headers=admin)
    state = {n["title"]: n["is_read"] for n in res.json()["notifications"]}
    assert state["wide"] is False
    assert _unread(client, admin) == 4
    assert _unread(client, a) == 2
    db.expire_all()
    assert not db.get(Notification, rows.wide.id).is_read

    # Unread rows list before read ones for the reader.
    order = [
        n["title"]
        for n in client.get("/notifications", headers=a).json()["notifications"]
    ]
    assert order[-1] == "wide"

    # Marking again, or from another reader, adds no duplicate.
    client.put(f"/notifications/{rows.wide.id}/read", headers=a)
    client.put(f"/notifications/{rows.wide.id}/read", headers=admin)
    db.expire_all()
    assert (
        db.query(NotificationRead).filter_by(notification_id=rows.wide.id).count() == 2
    )


def test_personal_row_read_state_is_unchanged(client, db, ops, rows):
    a = _headers(client, ops.a)
    client.put(f"/notifications/{rows.mine.id}/read", headers=a)
    db.expire_all()
    assert db.get(Notification, rows.mine.id).is_read
    assert db.query(NotificationRead).count() == 0


def test_legacy_shared_read_mark_still_counts_for_everyone(
    client, db, admin_user, ops, rows
):
    rows.wide.is_read = True
    db.commit()
    for user in (admin_user, ops.a, ops.none):
        h = _headers(client, user)
        res = client.get("/notifications", headers=h, params={"is_read": True})
        assert "wide" in {n["title"] for n in res.json()["notifications"]}


def test_revoked_grant_stops_showing_host_rows(client, db, ops, rows):
    a = _headers(client, ops.a)
    assert "h1" in _titles(client, a)[0]
    db.query(AccessGrant).filter(AccessGrant.user_id == ops.a.id).delete()
    db.commit()
    titles, total = _titles(client, a)
    assert titles == {"wide", "mine-a"} and total == 2
    assert _unread(client, a) == 2
    assert client.put(f"/notifications/{rows.h1.id}/read", headers=a).status_code == 404


def test_deleted_host_row_goes_to_tenant_wide_readers_only(
    client, db, admin_user, ops, hosts, rows
):
    db.delete(hosts[0])
    db.commit()
    db.expire_all()
    gone = db.get(Notification, rows.h1.id)
    assert gone is not None and gone.host_scoped
    assert "h1" not in _titles(client, _headers(client, ops.a))[0]
    assert "h1" in _titles(client, _headers(client, admin_user))[0]


def test_disabled_type_stays_hidden(client, db, ops, rows):
    from app.db.models import NotificationPreference

    db.add(
        NotificationPreference(
            user_id=ops.a.id, disabled_types='["system_unreachable"]'
        )
    )
    db.commit()
    a = _headers(client, ops.a)
    assert _titles(client, a)[0] == {"wide", "mine-a"}
    assert _unread(client, a) == 2


def test_activity_feed_lists_only_hosts_in_scope(
    client, db, admin_user, ops, hosts, rows
):
    def feed(user, **params):
        res = client.get(
            "/activity/feed",
            headers=_headers(client, user),
            params={"source": "notification", "page_size": 100, **params},
        )
        assert res.status_code == 200, res.text
        return res.json()

    body = feed(ops.a)
    titles = {i["description"] for i in body["items"]}
    assert titles == {"h1", "wide", "mine-a"} and body["total"] == 3
    host_item = next(i for i in body["items"] if i["description"] == "h1")
    assert host_item["system_id"] == hosts[0].id
    assert host_item["system_hostname"] == hosts[0].hostname

    assert {i["description"] for i in feed(ops.none)["items"]} == {"wide"}
    admin_titles = {i["description"] for i in feed(admin_user)["items"]}
    assert {"h1", "h2", "wide", "orphan"} <= admin_titles

    # Filtering by a host outside the scope returns nothing, not a leak.
    assert feed(ops.a, system_id=hosts[1].id)["items"] == []
    only = feed(admin_user, system_id=hosts[1].id)["items"]
    assert [i["description"] for i in only] == ["h2"]


def test_activity_feed_read_state_is_the_viewers(client, db, admin_user, ops, rows):
    client.put(f"/notifications/{rows.wide.id}/read", headers=_headers(client, ops.a))

    def state(user):
        res = client.get(
            "/activity/feed",
            headers=_headers(client, user),
            params={"source": "notification", "page_size": 100},
        )
        return {i["description"]: i["details"]["is_read"] for i in res.json()["items"]}

    assert state(ops.a)["wide"] is True
    assert state(admin_user)["wide"] is False


def test_concurrent_marks_do_not_duplicate(db, ops, rows):
    assert access._insert_marks(db, ops.a, [rows.wide.id]) == 1
    assert access._insert_marks(db, ops.a, [rows.wide.id]) == 0
    db.commit()
    assert db.query(NotificationRead).count() == 1


# -- producers ------------------------------------------------------------------


def test_create_notification_records_host_without_changing_alerts(
    db, hosts, monkeypatch
):
    sent = []
    monkeypatch.setattr(
        notification_service, "send_alert", lambda db, **kw: sent.append(kw)
    )
    n = notification_service.create_notification(
        db, "system_unreachable", "t", "m", system_id=hosts[0].id
    )
    assert (n.system_id, n.host_scoped) == (hosts[0].id, True)
    assert sent[-1]["system_id"] == hosts[0].id

    n = notification_service.create_notification(
        db, "host_key_changed", "t", "m", scope_system_id=hosts[1].id
    )
    assert (n.system_id, n.host_scoped) == (hosts[1].id, True)
    assert sent[-1]["system_id"] is None  # alert matching is unchanged

    n = notification_service.create_notification(
        db, "system_removed", "t", "m", host_scoped=True
    )
    assert (n.system_id, n.host_scoped) == (None, True)

    n = notification_service.create_notification(db, "job_completed", "t", "m")
    assert (n.system_id, n.host_scoped) == (None, False)
    assert len(sent) == 4  # one alert per notification


def test_host_producers_record_the_host(db, hosts, monkeypatch):
    from app.services.package_service import PackageService
    from app.services.ssh_service import SSHService

    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **k: None)
    owner = SimpleNamespace(db=db)
    SSHService._notify_host_key_changed(owner, hosts[0], "aa", "bb")
    PackageService._notify_package_scan(owner, hosts[1], 3, 1, False)
    got = {
        n.type: (n.system_id, n.host_scoped)
        for n in db.query(Notification).filter(
            Notification.type.in_(["host_key_changed", "package_scan_complete"])
        )
    }
    assert got == {
        "host_key_changed": (hosts[0].id, True),
        "package_scan_complete": (hosts[1].id, True),
    }


# -- round 2: execution and approval attribution, analytics, concurrency --------


def _emit(db, monkeypatch, fn, **kw):
    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **k: None)
    fn(db, **kw)
    return db.query(Notification).order_by(Notification.id.desc()).first()


def test_execution_events_without_a_host_are_tenant_wide_only(
    client, db, monkeypatch, admin_user, ops
):
    from app.services import notification_events as ev

    execution = _emit(
        db,
        monkeypatch,
        ev.emit_patch_executed,
        execution_id=7,
        plan_id=3,
        plan_name="p483-plan",
        state="succeeded",
    )
    rollback = _emit(
        db, monkeypatch, ev.emit_patch_rollback_started, execution_id=7, plan_id=3
    )
    unknown = _emit(
        db,
        monkeypatch,
        ev.emit_patch_reboot_required,
        execution_id=7,
        system_id=None,
        system_hostname=None,
    )
    for n in (execution, rollback, unknown):
        assert (n.system_id, n.host_scoped) == (None, True)
    ids = {execution.id, rollback.id, unknown.id}
    admin_seen = {
        n["id"]
        for n in client.get(
            "/notifications", headers=_headers(client, admin_user)
        ).json()["notifications"]
    }
    assert ids <= admin_seen
    for user in (ops.a, ops.none):
        seen = {
            n["id"]
            for n in client.get(
                "/notifications", headers=_headers(client, user)
            ).json()["notifications"]
        }
        assert not ids & seen


def test_event_for_an_absent_host_is_hidden_from_scoped_readers(
    client, db, monkeypatch, admin_user, ops
):
    from app.services import notification_events as ev

    n = _emit(
        db,
        monkeypatch,
        ev.emit_compliance_evaluated,
        policy_slug="p",
        policy_id=1,
        system_id=987654,
        verdict="fail",
    )
    assert (n.system_id, n.host_scoped) == (987654, True)
    assert n.id not in {
        r["id"]
        for r in client.get("/notifications", headers=_headers(client, ops.a)).json()[
            "notifications"
        ]
    }
    assert n.id in {
        r["id"]
        for r in client.get(
            "/notifications", headers=_headers(client, admin_user)
        ).json()["notifications"]
    }


def test_personal_host_record_needs_recipient_and_current_grant(client, db, hosts, ops):
    mine_in = _note(db, "mine-in", system=hosts[0], user=ops.a)
    mine_out = _note(db, "mine-out", system=hosts[1], user=ops.a)
    theirs = _note(db, "theirs", system=hosts[0], user=ops.b)
    a = _headers(client, ops.a)
    assert _titles(client, a)[0] == {"mine-in"}
    assert _unread(client, a) == 1
    assert (
        client.put(f"/notifications/{mine_out.id}/read", headers=a).status_code == 404
    )
    assert client.put(f"/notifications/{theirs.id}/read", headers=a).status_code == 404
    db.query(AccessGrant).filter(AccessGrant.user_id == ops.a.id).delete()
    db.commit()
    assert _titles(client, a)[0] == set()
    assert client.put(f"/notifications/{mine_in.id}/read", headers=a).status_code == 404
    assert client.put("/notifications/read-all", headers=a).json()["updated_count"] == 0


def test_command_approval_outcomes_follow_the_host(client, db, hosts, ops, admin_user):
    from app.db.models import CommandApproval
    from app.services import command_approval_service as approvals

    approval = CommandApproval(
        command="uptime",
        system_id=hosts[0].id,
        requested_by=ops.a.id,
        status="pending",
    )
    db.add(approval)
    db.commit()
    approvals._notify(db, approval, "command_approved", admin_user.id, None)
    approvals._expire(db, approval)
    rows = (
        db.query(Notification)
        .filter(Notification.type.in_(["command_approved", "command_expired"]))
        .all()
    )
    assert len(rows) == 2
    assert {(r.system_id, r.host_scoped, r.user_id) for r in rows} == {
        (hosts[0].id, True, ops.a.id)
    }
    a = _headers(client, ops.a)
    assert _unread(client, a) == 2
    db.query(AccessGrant).filter(AccessGrant.user_id == ops.a.id).delete()
    db.commit()
    assert _unread(client, a) == 0


def test_analytics_alert_count_is_the_callers_own(client, db, admin_user, ops, rows):
    from app.db.models import NotificationPreference

    def alerts(user):
        res = client.get("/analytics/overview-stats", headers=_headers(client, user))
        assert res.status_code == 200, res.text
        return res.json()["active_alerts"]

    for user in (admin_user, ops.a, ops.b, ops.none):
        assert alerts(user) == _unread(client, _headers(client, user))
    assert alerts(ops.a) == 3 and alerts(ops.none) == 1 and alerts(admin_user) == 4
    client.put(f"/notifications/{rows.wide.id}/read", headers=_headers(client, ops.a))
    assert alerts(ops.a) == 2 and alerts(admin_user) == 4
    db.add(
        NotificationPreference(
            user_id=ops.a.id, disabled_types='["system_unreachable"]'
        )
    )
    db.commit()
    assert alerts(ops.a) == 1


def test_separate_sessions_marking_the_same_row_are_idempotent(test_engine):
    """Two independent sessions race on one broadcast; the second blocks on the
    first's uncommitted mark and then adds nothing."""
    import threading

    from sqlalchemy.orm import sessionmaker

    from app.db.models import User

    factory = sessionmaker(bind=test_engine, expire_on_commit=False)
    setup = factory()
    user = User(
        username="pra483_race",
        email="pra483_race@example.test",
        hashed_password="x",
        is_active=True,
    )
    note = Notification(type="job_completed", title="race", message="m")
    setup.add_all([user, note])
    setup.commit()
    ids = (user.id, note.id)
    first, second = factory(), factory()
    errors = []
    try:
        reader = first.get(User, ids[0])
        n1 = first.get(Notification, ids[1])
        access.mark_read(first, reader, n1)  # uncommitted insert holds the key

        def late():
            try:
                access.mark_read(
                    second, second.get(User, ids[0]), second.get(Notification, ids[1])
                )
                second.commit()
            except Exception as exc:  # pylint: disable=broad-except
                errors.append(exc)

        worker = threading.Thread(target=late)
        worker.start()
        worker.join(timeout=1.0)
        assert worker.is_alive(), "second session should wait on the first"
        first.commit()
        worker.join(timeout=10)
        assert not worker.is_alive() and not errors
        check = factory()
        try:
            assert (
                check.query(NotificationRead).filter_by(notification_id=ids[1]).count()
                == 1
            )
        finally:
            check.close()
    finally:
        first.close()
        second.close()
        setup.query(NotificationRead).filter_by(notification_id=ids[1]).delete()
        setup.query(Notification).filter_by(id=ids[1]).delete()
        setup.query(User).filter_by(id=ids[0]).delete()
        setup.commit()
        setup.close()


# -- round 3: job, bulk and credential notifications and their feed items --------


def _job(db, user, system_ids, name="p483-job"):
    import json

    from app.db.models import Job

    job = Job(
        name=name,
        job_type="package_update",
        target_type="system",
        target_ids=json.dumps(system_ids),
        status="completed",
        created_by=user.id,
    )
    db.add(job)
    db.commit()
    return job


def test_job_notifications_follow_every_target_host(
    client, db, hosts, ops, admin_user, monkeypatch
):
    from app.services.job_service import JobService

    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **k: None)
    svc = JobService(db, scope=None)
    one = _job(db, ops.a, [hosts[0].id], "one")
    both = _job(db, ops.a, [hosts[0].id, hosts[1].id], "both")
    none = _job(db, ops.a, [], "none")
    made = {}
    for name, job, user in (
        ("one", one, None),
        ("both", both, None),
        ("none", none, ops.a),
    ):
        made[name] = notification_service.create_notification(
            db,
            "job_completed",
            f"job-{name}",
            "m",
            related_job_id=job.id,
            user_id=user.id if user else None,
            scope_system_ids=svc.notification_hosts(job),
        )
    assert {
        h.system_id
        for h in db.query(NotificationHost).filter_by(notification_id=made["both"].id)
    } == {hosts[0].id, hosts[1].id}
    a, b = _headers(client, ops.a), _headers(client, ops.b)
    assert _titles(client, a)[0] == {"job-one"}
    assert _titles(client, b)[0] == set()  # holds one of the two hosts only
    assert _titles(client, _headers(client, admin_user))[0] >= {"job-one", "job-both"}
    assert _unread(client, a) == 1
    # Grants are current: a second grant widens, a revoked one narrows.
    from app.db.access_models import AccessGrant as G

    db.add(
        G(
            user_id=ops.a.id,
            system_id=hosts[1].id,
            fleet_role_id=db.query(FleetRole).first().id,
            login="x",
        )
    )
    db.commit()
    assert _titles(client, a)[0] == {"job-one", "job-both"}
    db.query(G).filter(G.user_id == ops.a.id, G.system_id == hosts[0].id).delete()
    db.commit()
    assert _titles(client, a)[0] == set()


def test_bulk_and_credential_notifications_follow_their_systems(
    client, db, hosts, ops, admin_user, monkeypatch
):
    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **k: None)
    mk = notification_service.create_notification
    mk(db, "bulk_operation_complete", "bulk-a", "m", scope_system_ids=[hosts[0].id])
    mk(
        db,
        "bulk_operation_complete",
        "bulk-mixed",
        "m",
        scope_system_ids=[hosts[0].id, hosts[1].id],
    )
    mk(db, "credential_change", "cred-unattached", "m", scope_system_ids=[])
    mk(db, "credential_change", "cred-a", "m", scope_system_ids=[hosts[0].id])
    a = _headers(client, ops.a)
    assert _titles(client, a)[0] == {"bulk-a", "cred-a"}
    assert _titles(client, _headers(client, ops.none))[0] == set()
    assert _titles(client, _headers(client, admin_user))[0] == {
        "bulk-a",
        "bulk-mixed",
        "cred-unattached",
        "cred-a",
    }


def test_bulk_route_notification_is_attributed_to_its_systems(
    client, db, hosts, ops, admin_user, monkeypatch
):
    from app.api.routes import bulk

    # The operation ledger writes through its own session; it is not under test.
    ledger = bulk.fleet_operation_service
    monkeypatch.setattr(ledger, "start_operation", lambda **kw: 1)
    monkeypatch.setattr(ledger, "record_result", lambda *a, **kw: None)
    monkeypatch.setattr(ledger, "complete_operation", lambda *a, **kw: None)
    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **kw: None)
    res = client.put(
        "/bulk/status",
        headers=_headers(client, admin_user),
        json={"system_ids": [hosts[0].id], "status": "Active"},
    )
    assert res.status_code == 200, res.text
    assert _titles(client, _headers(client, ops.a))[0] == {
        "Bulk status update complete"
    }
    assert _titles(client, _headers(client, ops.b))[0] == set()


def test_activity_feed_job_and_operation_items_follow_scope(
    client, db, hosts, ops, admin_user
):
    from app.db.models import FleetOperation, FleetOperationResult, JobHistory

    job_a = _job(db, ops.a, [hosts[0].id], "feed-a")
    job_b = _job(db, ops.a, [hosts[1].id], "feed-b")
    for job in (job_a, job_b):
        entries = json.dumps([{"system_id": sid} for sid in json.loads(job.target_ids)])
        db.add(
            JobHistory(
                job_id=job.id,
                start_time=datetime.utcnow(),
                status="completed",
                systems_targeted=1,
                systems_completed=1,
                systems_failed=0,
                result=entries,
            )
        )
    ops_by = {}
    for name, members in (
        ("op-a", [hosts[0].id]),
        ("op-b", [hosts[1].id]),
        ("op-mixed", [hosts[0].id, hosts[1].id]),
        ("op-none", []),
    ):
        op = FleetOperation(
            operation_type=name,
            user_id=admin_user.id,
            target_count=len(members),
            status="completed",
            parameters=json.dumps({"system_ids": members}),
        )
        db.add(op)
        db.flush()
        for sid in members:
            db.add(
                FleetOperationResult(
                    fleet_operation_id=op.id, system_id=sid, status="success"
                )
            )
        ops_by[name] = op
    db.commit()

    def feed(user, source):
        res = client.get(
            "/activity/feed",
            headers=_headers(client, user),
            params={"source": source, "page_size": 100},
        )
        assert res.status_code == 200, res.text
        return res.json()

    assert {i["event_type"] for i in feed(ops.a, "fleet_op")["items"]} == {"op-a"}
    assert feed(ops.none, "fleet_op")["items"] == []
    assert {"op-a", "op-b", "op-mixed", "op-none"} <= {
        i["event_type"] for i in feed(admin_user, "fleet_op")["items"]
    }
    mine = feed(ops.a, "job")
    assert mine["total"] == 1
    assert feed(ops.none, "job")["items"] == []
    assert feed(admin_user, "job")["total"] >= 2


# -- round 4: actual targets, linkage, completeness, approvals -------------------


def _seen(client, user):
    return _titles(client, _headers(client, user))[0]


def test_job_notice_needs_run_targets_and_current_job_visibility(
    client, db, hosts, ops, monkeypatch
):
    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **k: None)
    job = _job(db, ops.a, [hosts[0].id], "moving")
    notification_service.create_notification(
        db,
        "job_completed",
        "moving-run",
        "m",
        related_job_id=job.id,
        scope_system_ids=[hosts[0].id],
    )
    assert _seen(client, ops.a) == {"moving-run"}
    # The job is now pointed at a host the reader cannot see: the earlier run
    # is no longer theirs to read, though its own targets were in scope.
    job.target_ids = json.dumps([hosts[0].id, hosts[1].id])
    db.commit()
    assert _seen(client, ops.a) == set()
    job.target_ids = json.dumps([hosts[0].id])
    db.commit()
    assert _seen(client, ops.a) == {"moving-run"}
    # A run whose own targets were wider stays hidden although the job narrowed.
    notification_service.create_notification(
        db,
        "job_completed",
        "wide-run",
        "m",
        related_job_id=job.id,
        scope_system_ids=[hosts[0].id, hosts[1].id],
    )
    assert _seen(client, ops.a) == {"moving-run"}


def test_credential_notice_follows_current_linkage_and_deletion(
    client, db, hosts, ops, admin_user, monkeypatch
):
    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **k: None)
    shared = db.get(Credential, hosts[0].credentials_id)
    note = notification_service.create_notification(
        db,
        "credential_change",
        "cred-live",
        "m",
        scope_system_ids=[hosts[0].id],
        credential_id=shared.id,
    )
    # The credential is also linked to a host outside the reader's scope: the
    # event named only one host, but the current links decide.
    assert _seen(client, ops.a) == set()
    own = Credential(name="pra483-own", auth_method="ssh_key", username="root")
    db.add(own)
    db.flush()
    hosts[1].credentials_id = own.id
    db.commit()
    assert _seen(client, ops.a) == {"cred-live"}
    assert _seen(client, ops.b) == set()
    # Linking it elsewhere again, or unlinking every host, hides it again.
    hosts[1].credentials_id = shared.id
    db.commit()
    assert _seen(client, ops.a) == set()
    hosts[1].credentials_id = own.id
    hosts[0].credentials_id = own.id
    db.commit()
    assert _seen(client, ops.a) == set()
    # Deleting the credential clears the reference but keeps the host evidence
    # and the credential-required state, so the row stays closed to a reader
    # whose scope still covers every host it named.
    hosts[1].credentials_id = shared.id
    db.commit()
    hosts[1].credentials_id = own.id
    db.commit()
    res = client.delete(
        f"/credentials/{shared.id}", headers=_headers(client, admin_user)
    )
    assert res.status_code == 204, res.text
    db.expire_all()
    row = db.get(Notification, note.id)
    assert (row.credential_id, row.credential_scoped, row.host_scoped) == (
        None,
        True,
        True,
    )
    assert {
        h.system_id
        for h in db.query(NotificationHost).filter_by(notification_id=note.id)
    } == {hosts[0].id}
    assert "cred-live" not in _seen(client, ops.a)
    assert "cred-live" in _seen(client, admin_user)
    removed = db.query(Notification).filter_by(title="Credential deleted: pra483-cred")
    assert [(n.credential_scoped, n.host_scoped) for n in removed] == [(True, True)]


def test_credential_routes_attribute_their_notices(
    client, db, hosts, ops, admin_user, monkeypatch
):
    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **k: None)
    own = Credential(name="pra483-route", auth_method="ssh_key", username="root")
    db.add(own)
    db.flush()
    hosts[0].credentials_id = own.id
    db.commit()
    res = client.put(
        f"/credentials/{own.id}",
        headers=_headers(client, admin_user),
        json={"username": "ops"},
    )
    assert res.status_code == 200, res.text
    assert _seen(client, ops.a) == {"Credential updated: pra483-route"}
    assert _seen(client, ops.b) == set()


def test_bulk_notice_is_shown_only_for_complete_operations(
    client, db, hosts, ops, admin_user, monkeypatch
):
    from app.api.routes import bulk

    ledger = bulk.fleet_operation_service
    monkeypatch.setattr(ledger, "start_operation", lambda **kw: 1)
    monkeypatch.setattr(ledger, "record_result", lambda *a, **kw: None)
    monkeypatch.setattr(ledger, "complete_operation", lambda *a, **kw: None)
    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **kw: None)
    admin = _headers(client, admin_user)
    ok = client.put(
        "/bulk/status",
        headers=admin,
        json={"system_ids": [hosts[0].id], "status": "Active"},
    )
    assert ok.status_code == 200, ok.text
    assert _seen(client, ops.a) == {"Bulk status update complete"}
    # One target does not exist: the operation is incomplete and the notice is
    # kept for tenant-wide readers.
    part = client.put(
        "/bulk/status",
        headers=admin,
        json={"system_ids": [hosts[0].id, 987654], "status": "Active"},
    )
    assert part.status_code == 200, part.text
    assert _seen(client, ops.a) == {"Bulk status update complete"}
    notes = (
        db.query(Notification)
        .filter_by(type="bulk_operation_complete")
        .order_by(Notification.id)
        .all()
    )
    assert len(notes) == 2 and all(n.host_scoped for n in notes)

    def recorded(note):
        return {
            h.system_id
            for h in db.query(NotificationHost).filter_by(notification_id=note.id)
        }

    # The complete operation names its systems; the incomplete one names none,
    # not even the host that was updated.
    assert recorded(notes[0]) == {hosts[0].id}
    assert recorded(notes[1]) == set()
    assert _unread(client, _headers(client, ops.a)) == 1


def test_fleet_operation_projections_share_one_attribution_rule(
    client, db, hosts, ops, admin_user
):
    from app.db.models import FleetOperation, FleetOperationResult

    h1, h2 = hosts[0].id, hosts[1].id

    def op(
        name,
        members,
        *,
        requested=None,
        target_count=None,
        kind=None,
        status="completed",
        extra=None,
        raw=None,
    ):
        params = dict(extra or {})
        if requested is not None:
            params["system_ids"] = requested
        row = FleetOperation(
            operation_type=kind or name,
            user_id=admin_user.id,
            target_count=len(members) if target_count is None else target_count,
            status=status,
            parameters=(
                raw if raw is not None else (json.dumps(params) if params else None)
            ),
        )
        db.add(row)
        db.flush()
        for sid in members:
            db.add(
                FleetOperationResult(
                    fleet_operation_id=row.id, system_id=sid, status="success"
                )
            )
        return row

    made = {
        # Visible to a: intended systems known and in scope.
        "duplicate": op("duplicate", [h1, h1], requested=[h1, h1]),
        "running": op("running", [], requested=[h1], target_count=1, status="running"),
        "import-ok": op("import-ok", [h1], target_count=1, kind="bulk_import"),
        "results-only": op("results-only", [h1], target_count=1),
        # An older record with other inputs but no requested ids at all.
        "legacy": op("legacy", [h1], target_count=1, extra={"status": "Active"}),
        # Requested twice, counted once by the producer.
        "duplicate-distinct": op(
            "duplicate-distinct", [h1], requested=[h1, h1], target_count=1
        ),
        # Hidden from a.
        "empty-request": op("empty-request", [h1], requested=[]),
        "malformed-request": op(
            "malformed-request", [h1], extra={"system_ids": [str(h1)]}
        ),
        "unreadable": op("unreadable", [h1], raw="{not json"),
        "not-a-mapping": op("not-a-mapping", [h1], raw=json.dumps([h1])),
        "count-mismatch": op("count-mismatch", [h1], requested=[h1], target_count=3),
        "unknown-count": op("unknown-count", [], requested=[h1], target_count=0),
        "repeated-results": op("repeated-results", [h1, h1], target_count=2),
        "no-results": op("no-results", [], target_count=0),
        "mixed": op("mixed", [h1, h2], requested=[h1, h2]),
        "stray": op("stray", [h1, h2], requested=[h1]),
        "holey": op("holey", [h1, None], requested=[h1]),
        "no-request-short": op("no-request-short", [h1], target_count=2),
        "import-short": op("import-short", [h1], target_count=2, kind="bulk_import"),
        "import-holey": op(
            "import-holey", [h1, None], target_count=2, kind="bulk_import"
        ),
    }
    db.commit()
    shown = {
        "duplicate",
        "duplicate-distinct",
        "running",
        "import-ok",
        "results-only",
        "legacy",
    }
    by_id = {o.id: name for name, o in made.items()}
    a = _headers(client, ops.a)

    listed = client.get("/fleet/operations", headers=a, params={"page_size": 100})
    assert listed.status_code == 200, listed.text
    assert {by_id[i["id"]] for i in listed.json()["items"]} == shown
    assert listed.json()["total"] == len(shown)
    for name, row in made.items():
        status = client.get(f"/fleet/operations/{row.id}", headers=a).status_code
        assert status == (200 if name in shown else 404), name
    options = client.get("/fleet/operations/filters/options", headers=a)
    assert options.status_code == 200, options.text
    assert set(options.json()["operation_types"]) == {
        made[n].operation_type for n in shown
    }
    feed = client.get(
        "/activity/feed", headers=a, params={"source": "fleet_op", "page_size": 100}
    )
    assert {int(i["id"].split("-")[-1]) for i in feed.json()["items"]} == {
        made[n].id for n in shown
    }
    admin_feed = client.get(
        "/activity/feed",
        headers=_headers(client, admin_user),
        params={"source": "fleet_op", "page_size": 100},
    )
    assert {made[n].id for n in made} <= {
        int(i["id"].split("-")[-1]) for i in admin_feed.json()["items"]
    }
    assert (
        client.get("/fleet/operations", headers=_headers(client, ops.none)).json()[
            "items"
        ]
        == []
    )


def test_credential_assignment_records_follow_current_credential_policy(
    client, db, hosts, ops, admin_user, monkeypatch
):
    from app.api.routes import bulk
    from app.db.models import FleetOperation, FleetOperationResult

    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **kw: None)
    ledger = bulk.fleet_operation_service
    monkeypatch.setattr(ledger, "start_operation", lambda **kw: 1)
    monkeypatch.setattr(ledger, "record_result", lambda *a, **kw: None)
    monkeypatch.setattr(ledger, "complete_operation", lambda *a, **kw: None)
    shared_id = hosts[1].credentials_id
    own = Credential(name="pra483-assign", auth_method="ssh_key", username="root")
    db.add(own)
    db.commit()
    res = client.put(
        "/bulk/credentials",
        headers=_headers(client, admin_user),
        json={"system_ids": [hosts[0].id], "credential_id": own.id},
    )
    assert res.status_code == 200, res.text
    note = db.query(Notification).filter_by(type="bulk_operation_complete").one()
    assert (note.credential_id, note.credential_scoped) == (own.id, True)
    # The credential is linked to the reader's host only: the notice is theirs.
    assert _seen(client, ops.a) == {"Bulk credential assign complete"}
    # Linked to a host outside their scope too: the notice names a credential
    # they may not see now, so it is withheld.
    hosts[1].credentials_id = own.id
    db.commit()
    assert _seen(client, ops.a) == set()

    # The operation record keeps its systems but leaves the credential out.
    row = FleetOperation(
        operation_type="bulk_credential_assign",
        user_id=admin_user.id,
        target_count=1,
        status="completed",
        parameters=json.dumps({"credential_id": own.id, "system_ids": [hosts[0].id]}),
    )
    db.add(row)
    db.flush()
    db.add(
        FleetOperationResult(
            fleet_operation_id=row.id, system_id=hosts[0].id, status="success"
        )
    )
    db.commit()
    a = _headers(client, ops.a)
    detail = client.get(f"/fleet/operations/{row.id}", headers=a).json()
    assert detail["operation"]["parameters"] == {"system_ids": [hosts[0].id]}
    feed = client.get(
        "/activity/feed", headers=a, params={"source": "fleet_op", "page_size": 100}
    ).json()["items"]
    (item,) = [i for i in feed if i["id"] == f"fleet_op-{row.id}"]
    assert item["details"]["parameters"] == {"system_ids": [hosts[0].id]}
    admin_detail = client.get(
        f"/fleet/operations/{row.id}", headers=_headers(client, admin_user)
    ).json()
    assert admin_detail["operation"]["parameters"]["credential_id"] == own.id
    # Even with the credential now linked only to the reader's hosts, the id in
    # the record is not shown: nothing durable ties it to the credential that
    # carries that id now.
    hosts[1].credentials_id = shared_id
    db.commit()
    db.expire_all()  # each request reads the links afresh; this test shares a session
    detail = client.get(f"/fleet/operations/{row.id}", headers=a).json()
    assert detail["operation"]["parameters"] == {"system_ids": [hosts[0].id]}


def test_credential_reveal_notice_follows_the_credential(
    client, db, hosts, ops, admin_user, monkeypatch
):
    from types import SimpleNamespace as NS

    from app.api.routes import credentials as routes

    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **kw: None)
    monkeypatch.setattr(
        routes,
        "VaultService",
        lambda _db: NS(read_secret=lambda _path: {"password": "synthetic"}),
    )
    own = Credential(
        name="pra483-reveal",
        auth_method="password",
        username="root",
        vault_path="praxis/synthetic/pra483",
    )
    db.add(own)
    db.flush()
    hosts[0].credentials_id = own.id
    db.commit()
    res = client.get(
        f"/credentials/{own.id}/secret", headers=_headers(client, admin_user)
    )
    assert res.status_code == 200, res.text
    note = db.query(Notification).filter_by(type="security").one()
    assert (note.credential_id, note.credential_scoped, note.host_scoped) == (
        own.id,
        True,
        True,
    )
    assert _seen(client, ops.a) == {"Credential secret revealed: pra483-reveal"}
    assert _seen(client, ops.b) == set()
    hosts[1].credentials_id = own.id
    db.commit()
    assert _seen(client, ops.a) == set()


def test_bulk_import_ledger_and_notice_contracts(
    client, db, seed_distro, hosts, ops, admin_user, monkeypatch
):
    from app.api.routes import bulk

    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **kw: None)
    events = []
    ledger = bulk.fleet_operation_service
    monkeypatch.setattr(ledger, "start_operation", lambda **kw: 1)
    monkeypatch.setattr(
        ledger,
        "record_result",
        lambda op_id, system_id, status, *a: events.append(("result", system_id)),
    )
    monkeypatch.setattr(ledger, "complete_operation", lambda *a, **kw: None)
    real_commit = db.commit

    def commit():
        events.append(("commit", None))
        real_commit()

    monkeypatch.setattr(db, "commit", commit)
    real_add = db.add

    def add(obj, *a, **kw):
        if isinstance(obj, System):
            events.append(("system", None))
        return real_add(obj, *a, **kw)

    monkeypatch.setattr(db, "add", add)
    admin = _headers(client, admin_user)

    def row(name, ip):
        return {
            "hostname": name,
            "ip_address": ip,
            "distro_id": seed_distro.id,
            "group_id": hosts[0].group_id,
            "credentials_id": hosts[0].credentials_id,
        }

    ok = client.post(
        "/bulk/import",
        headers=admin,
        json={"systems": [row("pra483-imp-1", "10.48.30.1")]},
    )
    assert ok.status_code == 201, ok.text
    (created,) = [e for e in events if e[0] == "result"]
    # The ledger row references the new system only after it was committed.
    last_system = max(i for i, e in enumerate(events) if e[0] == "system")
    first_result = events.index(created)
    assert last_system < first_result
    assert ("commit", None) in events[last_system:first_result]
    note = (
        db.query(Notification)
        .filter_by(type="bulk_operation_complete")
        .order_by(Notification.id.desc())
        .first()
    )
    assert {
        h.system_id
        for h in db.query(NotificationHost).filter_by(notification_id=note.id)
    } == {created[1]}

    events.clear()
    part = client.post(
        "/bulk/import",
        headers=admin,
        json={
            "systems": [
                row("pra483-imp-2", "10.48.30.2"),
                # No group: the row fails validation and creates nothing.
                {
                    "hostname": "pra483-imp-bad",
                    "ip_address": "10.48.30.3",
                    "distro_id": seed_distro.id,
                    "credentials_id": hosts[0].credentials_id,
                },
            ]
        },
    )
    assert part.status_code == 201, part.text
    assert ("result", None) in events  # the failed row names no system
    note = (
        db.query(Notification)
        .filter_by(type="bulk_operation_complete")
        .order_by(Notification.id.desc())
        .first()
    )
    assert note.host_scoped
    assert db.query(NotificationHost).filter_by(notification_id=note.id).count() == 0


def test_job_feed_needs_recorded_run_targets_and_current_visibility(
    client, db, hosts, ops
):
    from app.db.models import JobHistory

    job = _job(db, ops.a, [hosts[0].id], "feedrun")

    def run(entries, targeted):
        db.add(
            JobHistory(
                job_id=job.id,
                start_time=datetime.utcnow(),
                status="completed",
                systems_targeted=targeted,
                systems_completed=targeted,
                systems_failed=0,
                result=json.dumps(entries) if entries is not None else None,
            )
        )

    h1 = {"system_id": hosts[0].id}
    run([h1], 1)  # complete, in scope: shown
    run([h1, {"system_id": hosts[1].id}], 2)  # complete, one host out of scope
    run([h1], 2)  # one targeted host has no entry: coverage unknown
    run([h1, {"hostname": "x"}], 2)  # an entry without a system
    run(None, 1)  # nothing recorded
    run([h1, h1], 2)  # the same host twice: one target unaccounted for
    run([h1], 0)  # target count not known
    run([], 0)
    db.commit()
    a = _headers(client, ops.a)

    def mine():
        res = client.get(
            "/activity/feed", headers=a, params={"source": "job", "page_size": 100}
        )
        return res.json()["total"]

    assert mine() == 1  # only the run whose own targets were all in scope
    job.target_ids = json.dumps([hosts[0].id, hosts[1].id])
    db.commit()
    assert mine() == 0  # and only while the job itself is visible


def test_execution_notices_follow_the_execution_hosts(
    client, db, hosts, ops, admin_user, monkeypatch
):
    from app.services import notification_events as ev
    from app.services import patch_scope

    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **k: None)
    targets = {
        11: {hosts[0].id},
        12: {hosts[0].id, hosts[1].id},
        13: set(),
    }
    monkeypatch.setattr(
        patch_scope, "execution_target_system_ids", lambda _db, eid: targets[eid]
    )
    for eid in (11, 12, 13):
        ev.emit_patch_executed(
            db,
            execution_id=eid,
            plan_id=1,
            plan_name=f"exec-{eid}",
            state="succeeded",
        )
    assert _seen(client, ops.a) == {"Patch execution succeeded: exec-11"}
    assert _seen(client, ops.b) == set()
    assert len(_seen(client, admin_user)) == 3
    rows = db.query(Notification).filter_by(type="patch.executed").all()
    assert all(r.host_scoped for r in rows)


def test_patch_approval_notice_needs_recipient_and_subject_scope(
    client, db, hosts, ops, monkeypatch
):
    from app.db.models import PatchApproval
    from app.services import patch_approval_service as approvals
    from app.services import patch_scope

    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **k: None)
    monkeypatch.setattr(
        patch_scope,
        "plan_target_system_ids",
        lambda _db, pid: {1: {hosts[0].id}, 2: {hosts[0].id, hosts[1].id}, 3: set()}[
            pid
        ],
    )

    def decide(kind, subject_id):
        row = PatchApproval(
            subject_kind=kind,
            subject_id=subject_id,
            requested_by=ops.a.id,
            status="approved",
        )
        db.add(row)
        db.commit()
        approvals._notify(db, row, "patch_approval_approved", ops.b.id, None)

    decide("plan", 1)
    decide("plan", 2)
    decide("plan", 3)
    decide("rollback", 999)  # no such rollback: nothing establishes its hosts
    decide("policy", 4)  # a fleet-wide subject stays visible to its requester
    titles = [n.title for n in db.query(Notification).order_by(Notification.id)]
    assert titles == ["Patch plan approved"] * 3 + [
        "Patch rollback approved",
        "Patch policy approved",
    ]
    shown = client.get("/notifications", headers=_headers(client, ops.a)).json()
    assert [n["title"] for n in shown["notifications"]] == [
        "Patch policy approved",
        "Patch plan approved",
    ]
    assert shown["total"] == 2
    # The requester's own scope decides: another reader never sees it.
    assert _seen(client, ops.b) == set()


# -- job producers: the hosts actually acted on ---------------------------------

from tests.services import test_job_history_rollback as _rollback_lab  # noqa: E402
from tests.services import test_pra469_job_skip_outcomes as _run_lab  # noqa: E402

world = _run_lab.world
host_ops = _run_lab.host_ops
lab = _rollback_lab.lab
system_a = _rollback_lab.system_a
system_b = _rollback_lab.system_b
installer = _rollback_lab.installer


def _hosts_of(session, note):
    return {
        h.system_id
        for h in session.query(NotificationHost).filter_by(notification_id=note.id)
    }


def test_completed_run_notice_records_the_hosts_it_ran_on(world, host_ops):
    first, second = world.system(), world.system()
    job = world.job([first, second])
    world.run(job, manual=True)
    (note,) = world.notifications(job)
    assert note.host_scoped
    assert _hosts_of(world.db, note) == {first.id, second.id}
    # Retargeting the job later does not rewrite what the run acted on.
    job.target_ids = json.dumps([first.id])
    world.db.commit()
    assert _hosts_of(world.db, note) == {first.id, second.id}


def test_rollback_notice_records_only_the_hosts_rolled_back(
    db, admin_user, system_a, system_b, installer
):
    from app.services.job_service import JobService

    job = _rollback_lab._job(db, admin_user, [system_a.id, system_b.id])
    hist = _rollback_lab._history(db, job)
    _rollback_lab._op(db, hist, system_a, "curl", old_version="7.1")
    JobService(db).rollback_job_history(hist.id, admin_user.id)
    note = db.query(Notification).filter_by(type="job_rollback").one()
    assert (note.related_job_id, note.host_scoped) == (job.id, True)
    assert _hosts_of(db, note) == {system_a.id}


def test_single_host_event_with_unknown_host_is_not_widened_to_its_execution(
    client, db, hosts, ops, admin_user, monkeypatch
):
    from app.services import notification_events as ev
    from app.services import patch_scope

    monkeypatch.setattr(notification_service, "send_alert", lambda *a, **k: None)
    monkeypatch.setattr(
        patch_scope, "execution_target_system_ids", lambda _db, _eid: {hosts[0].id}
    )
    ev.emit_patch_reboot_required(
        db, execution_id=21, system_id=None, system_hostname=None
    )
    ev.emit_patch_rollback_started(db, execution_id=21, plan_id=1)
    single, execution = (
        db.query(Notification).order_by(Notification.id.desc()).limit(2).all()[::-1]
    )
    assert _hosts_of(db, single) == set() and single.host_scoped
    assert _hosts_of(db, execution) == {hosts[0].id}
    assert _seen(client, ops.a) == {execution.title}
    assert {single.title, execution.title} <= _seen(client, admin_user)


def test_fleet_detail_authorizes_the_result_rows_it_returns(
    client, db, hosts, ops, admin_user, monkeypatch
):
    from app.api.routes import fleet_operations as route
    from app.db.models import FleetOperation, FleetOperationResult
    from app.services import access_authorization_service as access

    row = FleetOperation(
        operation_type="snapshot",
        user_id=admin_user.id,
        target_count=1,
        status="completed",
        parameters=json.dumps({"system_ids": [hosts[0].id]}),
    )
    db.add(row)
    db.flush()
    db.add(
        FleetOperationResult(
            fleet_operation_id=row.id, system_id=hosts[0].id, status="success"
        )
    )
    db.commit()
    checked = []

    def spy(op, results, scope):
        checked.append(list(results))
        return access.fleet_operation_visible(op, results, scope)

    monkeypatch.setattr(route, "fleet_operation_visible", spy)
    a = _headers(client, ops.a)
    res = client.get(f"/fleet/operations/{row.id}", headers=a)
    assert res.status_code == 200, res.text
    assert checked == [[r["system_id"] for r in res.json()["results"]]]

    # A result row naming a host outside scope is among the rows that would be
    # returned, so the same check refuses the whole snapshot.
    db.add(
        FleetOperationResult(
            fleet_operation_id=row.id, system_id=hosts[1].id, status="success"
        )
    )
    db.commit()
    checked.clear()
    assert client.get(f"/fleet/operations/{row.id}", headers=a).status_code == 404
    assert checked == [[hosts[0].id, hosts[1].id]]
