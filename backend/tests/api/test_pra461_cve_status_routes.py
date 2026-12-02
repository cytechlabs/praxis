"""PRA-461 - CVE status changes and their notices through the normal entry points.

Real authentication and fleet scope on ``/patch/findings/changes``, the activity
feed and the notification list: a viewer sees counts, transitions, latest state
and notices for their own hosts only, and one operator's notices are never shown
to another.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.db.models import AccessGrant, Notification, User
from app.services import patch_cve_changes_service as changes_svc
from tests.conftest import _make_user
from tests.services.test_pra207_patch_findings import (  # noqa: F401; pylint: disable=unused-import
    NOT_LISTED,
    advisory,
    compute,
    lab,
    listing,
    quiet,
)
from tests.services.test_pra461_cve_status_changes import (  # noqa: F401; pylint: disable=unused-import
    _user,
    alerts,
)

CHANGES = "/patch/findings/changes"
FIXED = "7.88.1-10+deb12u5"


@pytest.fixture
def fleet(db, lab):
    advisory(db, NOT_LISTED, "DSA-routes", "curl", FIXED)
    hosts = []
    for name in ("one", "two", "three"):
        host = lab.host(name, "debian", "12")
        hosts.append((host, lab.deb(host, "curl", "7.88.1-10+deb12u1")))
        compute(db, host)
    db.commit()
    return hosts


def _login(client, user):
    res = client.post(
        "/auth/login", data={"username": user.username, "password": "testpass123"}
    )
    assert res.status_code == 200, res.text
    client.headers.update({"Authorization": f"Bearer {res.json()['access_token']}"})
    return client


def _exposure(body):
    item = body["items"][0]
    return next(
        t for t in item["transitions"] if t["kind"] == changes_svc.KIND_EXPOSURE
    )


def test_changes_require_authentication(client):
    assert client.get(CHANGES).status_code == 401


def test_an_admin_sees_every_host_and_the_response_is_never_cached(
    authed_client, fleet
):
    res = authed_client.get(CHANGES)
    assert res.status_code == 200
    assert "no-store" in res.headers["cache-control"]
    body = res.json()
    assert body["total"] == 1 and body["items"][0]["cve_id"] == NOT_LISTED
    assert _exposure(body)["hosts"] == 3
    assert body["items"][0]["current"]["affected_hosts"] == 3
    assert body["items"][0]["href"] == f"/patch-priorities/cve/{NOT_LISTED}"


def test_a_scoped_operator_sees_only_their_own_hosts(client, db, fleet, seed_roles):
    user = _user(db, seed_roles, "routesscoped", grants=[fleet[0][0], fleet[1][0]])
    db.commit()
    body = _login(client, user).get(CHANGES).json()
    assert _exposure(body)["hosts"] == 2
    assert body["items"][0]["current"]["hosts"] == 2
    assert body["items"][0]["current"]["by_verdict"] == {"confirmed_affected": 2}


def test_an_operator_with_no_grants_sees_nothing_rather_than_the_fleet(
    client, db, fleet, seed_roles
):
    user = _user(db, seed_roles, "routesnone")
    db.commit()
    body = _login(client, user).get(CHANGES).json()
    assert body["items"] == [] and body["total"] == 0


def test_a_cve_outside_the_scope_looks_like_a_cve_without_changes(
    client, db, fleet, seed_roles
):
    user = _user(db, seed_roles, "routesother")
    db.commit()
    body = _login(client, user).get(f"{CHANGES}?cve_id={NOT_LISTED.lower()}").json()
    assert body["items"] == []


def test_the_latest_state_is_shown_beside_the_original_transition(
    authed_client, db, fleet
):
    host, package = fleet[0]
    listing(db, host, package, "7.88.1-10+deb12u6")
    compute(db, host)
    package.installed_version = FIXED
    db.commit()
    compute(db, host)
    db.commit()
    item = authed_client.get(CHANGES).json()["items"][0]
    kinds = {t["kind"] for t in item["transitions"]}
    assert changes_svc.KIND_UPDATE in kinds and changes_svc.KIND_EXPOSURE in kinds
    assert item["current"]["by_verdict"] == {"confirmed_affected": 2, "fixed": 1}
    exposure = _exposure({"items": [item]})
    assert exposure["hosts"] == 3 and exposure["current_hosts"] == 2
    assert exposure["episodes"] == 1 and exposure["first_at"] <= exposure["latest_at"]
    assert item["current"]["hosts_with_update_offer"] == 0


@pytest.mark.parametrize("query", ["limit=0", "limit=51", "cve_id=CVE-2024", "limit=x"])
def test_invalid_requests_are_refused(authed_client, fleet, query):
    assert authed_client.get(f"{CHANGES}?{query}").status_code == 422


# -- notices in the activity feed and the notification list --------------------------------------


def _notice(db, user, title="Exposure confirmed: CVE-2099-0001"):
    db.add(
        Notification(
            type=changes_svc.EVENT_EXPOSURE,
            title=title,
            message="1 host in your fleets.",
            severity="warning",
            user_id=user.id,
        )
    )
    db.commit()


def _feed_titles(client):
    res = client.get("/activity/feed?source=notification&page_size=100")
    assert res.status_code == 200, res.text
    return [i["description"] for i in res.json()["items"]]


def test_one_operators_notice_is_not_in_another_operators_activity(
    client, db, seed_roles
):
    alice = _make_user(db, seed_roles, "noticealice", ["maintainer"])
    bob = _make_user(db, seed_roles, "noticebob", ["maintainer"])
    _notice(db, alice, "Exposure confirmed: CVE-2099-0001")
    _notice(db, bob, "Exposure confirmed: CVE-2099-0002")
    db.add(
        Notification(type="job_failed", title="Broadcast", message="all", user_id=None)
    )
    db.commit()
    seen = _feed_titles(_login(client, alice))
    assert "Exposure confirmed: CVE-2099-0001" in seen and "Broadcast" in seen
    assert "Exposure confirmed: CVE-2099-0002" not in seen
    # Asking for someone else's rows does not widen the view.
    other = client.get(f"/activity/feed?source=notification&user_id={bob.id}")
    assert "Exposure confirmed: CVE-2099-0002" not in [
        i["description"] for i in other.json()["items"]
    ]


def test_the_notification_list_and_preferences_carry_the_new_event_types(
    client, db, seed_roles
):
    user = _make_user(db, seed_roles, "noticeprefs", ["maintainer"])
    _notice(db, user)
    _login(client, user)
    listed = client.get("/notifications").json()["notifications"]
    assert [n["type"] for n in listed] == [changes_svc.EVENT_EXPOSURE]
    prefs = client.get("/notification-preferences").json()
    for event in (*changes_svc.CVE_EVENT_TYPES, "feed.stale", "feed.recovered"):
        assert event in prefs["all_types"]
    res = client.put(
        "/notification-preferences", json={"disabled_types": ["cve.verification"]}
    )
    assert res.status_code == 200
    assert res.json()["disabled_types"] == ["cve.verification"]


def test_dispatched_notices_reach_the_operator_through_the_activity_feed(
    client, db, fleet, seed_roles
):
    user = _user(db, seed_roles, "dispatchfeed", grants=[fleet[0][0]])
    db.commit()
    later = datetime.utcnow() + changes_svc.SETTLE + timedelta(seconds=5)
    changes_svc.dispatch_notices(db, now=later)
    db.commit()
    titles = _feed_titles(_login(client, user))
    assert any(t.startswith("Exposure confirmed") for t in titles)


def test_a_dispatched_notice_is_projected_for_each_reader_and_follows_their_grants(
    client, db, fleet, seed_roles
):
    one, two = fleet[0][0], fleet[1][0]
    user = _user(db, seed_roles, "projectgrant", grants=[one, two])
    db.commit()
    later = datetime.utcnow() + changes_svc.SETTLE + timedelta(seconds=5)
    changes_svc.dispatch_notices(db, now=later)
    db.commit()
    _login(client, user)
    listed = client.get("/notifications").json()
    exposure = next(
        n for n in listed["notifications"] if n["type"] == changes_svc.EVENT_EXPOSURE
    )
    assert NOT_LISTED in exposure["title"] and "2 hosts" in exposure["message"]
    assert client.get("/notifications/unread-count").json()["unread_count"] == 2
    # The stored row names neither the CVE nor a count.
    stored = db.query(Notification).filter_by(id=exposure["id"]).one()
    assert NOT_LISTED not in stored.title + stored.message
    # A revoked grant narrows what the same notification says...
    db.query(AccessGrant).filter_by(user_id=user.id, system_id=two.id).delete()
    db.commit()
    again = client.get("/notifications").json()["notifications"]
    assert "1 host " in next(n for n in again if n["id"] == exposure["id"])["message"]
    # ...and an expired one removes it from every read.
    db.query(AccessGrant).filter_by(user_id=user.id).update(
        {"expires_at": datetime.utcnow() - timedelta(minutes=1)}
    )
    db.commit()
    body = client.get("/notifications").json()
    assert body["notifications"] == [] and body["total"] == 0
    assert client.get("/notifications/unread-count").json()["unread_count"] == 0
    assert _feed_titles(client) == []


def test_an_operator_with_a_grant_on_one_host_is_shown_one_host(
    client, db, fleet, seed_roles
):
    user = _user(db, seed_roles, "projectone", grants=[fleet[2][0]])
    db.commit()
    later = datetime.utcnow() + changes_svc.SETTLE + timedelta(seconds=5)
    changes_svc.dispatch_notices(db, now=later)
    db.commit()
    feed = _login(client, user).get("/activity/feed?source=notification").json()
    messages = [i["details"]["message"] for i in feed["items"]]
    assert messages and all("1 host " in m for m in messages)


# -- exact drilldowns ------------------------------------------------------------------------------

LOOKUP = f"/patch/findings/cve/{NOT_LISTED}"


def test_the_lookup_filters_exactly_to_a_remediation_status(authed_client, db, fleet):
    from tests.services.test_pra461_multi_host_runs import _run_across

    (one, p1), (two, p2), (three, _) = fleet
    admin = db.query(User).first()
    for package in (p1, p2):
        package.last_audited = datetime.utcnow() - timedelta(hours=5)
    _run_across(
        db,
        admin,
        [(one, p1, "succeeded"), (two, p2, "failed")],
        state="succeeded",
    )
    db.commit()
    pending = authed_client.get(f"{LOOKUP}?remediation=verification_pending").json()
    assert pending["total"] == 1
    assert [i["system_id"] for i in pending["items"]] == [one.id]
    assert pending["filter"]["remediation"] == "verification_pending"
    failed = authed_client.get(f"{LOOKUP}?remediation=failed").json()
    assert [i["system_id"] for i in failed["items"]] == [two.id]
    assert three.id not in {
        i["system_id"]
        for status in ("verification_pending", "failed")
        for i in authed_client.get(f"{LOOKUP}?remediation={status}").json()["items"]
    }
    everyone = authed_client.get(LOOKUP).json()
    assert everyone["total"] == 3


@pytest.mark.parametrize(
    "query",
    ["remediation=nonsense", "remediation=failed&host_group=unassessed"],
)
def test_an_invalid_remediation_drilldown_is_refused(authed_client, fleet, query):
    assert authed_client.get(f"{LOOKUP}?{query}").status_code == 422


def test_the_pending_link_of_a_change_opens_exactly_those_hosts(
    authed_client, db, fleet
):
    from tests.services.test_pra461_multi_host_runs import _run_across

    (one, p1), (two, p2), _ = fleet
    admin = db.query(User).first()
    for package in (p1, p2):
        package.last_audited = datetime.utcnow() - timedelta(hours=5)
    run = _run_across(
        db, admin, [(one, p1, "succeeded"), (two, p2, "succeeded")], state="running"
    )
    db.commit()
    changes_svc.record_execution(db, run.id)
    db.commit()
    item = authed_client.get(CHANGES).json()["items"][0]
    link = next(
        t["href"]
        for t in item["transitions"]
        if t["kind"] == changes_svc.KIND_VERIFICATION_PENDING
    )
    assert (
        link
        == f"{LOOKUP.replace('/patch/findings', '/patch-priorities')}?view=remediation:verification_pending"
    )
    status = link.split("view=remediation:")[1]
    opened = authed_client.get(f"{LOOKUP}?remediation={status}").json()
    assert sorted(i["system_id"] for i in opened["items"]) == sorted([one.id, two.id])


# -- scope on read state, and mixed-host runs through the backend ---------------------------------


def _dispatch(db):
    later = datetime.utcnow() + changes_svc.SETTLE + timedelta(seconds=5)
    changes_svc.dispatch_notices(db, now=later)
    db.commit()


def _unread(db, user):
    return {
        n.id
        for n in db.query(Notification).filter_by(user_id=user.id, is_read=False)
        if n.notice_id is not None
    }


def test_marking_read_is_limited_to_what_the_operator_may_still_see(
    client, db, fleet, seed_roles
):
    one, two = fleet[0][0], fleet[1][0]
    user = _user(db, seed_roles, "readscope", grants=[one])
    db.commit()
    _dispatch(db)
    _login(client, user)
    visible = client.get("/notifications").json()["notifications"]
    assert visible
    mine = _unread(db, user)
    assert mine == {n["id"] for n in visible}
    # The grant is revoked: the notices are not theirs to see or to touch.
    db.query(AccessGrant).filter_by(user_id=user.id, system_id=one.id).delete()
    db.commit()
    assert client.get("/notifications").json()["notifications"] == []
    for notification_id in mine:
        assert client.put(f"/notifications/{notification_id}/read").status_code == 404
    done = client.put("/notifications/read-all")
    assert done.status_code == 200 and done.json()["updated_count"] == 0
    db.expire_all()
    assert _unread(db, user) == mine
    # The grant returns: nothing was read behind their back.
    db.add(
        AccessGrant(
            user_id=user.id,
            system_id=one.id,
            fleet_role_id=_role_id(db),
            login=user.username,
        )
    )
    db.commit()
    again = client.get("/notifications").json()["notifications"]
    assert {n["id"] for n in again} == mine and not any(n["is_read"] for n in again)
    assert client.put("/notifications/read-all").json()["updated_count"] == len(mine)
    assert two.id


def _role_id(db):
    from app.db.models import FleetRole

    return db.query(FleetRole).filter_by(name="pra461-role").one().id


def test_a_notice_raised_after_a_grant_was_revoked_never_reaches_that_operator(
    client, db, fleet, seed_roles
):
    one = fleet[0][0]
    user = _user(db, seed_roles, "revokedfirst", grants=[one])
    db.commit()
    db.query(AccessGrant).filter_by(user_id=user.id).delete()
    db.commit()
    _dispatch(db)
    assert db.query(Notification).filter_by(user_id=user.id).count() == 0
    body = _login(client, user).get("/notifications").json()
    assert body["notifications"] == [] and body["total"] == 0
    assert client.get("/notifications/unread-count").json()["unread_count"] == 0


def _mixed_run(db, fleet, admin):
    from tests.services.test_pra461_multi_host_runs import _run_across

    (one, p1), (two, p2), (three, p3) = fleet
    for package in (p1, p2, p3):
        package.last_audited = datetime.utcnow() - timedelta(hours=5)
    run = _run_across(
        db,
        admin,
        [(one, p1, "succeeded"), (two, p2, "failed"), (three, p3, "succeeded")],
        state="succeeded",
    )
    db.commit()
    changes_svc.record_execution(db, run.id)
    db.commit()
    return run


def _transition(body, kind):
    return next(t for t in body["items"][0]["transitions"] if t["kind"] == kind)


def test_a_partial_grant_sees_the_same_hosts_in_the_count_and_in_the_drilldown(
    client, db, fleet, seed_roles, admin_user
):
    (one, _), (two, _), (three, _) = fleet
    run = _mixed_run(db, fleet, admin_user)
    # This operator holds two of the three hosts of the one execution.
    user = _user(db, seed_roles, "partialgrant", grants=[one, two])
    db.commit()
    _login(client, user)
    body = client.get(CHANGES).json()
    current = body["items"][0]["current"]
    assert current["by_remediation"] == {"failed": 1, "verification_pending": 1}
    pending = _transition(body, changes_svc.KIND_VERIFICATION_PENDING)
    assert pending["hosts"] == 1 and pending["current_hosts"] == 1
    opened = client.get(
        f"{LOOKUP}?remediation={pending['href'].split('remediation:')[1]}"
    ).json()
    assert [i["system_id"] for i in opened["items"]] == [one.id]
    assert opened["total"] == pending["current_hosts"]
    failed = client.get(f"{LOOKUP}?remediation=failed").json()
    assert [i["system_id"] for i in failed["items"]] == [two.id]
    # The run also covers a host this operator cannot see; nothing identifies
    # the plan, the execution or that host in anything they are sent.
    texts = [
        client.get(url).text
        for url in (
            CHANGES,
            LOOKUP,
            f"{LOOKUP}?remediation=verification_pending",
            f"{LOOKUP}?remediation=failed",
        )
    ]
    for text in texts:
        assert "plan-across-fleets" not in text
        assert f'"execution_id":{run.id}' not in text
        assert str(three.hostname) not in text
    item = opened["items"][0]["remediation"]
    assert item["status"] == "verification_pending"
    assert item["plan_id"] is None and item["execution_id"] is None
    assert item["plan_name"] is None and item["reason"] is None


def test_the_administrator_still_sees_the_identity_of_the_run(
    authed_client, db, fleet, admin_user
):
    run = _mixed_run(db, fleet, admin_user)
    opened = authed_client.get(f"{LOOKUP}?remediation=verification_pending").json()
    assert opened["total"] == 2
    assert {i["remediation"]["execution_id"] for i in opened["items"]} == {run.id}
    assert {i["remediation"]["plan_name"] for i in opened["items"]} == {
        "plan-across-fleets"
    }


def test_the_vendor_fix_link_lists_exactly_the_hosts_the_fix_exists_for(
    authed_client, db, lab, fleet
):
    # A fourth host, on a release whose advisory names no fixed version: it is
    # exposed to the same CVE, but there is no fix to announce for it.
    advisory(
        db, NOT_LISTED, "DSA-nofix", "curl", None, release="bullseye", state="affected"
    )
    nofix = lab.host("nofix", "debian", "11")
    lab.deb(nofix, "curl", "7.74.0-1.3+deb11u1")
    compute(db, nofix)
    db.commit()
    body = authed_client.get(CHANGES).json()
    exposure = _transition(body, changes_svc.KIND_EXPOSURE)
    fix = _transition(body, changes_svc.KIND_VENDOR_FIX)
    assert exposure["hosts"] == 4 and fix["hosts"] == 3
    assert fix["href"].endswith("?view=fix:published")
    opened = authed_client.get(f"{LOOKUP}?fix=published").json()
    listed = {i["system_id"] for i in opened["items"]}
    # The link, the count and the hosts agree: the hosts a fix exists for.
    assert listed == {host.id for host, _ in fleet}
    assert opened["total"] == fix["current_hosts"] == 3
    assert opened["filter"]["fix"] == "published"
    # The exposure link still lists every exposed host.
    exposed = authed_client.get(f"{LOOKUP}?verdict=confirmed_affected").json()
    assert exposed["total"] == exposure["current_hosts"] == 4
    assert nofix.id in {i["system_id"] for i in exposed["items"]}


def test_an_invalid_fix_filter_is_refused(authed_client, fleet):
    assert authed_client.get(f"{LOOKUP}?fix=nonsense").status_code == 422
    assert (
        authed_client.get(f"{LOOKUP}?fix=published&host_group=unassessed").status_code
        == 422
    )


def test_a_plan_that_has_not_run_is_not_described_to_a_partial_grant(
    client, db, fleet, seed_roles, admin_user
):
    from tests.services.test_pra461_multi_host_runs import _run_across

    (one, p1), (two, p2), _ = fleet
    _run_across(
        db,
        admin_user,
        [(one, p1, "pending"), (two, p2, "pending")],
        plan_state="approved",
        execute=False,
    )
    user = _user(db, seed_roles, "prerunscope", grants=[one])
    db.commit()
    # The administrator, who sees the whole plan, is told where it stands.
    _login(client, admin_user)
    whole = client.get(f"{LOOKUP}?remediation=awaiting_window").json()
    assert whole["total"] == 2
    assert {i["remediation"]["plan_name"] for i in whole["items"]} == {
        "plan-across-fleets"
    }
    # An operator of one of its hosts is told nothing of a plan that also covers
    # a host they cannot see, before it has run.
    client.headers.pop("Authorization", None)
    _login(client, user)
    for status in ("awaiting_window", "planned", "awaiting_approval", "held"):
        assert client.get(f"{LOOKUP}?remediation={status}").json()["total"] == 0
    texts = [client.get(url).text for url in (CHANGES, LOOKUP)]
    for text in texts:
        assert "plan-across-fleets" not in text and "awaiting_window" not in text
    item = client.get(CHANGES).json()["items"][0]
    assert item["current"]["by_remediation"] == {}
    only = client.get(LOOKUP).json()["items"][0]["remediation"]
    assert only["status"] == "none" and only["plan_id"] is None


def _legacy_host(db, lab):
    """A host assessed before history existed: live findings, no transition rows."""
    from app.db.models import PatchCveTransition

    host = lab.host("legacy", "debian", "12")
    lab.deb(host, "curl", "7.88.1-10+deb12u1")
    compute(db, host)
    db.query(PatchCveTransition).filter_by(system_id=host.id).delete()
    db.commit()
    return host


def test_current_counts_and_links_include_a_host_with_findings_and_no_history(
    client, db, lab, fleet, admin_user
):
    legacy = _legacy_host(db, lab)
    _login(client, admin_user)
    body = client.get(CHANGES).json()
    exposure = _exposure(body)
    # Three hosts changed; four are affected now, and the fourth has no history.
    assert exposure["hosts"] == 3 and exposure["current_hosts"] == 4
    assert body["items"][0]["current"]["hosts"] == 4
    assert body["items"][0]["current"]["affected_hosts"] == 4
    # The link opens exactly those four findings, the legacy host among them.
    opened = client.get(f"{LOOKUP}?verdict=confirmed_affected").json()
    assert opened["total"] == exposure["current_hosts"] == 4
    assert legacy.id in {i["system_id"] for i in opened["items"]}
    assert client.get(f"{LOOKUP}?fix=published").json()["total"] == 4


def test_a_scoped_operator_counts_their_history_free_host_and_no_other(
    client, db, lab, fleet, seed_roles
):
    (one, _), _, _ = fleet
    legacy = _legacy_host(db, lab)
    mixed = _user(db, seed_roles, "legacymixed", grants=[one, legacy])
    only_legacy = _user(db, seed_roles, "legacyonly", grants=[legacy])
    db.commit()
    _login(client, mixed)
    body = client.get(CHANGES).json()
    exposure = _exposure(body)
    assert exposure["hosts"] == 1 and exposure["current_hosts"] == 2
    opened = client.get(f"{LOOKUP}?verdict=confirmed_affected").json()
    assert {i["system_id"] for i in opened["items"]} == {one.id, legacy.id}
    # Someone who holds only the host without history has no change to see.
    client.headers.pop("Authorization", None)
    _login(client, only_legacy)
    assert client.get(CHANGES).json()["items"] == []


def _stuck_final_attempt(db, *, started):
    from app.db.models import AlertConfig, AlertHistory, OperatorNoticeDelivery
    from app.services import alert_service
    from tests.services.test_pra461_cve_status_changes import (
        _claim,
        _expire,
        _link_history,
        _pending_delivery,
    )

    delivery = _pending_delivery(db)
    db.query(OperatorNoticeDelivery).filter_by(id=delivery.id).update({"attempts": 5})
    db.commit()
    _claim(db)
    _expire(db, delivery)
    row = _link_history(db, delivery, attempted=started)
    config = db.query(AlertConfig).filter_by(name="pra461-primary").one()
    return delivery, row, config, AlertHistory, alert_service


def test_a_settled_never_started_delivery_is_visible_and_retryable_once(
    client, db, fleet, admin_user, alerts
):
    from app.services import operator_notice_service as notice_svc

    delivery, row, config, AlertHistory, _ = _stuck_final_attempt(db, started=False)
    assert notice_svc.deliver_pending_alerts(db)["settled"] == 1
    _login(client, admin_user)
    listed = client.get("/alerts/history?status=dead_letter").json()["history"]
    assert [h["id"] for h in listed] == [row.id]
    assert alerts == []
    # An operator can retry it; it is sent once and not again.
    retried = client.post(f"/alerts/{config.id}/history/{row.id}/retry")
    assert retried.status_code == 200, retried.text
    assert len(alerts) == 1
    assert client.get("/alerts/history?status=dead_letter").json()["history"] == []
    assert notice_svc.deliver_pending_alerts(db)["settled"] == 0 and len(alerts) == 1


def test_a_settled_unknown_outcome_is_retried_by_the_normal_policy_once(
    client, db, fleet, admin_user, alerts
):
    from app.services import operator_notice_service as notice_svc

    _, row, _, _, alert_service = _stuck_final_attempt(db, started=True)
    assert notice_svc.deliver_pending_alerts(db)["settled"] == 1
    _login(client, admin_user)
    failed = client.get("/alerts/history?status=failed").json()["history"]
    assert [h["id"] for h in failed] == [row.id]
    assert alerts == []
    assert alert_service.retry_pending_deliveries(db) == 1 and len(alerts) == 1
    assert (
        client.get("/alerts/history?status=sent").json()["history"][0]["id"] == row.id
    )
    assert alert_service.retry_pending_deliveries(db) == 0 and len(alerts) == 1
