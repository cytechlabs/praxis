"""PRA-407: authorization, valid transitions and read surfaces of the reboot
controls over the API. No test reaches a host."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.db.access_models import AccessGrant, FleetRole
from app.db.models import PatchUpdateExecutionReboot
from app.services import (
    patch_reboot_automation,
    patch_reboot_dispatch_service,
    patch_update_plan_service,
)
from tests.conftest import _make_user
from tests.helpers.reboots import (
    FakeHosts,
    completed_run,
    fake_ssh,
    make_hosts,
    still_running,
)


def _login(client, user):
    res = client.post(
        "/auth/login", data={"username": user.username, "password": "testpass123"}
    )
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _grant(db, user, hosts):
    role = FleetRole(
        name=f"reboot-{user.username}",
        login_mode="per_user",
        allowed_actions_json="[]",
        os_groups_json="[]",
    )
    db.add(role)
    db.flush()
    for host in hosts:
        db.add(
            AccessGrant(
                user_id=user.id,
                system_id=host.id,
                fleet_role_id=role.id,
                login=user.username,
            )
        )
    db.commit()


@pytest.fixture
def run(db, admin_user):
    hosts = make_hosts(db, 2, label="api")
    execution, rows, window, _ = completed_run(db, admin_user, hosts, label="api")
    return execution.id, [r.id for r in rows], hosts


CONTROLS = [
    ("pause", None),
    ("resume", None),
    ("cancel", None),
    ("dispatch", "row"),
    ("skip", "row"),
    ("reschedule", "row"),
    ("verify", "row"),
    ("retry-verification", "row"),
    ("reset", "row"),
    ("recheck-evidence", "row"),
    ("acknowledge", "row"),
]


def _url(execution_id, name, row_id=None):
    base = f"/patch/update-executions/{execution_id}/reboots"
    return f"{base}/{row_id}/{name}" if row_id else f"{base}/{name}"


def _body(name):
    body = {"reason": "because"}
    if name == "reschedule":
        body["scheduled_for_at"] = (
            datetime.utcnow() + timedelta(minutes=20)
        ).isoformat() + "Z"
    return body


@pytest.mark.parametrize("name,kind", CONTROLS)
def test_every_control_needs_the_role_and_the_scope(
    client, db, auditor_user, maintainer_user, run, name, kind
):
    execution_id, row_ids, hosts = run
    url = _url(execution_id, name, row_ids[0] if kind else None)

    assert client.post(url, json=_body(name)).status_code == 401
    auditor = _login(client, auditor_user)
    assert client.post(url, json=_body(name), headers=auditor).status_code == 403
    # Scope over one of the two hosts is not scope over the execution.
    _grant(db, maintainer_user, hosts[:1])
    maintainer = _login(client, maintainer_user)
    assert client.post(url, json=_body(name), headers=maintainer).status_code == 404
    row = db.get(PatchUpdateExecutionReboot, row_ids[0])
    assert row.state == "scheduled" and not row.history


def test_scoped_maintainer_controls_a_run_inside_their_scope(
    client, db, maintainer_user, run
):
    execution_id, row_ids, hosts = run
    _grant(db, maintainer_user, hosts)
    headers = _login(client, maintainer_user)
    res = client.post(
        _url(execution_id, "skip", row_ids[0]),
        json={"reason": "  out of service  "},
        headers=headers,
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["state"] == "skipped"
    row = {r["id"]: r for r in body["queue"]["rows"]}[row_ids[0]]
    assert row["history"][-1]["reason"] == "out of service"
    assert row["history"][-1]["actor_username"] == maintainer_user.username
    assert row["available_actions"] == []


def test_queue_reports_attempts_controls_and_batch(authed_client, run):
    execution_id, _, _ = run
    res = authed_client.get(f"/patch/update-executions/{execution_id}/reboots")
    assert res.status_code == 200, res.text
    queue = res.json()
    assert queue["batch"]["state"] == "active"
    row = queue["rows"][0]
    assert row["attempt_count"] == 0 and row["verification_attempt_count"] == 0
    assert row["available_actions"] == ["dispatch", "reschedule", "skip"]
    plan = authed_client.get(f"/patch/update-plans/{queue['plan_id']}/reboots")
    assert plan.status_code == 200, plan.text
    assert plan.json()["executions"][0]["batch"]["state"] == "active"
    assert plan.json()["rows"][0]["available_actions"]


@pytest.mark.parametrize(
    "name", ["pause", "resume", "cancel", "dispatch", "skip", "reset", "acknowledge"]
)
def test_overrides_require_a_reason(authed_client, run, name):
    execution_id, row_ids, _ = run
    row = row_ids[0] if name not in ("pause", "resume", "cancel") else None
    for body in ({}, {"reason": "   "}, {"reason": "x" * 501}):
        res = authed_client.post(_url(execution_id, name, row), json=body)
        assert res.status_code == 422, (name, body, res.text)


@pytest.mark.parametrize("name", ["verify", "retry-verification", "reset"])
def test_controls_refuse_a_row_in_the_wrong_state(authed_client, db, run, name):
    execution_id, row_ids, _ = run
    res = authed_client.post(_url(execution_id, name, row_ids[0]), json=_body(name))
    assert res.status_code == 422, res.text
    assert "does not apply" in res.text
    assert db.get(PatchUpdateExecutionReboot, row_ids[0]).state == "scheduled"


def test_batch_pause_resume_cancel(authed_client, run):
    execution_id, _, _ = run
    reason = {"reason": "change freeze"}
    res = authed_client.post(_url(execution_id, "resume"), json=reason)
    assert res.status_code == 422
    res = authed_client.post(_url(execution_id, "pause"), json=reason)
    assert res.status_code == 200, res.text
    assert res.json()["batch"]["state"] == "paused"
    paused = res.json()["queue"]["rows"][0]
    assert paused["available_actions"] == ["reschedule", "skip"]
    assert paused["hold"]["code"] == "reboot_batch_paused"
    due = authed_client.post(_url(execution_id, "dispatch-due"))
    assert due.json()["pause_reason"] == "reboot_batch_paused"
    assert due.json()["dispatched_count"] == 0
    assert (
        authed_client.post(_url(execution_id, "resume"), json=reason).status_code == 200
    )
    res = authed_client.post(_url(execution_id, "cancel"), json=reason)
    assert res.json()["batch"]["state"] == "canceled"
    assert {r["state"] for r in res.json()["queue"]["rows"]} == {"skipped"}
    assert {r["hold"] for r in res.json()["queue"]["rows"]} == {None}
    assert (
        authed_client.post(_url(execution_id, "resume"), json=reason).status_code == 422
    )


def test_a_row_of_another_execution_is_not_found(authed_client, db, admin_user, run):
    execution_id, _, _ = run
    hosts = make_hosts(db, 1, label="other")
    _, [other], _, _ = completed_run(db, admin_user, hosts, label="other")
    res = authed_client.post(_url(execution_id, "skip", other.id), json={"reason": "r"})
    assert res.status_code == 404, res.text


def test_worker_health_counts_only_hosts_in_scope(
    client, db, admin_user, maintainer_user, run
):
    _, _, hosts = run
    url = "/patch/update-executions/reboots/automation"
    assert client.get(url).status_code == 401
    admin = client.get(url, headers=_login(client, admin_user))
    assert admin.status_code == 200, admin.text
    assert admin.json()["backlog"]["due"] == 2
    assert admin.json()["healthy"] is False
    _grant(db, maintainer_user, hosts[:1])
    scoped = client.get(url, headers=_login(client, maintainer_user))
    assert scoped.json()["backlog"]["due"] == 1


# ---------------------------------------------------------------------------
# Approval votes that were under way when reboot windows began to be recorded
# ---------------------------------------------------------------------------


@pytest.fixture
def voters(db, seed_roles):
    return [_make_user(db, seed_roles, f"voter{n}", ["admin"]) for n in (1, 2)]


def _plan_call(client, user, plan_id, path, body=None):
    res = client.post(
        f"/patch/update-plans/{plan_id}/{path}",
        json=body or {},
        headers=_login(client, user),
    )
    assert res.status_code == 200, res.text
    return res.json()


def _two_votes(client, db, requester, voters, plan, *, without_record):
    """Request approval and collect two votes. ``without_record`` leaves the
    plan, between them, as an upgrade leaves one whose approval was already
    under way: with nothing recorded about its reboot window."""
    _plan_call(client, requester, plan.id, "approval/request")
    first = _plan_call(client, voters[0], plan.id, "approval/approve")
    assert first["state"] == "awaiting_approval"
    db.refresh(plan)
    assert plan.approval_reboot_window is not None
    if without_record:
        plan.approval_reboot_window = None
        db.commit()
    last = _plan_call(client, voters[1], plan.id, "approval/approve")
    assert last["state"] == "approved"
    db.refresh(plan)


def _voted_run(db, requester, label, approve, monkeypatch):
    hosts = make_hosts(db, 1, label=label)
    execution, [row], _, _ = completed_run(
        db,
        requester,
        hosts,
        label=label,
        approve=approve,
        required_approvals=2,
    )
    wire = fake_ssh(monkeypatch, db, hosts)
    monkeypatch.setattr(
        patch_reboot_dispatch_service, "collect_fresh_facts", FakeHosts().facts
    )
    return execution, row.id, wire


def test_the_final_vote_records_no_window_where_the_request_has_none(
    client, db, admin_user, voters, monkeypatch
):
    plans = []

    def approve(plan):
        plans.append(plan)
        _two_votes(client, db, admin_user, voters, plan, without_record=True)

    execution, row_id, wire = _voted_run(
        db, admin_user, "inflight", approve, monkeypatch
    )
    assert plans[0].approval_reboot_window is None

    patch_reboot_automation.process_row(db, row_id)
    db.expire_all()
    row = db.get(PatchUpdateExecutionReboot, row_id)
    assert row.decision_details["dispatch_hold"]["code"] == "reboot_window_unapproved"
    headers = _login(client, admin_user)
    now = client.post(
        _url(execution.id, "dispatch", row_id), json={"reason": "r"}, headers=headers
    )
    assert now.json()["hold"]["code"] == "reboot_window_unapproved", now.text
    due = client.post(_url(execution.id, "dispatch-due"), headers=headers)
    assert due.json()["pause_reason"] == "reboot_window_unapproved", due.text
    assert wire.commands == []


def test_votes_on_a_recorded_request_cover_its_window(
    client, db, admin_user, voters, monkeypatch
):
    def approve(plan):
        _two_votes(client, db, admin_user, voters, plan, without_record=False)

    _, row_id, wire = _voted_run(db, admin_user, "recorded", approve, monkeypatch)
    patch_reboot_automation.process_row(db, row_id)
    assert wire.commands == [["sudo", "-n", "systemctl", "reboot"]]


def test_a_rejected_in_flight_request_can_be_asked_afresh(
    client, db, admin_user, voters, monkeypatch
):
    def approve(plan):
        _plan_call(client, admin_user, plan.id, "approval/request")
        _plan_call(client, voters[0], plan.id, "approval/approve")
        plan.approval_reboot_window = None
        db.commit()
        _plan_call(client, voters[1], plan.id, "approval/reject")
        _plan_call(client, admin_user, plan.id, "refresh")
        db.refresh(plan)
        assert plan.state == patch_update_plan_service.PLAN_STATE_DRAFT
        _two_votes(client, db, admin_user, voters, plan, without_record=False)

    _, row_id, wire = _voted_run(db, admin_user, "afresh", approve, monkeypatch)
    patch_reboot_automation.process_row(db, row_id)
    assert wire.commands == [["sudo", "-n", "systemctl", "reboot"]]


# ---------------------------------------------------------------------------
# A run still under way
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("earlier", [(), (2,)])
def test_the_send_routes_wait_for_the_whole_wave(
    authed_client, db, admin_user, monkeypatch, earlier
):
    label = f"route-wave-{len(earlier)}"
    hosts = make_hosts(db, 3, label=label)
    execution, rows, _, _ = completed_run(db, admin_user, hosts, label=label)
    wire = fake_ssh(monkeypatch, db, hosts)
    monkeypatch.setattr(
        patch_reboot_dispatch_service, "collect_fresh_facts", FakeHosts().facts
    )
    still_running(db, execution, rows, waiting=1, earlier=earlier)

    res = authed_client.post(
        _url(execution.id, "dispatch", rows[0].id), json={"reason": "r"}
    )
    assert res.status_code == 422, res.text
    res = authed_client.post(_url(execution.id, "dispatch-due"))
    if earlier:
        assert res.status_code == 200, res.text
        assert [o["execution_reboot_id"] for o in res.json()["host_outcomes"]] == [
            rows[2].id
        ]
    else:
        assert res.status_code == 422, res.text
    assert len(wire.commands) == len(earlier)
    db.expire_all()
    assert db.get(PatchUpdateExecutionReboot, rows[0].id).started_at is None
