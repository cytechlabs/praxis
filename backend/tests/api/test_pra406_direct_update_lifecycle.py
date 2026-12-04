"""PRA-406: direct and bulk package updates run as governed patch plans.

The real routes, plan, approval, execution, reboot queue and audit services run
against the database. Only the host boundary is doubled: the scripted transport
from the PRA-437 tests answers the package listing, the update command and the
reboot probe.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

import pytest

from app.db.access_models import AuditEvent
from app.db.models import (
    DirectPackageOperation,
    MaintenanceWindow,
    Package,
    PackageHistory,
    PackageUpdate,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionReboot,
    PatchUpdatePlan,
    PatchUpdatePlanSelectedPackage,
)
from app.services import (
    direct_update_service,
    notification_events,
    patch_execution_service,
    patch_policy_service,
    patch_reboot_dispatch_service,
    patch_reboot_service,
    patch_reboot_verify_service,
    patch_ring_service,
    patch_update_plan_service,
)
from tests.api.test_pra437_package_update_audit import (  # noqa: F401; pylint: disable=unused-import
    _FakeSSH,
    _grant,
    _login,
    _Transport,
    cred,
    fleet_ops,
    group,
    host,
    host_b,
)
from tests.helpers.direct_updates import advise, make_policy, route_dispatch_to


class _Host(_Transport):
    """The scripted host with a settable reboot probe answer."""

    def __init__(self) -> None:
        super().__init__()
        self.probe = "false"
        self.probes = 0

    def run_privileged(self, db, system_id: int, command: str) -> Dict[str, Any]:
        if "PRAXIS_REBOOT_PROBE" in command:
            self.probes += 1
            if self.probe == "error":
                return {
                    "status": "warning",
                    "exit_code": 127,
                    "stdout": "",
                    "stderr": "probe unavailable",
                }
            return {
                "status": "success",
                "exit_code": 0,
                "stdout": f"PRAXIS_REBOOT_PROBE={self.probe}",
                "stderr": "",
            }
        return super().run_privileged(db, system_id, command)


@pytest.fixture
def transport(monkeypatch, db) -> _Host:
    t = _Host()
    t.install(monkeypatch, db)
    route_dispatch_to(monkeypatch, lambda _db: _FakeSSH(t, db))
    return t


def _window(db, user, *, opens_in_hours: int = 2) -> MaintenanceWindow:
    """A daily one-hour window that is closed now."""
    start = datetime.utcnow() + timedelta(hours=opens_in_hours)
    window = MaintenanceWindow(
        name=f"pra406-window-{opens_in_hours}",
        target_type="all",
        schedule=json.dumps(
            {
                "day_of_week": [0, 1, 2, 3, 4, 5, 6],
                "start_time": start.strftime("%H:%M"),
                "end_time": (start + timedelta(hours=1)).strftime("%H:%M"),
            }
        ),
        enabled=True,
        created_by=user.id,
    )
    db.add(window)
    db.commit()
    return window


def _inside_window():
    return datetime.utcnow() + timedelta(hours=2, minutes=30)


def _preview(client, system_ids: List[int], **body: Any):
    return client.post(
        "/packages/updates/preview", json={"system_ids": system_ids, **body}
    )


def _update(client, system_id: int, **body: Any):
    return client.post(f"/packages/{system_id}/update", json=body)


def _record(client, operation_id: int) -> Dict[str, Any]:
    res = client.get(f"/packages/operations/{operation_id}")
    assert res.status_code == 200, res.text
    return res.json()


def _approve(db, plan_id: int, voter) -> None:
    patch_update_plan_service.record_approval_vote(
        db, plan_id, actor_user_id=voter.id, decision="approve"
    )


def _events(db, action: str, outcome: Optional[str] = None) -> List[Dict[str, Any]]:
    db.expire_all()
    query = db.query(AuditEvent).filter(AuditEvent.action == action)
    if outcome:
        query = query.filter(AuditEvent.outcome == outcome)
    return [json.loads(r.context_json) for r in query.order_by(AuditEvent.id)]


def _installs(transport) -> List[str]:
    return [c for c in transport.commands if c.startswith("apt-get install")]


# -- preview -------------------------------------------------------------------


def test_preview_states_the_governance_and_changes_nothing(
    db, authed_client, admin_user, host, transport
):
    window = _window(db, admin_user)
    make_policy(
        db,
        admin_user,
        requires_approval=True,
        reboot_policy="if_required",
        reboot_window_id=window.id,
    )
    res = _preview(authed_client, [host.id])
    assert res.status_code == 200, res.text
    [view] = res.json()["hosts"]
    assert view["hostname"] == host.hostname
    assert view["disposition"] == "approval_required"
    assert view["approval_required"] is True
    assert view["policy"]["reboot_policy"] == "if_required"
    assert view["reboot_window"]["name"] == window.name
    assert view["reboot_window"]["next_open_at"]
    assert set(view["reboot"]) >= {"positive", "negative", "unknown"}
    assert "never treated as not requiring" in view["reboot"]["unknown"]
    assert {(p["name"], p["target_version"]) for p in view["packages"]} == {
        ("openssl", "1.1"),
        ("curl", "2.1"),
    }

    assert db.query(PatchUpdatePlan).count() == 0
    assert db.query(DirectPackageOperation).count() == 0
    assert transport.commands == []


def test_preview_without_a_policy_says_how_to_proceed(authed_client, host, transport):
    [view] = _preview(authed_client, [host.id]).json()["hosts"]
    assert view["disposition"] == "blocked"
    assert view["code"] == "no_effective_policy"
    assert "fleet default" in view["message"]


def test_update_without_a_policy_is_refused_and_sends_nothing(
    db, authed_client, host, transport
):
    res = _update(authed_client, host.id)
    assert res.status_code == 409, res.text
    detail = res.json()["detail"]
    assert detail["code"] == "no_effective_policy"
    assert detail["operation_id"]
    assert transport.commands == []
    assert db.query(PatchUpdatePlan).count() == 0
    assert _record(authed_client, detail["operation_id"])["status"] == "blocked"


def test_confirming_a_stale_preview_is_refused(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user)
    digest = _preview(authed_client, [host.id]).json()["preview_digest"]
    db.query(PackageUpdate).filter(
        PackageUpdate.system_id == host.id, PackageUpdate.available_version == "2.1"
    ).update({"available_version": "2.2"})
    db.commit()

    res = _update(authed_client, host.id, preview_digest=digest)
    assert res.status_code == 409, res.text
    detail = res.json()["detail"]
    assert detail["code"] == "preview_stale"
    assert detail["preview"]["preview_digest"] != digest
    assert transport.commands == []
    assert db.query(PatchUpdatePlan).count() == 0


# -- single host ---------------------------------------------------------------


def test_immediate_update_is_one_governed_record(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user)
    digest = _preview(authed_client, [host.id]).json()["preview_digest"]

    res = _update(authed_client, host.id, preview_digest=digest)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "success"
    assert body["packages_updated"] == 2

    assert _installs(transport) == [
        "apt-get install -y --no-install-recommends curl=2.1 openssl=1.1"
    ]
    record = _record(authed_client, body["operation_id"])
    assert record["status"] == "completed"
    [view] = record["hosts"]
    assert view["status"] == "succeeded"
    assert view["plan_state"] == "approved"
    assert view["execution_state"] == "succeeded"
    assert view["verification"]["status"] == "passed"
    assert view["reboot"]["state"] in ("not_required", "skipped")
    assert view["pending_action"] is None
    assert {
        (p["name"], p["outcome"], p["installed_after"]) for p in view["packages"]
    } == {
        ("openssl", "succeeded", "1.1"),
        ("curl", "succeeded", "2.1"),
    }

    plan = db.query(PatchUpdatePlan).one()
    frozen = plan.request_snapshot["direct_update"]
    assert frozen["operation_id"] == body["operation_id"]
    assert frozen["hosts"][str(host.id)]["packages"] == {
        "openssl": "1.1",
        "curl": "2.1",
    }
    assert plan.created_by == admin_user.id
    history = db.query(PackageHistory).filter(PackageHistory.system_id == host.id)
    assert {(h.status, h.performed_by) for h in history} == {
        ("completed", admin_user.id)
    }
    assert db.query(PackageUpdate).filter_by(system_id=host.id).count() == 0

    [submitted] = _events(db, "package.direct_update.submitted")
    assert submitted["disposition"] == "immediate"
    assert submitted["plan_id"] == plan.id
    [outcome] = _events(db, "package.update", "success")
    assert outcome["operation_id"] == body["operation_id"]


def test_security_update_selects_only_security_updates(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user)
    db.query(PackageUpdate).filter(
        PackageUpdate.system_id == host.id, PackageUpdate.available_version == "2.1"
    ).update({"update_type": "bugfix"})
    db.commit()
    advise(db, host.id)

    res = authed_client.post(f"/packages/{host.id}/update-security")
    assert res.status_code == 200, res.text
    assert _installs(transport) == [
        "apt-get install -y --no-install-recommends openssl=1.1"
    ]


def test_held_packages_are_never_planned(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user)
    db.query(Package).filter(
        Package.system_id == host.id, Package.name == "curl"
    ).update({"is_held": True})
    db.commit()

    res = _update(authed_client, host.id)
    assert res.status_code == 200, res.text
    assert res.json()["packages_skipped"] == 1
    assert _installs(transport) == [
        "apt-get install -y --no-install-recommends openssl=1.1"
    ]
    named = _update(authed_client, host.id, package_names=["curl"])
    assert named.json()["status"] == "success"
    assert named.json()["packages_skipped"] == 1
    assert len(_installs(transport)) == 1


def test_policy_scope_list_is_not_widened_by_a_direct_request(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user, scope_kind="package_denylist", scope_packages=["curl"])
    res = _update(authed_client, host.id, package_names=["curl"])
    assert res.status_code == 409, res.text
    assert res.json()["detail"]["code"] == "no_selectable_packages"
    assert transport.commands == []


# -- approval ------------------------------------------------------------------


def test_approval_cannot_be_bypassed_and_runs_once_after_a_vote(
    db, authed_client, admin_user, maintainer_user, host, transport
):
    make_policy(db, admin_user, requires_approval=True)
    res = _update(authed_client, host.id)
    assert res.status_code == 202, res.text
    body = res.json()
    assert body["status"] == "pending_approval"
    assert body["pending_action"]["code"] == "pending_approval"
    plan_id = body["plan_id"]
    assert transport.commands == []

    # The ordinary plan and execution routes refuse too.
    start = authed_client.post(
        "/patch/update-executions/start", json={"plan_id": plan_id}
    )
    assert start.status_code == 422, start.text
    direct_update_service.reconcile(db)
    assert transport.commands == []
    assert db.query(PatchUpdateExecution).count() == 0
    with pytest.raises(patch_update_plan_service.PatchUpdatePlanError):
        patch_update_plan_service.approve_directly(
            db, plan_id, actor_user_id=admin_user.id
        )

    _approve(db, plan_id, maintainer_user)
    direct_update_service.reconcile(db)
    direct_update_service.reconcile(db)
    assert len(_installs(transport)) == 1
    record = _record(authed_client, body["operation_id"])
    assert record["status"] == "completed"
    assert record["hosts"][0]["approval"]["status"] == "approved"
    assert len(_events(db, "package.update")) == 1


def test_rejection_leaves_the_host_unchanged(
    db, authed_client, admin_user, maintainer_user, host, transport
):
    make_policy(db, admin_user, requires_approval=True)
    body = _update(authed_client, host.id).json()
    patch_update_plan_service.record_approval_vote(
        db, body["plan_id"], actor_user_id=maintainer_user.id, decision="reject"
    )
    direct_update_service.reconcile(db)
    assert transport.commands == []
    record = _record(authed_client, body["operation_id"])
    assert record["status"] == "rejected"
    assert record["hosts"][0]["pending_action"]["code"] == "rejected"


def test_canceled_operation_never_runs(
    db, authed_client, admin_user, maintainer_user, host, transport
):
    make_policy(db, admin_user, requires_approval=True)
    body = _update(authed_client, host.id).json()
    res = authed_client.post(f"/packages/operations/{body['operation_id']}/cancel")
    assert res.status_code == 200, res.text
    assert res.json()["status"] == "canceled"
    with pytest.raises(patch_update_plan_service.PatchUpdatePlanError):
        _approve(db, body["plan_id"], maintainer_user)
    direct_update_service.reconcile(db)
    assert transport.commands == []
    again = authed_client.post(f"/packages/operations/{body['operation_id']}/cancel")
    assert again.status_code == 409


# -- maintenance window --------------------------------------------------------


def test_closed_window_queues_until_it_opens(
    db, authed_client, admin_user, host, transport
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, maintenance_window_id=window.id)
    res = _update(authed_client, host.id)
    assert res.status_code == 202, res.text
    body = res.json()
    assert body["status"] == "waiting_window"
    assert body["operation"]["hosts"][0]["maintenance_window"]["next_open_at"]
    direct_update_service.reconcile(db)
    assert transport.commands == []

    direct_update_service.reconcile(db, clock=_inside_window)
    direct_update_service.reconcile(db, clock=_inside_window)
    assert len(_installs(transport)) == 1
    assert _record(authed_client, body["operation_id"])["status"] == "completed"


def test_operator_dispatch_outside_the_window_leaves_the_host_pending(
    db, authed_client, admin_user, host, transport
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, maintenance_window_id=window.id)
    body = _update(authed_client, host.id).json()

    started = authed_client.post(
        "/patch/update-executions/start", json={"plan_id": body["plan_id"]}
    )
    assert started.status_code in (200, 201), started.text
    execution_id = started.json()["id"]
    res = authed_client.post(
        f"/patch/update-executions/{execution_id}/dispatch-next", json={}
    )
    assert res.status_code == 200, res.text
    assert transport.commands == []
    assert db.query(PatchUpdateExecutionHost).one().state == "pending"


def test_canceling_a_started_execution_stops_its_pending_hosts(
    db, authed_client, admin_user, host, transport
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, maintenance_window_id=window.id)
    body = _update(authed_client, host.id).json()
    started = authed_client.post(
        "/patch/update-executions/start", json={"plan_id": body["plan_id"]}
    )
    assert started.status_code in (200, 201), started.text

    res = authed_client.post(f"/packages/operations/{body['operation_id']}/cancel")
    assert res.status_code == 200, res.text
    assert res.json()["status"] == "canceled"
    direct_update_service.reconcile(db, clock=_inside_window)
    assert transport.commands == []
    assert len(_events(db, "package.direct_update.canceled")) == 1


# -- duplicates ----------------------------------------------------------------


def test_request_key_replays_the_same_operation(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user)
    first = _update(authed_client, host.id, request_key="retry-key-0001")
    second = _update(authed_client, host.id, request_key="retry-key-0001")
    assert first.status_code == second.status_code == 200
    assert second.json()["replayed"] is True
    assert second.json()["operation_id"] == first.json()["operation_id"]
    assert len(_installs(transport)) == 1
    assert len(_events(db, "package.update")) == 1

    reused = _update(
        authed_client, host.id, request_key="retry-key-0001", package_names=["curl"]
    )
    assert reused.status_code == 409
    assert reused.json()["detail"]["code"] == "request_key_reused"


def test_overlapping_requests_share_the_open_work(
    db, authed_client, admin_user, maintainer_user, host, transport
):
    make_policy(db, admin_user, requires_approval=True)
    first = _update(authed_client, host.id, package_names=["openssl"]).json()
    same = _update(authed_client, host.id, package_names=["openssl"]).json()
    assert same["operation_id"] == first["operation_id"]
    assert same["replayed"] is True

    wider = _update(authed_client, host.id).json()
    assert wider["operation_id"] != first["operation_id"]
    selected = {
        p["name"]: p["state"] for p in wider["operation"]["hosts"][0]["packages"]
    }
    assert selected == {"openssl": "in_progress", "curl": "selected"}

    _approve(db, first["plan_id"], maintainer_user)
    _approve(db, wider["plan_id"], maintainer_user)
    direct_update_service.reconcile(db)
    assert sorted(_installs(transport)) == [
        "apt-get install -y --no-install-recommends curl=2.1",
        "apt-get install -y --no-install-recommends openssl=1.1",
    ]


def test_a_finished_direct_plan_cannot_be_run_again(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user)
    body = _update(authed_client, host.id).json()
    with pytest.raises(patch_execution_service.PatchUpdateExecutionError) as err:
        patch_execution_service.start_execution(
            db, plan_id=body["plan_id"], actor_user_id=admin_user.id
        )
    assert "direct_update_already_executed" in str(err.value)
    assert len(_installs(transport)) == 1


def test_frozen_plan_cannot_be_refreshed_or_rewindowed(
    db, authed_client, admin_user, host, transport
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, maintenance_window_id=window.id)
    body = _update(authed_client, host.id).json()
    plan = db.query(PatchUpdatePlan).filter_by(id=body["plan_id"]).one()
    plan.state = "draft"
    db.commit()
    with pytest.raises(patch_update_plan_service.PatchUpdatePlanError, match="frozen"):
        patch_update_plan_service.refresh_plan(db, plan.id, actor_user_id=admin_user.id)


def test_a_command_still_being_waited_on_is_never_settled_as_interrupted(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    make_policy(db, admin_user)
    later = datetime.utcnow() + timedelta(hours=1)
    seen = {}
    real = direct_update_service.verify_host

    def _slow(db_, execution, *args):
        # Another worker's reconcile pass arrives while the command is out.
        seen["settled"] = direct_update_service.settle_interrupted(
            db_, execution, now=later
        )
        seen["state"] = db_.query(PatchUpdateExecutionHost.state).scalar()
        return real(db_, execution, *args)

    monkeypatch.setattr(direct_update_service, "verify_host", _slow)
    res = _update(authed_client, host.id)

    assert res.status_code == 200, res.text
    assert res.json()["status"] == "success"
    assert seen == {"settled": 0, "state": "running"}


def test_a_run_interrupted_by_a_restart_is_settled_without_resending(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    make_policy(db, admin_user)

    class _Crash(BaseException):
        pass

    real = direct_update_service.verify_host

    def _die(*_a, **_kw):
        raise _Crash()

    monkeypatch.setattr(direct_update_service, "verify_host", _die)
    admin_id = admin_user.id
    with pytest.raises(_Crash):
        direct_update_service.submit(
            db, actor=admin_user, actor_ip=None, system_ids=[host.id]
        )
    db.rollback()
    monkeypatch.setattr(direct_update_service, "verify_host", real)
    stuck = db.query(PatchUpdateExecutionHost).one()
    assert stuck.state == "running"
    assert stuck.mutation_intent["history_ids"]

    # A repeat of the request finds the open work instead of sending again,
    # and nothing is settled while the host cannot be read.
    transport.listing_fails_after = True
    again, replayed = direct_update_service.submit(
        db,
        actor=db.query(type(admin_user)).get(admin_id),
        actor_ip=None,
        system_ids=[host.id],
    )
    assert replayed is True

    db.expire_all()
    assert db.query(PatchUpdateExecutionHost).one().state == "running"
    transport.listing_fails_after = False
    report = direct_update_service.reconcile(db)
    assert report["settled_hosts"] == 1
    assert len(_installs(transport)) == 1
    record = direct_update_service.operation_record(db, again)
    assert record["hosts"][0]["status"] == "succeeded"
    assert record["hosts"][0]["verification"]["interrupted"] is True
    assert {h.status for h in db.query(PackageHistory)} == {"completed"}


# -- drift between request and run ---------------------------------------------


@pytest.mark.parametrize(
    "drift,code",
    [
        ("hold", "held_package"),
        ("candidate", "candidate_changed"),
        ("installed", "installed_version_changed"),
        ("policy", "policy_changed"),
    ],
)
def test_drift_after_approval_refuses_the_host(
    db, authed_client, admin_user, maintainer_user, host, transport, drift, code
):
    policy = make_policy(db, admin_user, requires_approval=True)
    body = _update(authed_client, host.id, package_names=["openssl"]).json()
    _approve(db, body["plan_id"], maintainer_user)

    package = db.query(Package).filter_by(system_id=host.id, name="openssl").one()
    if drift == "hold":
        package.is_held = True
    elif drift == "candidate":
        db.query(PackageUpdate).filter_by(package_id=package.id).update(
            {"available_version": "1.2"}
        )
    elif drift == "installed":
        package.installed_version = "1.0.5"
    else:
        policy.reboot_policy = "always"
    db.commit()

    direct_update_service.reconcile(db)
    assert transport.commands == []
    row = db.query(PatchUpdateExecutionHost).one()
    assert row.state == "failed"
    assert code in {
        b["code"] for f in row.error_details["failures"] for b in f["blockers"]
    }
    [denied] = _events(db, "package.update", "denied")
    assert "Nothing was installed" in denied["reason"]


def test_requester_who_lost_access_does_not_get_the_update(
    db, client, maintainer_user, admin_user, host, transport
):
    make_policy(db, admin_user, requires_approval=True)
    _grant(db, maintainer_user, host)
    _login(client, maintainer_user)
    body = _update(client, host.id).json()
    _approve(db, body["plan_id"], admin_user)
    maintainer_user.is_active = False
    db.commit()

    direct_update_service.reconcile(db)
    assert transport.commands == []
    assert db.query(PatchUpdateExecution).count() == 0


# -- reboot lifecycle ----------------------------------------------------------


@pytest.mark.parametrize(
    "policy_value,probe,states,decision,action",
    [
        ("if_required", "true", ("scheduled",), None, "dispatch_reboot"),
        ("if_required", "false", ("not_required", "skipped"), None, None),
        (
            "if_required",
            "error",
            ("pending", "scheduled"),
            "reboot_evidence_unknown",
            "resolve_reboot_evidence",
        ),
        ("always", "false", ("scheduled",), None, "dispatch_reboot"),
        ("never", "true", ("not_required", "skipped"), None, None),
    ],
)
def test_reboot_evidence_follows_the_frozen_policy(
    db,
    authed_client,
    admin_user,
    host,
    transport,
    policy_value,
    probe,
    states,
    decision,
    action,
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy=policy_value, reboot_window_id=window.id)
    transport.probe = probe
    body = _update(authed_client, host.id).json()

    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["reboot"]["state"] in states, view["reboot"]
    if decision:
        assert view["reboot"]["decision_code"] == decision
        assert body["reboot_required"] is None
    assert (view["pending_action"] or {}).get("code") == action
    if policy_value == "never":
        assert body["reboot_required"] is True
    assert db.query(PatchUpdateExecutionReboot).count() == 1


def test_needed_reboot_without_a_reboot_window_stays_pending(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user, reboot_policy="if_required")
    transport.probe = "true"
    [view] = _preview(authed_client, [host.id]).json()["hosts"]
    assert "no reboot window" in view["reboot"]["note"]
    body = _update(authed_client, host.id).json()
    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["reboot"]["state"] == "pending"
    assert view["pending_action"]["code"] == "reboot_window_unset"
    assert _record(authed_client, body["operation_id"])["status"] == "action_required"


def test_reconciling_again_never_requeues_a_sent_reboot(
    db, authed_client, admin_user, host, transport
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="always", reboot_window_id=window.id)
    body = _update(authed_client, host.id).json()
    execution_id = body["execution_id"]
    sent: List[int] = []

    def _reboot(system, _cmd):
        sent.append(system.id)
        return patch_reboot_dispatch_service.RebootDispatchResult(
            exit_signal_kind=patch_reboot_dispatch_service.EXIT_SIGNAL_EXIT_ZERO,
            exit_code=0,
        )

    due = _inside_window()
    for _ in range(2):
        patch_reboot_dispatch_service.dispatch_due_reboots(
            db,
            execution_id,
            actor_user_id=admin_user.id,
            now=due,
            dispatch_callable=_reboot,
        )
        patch_reboot_service.reconcile_reboot_queue(db, execution_id, now=due)
        patch_reboot_service.promote_pending_to_scheduled(db, execution_id, now=due)
        direct_update_service.reconcile(db, clock=lambda: due)
    assert sent == [host.id]
    assert db.query(PatchUpdateExecutionReboot).one().state == "rebooting"
    record = _record(authed_client, body["operation_id"])
    assert record["hosts"][0]["pending_action"]["code"] == "verify_reboot"


# -- verification --------------------------------------------------------------


def test_unconfirmed_update_is_shown_and_notified(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    make_policy(db, admin_user)
    seen: List[Dict[str, Any]] = []
    monkeypatch.setattr(
        notification_events,
        "emit_package_verification_problem",
        lambda db, **kw: seen.append(kw),
    )
    transport.advance = {"openssl"}
    body = _update(authed_client, host.id).json()
    assert body["status"] == "error"
    assert body["verification"] == "complete"
    assert body["packages_updated"] == 1
    record = _record(authed_client, body["operation_id"])
    assert record["status"] == "failed"
    [view] = record["hosts"]
    assert view["verification"]["status"] == "partial"
    assert view["pending_action"]["code"] == "update_unconfirmed"
    outcomes = {p["name"]: p["outcome"] for p in view["packages"]}
    assert outcomes == {"openssl": "succeeded", "curl": "failed"}
    assert [n["status"] for n in seen] == ["partial"]


# -- bulk ----------------------------------------------------------------------


def test_bulk_keeps_per_host_outcomes_across_policies(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops
):
    run_now = make_policy(db, admin_user, fleet_default=False)
    patch_policy_service.bind_host(
        db, policy_id=run_now.id, system_id=host.id, actor_user_id=admin_user.id
    )
    res = authed_client.post(
        "/packages/bulk/update", json={"system_ids": [host.id, host_b.id]}
    )
    assert res.status_code == 200, res.text
    body = res.json()
    by_host = {r["system_id"]: r for r in body["results"]}
    assert by_host[host.id]["status"] == "success"
    assert by_host[host_b.id]["status"] == "blocked"
    assert (body["total_updated"], body["total_errors"], body["total_pending"]) == (
        2,
        1,
        0,
    )
    assert body["operation"]["status"] == "partial"
    assert len(_events(db, "package.update", "denied")) == 1


@pytest.mark.parametrize(
    "failure_policy,sent,second",
    [("pause_fleet", 1, "paused"), ("continue", 2, "failed")],
)
def test_bulk_failure_policy_governs_the_remaining_hosts(
    db,
    authed_client,
    admin_user,
    host,
    host_b,
    transport,
    fleet_ops,
    failure_policy,
    sent,
    second,
):
    make_policy(db, admin_user, failure_policy=failure_policy)
    transport.update_result = {"status": "warning", "exit_code": 100, "stderr": "no"}
    res = authed_client.post(
        "/packages/bulk/update",
        json={"system_ids": [host.id, host_b.id], "max_parallel": 1},
    )
    assert len(_installs(transport)) == sent
    results = {r["system_id"]: r["status"] for r in res.json()["results"]}
    assert results[host.id] == "error"
    assert results[host_b.id] == ("paused" if second == "paused" else "error")
    execution = db.query(PatchUpdateExecution).one()
    assert execution.max_parallel_per_wave == 1


def test_bulk_approval_returns_durable_pending_references(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops
):
    make_policy(db, admin_user, requires_approval=True)
    res = authed_client.post(
        "/packages/bulk/update",
        json={"system_ids": [host.id, host_b.id], "max_parallel": 2},
    )
    assert res.status_code == 202, res.text
    body = res.json()
    assert body["total_pending"] == 2
    assert {r["plan_id"] for r in body["results"]} == set(body["operation"]["plan_ids"])
    assert transport.commands == []
    assert db.query(PatchUpdatePlanSelectedPackage).count() == 3


# -- scope ---------------------------------------------------------------------


def test_operations_and_previews_are_fleet_scoped(
    db,
    client,
    authed_client,
    admin_user,
    maintainer_user,
    host,
    host_b,
    transport,
    fleet_ops,
):
    make_policy(db, admin_user)
    wide = authed_client.post(
        "/packages/bulk/update", json={"system_ids": [host.id, host_b.id]}
    ).json()["operation_id"]
    own = _update(authed_client, host.id).json()["operation_id"]
    _grant(db, maintainer_user, host)
    _login(client, maintainer_user)

    assert _preview(client, [host.id]).status_code == 200
    assert _preview(client, [host.id, host_b.id]).status_code == 404
    assert [o["id"] for o in client.get("/packages/operations").json()] == [own]
    assert client.get(f"/packages/operations/{wide}").status_code == 404
    assert client.get("/packages/operations/999999").status_code == 404
    assert client.post(f"/packages/operations/{wide}/cancel").status_code == 404


def test_operations_require_the_update_role(db, client, auditor_user, host, transport):
    _grant(db, auditor_user, host)
    _login(client, auditor_user)
    assert client.get("/packages/operations").status_code == 403
    assert _preview(client, [host.id]).status_code == 403


def test_audit_schema_lists_the_operation_actions(authed_client):
    actions = authed_client.get("/audit/schema").json()["actions"]
    assert {
        "package.direct_update.submitted",
        "package.direct_update.canceled",
    } <= set(actions)


def _unreadable_origin(db, system_id: int, *names: str) -> None:
    """The scan could not establish every repository offering these updates."""
    for update, package in (
        db.query(PackageUpdate, Package)
        .join(Package, Package.id == PackageUpdate.package_id)
        .filter(PackageUpdate.system_id == system_id, Package.name.in_(names))
    ):
        assert package.name in names
        update.origin_sources_complete = False
    db.commit()


def test_preview_blocks_what_the_generated_plan_would_hold_back(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user)
    _unreadable_origin(db, host.id, "openssl")

    shown = _preview(authed_client, [host.id]).json()["hosts"][0]
    states = {p["name"]: p["state"] for p in shown["packages"]}
    assert states == {"openssl": "blocked", "curl": "selected"}
    [blocked] = [p for p in shown["packages"] if p["state"] == "blocked"]
    assert "could not all be established" in blocked["message"]

    res = _update(authed_client, host.id)
    assert res.json()["status"] == "success", res.text
    assert [c for c in _installs(transport) if "openssl" in c] == []

    _unreadable_origin(db, host.id, "openssl")
    refused = _update(authed_client, host.id, package_names=["openssl"])
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "no_selectable_packages"


def test_a_plan_left_with_nothing_is_blocked_rather_than_queued(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    make_policy(db, admin_user)
    _unreadable_origin(db, host.id, "openssl", "curl")
    # The evidence changes between the preview and the plan being written.
    monkeypatch.setattr(
        direct_update_service.plans, "candidate_refusals", lambda *_a: {}
    )

    res = _update(authed_client, host.id)

    assert res.status_code == 409, res.text
    detail = res.json()["detail"]
    assert detail["code"] == "no_selectable_packages"
    record = authed_client.get(f"/packages/operations/{detail['operation_id']}").json()
    assert record["status"] == "blocked"
    assert record["plan_ids"] == []
    assert record["hosts"][0]["pending_action"]["code"] == "no_selectable_packages"
    assert [p.state for p in db.query(PatchUpdatePlan)] == ["canceled"]
    assert len(_events(db, "package.update", "denied")) == 1
    assert _installs(transport) == []


def _reconcile(client, execution_id: int):
    res = client.post(f"/patch/update-executions/{execution_id}/reboots/reconcile")
    assert res.status_code == 200, res.text


@pytest.mark.parametrize(
    "answer,state,action",
    [
        ("true", "scheduled", "dispatch_reboot"),
        ("false", "not_required", None),
    ],
)
def test_resolving_unknown_evidence_decides_the_reboot(
    db, authed_client, admin_user, host, transport, answer, state, action
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="if_required", reboot_window_id=window.id)
    transport.probe = "error"
    body = _update(authed_client, host.id).json()
    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["pending_action"]["code"] == "resolve_reboot_evidence"

    # Still unanswerable: the row stays unknown and unsent.
    _reconcile(authed_client, view["execution_id"])
    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["reboot"]["decision_code"] == "reboot_evidence_unknown"
    assert view["reboot"]["state"] == "pending"

    transport.probe = answer
    _reconcile(authed_client, view["execution_id"])
    # A second pass changes nothing.
    _reconcile(authed_client, view["execution_id"])

    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["reboot"]["state"] == state, view["reboot"]
    assert (view["pending_action"] or {}).get("code") == action
    if state == "scheduled":
        assert view["reboot"]["scheduled_for_at"] is not None


def test_a_failed_reboot_is_not_rescheduled_by_a_reconcile(
    db, authed_client, admin_user, host, transport
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="if_required", reboot_window_id=window.id)
    transport.probe = "true"
    body = _update(authed_client, host.id).json()
    row = db.query(PatchUpdateExecutionReboot).one()
    # Sent, and then failed.
    row.state = "failed"
    row.started_at = datetime.utcnow()
    db.commit()

    _reconcile(authed_client, body["execution_id"])

    db.refresh(row)
    assert row.state == "failed"


def _staged_policy(db, user, hosts, **overrides):
    """A fleet default rolled out one ring per host, in order."""
    policy = make_policy(
        db,
        user,
        fleet_default=False,
        rollout_cadence="staged",
        enabled=False,
        **overrides,
    )
    for order, system in enumerate(hosts, start=1):
        ring = patch_ring_service.create_ring(
            db,
            actor_user_id=user.id,
            slug=f"pra406-ring-{order}",
            name=f"pra406-ring-{order}",
            sort_order=9000 + order,
        )
        patch_ring_service.bind_host(
            db, ring_id=ring.id, system_id=system.id, actor_user_id=user.id
        )
        patch_policy_service.bind_policy_ring(
            db, policy_id=policy.id, ring_id=ring.id, actor_user_id=user.id
        )
    policy.enabled = True
    db.commit()
    patch_policy_service.set_fleet_default(db, policy.id, actor_user_id=user.id)
    return policy


class _Rebooter:
    """The reboot boundary: what was sent, and what the host reports before and
    after."""

    def __init__(self) -> None:
        self.sent: List[int] = []
        self.reachable = True

    def send(self, system, _cmd):
        self.sent.append(system.id)
        return patch_reboot_dispatch_service.RebootDispatchResult(
            exit_signal_kind=patch_reboot_dispatch_service.EXIT_SIGNAL_EXIT_ZERO,
            exit_code=0,
        )

    def dispatch(self, db, execution_id: int, user, *, now):
        return patch_reboot_dispatch_service.dispatch_due_reboots(
            db,
            execution_id,
            actor_user_id=user.id,
            now=now,
            dispatch_callable=self.send,
            facts_callable=lambda _db, system: {
                "system_id": system.id,
                "uptime_seconds": 90000,
                "kernel_version": "k1",
            },
        )

    def verify(self, db, execution_id: int, user, *, now):
        def _probe(_system, _pre):
            if not self.reachable:
                return patch_reboot_verify_service.RebootHealthProbeResult(
                    reachable=False, reason="reachability_failed", error="down"
                )
            return patch_reboot_verify_service.RebootHealthProbeResult(
                reachable=True,
                post_reboot_facts={"uptime_seconds": 30, "kernel_version": "k1"},
            )

        return patch_reboot_verify_service.verify_due_reboots(
            db,
            execution_id,
            actor_user_id=user.id,
            now=now + timedelta(minutes=10),
            health_check_callable=_probe,
        )


def test_a_staged_ring_reboots_and_verifies_before_the_next_is_released(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops
):
    window = _window(db, admin_user)
    _staged_policy(
        db,
        admin_user,
        (host, host_b),
        reboot_policy="if_required",
        reboot_window_id=window.id,
    )
    transport.probe = "true"

    res = authed_client.post(
        "/packages/bulk/update", json={"system_ids": [host.id, host_b.id]}
    )
    operation_id = res.json()["operation"]["id"]

    first, later = _record(authed_client, operation_id)["hosts"]
    assert first["reboot"]["state"] == "scheduled"
    assert first["pending_action"]["code"] == "dispatch_reboot"
    assert later["pending_action"]["code"] == "waiting_earlier_ring"
    assert len(_installs(transport)) == 1
    execution_id = first["execution_id"]

    rebooter, due = _Rebooter(), _inside_window()
    rebooter.dispatch(db, execution_id, admin_user, now=due)
    direct_update_service.reconcile(db, clock=lambda: due)
    assert rebooter.sent == [host.id]
    assert len(_installs(transport)) == 1

    summary = rebooter.verify(db, execution_id, admin_user, now=due)
    assert summary.succeeded_count == 1

    first, later = _record(authed_client, operation_id)["hosts"]
    assert first["reboot"]["state"] == "healthy"
    assert later["status"] == "succeeded", later
    assert len(_installs(transport)) == 2
    assert later["reboot"]["state"] == "scheduled"
    assert db.query(PatchUpdateExecution).one().state == "succeeded"


def test_a_record_is_not_complete_before_the_reboot_decision(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="if_required", reboot_window_id=window.id)
    transport.probe = "true"
    seen: List[Dict[str, Any]] = []

    def _observed(name: str):
        original = getattr(patch_reboot_service, name)

        def _wrapper(session, execution_id, *args, **kwargs):
            operation = session.query(DirectPackageOperation).one()
            seen.append(direct_update_service.operation_record(session, operation))
            return original(session, execution_id, *args, **kwargs)

        monkeypatch.setattr(patch_reboot_service, name, _wrapper)

    # Before the wave's reboot rows exist, and before they are scheduled.
    _observed("reconcile_wave_reboots")
    _observed("auto_reconcile_on_terminal")

    body = _update(authed_client, host.id).json()

    before_row, before_finish = seen
    assert before_row["hosts"][0]["reboot"] is None
    assert before_finish["hosts"][0]["reboot"]["state"] == "scheduled"
    assert before_row["status"] == "running"
    assert before_row["hosts"][0]["pending_action"]["code"] == "reboot_decision_pending"
    final = _record(authed_client, body["operation_id"])
    assert final["hosts"][0]["pending_action"]["code"] == "dispatch_reboot"


@pytest.mark.parametrize(
    "probe,title", [("true", "Reboot required"), ("error", "Reboot state unknown")]
)
def test_a_queued_reboot_notifies_operators(
    db, authed_client, admin_user, host, transport, monkeypatch, probe, title
):
    sent: List[str] = []
    monkeypatch.setattr(
        notification_events.notification_service,
        "create_notification",
        lambda _db, **kwargs: sent.append(kwargs["title"]),
    )
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="if_required", reboot_window_id=window.id)
    transport.probe = probe

    _update(authed_client, host.id)

    assert [t for t in sent if t.startswith("Reboot")] == [f"{title}: {host.hostname}"]


def test_a_canceled_request_leaves_no_approval_to_decide(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user, requires_approval=True)
    operation_id = _update(authed_client, host.id).json()["operation_id"]

    canceled = authed_client.post(f"/packages/operations/{operation_id}/cancel")

    [view] = canceled.json()["hosts"]
    assert view["status"] == "canceled"
    assert view["approval"]["status"] == "withdrawn"
