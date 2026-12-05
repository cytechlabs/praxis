"""PRA-406: the limits a direct update is confirmed with hold through every
later step.

Each test drives the real routes and services; only the host boundary and, where
the passage of time or a process failure matters, the clock and the background
hand-off are doubled.
"""

from __future__ import annotations

import threading
from datetime import timedelta
from typing import List

import pytest

from app.db.models import (
    DirectPackageAuditOutbox,
    DirectPackageOperation,
    Package,
    PackageUpdate,
    PatchUpdateExecution,
    PatchUpdateExecutionReboot,
    PatchUpdatePlan,
)
from app.services import (
    audit_event_service,
    direct_update_runner,
    direct_update_service,
    patch_policy_service,
    patch_reboot_dispatch_service,
    patch_reboot_service,
)
from tests.api.test_pra406_direct_update_lifecycle import (  # noqa: F401; pylint: disable=unused-import
    _approve,
    _events,
    _inside_window,
    _installs,
    _preview,
    _Rebooter,
    _record,
    _staged_policy,
    _update,
    _window,
    transport,
)
from tests.api.test_pra437_package_update_audit import (  # noqa: F401; pylint: disable=unused-import
    _grant,
    _login,
    cred,
    fleet_ops,
    group,
    host,
    host_b,
)
from tests.helpers.direct_updates import advise, make_policy

_SCHEDULE_WORK = direct_update_service.schedule_work


def _classify(db, system_id: int, name: str, update_type: str) -> None:
    update = (
        db.query(PackageUpdate)
        .join(Package, Package.id == PackageUpdate.package_id)
        .filter(PackageUpdate.system_id == system_id, Package.name == name)
        .one()
    )
    update.update_type = update_type
    db.commit()


def _bulk(client, systems, **body):
    return client.post(
        "/packages/bulk/update", json={"system_ids": [s.id for s in systems], **body}
    )


def _own_policy(db, user, system, **overrides):
    policy = make_policy(db, user, fleet_default=False, **overrides)
    patch_policy_service.bind_host(
        db, policy_id=policy.id, system_id=system.id, actor_user_id=user.id
    )
    return policy


# -- security-only intent ------------------------------------------------------


def test_a_security_only_request_excludes_other_named_packages(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user)
    _classify(db, host.id, "curl", "bugfix")
    advise(db, host.id, "openssl", "curl")
    names = ["openssl", "curl"]

    preview = _preview(
        authed_client, [host.id], package_names=names, security_only=True
    ).json()
    [view] = preview["hosts"]
    assert view["security_only"] is True
    assert {p["name"]: p["state"] for p in view["packages"]} == {
        "openssl": "selected",
        "curl": "blocked",
    }

    res = _update(
        authed_client,
        host.id,
        package_names=names,
        security_only=True,
        preview_digest=preview["preview_digest"],
    )
    assert res.status_code == 200, res.text
    assert _installs(transport) == [
        "apt-get install -y --no-install-recommends openssl=1.1"
    ]


def test_a_security_only_policy_narrows_a_wider_request(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops
):
    make_policy(db, admin_user, scope_kind="security_only")
    _classify(db, host.id, "curl", "bugfix")
    for system in (host, host_b):
        advise(db, system.id, "openssl", "curl")

    res = _bulk(authed_client, (host, host_b), package_names=["openssl", "curl"])

    assert res.status_code == 200, res.text
    assert len(_installs(transport)) == 2
    assert not any("curl" in command for command in _installs(transport))


def test_confirming_without_the_previewed_security_limit_is_stale(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user)
    _classify(db, host.id, "curl", "bugfix")
    advise(db, host.id)
    digest = _preview(authed_client, [host.id], security_only=True).json()[
        "preview_digest"
    ]

    res = _update(authed_client, host.id, preview_digest=digest)

    assert res.status_code == 409, res.text
    assert res.json()["detail"]["code"] == "preview_stale"
    assert transport.commands == []


def test_a_reclassified_update_is_refused_before_dispatch(
    db, authed_client, admin_user, maintainer_user, host, transport
):
    make_policy(db, admin_user, requires_approval=True)
    advise(db, host.id, "openssl")
    body = _update(
        authed_client, host.id, package_names=["openssl"], security_only=True
    ).json()
    _classify(db, host.id, "openssl", "bugfix")
    _approve(db, body["plan_id"], maintainer_user)

    direct_update_service.reconcile(db)

    assert transport.commands == []
    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["status"] == "failed"
    assert "security" in view["message"]


# -- confirmed limits ----------------------------------------------------------


@pytest.mark.parametrize(
    "override", [{"max_parallel_per_wave": 9}, {"failure_threshold_percent": 100}]
)
def test_no_start_may_change_the_confirmed_limits(
    db, authed_client, admin_user, host, transport, override
):
    window = _window(db, admin_user)
    make_policy(
        db, admin_user, maintenance_window_id=window.id, failure_policy="pause_fleet"
    )
    body = _update(authed_client, host.id).json()

    refused = authed_client.post(
        "/patch/update-executions/start",
        json={"plan_id": body["plan_id"], **override},
    )
    assert refused.status_code in (400, 409, 422), refused.text
    assert db.query(PatchUpdateExecution).count() == 0

    started = authed_client.post(
        "/patch/update-executions/start", json={"plan_id": body["plan_id"]}
    )
    assert started.status_code == 201, started.text
    execution = db.query(PatchUpdateExecution).one()
    assert execution.max_parallel_per_wave == 1
    assert execution.failure_threshold_percent == 0


@pytest.mark.parametrize("change", ["schedule", "max_parallel"])
def test_a_changed_window_or_limit_makes_the_preview_stale(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops, change
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, maintenance_window_id=window.id)
    digest = _preview(authed_client, [host.id, host_b.id]).json()["preview_digest"]
    extra = {}
    if change == "schedule":
        window.schedule = window.schedule.replace("[0, 1,", "[1,")
        db.commit()
    else:
        extra["max_parallel"] = 2

    res = _bulk(authed_client, (host, host_b), preview_digest=digest, **extra)

    assert res.status_code == 409, res.text
    assert res.json()["detail"]["code"] == "preview_stale"
    assert db.query(PatchUpdatePlan).count() == 0


def test_one_limit_covers_every_plan_of_an_operation(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops, monkeypatch
):
    _own_policy(db, admin_user, host)
    _own_policy(db, admin_user, host_b)
    seen = {}
    real = direct_update_service.verify_host

    def _while_running(session, execution, *args):
        if not seen:
            operation = session.query(DirectPackageOperation).one()
            [other] = [p for p in operation.plan_ids if p != execution.plan_id]
            seen["sent"] = direct_update_service.advance_plan(session, other)
            seen["installs"] = len(_installs(transport))
            seen["hosts"] = direct_update_service.operation_record(session, operation)[
                "hosts"
            ]
        return real(session, execution, *args)

    monkeypatch.setattr(direct_update_service, "verify_host", _while_running)

    res = _bulk(authed_client, (host, host_b), max_parallel=1)

    assert res.status_code == 200, res.text
    assert (seen["sent"], seen["installs"]) == (0, 1)
    waiting = [h for h in seen["hosts"] if h["status"] != "running"]
    assert [h["pending_action"]["code"] for h in waiting] == ["waiting_capacity"]
    # Room appears when the first host finishes.
    direct_update_service.reconcile(db)
    assert len(_installs(transport)) == 2


def test_the_limit_also_covers_reboots(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="always", reboot_window_id=window.id)
    body = _bulk(authed_client, (host, host_b), max_parallel=1).json()
    execution_id = db.query(PatchUpdateExecution).one().id
    rebooter, due = _Rebooter(), _inside_window()

    first = rebooter.dispatch(db, execution_id, admin_user, now=due)
    again = rebooter.dispatch(db, execution_id, admin_user, now=due)
    assert (first.dispatched_count, again.dispatched_count) == (1, 0)
    assert again.pause_reason == "operation_at_capacity"
    assert len(rebooter.sent) == 1
    hosts = _record(authed_client, body["operation"]["id"])["hosts"]
    assert sorted(h["reboot"]["state"] for h in hosts) == ["rebooting", "scheduled"]

    rebooter.verify(db, execution_id, admin_user, now=due)
    rebooter.dispatch(db, execution_id, admin_user, now=due)
    assert sorted(rebooter.sent) == sorted([host.id, host_b.id])


@pytest.mark.parametrize("change", ["disabled", "redefined", "policy"])
def test_a_reboot_needs_its_confirmed_window_to_be_live(
    db, authed_client, admin_user, host, transport, change
):
    window = _window(db, admin_user)
    policy = make_policy(
        db, admin_user, reboot_policy="always", reboot_window_id=window.id
    )
    body = _update(authed_client, host.id).json()
    if change == "disabled":
        window.enabled = False
    elif change == "redefined":
        window.schedule = window.schedule.replace("[0, 1,", "[0, 1, 1,")
    else:
        policy.reboot_policy = "never"
    db.commit()
    rebooter = _Rebooter()

    summary = rebooter.dispatch(
        db, body["execution_id"], admin_user, now=_inside_window()
    )

    assert rebooter.sent == []
    assert summary.dispatched_count == 0
    row = db.query(PatchUpdateExecutionReboot).one()
    assert row.state == "scheduled" and row.started_at is None
    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["pending_action"]["code"].startswith("reboot_"), view
    assert view["pending_action"]["code"] != "dispatch_reboot"


# -- reboot evidence and history -----------------------------------------------


def test_unknown_evidence_is_never_scheduled_or_sent(
    db, authed_client, admin_user, host, transport
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="if_required", reboot_window_id=window.id)
    transport.probe = "error"
    body = _update(authed_client, host.id).json()
    execution_id = body["execution_id"]
    rebooter, due = _Rebooter(), _inside_window()

    for _ in range(2):
        res = authed_client.post(
            f"/patch/update-executions/{execution_id}/reboots/reconcile"
        )
        assert res.status_code == 200, res.text
        patch_reboot_service.promote_pending_to_scheduled(db, execution_id, now=due)
        rebooter.dispatch(db, execution_id, admin_user, now=due)

    assert rebooter.sent == []
    row = db.query(PatchUpdateExecutionReboot).one()
    assert (row.state, row.scheduled_for_at) == ("pending", None)


def test_overlapping_reconciles_record_a_transition_once(
    db, authed_client, admin_user, host, transport
):
    """A pass that began before another finished must not record its change
    again."""
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="if_required", reboot_window_id=window.id)
    transport.probe = "error"
    execution_id = _update(authed_client, host.id).json()["execution_id"]

    def _answered(_system, _argv):
        return {"exit_code": 0, "stdout": "PRAXIS_REBOOT_PROBE=true", "stderr": ""}

    def _overlapped(system, argv):
        patch_reboot_service.reconcile_reboot_queue(
            db, execution_id, evidence_runner=_answered
        )
        return _answered(system, argv)

    patch_reboot_service.reconcile_reboot_queue(
        db, execution_id, evidence_runner=_overlapped
    )

    assert db.query(PatchUpdateExecutionReboot).one().state == "scheduled"
    assert len(_events(db, "patch_update_execution_reboot.scheduled")) == 1


def test_a_sent_reboot_that_fails_verification_is_never_sent_again(
    db, authed_client, admin_user, host, transport
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="always", reboot_window_id=window.id)
    body = _update(authed_client, host.id).json()
    execution_id = body["execution_id"]
    rebooter, due = _Rebooter(), _inside_window()
    rebooter.dispatch(db, execution_id, admin_user, now=due)
    rebooter.reachable = False
    assert rebooter.verify(db, execution_id, admin_user, now=due).failed_count == 1

    for _ in range(3):
        res = authed_client.post(
            f"/patch/update-executions/{execution_id}/reboots/reconcile"
        )
        assert res.status_code == 200, res.text
        patch_reboot_service.promote_pending_to_scheduled(db, execution_id, now=due)
        rebooter.dispatch(db, execution_id, admin_user, now=due + timedelta(days=1))
        direct_update_service.reconcile(db, clock=lambda: due)

    assert rebooter.sent == [host.id]
    row = db.query(PatchUpdateExecutionReboot).one()
    assert row.state == "failed" and row.started_at is not None
    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["pending_action"]["code"] == "reboot_failed"


def test_a_reboot_refused_before_sending_can_be_queued_again(
    db, authed_client, admin_user, host, transport
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="always", reboot_window_id=window.id)
    body = _update(authed_client, host.id).json()
    execution_id, due = body["execution_id"], _inside_window()

    patch_reboot_dispatch_service.dispatch_due_reboots(
        db,
        execution_id,
        actor_user_id=admin_user.id,
        now=due,
        dispatch_callable=lambda _system, _cmd: (
            patch_reboot_dispatch_service.RebootDispatchResult(
                exit_signal_kind=(
                    patch_reboot_dispatch_service.EXIT_SIGNAL_SUDO_METHOD_INVALID
                ),
                error="missing_sudo_method",
            )
        ),
    )
    row = db.query(PatchUpdateExecutionReboot).one()
    assert row.started_at is None
    assert row.dispatch_details["error"] == "missing_sudo_method"
    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["pending_action"]["code"] == "reboot_not_sent"

    res = authed_client.post(
        f"/patch/update-executions/{execution_id}/reboots/reconcile"
    )
    assert res.status_code == 200, res.text
    rebooter = _Rebooter()
    rebooter.dispatch(db, execution_id, admin_user, now=due + timedelta(days=1))
    assert db.query(PatchUpdateExecutionReboot).one().state in (
        "scheduled",
        "rebooting",
    )


def test_no_reboot_is_sent_without_a_baseline_collected_now(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="always", reboot_window_id=window.id)
    body = _update(authed_client, host.id).json()
    sent: List[int] = []
    monkeypatch.setattr(
        patch_reboot_dispatch_service, "collect_fresh_facts", lambda _db, _s: None
    )
    monkeypatch.setattr(
        patch_reboot_dispatch_service,
        "default_reboot_dispatch",
        lambda _db, system, _cmd: sent.append(system.id),
    )

    summary = patch_reboot_dispatch_service.dispatch_due_reboots(
        db, body["execution_id"], actor_user_id=admin_user.id, now=_inside_window()
    )

    assert sent == []
    assert summary.pause_reason == "reboot_baseline_unavailable"
    row = db.query(PatchUpdateExecutionReboot).one()
    assert row.state == "scheduled" and row.started_at is None
    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["pending_action"]["code"] == "reboot_baseline_unavailable"


# -- a confirmed version that was not reached ----------------------------------


def test_a_missed_version_fails_the_host_before_anything_follows(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops
):
    window = _window(db, admin_user)
    _staged_policy(
        db,
        admin_user,
        (host, host_b),
        failure_policy="pause_fleet",
        reboot_policy="always",
        reboot_window_id=window.id,
    )
    transport.advance_by_system = {host.id: {"openssl"}}

    res = _bulk(authed_client, (host, host_b))

    results = {r["system_id"]: r["status"] for r in res.json()["results"]}
    assert results == {host.id: "error", host_b.id: "paused"}
    assert len(_installs(transport)) == 1
    execution = db.query(PatchUpdateExecution).one()
    assert execution.state == "paused"
    failed = {
        (r.system_id_snapshot, r.state) for r in db.query(PatchUpdateExecutionReboot)
    }
    assert not {state for _s, state in failed} & {"pending", "scheduled"}, failed
    [outcome] = _events(db, "package.update")
    assert outcome["result"] == "partial"
    assert outcome["packages_failed"] == 1


def test_a_version_installed_beside_older_ones_is_reached(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    """RPM kernels stay installed side by side; the listing order is not fixed."""
    make_policy(db, admin_user)
    real = transport.run_listing

    def _side_by_side(session, system_id):
        answer = real(session, system_id)
        answer["stdout"] += "openssl\t1.0\tinstall ok installed\n"
        return answer

    monkeypatch.setattr(transport, "run_listing", _side_by_side)

    body = _update(authed_client, host.id, package_names=["openssl"]).json()

    assert body["status"] == "success", body
    assert body["packages_updated"] == 1
    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["verification"]["status"] == "passed"


# -- durable references and background work ------------------------------------


def test_a_reference_is_returned_before_the_work_and_found_again(
    db, client, authed_client, admin_user, maintainer_user, host, transport, monkeypatch
):
    make_policy(db, admin_user)
    handed: List[int] = []
    monkeypatch.setattr(direct_update_service, "schedule_work", _SCHEDULE_WORK)
    monkeypatch.setattr(direct_update_runner, "schedule", handed.append)
    key = "lost-response-key-0001"

    res = _update(authed_client, host.id, request_key=key)

    assert res.status_code == 202, res.text
    body = res.json()
    assert body["status"] == "queued"
    assert handed == [body["plan_id"]]
    assert transport.commands == []

    # The response was lost: the record is read back, and a repeat adds nothing.
    [found] = authed_client.get(
        "/packages/operations", params={"request_key": key}
    ).json()
    assert found["id"] == body["operation_id"]
    replay = _update(authed_client, host.id, request_key=key).json()
    assert replay["operation_id"] == body["operation_id"]
    assert db.query(PatchUpdatePlan).count() == 1
    _grant(db, maintainer_user, host)
    _login(client, maintainer_user)
    assert client.get("/packages/operations", params={"request_key": key}).json() == []

    # The process that held the queue is gone: the scheduled pass recovers it.
    direct_update_service.reconcile(db)
    direct_update_service.reconcile(db)
    assert len(_installs(transport)) == 1


def test_the_background_runner_is_bounded_and_runs_a_key_once_at_a_time():
    release, started = threading.Event(), threading.Event()
    ran: List[int] = []

    def _job(key: int) -> None:
        ran.append(key)
        started.set()
        assert release.wait(10)
        if key == 2:
            raise RuntimeError("a failed job does not stop the worker")

    runner = direct_update_runner.BoundedRunner(_job, workers=1, limit=2)
    assert runner.schedule(1)
    assert started.wait(10)
    assert runner.schedule(2) and runner.schedule(2) and runner.schedule(3)
    assert runner.schedule(4) is False
    # Asked again while running: one more run afterwards, not a second at once.
    assert runner.schedule(1) and runner.schedule(1)
    assert ran == [1]
    release.set()
    assert runner.wait_idle(10)
    assert ran == [1, 2, 3, 1]


# -- audit durability ------------------------------------------------------------


def test_audit_events_survive_a_failure_to_deliver_them(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="always", reboot_window_id=window.id)
    real = audit_event_service.emit

    def _down(session, **event):
        if event["action"].startswith(("package.", "patch_update_execution_reboot.")):
            raise RuntimeError("audit store unavailable")
        return real(session, **event)

    monkeypatch.setattr(audit_event_service, "emit", _down)
    body = _update(authed_client, host.id).json()
    assert len(_installs(transport)) == 1
    waiting = [r.event["action"] for r in db.query(DirectPackageAuditOutbox)]
    assert {"package.direct_update.submitted", "package.update"} <= set(waiting)
    assert patch_reboot_service.AUDIT_REBOOT_QUEUED in waiting
    assert _events(db, "package.update") == []

    monkeypatch.setattr(audit_event_service, "emit", real)
    report = direct_update_service.reconcile(db)
    direct_update_service.reconcile(db)

    assert report["audit_delivered"] == len(waiting)
    assert db.query(DirectPackageAuditOutbox).count() == 0
    assert len(_events(db, "package.direct_update.submitted")) == 1
    [outcome] = _events(db, "package.update")
    assert outcome["operation_id"] == body["operation_id"]


def test_reboot_changes_are_audited_for_their_host_once(
    db, authed_client, admin_user, host, transport
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="if_required", reboot_window_id=window.id)
    transport.probe = "error"
    body = _update(authed_client, host.id).json()
    url = f"/patch/update-executions/{body['execution_id']}/reboots/reconcile"
    transport.probe = "true"
    for _ in range(2):
        assert authed_client.post(url).status_code == 200

    scheduled = _events(db, patch_reboot_service.AUDIT_REBOOT_SCHEDULED)
    assert [e["operation_id"] for e in scheduled] == [body["operation_id"]]
    assert db.query(DirectPackageAuditOutbox).count() == 0
