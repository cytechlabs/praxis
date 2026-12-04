"""PRA-406: the last check before a host is changed, security-only selection,
recovery of interrupted work, and bounded transport waits.

As in the lifecycle tests, only the host boundary is doubled. Where the default
transports are the subject, they run for real and the double sits below them.
"""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any, Dict, List

import paramiko
import pytest

from app.db.access_models import AccessGrant
from app.db.models import (
    DirectPackageAuditOutbox,
    Package,
    PackageHistory,
    PackageUpdate,
    PatchAdvisoryHostApplicability,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionHostPackage,
    PatchUpdateExecutionReboot,
    PatchUpdatePlan,
    PatchUpdatePlanSelectedPackage,
)
from app.db.session import SessionLocal
from app.services import direct_update_runner, direct_update_service
from app.services import patch_execution_dispatch_service as dispatch
from app.services import (
    patch_execution_service,
    patch_reboot_dispatch_service,
    patch_reboot_service,
    patch_reboot_verify_service,
    ssh_service,
    transport_control,
)
from app.services.package_service import PackageService
from app.services.transport import CommandResult
from app.services.transport.ssh import SSHTransport
from tests.api.test_pra406_direct_update_lifecycle import (  # noqa: F401; pylint: disable=unused-import
    _approve,
    _events,
    _inside_window,
    _installs,
    _preview,
    _Rebooter,
    _record,
    _update,
    _window,
    transport,
)
from tests.api.test_pra437_package_update_audit import (  # noqa: F401; pylint: disable=unused-import
    _grant,
    _host,
    _login,
    cred,
    fleet_ops,
    group,
    host,
    host_b,
)
from tests.helpers.direct_updates import advise, make_policy
from tests.helpers.third_party import manual_finding

# Taken before any fixture routes dispatch to the scripted host.
_DEFAULT_DISPATCH = dispatch.default_dispatch


class _Crash(BaseException):
    """The process stopping: nothing handles it."""


class _Clock:
    """Inside the window of :func:`_window` until ``close`` is called."""

    def __init__(self) -> None:
        self.closed = False

    def __call__(self) -> datetime:
        return _inside_window() + timedelta(hours=2 if self.closed else 0)

    def close(self) -> None:
        self.closed = True


def _during_preflight(transport, monkeypatch, act) -> None:
    """Run ``act(session, system_id)`` while a host that has not been changed is
    being read."""
    real = transport.run_listing

    def _listing(session, system_id):
        if system_id not in transport.updated:
            act(session, system_id)
        return real(session, system_id)

    monkeypatch.setattr(transport, "run_listing", _listing)


def _bulk(client, systems, **body):
    return client.post(
        "/packages/bulk/update",
        json={"system_ids": [s.id for s in systems], **body},
    )


def _waiting_for_window(db, client, user, hosts, **policy) -> Dict[str, Any]:
    window = _window(db, user)
    make_policy(db, user, maintenance_window_id=window.id, **policy)
    res = (
        _bulk(client, hosts, max_parallel=len(hosts))
        if len(hosts) > 1
        else _update(client, hosts[0].id)
    )
    assert res.status_code == 202, res.text
    return res.json()


def _hosts_by_system(db) -> Dict[int, PatchUpdateExecutionHost]:
    db.expire_all()
    return {h.system_id_snapshot: h for h in db.query(PatchUpdateExecutionHost)}


# -- the last check before a package command -----------------------------------


def test_a_window_that_closes_while_the_host_is_read_stops_the_command(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    body = _waiting_for_window(db, authed_client, admin_user, [host])
    clock = _Clock()
    _during_preflight(transport, monkeypatch, lambda *_a: clock.close())

    direct_update_service.reconcile(db, clock=clock)

    assert _installs(transport) == []
    row = _hosts_by_system(db)[host.id]
    assert (row.state, row.started_at, row.mutation_intent) == ("pending", None, None)
    assert db.query(PackageHistory).count() == 0

    direct_update_service.reconcile(db, clock=_inside_window)
    assert len(_installs(transport)) == 1
    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["status"] == "succeeded"


def test_each_host_of_a_batch_is_checked_after_its_own_reading(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops, monkeypatch
):
    _waiting_for_window(db, authed_client, admin_user, [host, host_b])
    clock = _Clock()
    second = host_b.id

    def _act(_session, system_id):
        if system_id == second:
            clock.close()

    _during_preflight(transport, monkeypatch, _act)

    direct_update_service.reconcile(db, clock=clock)

    rows = _hosts_by_system(db)
    assert rows[host.id].state == "succeeded"
    assert rows[host_b.id].state == "pending"
    assert transport.updated == {host.id}

    direct_update_service.reconcile(db, clock=_inside_window)
    assert transport.updated == {host.id, second}
    assert len(_installs(transport)) == 2


@pytest.mark.parametrize(
    "drift,code",
    [
        ("hold", "held_package"),
        ("policy", "policy_changed"),
        ("advisory", "advisory_changed"),
    ],
)
def test_governance_that_changes_while_the_host_is_read_refuses_it(
    db, authed_client, admin_user, host, transport, monkeypatch, drift, code
):
    policy = make_policy(db, admin_user)
    [advisory] = advise(db, host.id, "openssl")
    system_id = host.id

    def _act(session, _system_id):
        if drift == "hold":
            session.query(Package).filter_by(
                system_id=system_id, name="openssl"
            ).update({"is_held": True})
        elif drift == "policy":
            policy.reboot_policy = "always"
        else:
            advisory.withdrawn_at = datetime.utcnow()
        session.commit()

    _during_preflight(transport, monkeypatch, _act)

    res = _update(
        authed_client, system_id, package_names=["openssl"], security_only=True
    )

    assert transport.commands == [], res.text
    row = _hosts_by_system(db)[system_id]
    assert row.state == "failed"
    assert code in {
        b["code"] for f in row.error_details["failures"] for b in f["blockers"]
    }
    assert db.query(PackageHistory).count() == 0


@pytest.mark.parametrize("action,state", [("pause", "pending"), ("cancel", "canceled")])
def test_a_run_stopped_while_the_host_is_read_sends_nothing(
    db, authed_client, admin_user, host, transport, monkeypatch, action, state
):
    make_policy(db, admin_user)
    system_id, actor_id = host.id, admin_user.id

    def _act(session, _system_id):
        execution_id = session.query(PatchUpdateExecution.id).scalar()
        stop = getattr(patch_execution_service, f"{action}_execution")
        stop(session, execution_id, actor_user_id=actor_id)

    _during_preflight(transport, monkeypatch, _act)

    _update(authed_client, system_id)

    assert transport.commands == []
    assert _hosts_by_system(db)[system_id].state == state
    assert db.query(PackageHistory).count() == 0


class _Below:
    """The default package dispatcher over a doubled SSH connection: ``connect``
    runs while the connection is opened."""

    def __init__(self, monkeypatch, db, transport, connect=lambda: None) -> None:
        async def _run_command(wire, cmd, *, stdin=None, timeout_seconds=None):
            result = transport.run_privileged(db, wire.system.id, " ".join(cmd))
            return CommandResult(
                exit_code=int(result.get("exit_code", -1)),
                stdout=result.get("stdout", "").encode(),
                stderr=result.get("stderr", "").encode(),
                duration_ms=1,
            )

        def _connect(_service, _system_id, *_a, **_kw):
            connect()
            return None, False

        monkeypatch.setattr(dispatch, "default_dispatch", _DEFAULT_DISPATCH)
        monkeypatch.setattr(SSHTransport, "run_command", _run_command)
        monkeypatch.setattr(ssh_service.SSHService, "get_connection", _connect)


def _over_ssh(db, *systems) -> None:
    for system in systems:
        system.transport_preference = "ssh"
    db.commit()


def test_a_window_that_closes_while_connecting_stops_the_command(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    _over_ssh(db, host)
    _waiting_for_window(db, authed_client, admin_user, [host])
    clock = _Clock()
    _Below(monkeypatch, db, transport, connect=clock.close)

    direct_update_service.reconcile(db, clock=clock)

    assert transport.commands == []
    row = _hosts_by_system(db)[host.id]
    assert (row.state, row.mutation_intent) == ("pending", None)
    assert db.query(PackageHistory).count() == 0

    _Below(monkeypatch, db, transport)
    direct_update_service.reconcile(db, clock=_inside_window)
    assert len([c for c in transport.commands if "apt-get install" in c]) == 1
    assert _hosts_by_system(db)[host.id].state == "succeeded"


def test_a_connection_that_never_opens_fails_the_host_as_unsent(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    _over_ssh(db, host)
    make_policy(db, admin_user)

    def _refuse():
        raise ssh_service.SSHConnectionError("no route")

    _Below(monkeypatch, db, transport, connect=_refuse)

    _update(authed_client, host.id)

    assert transport.commands == []
    row = _hosts_by_system(db)[host.id]
    assert row.state == "failed"
    assert row.error_details["code"] == "transport_unavailable"


def test_a_stop_before_anything_is_recorded_as_sent_gives_the_host_back(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    make_policy(db, admin_user)
    system_id = host.id

    def _stop(*_a):
        raise _Crash()

    real = transport.run_listing
    _during_preflight(transport, monkeypatch, _stop)
    with pytest.raises(_Crash):
        direct_update_service.submit(
            db, actor=admin_user, actor_ip=None, system_ids=[system_id]
        )
    db.rollback()
    row = _hosts_by_system(db)[system_id]
    assert (row.state, row.mutation_intent) == ("running", None)
    monkeypatch.setattr(transport, "run_listing", real)

    direct_update_service.reconcile(db)

    assert len(_installs(transport)) == 1
    assert _hosts_by_system(db)[system_id].state == "succeeded"


# -- security-only selection ---------------------------------------------------


def _finding(db, system_id: int) -> PatchAdvisoryHostApplicability:
    return db.query(PatchAdvisoryHostApplicability).filter_by(system_id=system_id).one()


@pytest.mark.parametrize(
    "case", ["no_advisory", "withdrawn", "sibling_unknown", "publisher_unverified"]
)
@pytest.mark.parametrize("by", ["request", "policy"])
def test_a_security_only_update_needs_a_selecting_advisory(
    db, authed_client, admin_user, host, transport, case, by
):
    make_policy(
        db, admin_user, **({"scope_kind": "security_only"} if by == "policy" else {})
    )
    if case == "publisher_unverified":
        package = db.query(Package).filter_by(system_id=host.id, name="openssl").one()
        manual_finding(db, host, package, "DSA-FEED-1", "1.1", origin="feed")
        db.commit()
    elif case != "no_advisory":
        [advisory] = advise(db, host.id, "openssl")
        if case == "withdrawn":
            advisory.withdrawn_at = datetime.utcnow()
        else:
            row = _finding(db, host.id)
            db.add(
                PatchAdvisoryHostApplicability(
                    system_id=host.id,
                    advisory_id=advisory.id,
                    fixed_package_id=row.fixed_package_id,
                    package_name="openssl",
                    package_arch="i386",
                    installed_version="1.0",
                    required_version="1.1",
                    state="unknown",
                    reason="not_assessed",
                    evaluated_at=datetime.utcnow(),
                    evidence={},
                )
            )
        db.commit()
    body = {"package_names": ["openssl"], "security_only": by == "request"}

    [view] = _preview(authed_client, [host.id], **body).json()["hosts"]
    [package_view] = view["packages"]
    assert package_view["state"] == "blocked", package_view
    assert "advisor" in package_view["message"]

    res = _update(authed_client, host.id, **body)
    assert res.status_code == 409, res.text
    assert transport.commands == []


def test_the_selecting_advisory_is_kept_on_the_plan(
    db, authed_client, admin_user, host, transport
):
    make_policy(db, admin_user, scope_kind="security_only")
    [advisory] = advise(db, host.id, "openssl")

    res = _update(authed_client, host.id)

    assert res.status_code == 200, res.text
    assert _installs(transport) == [
        "apt-get install -y --no-install-recommends openssl=1.1"
    ]
    selected = (
        db.query(PatchUpdatePlanSelectedPackage).filter_by(package_name="openssl").one()
    )
    assert selected.advisory_id_snapshot == advisory.id
    assert selected.details["policy_path"] == "operator_import"


def test_an_advisory_withdrawn_after_approval_refuses_the_host(
    db, authed_client, admin_user, maintainer_user, host, transport
):
    make_policy(db, admin_user, requires_approval=True)
    [advisory] = advise(db, host.id, "openssl")
    body = _update(
        authed_client, host.id, package_names=["openssl"], security_only=True
    ).json()
    advisory.withdrawn_at = datetime.utcnow()
    db.commit()
    _approve(db, body["plan_id"], maintainer_user)

    direct_update_service.reconcile(db)

    assert transport.commands == []
    [view] = _record(authed_client, body["operation_id"])["hosts"]
    assert view["status"] == "failed"
    assert "advisory" in view["message"]


def test_the_rescan_after_an_update_refreshes_the_listing(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    """A cached listing cannot vouch for candidates, so the next security-only
    update would otherwise be refused until someone scanned the host."""
    make_policy(db, admin_user)
    advise(db, host.id, "openssl")
    refreshed: List[bool] = []

    def _scan(service, system_id, refresh=True):
        refreshed.append(refresh)
        return transport.rescan(service, system_id)

    monkeypatch.setattr(PackageService, "scan_packages", _scan)

    res = _update(authed_client, host.id, package_names=["openssl"], security_only=True)

    assert res.status_code == 200, res.text
    assert refreshed == [True]


# -- reboots -------------------------------------------------------------------


def _scheduled_reboots(db, client, user, hosts) -> int:
    window = _window(db, user)
    make_policy(db, user, reboot_policy="always", reboot_window_id=window.id)
    res = (
        _bulk(client, hosts, max_parallel=len(hosts))
        if len(hosts) > 1
        else _update(client, hosts[0].id)
    )
    assert res.status_code in (200, 202), res.text
    db.expire_all()
    rows = db.query(PatchUpdateExecutionReboot).all()
    assert [r.state for r in rows] == ["scheduled"] * len(hosts)
    return rows[0].execution_id


def _facts(_db, system):
    return {"system_id": system.id, "uptime_seconds": 90000, "kernel_version": "k1"}


def _reboots(db) -> Dict[int, PatchUpdateExecutionReboot]:
    db.expire_all()
    return {r.system_id_snapshot: r for r in db.query(PatchUpdateExecutionReboot)}


@pytest.mark.parametrize(
    "drift,code",
    [
        ("window", "reboot_window_closed"),
        ("policy", "reboot_policy_changed"),
        ("sender", "actor_authority"),
    ],
)
def test_each_reboot_of_a_batch_is_checked_after_its_own_reading(
    db,
    authed_client,
    admin_user,
    maintainer_user,
    host,
    host_b,
    transport,
    fleet_ops,
    drift,
    code,
):
    execution_id = _scheduled_reboots(db, authed_client, admin_user, [host, host_b])
    _grant(db, maintainer_user, host)
    role_id = db.query(AccessGrant.fleet_role_id).filter_by(system_id=host.id).scalar()
    db.add(
        AccessGrant(
            user_id=maintainer_user.id,
            system_id=host_b.id,
            fleet_role_id=role_id,
            login=maintainer_user.username,
        )
    )
    db.commit()
    second = host_b.id
    clock = _Clock()
    rebooter = _Rebooter()

    def _collect(session, system):
        if system.id == second:
            if drift == "window":
                clock.close()
            elif drift == "policy":
                plan = session.query(PatchUpdatePlan).one()
                plan.policy.reboot_policy = "never"
            else:
                maintainer_user.is_active = False
            session.commit()
        return _facts(session, system)

    summary = patch_reboot_dispatch_service.dispatch_due_reboots(
        db,
        execution_id,
        actor_user_id=maintainer_user.id,
        dispatch_callable=rebooter.send,
        facts_callable=_collect,
        clock=clock,
    )

    assert rebooter.sent == [host.id]
    assert summary.pause_reason == code
    held = _reboots(db)[second]
    assert (held.state, held.started_at) == ("scheduled", None)
    assert held.decision_details["dispatch_hold"]["code"] == code


def test_a_window_that_closes_while_connecting_stops_the_reboot(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    execution_id = _scheduled_reboots(db, authed_client, admin_user, [host])
    clock = _Clock()
    sent: List[List[str]] = []

    async def _run_command(_wire, cmd, **_kw):
        sent.append(cmd)
        return CommandResult(exit_code=0, stdout=b"", stderr=b"", duration_ms=1)

    monkeypatch.setattr(SSHTransport, "run_command", _run_command)
    monkeypatch.setattr(
        ssh_service.SSHService,
        "get_connection",
        lambda *_a, **_kw: clock.close() or (None, False),
    )

    summary = patch_reboot_dispatch_service.dispatch_due_reboots(
        db,
        execution_id,
        actor_user_id=admin_user.id,
        facts_callable=_facts,
        clock=clock,
    )

    assert sent == []
    assert summary.dispatched_count == 0
    row = _reboots(db)[host.id]
    assert (row.state, row.started_at, row.dispatch_details) == ("scheduled", None, {})
    assert row.decision_details["dispatch_hold"]["code"] == "reboot_window_closed"


def test_a_stop_during_the_send_leaves_a_verifiable_reboot_that_is_not_resent(
    db, authed_client, admin_user, host, transport
):
    execution_id = _scheduled_reboots(db, authed_client, admin_user, [host])
    sent: List[int] = []

    def _die(system, _cmd):
        sent.append(system.id)
        raise _Crash()

    with pytest.raises(_Crash):
        patch_reboot_dispatch_service.dispatch_due_reboots(
            db,
            execution_id,
            actor_user_id=admin_user.id,
            now=_inside_window(),
            dispatch_callable=_die,
            facts_callable=_facts,
        )
    db.rollback()
    row = _reboots(db)[host.id]
    assert row.state == "rebooting"
    assert row.dispatch_details["pre_reboot_facts"]["uptime_seconds"] == 90000

    rebooter = _Rebooter()
    rebooter.dispatch(db, execution_id, admin_user, now=_inside_window())
    assert rebooter.sent == []
    rebooter.verify(db, execution_id, admin_user, now=_inside_window())
    assert _reboots(db)[host.id].state == "healthy"
    assert len(sent) == 1


@pytest.mark.parametrize("recovered_by", ["verify", "reconcile"])
def test_a_verification_that_stopped_part_way_is_taken_up_again(
    db, authed_client, admin_user, host, transport, recovered_by
):
    execution_id = _scheduled_reboots(db, authed_client, admin_user, [host])
    rebooter = _Rebooter()
    rebooter.dispatch(db, execution_id, admin_user, now=_inside_window())
    later = _inside_window() + timedelta(minutes=10)

    def _die(_system, _pre):
        raise _Crash()

    with pytest.raises(_Crash):
        patch_reboot_verify_service.verify_due_reboots(
            db,
            execution_id,
            actor_user_id=admin_user.id,
            now=later,
            health_check_callable=_die,
        )
    db.rollback()
    row = _reboots(db)[host.id]
    assert row.state == "verifying"

    # A verifier that is still at work keeps its row.
    # pylint: disable-next=protected-access
    with patch_reboot_service.claim_reboot_row(row.id) as held:
        assert held
        assert patch_reboot_verify_service.release_abandoned_claims(db) == 0

    if recovered_by == "reconcile":
        direct_update_service.reconcile(db)
        assert _reboots(db)[host.id].state == "rebooting"
    rebooter.verify(db, execution_id, admin_user, now=_inside_window())
    assert _reboots(db)[host.id].state == "healthy"
    assert rebooter.sent == [host.id]


def test_a_reboot_with_no_answer_in_time_is_verified_instead_of_resent(
    db, authed_client, admin_user, host, transport
):
    execution_id = _scheduled_reboots(db, authed_client, admin_user, [host])
    sent: List[int] = []

    def _silent(system, _cmd):
        sent.append(system.id)
        return patch_reboot_dispatch_service.RebootDispatchResult(
            exit_signal_kind=patch_reboot_dispatch_service.EXIT_SIGNAL_TIMEOUT,
            error="timeout",
        )

    patch_reboot_dispatch_service.dispatch_due_reboots(
        db,
        execution_id,
        actor_user_id=admin_user.id,
        now=_inside_window(),
        dispatch_callable=_silent,
        facts_callable=_facts,
    )
    row = _reboots(db)[host.id]
    assert (row.state, row.exit_signal_kind) == ("rebooting", "timeout")

    _Rebooter().verify(db, execution_id, admin_user, now=_inside_window())
    assert _reboots(db)[host.id].state == "healthy"
    assert sent == [host.id]


# -- results that were never received ------------------------------------------


def _stop_at_verification(db, user, system_id, monkeypatch) -> None:
    """Send the update, then stop before anything about its result is kept."""
    real = direct_update_service.verify_host

    def _die(*_a, **_kw):
        raise _Crash()

    monkeypatch.setattr(direct_update_service, "verify_host", _die)
    with pytest.raises(_Crash):
        direct_update_service.submit(
            db, actor=user, actor_ip=None, system_ids=[system_id]
        )
    db.rollback()
    monkeypatch.setattr(direct_update_service, "verify_host", real)


def test_a_recovered_result_is_stored_whole_or_not_at_all(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    make_policy(db, admin_user)
    system_id = host.id
    _stop_at_verification(db, admin_user, system_id, monkeypatch)
    real = direct_update_service._stage_package_update

    def _fail(*_a, **_kw):
        raise RuntimeError("stopped while recording")

    monkeypatch.setattr(direct_update_service, "_stage_package_update", _fail)
    direct_update_service.reconcile(db)

    row = _hosts_by_system(db)[system_id]
    assert row.state == "running"
    assert {h.status for h in db.query(PackageHistory)} == {"running"}
    assert db.query(DirectPackageAuditOutbox).count() == 0
    assert _events(db, "patch_update_execution.host_succeeded") == []

    monkeypatch.setattr(direct_update_service, "_stage_package_update", real)
    direct_update_service.reconcile(db)

    row = _hosts_by_system(db)[system_id]
    assert row.state == "succeeded"
    assert row.error_details["direct_update"]["interrupted"] is True
    assert row.error_details["direct_update"]["reboot_evidence"]["outcome"]
    assert {h.status for h in db.query(PackageHistory)} == {"completed"}
    assert {
        (p.package_name, p.outcome, p.installed_version_after)
        for p in db.query(PatchUpdateExecutionHostPackage)
    } == {("curl", "succeeded", "2.1"), ("openssl", "succeeded", "1.1")}
    [event] = _events(db, "package.update", "success")
    assert (event["result"], event["packages_updated"]) == ("updated", 2)
    [host_event] = _events(db, "patch_update_execution.host_succeeded")
    assert (host_event["system_id"], host_event["interrupted"]) == (system_id, True)
    assert len(_installs(transport)) == 1


def test_a_recovered_revision_installed_beside_older_ones_succeeds(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    """RPM kernels stay installed side by side, and the stored inventory keeps
    one revision per name."""
    make_policy(db, admin_user)
    system_id = host.id
    real = transport.run_listing

    def _side_by_side(session, listed):
        answer = real(session, listed)
        answer["stdout"] += "openssl\t1.0\tinstall ok installed\n"
        return answer

    monkeypatch.setattr(transport, "run_listing", _side_by_side)
    _stop_at_verification(db, admin_user, system_id, monkeypatch)

    direct_update_service.reconcile(db)

    assert _hosts_by_system(db)[system_id].state == "succeeded"
    assert {h.status for h in db.query(PackageHistory)} == {"completed"}


def _no_answer(monkeypatch, systems) -> List[int]:
    """Install commands to ``systems`` are accepted and their result never
    arrives; everything read from them is answered."""
    routed = dispatch.default_dispatch
    silent: List[int] = []

    def _dispatch(db, system, cmd):
        if system.id not in systems or "install" not in cmd:
            return routed(db, system, cmd)
        silent.append(system.id)
        return dispatch.DispatchResult(
            exit_code=-1,
            error=dispatch.ERROR_CODE_TIMEOUT,
            unconfirmed=True,
            transport_name="ssh",
        )

    monkeypatch.setattr(dispatch, "default_dispatch", _dispatch)
    return silent


@pytest.mark.parametrize("installed", [True, False])
def test_a_command_without_a_result_is_settled_from_the_host_and_never_resent(
    db, authed_client, admin_user, host, transport, monkeypatch, installed
):
    make_policy(db, admin_user)
    system_id = host.id
    silent = _no_answer(monkeypatch, {system_id})

    res = _update(authed_client, system_id)

    assert res.status_code == 202, res.text
    operation_id = res.json()["operation_id"]
    [view] = _record(authed_client, operation_id)["hosts"]
    assert view["status"] == "running"
    assert view["pending_action"]["code"] == "send_unconfirmed"

    # The command is still running on the host, which stays readable.
    transport.busy[system_id] = ["apt-get 4242"]
    direct_update_service.reconcile(db)
    assert _hosts_by_system(db)[system_id].state == "running"

    if installed:
        transport.state(db, system_id).update({"openssl": "1.1", "curl": "2.1"})
    del transport.busy[system_id]
    direct_update_service.reconcile(db)

    direct_update_service.reconcile(db)
    assert silent == [system_id]
    [view] = _record(authed_client, operation_id)["hosts"]
    assert view["status"] == ("succeeded" if installed else "failed")
    assert len(_events(db, "package.update")) == 1
    action = "host_succeeded" if installed else "host_failed"
    assert len(_events(db, f"patch_update_execution.{action}")) == 1


def test_four_stalled_hosts_do_not_hold_up_the_next_request(
    db,
    authed_client,
    admin_user,
    seed_distro,
    group,
    cred,
    transport,
    fleet_ops,
    monkeypatch,
):
    """The default dispatcher gives up on each stalled command by itself."""
    systems = [
        _host(
            db,
            seed_distro,
            group,
            cred,
            f"pra406-{n}.example.com",
            f"10.0.46.{n}",
            {"openssl": "1.1"},
        )
        for n in range(1, 6)
    ]
    _over_ssh(db, *systems)
    make_policy(db, admin_user)
    stalled = {s.id for s in systems[:4]}
    _Below(monkeypatch, db, transport)
    answering = SSHTransport.run_command
    release = threading.Event()
    sent: List[int] = []

    async def _run_command(wire, cmd, **kw):
        if wire.system.id not in stalled or "install" not in cmd:
            return await answering(wire, cmd, **kw)
        sent.append(wire.system.id)
        await asyncio.to_thread(release.wait, 30)
        raise OSError("connection closed")

    monkeypatch.setattr(SSHTransport, "run_command", _run_command)
    monkeypatch.setattr(
        ssh_service.SSHService, "close_all_connections", lambda *_a: release.set()
    )
    monkeypatch.setattr(transport_control, "COMMAND_SECONDS", 0.2)
    began = time.monotonic()

    stuck = _bulk(authed_client, systems[:4], max_parallel=4)
    release.clear()
    last = _update(authed_client, systems[4].id)

    assert time.monotonic() - began < 20
    assert stuck.status_code == 202, stuck.text
    assert last.json()["status"] == "success", last.text
    assert sorted(sent) == sorted(stalled)
    rows = _hosts_by_system(db)
    assert {rows[i].state for i in stalled} == {"running"}
    assert all(rows[i].mutation_intent["unconfirmed"] for i in stalled)
    direct_update_service.reconcile(db)
    assert sorted(sent) == sorted(stalled)


# -- the real SSH transport against a host that stops answering ----------------


class _SilentServer(paramiko.ServerInterface):
    """Accepts a command; answers only ``true``."""

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        if command.strip().strip(b"'") == b"true":

            def _answer():
                time.sleep(0.1)
                channel.send_exit_status(0)
                channel.close()

            threading.Thread(target=_answer, daemon=True).start()
        return True


@pytest.fixture
def silent_host(monkeypatch):
    """A real SSH server on loopback, and real paramiko clients connected to it
    through the SSH service's pool."""
    key = paramiko.RSAKey.generate(2048)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(32)
    port = listener.getsockname()[1]
    sessions: List[paramiko.Transport] = []

    def _serve():
        while True:
            try:
                conn, _addr = listener.accept()
            except OSError:
                return
            session = paramiko.Transport(conn)
            session.add_server_key(key)
            session.start_server(server=_SilentServer())
            sessions.append(session)

    threading.Thread(target=_serve, daemon=True).start()

    def _get_connection(service, system_id, *_a, **_kw):
        # pylint: disable=protected-access
        with service._connection_lock:
            pooled = service._connection_pool.get(system_id)
        if pooled is not None:
            return pooled[0], False
        client = paramiko.SSHClient()
        client.get_host_keys().add(f"[127.0.0.1]:{port}", key.get_name(), key)
        client.connect(
            "127.0.0.1",
            port=port,
            username="praxis",
            password="unused",
            allow_agent=False,
            look_for_keys=False,
            timeout=10,
        )
        with service._connection_lock:
            service._connection_pool[system_id] = (client, time.time())
        return client, True

    monkeypatch.setattr(ssh_service.SSHService, "get_connection", _get_connection)
    monkeypatch.setattr(
        "app.services.dispatch_sudo.resolve_system_credential", lambda *_a: None
    )
    monkeypatch.setattr(
        "app.services.dispatch_sudo.wrap_argv_for_sudo",
        lambda _db, _credential, cmd: (cmd, None),
    )
    yield
    listener.close()
    for session in sessions:
        session.close()


def _stub_system(system_id: int):
    return SimpleNamespace(
        id=system_id, hostname=f"stub-{system_id}", transport_preference="ssh"
    )


def test_real_ssh_waits_are_bounded_and_free_the_background_workers(silent_host):
    results: Dict[int, Any] = {}

    def _job(key: int) -> None:
        session = SessionLocal()
        try:
            command = ["sleep-forever"] if key <= 4 else ["true"]
            with transport_control.controlled(2.0):
                results[key] = dispatch.default_dispatch(
                    session, _stub_system(key), command
                )
        finally:
            session.close()

    runner = direct_update_runner.BoundedRunner(_job)
    began = time.monotonic()
    for key in range(1, 6):
        assert runner.schedule(key)

    assert runner.wait_idle(25)
    assert time.monotonic() - began < 20
    for key in range(1, 5):
        assert (results[key].error, results[key].unconfirmed) == ("timeout", True)
    assert (results[5].exit_code, results[5].error) == (0, None)


def test_real_ssh_reboot_and_probe_waits_are_bounded(silent_host, monkeypatch):
    monkeypatch.setattr(transport_control, "REBOOT_SECONDS", 2)
    session = SessionLocal()
    try:
        began = time.monotonic()
        sent = patch_reboot_dispatch_service.default_reboot_dispatch(
            session, _stub_system(1), ["systemctl", "reboot"]
        )
        monkeypatch.setattr(
            patch_reboot_verify_service, "collect_fresh_facts", lambda *_a: None
        )
        probe = patch_reboot_verify_service.default_reboot_health_probe(
            session, _stub_system(2), {}
        )
    finally:
        session.close()
    assert time.monotonic() - began < 15
    assert sent.exit_signal_kind == patch_reboot_dispatch_service.EXIT_SIGNAL_TIMEOUT
    assert probe.reachable is True


# -- a second submission of work already open ----------------------------------


def test_a_second_accepted_submission_keeps_its_own_key(
    db, client, authed_client, admin_user, maintainer_user, host, transport
):
    make_policy(db, admin_user, requires_approval=True)
    _grant(db, maintainer_user, host)
    system_id = host.id
    first = _update(authed_client, system_id, request_key="first-caller-0001").json()

    # Another caller submits the same work and never sees the answer.
    _login(client, maintainer_user)
    key = "second-caller-0001"
    _update(client, system_id, request_key=key)
    [found] = client.get("/packages/operations", params={"request_key": key}).json()
    assert found["id"] == first["operation_id"]
    [joined] = [
        e for e in _events(db, "package.direct_update.submitted") if e.get("joined")
    ]
    assert joined["operation_id"] == first["operation_id"]

    _approve(db, first["plan_id"], maintainer_user)
    direct_update_service.reconcile(db)
    assert len(_installs(transport)) == 1

    # Retried after the work finished, with newer updates pending: still the
    # operation that answered it, and nothing new.
    package = db.query(Package).filter_by(system_id=system_id, name="openssl").one()
    db.add(
        PackageUpdate(
            package_id=package.id,
            system_id=system_id,
            available_version="1.2",
            update_type="security",
            discovered_on=datetime.utcnow(),
        )
    )
    db.commit()
    retried = _update(client, system_id, request_key=key).json()
    assert retried["operation_id"] == first["operation_id"]
    assert db.query(PatchUpdatePlan).count() == 1
    assert len(_installs(transport)) == 1

    reused = _update(client, system_id, request_key=key, package_names=["curl"])
    assert reused.status_code == 409, reused.text
    assert reused.json()["detail"]["code"] == "request_key_reused"
