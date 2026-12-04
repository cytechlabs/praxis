"""PRA-406: an RPM epoch is part of the revision a direct update confirms, sends,
records and verifies, and a command that may still be queued for delivery is not
settled by reading the host.

As in the other direct update tests, only the host and broker boundaries are
doubled.
"""

from __future__ import annotations

import asyncio
import re
from datetime import date, datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

import pytest

from app.db.models import (
    Distro,
    Package,
    PackageHistory,
    PackageUpdate,
    PatchUpdateExecutionHostPackage,
    System,
)
from app.services import broker_client, direct_update_service
from app.services import patch_execution_dispatch_service as dispatch
from app.services import transport_control
from app.services.broker_client import BrokerError, BrokerExecResult, TunnelHealth
from app.services.package_service import PackageService
from tests.api.test_pra406_direct_update_gates import (
    _DEFAULT_DISPATCH,
    _bulk,
    _Crash,
    _hosts_by_system,
    _no_answer,
    _waiting_for_window,
)
from tests.api.test_pra406_direct_update_lifecycle import (  # noqa: F401; pylint: disable=unused-import
    _events,
    _Host,
    _inside_window,
    _installs,
    _preview,
    _record,
    _update,
    _window,
    transport,
)
from tests.api.test_pra437_package_update_audit import (  # noqa: F401; pylint: disable=unused-import
    _FakeSSH,
    cred,
    fleet_ops,
    group,
    host,
    host_b,
)
from tests.helpers.direct_updates import make_policy, route_dispatch_to

# -- RPM epochs ----------------------------------------------------------------

_SPEC = re.compile(r"^libfoo-(\d+):(.+?)(?:\.(x86_64|i686))?$")


class _Rpm(_Host):
    """Scripted RPM hosts: architecture -> (epoch, version-release)."""

    def __init__(self) -> None:
        super().__init__()
        self.rpms: Dict[int, Dict[str, Tuple[int, str]]] = {}
        # Architectures an install moves; None moves every one it names.
        self.moving: Optional[set] = None

    def apply_command(self, db, system_id: int, command: str) -> None:
        installed = self.rpms[system_id]
        for token in command.split():
            match = _SPEC.match(token)
            if not match:
                continue
            epoch, version, arch = match.groups()
            arch = arch or "x86_64"
            if self.moving is None or arch in self.moving:
                installed[arch] = (int(epoch), version)

    def run_listing(self, db, system_id: int) -> Dict[str, Any]:
        lines = "".join(
            f"libfoo\t{version}\tThu Jan  1 2026\t{epoch or '(none)'}\t{arch}\t"
            f"libfoo-{version}.src.rpm\n"
            for arch, (epoch, version) in self.rpms[system_id].items()
        )
        return {"status": "success", "exit_code": 0, "stdout": lines, "stderr": ""}

    def rescan(self, service, system_id: int) -> Dict[str, Any]:
        for pkg in service.db.query(Package).filter_by(system_id=system_id):
            pkg.epoch, pkg.installed_version = self.rpms[system_id][pkg.architecture]
        service.db.flush()
        return {"status": "success"}


@pytest.fixture
def rpms(monkeypatch, db) -> _Rpm:
    t = _Rpm()
    t.install(monkeypatch, db)
    route_dispatch_to(monkeypatch, lambda _db: _FakeSSH(t, db))
    return t


def _rpm_host(
    db,
    group,
    cred,
    rpms: _Rpm,
    *,
    arches: Tuple[str, ...] = ("x86_64",),
    installed: Tuple[Optional[int], str] = (0, "2.0-1"),
    pending: Tuple[Optional[int], str] = (1, "2.0-1"),
) -> System:
    distro = db.query(Distro).filter_by(name="Rocky Linux", version="9").first()
    if distro is None:
        distro = Distro(
            name="Rocky Linux",
            version="9",
            release_date=date(2022, 7, 14),
            end_of_life_date=date(2032, 5, 31),
        )
        db.add(distro)
        db.flush()
    system = System(
        hostname="pra406-rpm.example.com",
        ip_address="10.0.46.150",
        distro_id=distro.id,
        os_version="9",
        status="Active",
        group_id=group.id,
        credentials_id=cred.id,
        transport_preference="ssh",
    )
    db.add(system)
    db.commit()
    for arch in arches:
        pkg = Package(
            system_id=system.id,
            name="libfoo",
            architecture=arch,
            epoch=installed[0],
            installed_version=installed[1],
            package_type="rpm",
        )
        db.add(pkg)
        db.commit()
        db.add(
            PackageUpdate(
                package_id=pkg.id,
                system_id=system.id,
                available_epoch=pending[0],
                available_version=pending[1],
                available_arch=arch,
                update_type="normal",
                discovered_on=datetime.utcnow(),
            )
        )
        db.commit()
    rpms.rpms[system.id] = {arch: (installed[0] or 0, installed[1]) for arch in arches}
    return system


def _dnf(transport) -> List[str]:
    return [c for c in transport.commands if c.startswith("dnf install")]


def _history(db) -> List[Tuple[str, str, str]]:
    db.expire_all()
    return sorted(
        (h.old_version, h.new_version, h.status) for h in db.query(PackageHistory)
    )


def _pending_revisions(db) -> List[Tuple[Optional[int], str]]:
    db.expire_all()
    return [(u.available_epoch, u.available_version) for u in db.query(PackageUpdate)]


def test_an_epoch_is_confirmed_sent_and_recorded(
    db, authed_client, admin_user, rpms, group, cred
):
    make_policy(db, admin_user)
    system = _rpm_host(db, group, cred, rpms)

    [offered] = _preview(authed_client, [system.id]).json()["hosts"]
    [package] = offered["packages"]
    assert (package["installed_version"], package["target_version"]) == (
        "2.0-1",
        "1:2.0-1",
    )
    res = _update(authed_client, system.id)

    assert res.status_code == 200, res.text
    assert _dnf(rpms) == ["dnf install -y libfoo-1:2.0-1"]
    [view] = _record(authed_client, res.json()["operation_id"])["hosts"]
    assert (view["status"], view["verification"]["status"]) == ("succeeded", "passed")
    assert view["packages"][0]["installed_after"] == "1:2.0-1"
    assert _history(db) == [("2.0-1", "1:2.0-1", "completed")]
    row = db.query(PatchUpdateExecutionHostPackage).one()
    assert (
        row.installed_version_before,
        row.requested_version_snapshot,
        row.installed_version_after,
    ) == ("0:2.0-1", "1:2.0-1", "1:2.0-1")
    assert _pending_revisions(db) == []


def test_the_same_version_of_an_older_epoch_never_satisfies_the_target(
    db, authed_client, admin_user, rpms, group, cred
):
    make_policy(db, admin_user)
    system = _rpm_host(db, group, cred, rpms)
    rpms.moving = set()

    res = _update(authed_client, system.id)

    [view] = _record(authed_client, res.json()["operation_id"])["hosts"]
    assert (view["status"], view["verification"]["status"]) == ("failed", "failed")
    assert view["packages"][0]["installed_after"] == "2.0-1"
    assert _history(db) == [("2.0-1", "1:2.0-1", "failed")]
    assert _pending_revisions(db) == [(1, "2.0-1")]
    row = _hosts_by_system(db)[system.id]
    assert row.error_details["code"] == "version_not_reached"


@pytest.mark.parametrize("epoch,state", [(0, "failed"), (1, "succeeded")])
def test_a_recovered_command_is_judged_by_epoch(
    db, authed_client, admin_user, rpms, group, cred, monkeypatch, epoch, state
):
    make_policy(db, admin_user)
    system = _rpm_host(db, group, cred, rpms)
    system_id = system.id
    silent = _no_answer(monkeypatch, {system_id})
    res = _update(authed_client, system_id)
    assert _hosts_by_system(db)[system_id].state == "running"
    rpms.rpms[system_id] = {"x86_64": (epoch, "2.0-1")}

    direct_update_service.reconcile(db)

    assert silent == [system_id]
    [view] = _record(authed_client, res.json()["operation_id"])["hosts"]
    assert view["status"] == state
    expected = "completed" if state == "succeeded" else "failed"
    assert _history(db) == [("2.0-1", "1:2.0-1", expected)]


@pytest.mark.parametrize("moving", [None, {"x86_64"}])
def test_each_architecture_reaches_its_epoch(
    db, authed_client, admin_user, rpms, group, cred, moving
):
    make_policy(db, admin_user)
    system = _rpm_host(db, group, cred, rpms, arches=("x86_64", "i686"))
    rpms.moving = moving

    res = _update(authed_client, system.id)

    assert _dnf(rpms) == ["dnf install -y libfoo-1:2.0-1.i686 libfoo-1:2.0-1.x86_64"]
    [view] = _record(authed_client, res.json()["operation_id"])["hosts"]
    assert view["status"] == ("succeeded" if moving is None else "failed")


def test_a_zero_epoch_is_stated_to_the_package_manager(
    db, authed_client, admin_user, rpms, group, cred
):
    make_policy(db, admin_user)
    system = _rpm_host(db, group, cred, rpms, pending=(0, "2.1-1"))

    _update(authed_client, system.id)

    assert _dnf(rpms) == ["dnf install -y libfoo-0:2.1-1"]
    assert _history(db) == [("2.0-1", "2.1-1", "completed")]


def test_a_confirmation_is_bound_to_the_epoch(
    db, authed_client, admin_user, rpms, group, cred
):
    make_policy(db, admin_user)
    system = _rpm_host(db, group, cred, rpms)
    digest = _preview(authed_client, [system.id]).json()["preview_digest"]
    db.query(PackageUpdate).one().available_epoch = 2
    db.commit()

    res = _update(authed_client, system.id, preview_digest=digest)

    assert res.status_code == 409, res.text
    assert res.json()["detail"]["code"] == "preview_stale"
    assert _dnf(rpms) == []


@pytest.mark.parametrize(
    "moved,code", [("offered", "candidate_changed"), ("installed", "installed")]
)
def test_an_epoch_that_moves_after_confirmation_stops_the_command(
    db, authed_client, admin_user, rpms, group, cred, moved, code
):
    system = _rpm_host(db, group, cred, rpms, pending=(2, "2.0-1"))
    _waiting_for_window(db, authed_client, admin_user, [system])
    if moved == "offered":
        db.query(PackageUpdate).one().available_epoch = 3
    else:
        db.query(Package).filter_by(system_id=system.id).one().epoch = 1
        code = "installed_version_changed"
    db.commit()

    direct_update_service.reconcile(db, clock=_inside_window)

    assert _dnf(rpms) == []
    row = _hosts_by_system(db)[system.id]
    assert row.state == "failed"
    assert code in {
        b["code"] for f in row.error_details["failures"] for b in f["blockers"]
    }


@pytest.mark.parametrize(
    "installed,pending,reason",
    [
        ((None, "2.0-1"), (1, "2.0-1"), "epoch"),
        ((0, "2.0-1"), (None, "2.1-1"), "epoch"),
        ((1, "2.0-1"), (1, "2.0-1"), "is the installed one"),
    ],
)
def test_revisions_that_cannot_identify_a_change_are_blocked(
    db, authed_client, admin_user, rpms, group, cred, installed, pending, reason
):
    make_policy(db, admin_user)
    system = _rpm_host(db, group, cred, rpms, installed=installed, pending=pending)

    [offered] = _preview(authed_client, [system.id]).json()["hosts"]

    [package] = offered["packages"]
    assert package["state"] == "blocked"
    assert reason in package["message"]


# -- commands that may still be delivered --------------------------------------


class _Broker:
    """The broker boundary of a host on the agent transport. Installs sent to
    ``holding`` hosts are queued and their caller gets no result, in the way
    ``failure`` names. ``deliver`` runs what is queued."""

    def __init__(self, db, transport, holding, failure: str) -> None:
        self.db = db
        self.transport = transport
        self.holding = set(holding)
        self.failure = failure
        self.queued: List[Tuple[int, str]] = []

    async def health(self, system_id: int) -> TunnelHealth:
        if self.failure == "health_crash":
            raise _Crash()
        return TunnelHealth(system_id=system_id, state="healthy")

    async def exec(self, system_id: int, cmd: str, *, args=None, **_kw):
        command = " ".join([cmd, *(args or [])])
        if system_id in self.holding and "apt-get install" in command:
            self.queued.append((system_id, command))
            if self.failure == "timeout":
                await asyncio.sleep(30)
            if self.failure == "crash":
                raise _Crash()
            if self.failure == "teardown":
                return self._result(
                    {"exit_code": 0, "stdout": "", "stderr": ""},
                )
            raise BrokerError("broker_unreachable", "connection reset")
        return self._result(
            self.transport.run_privileged(self.db, system_id, command),
        )

    @staticmethod
    def _result(result: Dict[str, Any]) -> BrokerExecResult:
        return BrokerExecResult(
            outcome="success",
            exit_code=int(result.get("exit_code", -1)),
            stdout=result.get("stdout", "").encode(),
            stderr=result.get("stderr", "").encode(),
            duration_ms=1,
            error=None,
        )

    async def __aexit__(self, *_exc) -> None:
        if self.failure == "teardown" and self.queued:
            queued, self.failure = self.failure, "done"
            raise RuntimeError(queued)

    def deliver(self) -> None:
        for system_id, command in self.queued:
            self.transport.run_privileged(self.db, system_id, command)


def _on_agent(db, monkeypatch, transport, system, failure: str) -> _Broker:
    system.transport_preference = "agent"
    db.commit()
    broker = _Broker(db, transport, {system.id}, failure)
    monkeypatch.setattr(broker_client, "BrokerClient", lambda: broker)
    monkeypatch.setattr(dispatch, "default_dispatch", _DEFAULT_DISPATCH)
    if failure == "timeout":
        monkeypatch.setattr(transport_control, "COMMAND_SECONDS", 0.2)
    return broker


def _later(hours: float):
    moment = datetime.utcnow() + timedelta(hours=hours)
    return lambda: moment


def _resolve(client, operation_id: int, system_id: int, **body: Any):
    return client.post(
        f"/packages/operations/{operation_id}/hosts/{system_id}/resolve",
        json={
            "reason": "agent broker restarted and the host checked",
            "no_package_work_confirmed": True,
            **body,
        },
    )


def _over_ssh_only(db, system) -> None:
    system.transport_preference = "ssh"
    db.commit()


@pytest.mark.parametrize("failure", ["timeout", "unreachable", "teardown"])
def test_a_queued_agent_command_is_not_settled_by_reading_the_host(
    db,
    authed_client,
    admin_user,
    host,
    host_b,
    transport,
    fleet_ops,
    monkeypatch,
    failure,
):
    make_policy(db, admin_user)
    first, second = host.id, host_b.id
    _over_ssh_only(db, host_b)
    broker = _on_agent(db, monkeypatch, transport, host, failure)
    _below_ssh(monkeypatch, db, transport)

    res = _bulk(authed_client, [host, host_b], max_parallel=1)

    assert res.status_code == 202, res.text
    operation_id = res.json()["operation_id"]
    rows = _hosts_by_system(db)
    assert (rows[first].state, rows[second].state) == ("running", "pending")
    assert rows[first].mutation_intent["delivery"] == "agent"

    # A restarted process finds the host idle, unchanged, days later.
    for hours in (0, 48):
        db.expire_all()
        direct_update_service.reconcile(db, clock=_later(hours))
    rows = _hosts_by_system(db)
    assert (rows[first].state, rows[second].state) == ("running", "pending")
    assert rows[first].mutation_intent["last_check"]["state"] == "delivery_unconfirmed"
    view = _record(authed_client, operation_id)["hosts"][0]
    assert view["delivery_confirmation_required"] is True
    assert view["pending_action"]["code"] == "send_unconfirmed"
    assert direct_update_service.unresolved_send(db, first)

    # Delivered late. What the host shows is still not the command's result.
    broker.deliver()
    direct_update_service.reconcile(db, clock=_later(49))
    rows = _hosts_by_system(db)
    assert (rows[first].state, rows[second].state) == ("running", "pending")
    assert {h.status for h in db.query(PackageHistory).filter_by(system_id=first)} == {
        "running"
    }

    refused = _resolve(authed_client, operation_id, first)
    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"]["code"] == "delivery_confirmation_required"
    assert _hosts_by_system(db)[first].state == "running"

    accepted = _resolve(
        authed_client, operation_id, first, no_queued_delivery_confirmed=True
    )

    assert accepted.status_code == 200, accepted.text
    rows = _hosts_by_system(db)
    assert (rows[first].state, rows[second].state) == ("succeeded", "succeeded")
    assert len(broker.queued) == 1
    # One delivery of the first host's command and one send to the second.
    assert len(_installs(transport)) == 2
    [event] = _events(db, "package.direct_update.unresolved_host_resolution", "success")
    assert (
        event["delivery"],
        event["queued_delivery_confirmed"],
        event["result"],
    ) == ("agent", True, "settled_from_host")


@pytest.mark.parametrize(
    "failure,delivery", [("crash", "agent"), ("health_crash", None)]
)
def test_a_restart_during_a_send_that_may_be_queued_keeps_the_slot(
    db,
    authed_client,
    admin_user,
    host,
    host_b,
    transport,
    fleet_ops,
    monkeypatch,
    failure,
    delivery,
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, maintenance_window_id=window.id)
    first, second = host.id, host_b.id
    res = _bulk(authed_client, [host, host_b], max_parallel=1)
    assert res.status_code == 202, res.text
    _over_ssh_only(db, host_b)
    broker = _on_agent(db, monkeypatch, transport, host, failure)
    _below_ssh(monkeypatch, db, transport)

    with pytest.raises(_Crash):
        direct_update_service.reconcile(db, clock=_inside_window)
    db.rollback()
    broker.failure = "unreachable"
    row = _hosts_by_system(db)[first]
    assert row.state == "running"
    assert row.mutation_intent.get("delivery") == delivery

    for _ in range(2):
        db.expire_all()
        direct_update_service.reconcile(db, clock=_inside_window)

    rows = _hosts_by_system(db)
    assert (rows[first].state, rows[second].state) == ("running", "pending")
    assert rows[first].mutation_intent["last_check"]["state"] == "delivery_unconfirmed"
    assert len(broker.queued) == (1 if failure == "crash" else 0)
    assert _installs(transport) == []
    view = _record(authed_client, res.json()["operation_id"])["hosts"][0]
    assert view["delivery_confirmation_required"] is True

    refused = _resolve(authed_client, res.json()["operation_id"], first)
    assert refused.json()["detail"]["code"] == "delivery_confirmation_required"
    accepted = _resolve(
        authed_client,
        res.json()["operation_id"],
        first,
        no_queued_delivery_confirmed=True,
    )

    assert accepted.status_code == 200, accepted.text
    direct_update_service.reconcile(db, clock=_inside_window)
    rows = _hosts_by_system(db)
    assert (rows[first].state, rows[second].state) == ("failed", "succeeded")
    assert len(_installs(transport)) == 1


def _below_ssh(monkeypatch, db, transport) -> None:
    """The real default dispatcher for SSH hosts, over a doubled connection."""
    from app.services import ssh_service
    from app.services.transport import CommandResult
    from app.services.transport.ssh import SSHTransport

    async def _run_command(wire, cmd, *, stdin=None, timeout_seconds=None):
        result = transport.run_privileged(db, wire.system.id, " ".join(cmd))
        return CommandResult(
            exit_code=int(result.get("exit_code", -1)),
            stdout=result.get("stdout", "").encode(),
            stderr=result.get("stderr", "").encode(),
            duration_ms=1,
        )

    monkeypatch.setattr(SSHTransport, "run_command", _run_command)
    monkeypatch.setattr(
        ssh_service.SSHService, "get_connection", lambda *_a, **_kw: (None, False)
    )


@pytest.mark.parametrize("installed,kept", [(0, True), (1, False)])
def test_a_rescan_keeps_a_candidate_of_another_epoch(
    db, rpms, group, cred, installed, kept
):
    system = _rpm_host(db, group, cred, rpms, installed=(installed, "2.0-1"))

    PackageService(db)._cleanup_applied_updates(  # pylint: disable=protected-access
        system.id, ["libfoo"]
    )
    db.flush()

    assert _pending_revisions(db) == ([(1, "2.0-1")] if kept else [])
