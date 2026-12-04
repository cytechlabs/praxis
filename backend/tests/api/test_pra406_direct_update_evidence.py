"""PRA-406: builds are approved and judged per architecture, a command whose
result never arrived is settled only from the host or by an administrator, and
the window is judged last, immediately before anything is sent.

As in the lifecycle tests, only the host boundary is doubled.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

import pytest

from app.db.models import (
    Package,
    PackageHistory,
    PackageUpdate,
    PatchUpdateExecutionHostPackage,
    PatchUpdateExecutionReboot,
)
from app.services import (
    direct_update_service,
    patch_reboot_dispatch_service,
    ssh_service,
)
from app.services.transport import CommandResult
from app.services.transport.ssh import SSHTransport
from tests.api.test_pra406_direct_update_gates import (
    _Below,
    _bulk,
    _Clock,
    _facts,
    _hosts_by_system,
    _no_answer,
    _over_ssh,
    _reboots,
    _scheduled_reboots,
    _waiting_for_window,
)
from tests.api.test_pra406_direct_update_lifecycle import (  # noqa: F401; pylint: disable=unused-import
    _events,
    _Host,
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
    _FakeSSH,
    _grant,
    _host,
    _login,
    cred,
    fleet_ops,
    group,
    host,
    host_b,
)
from tests.helpers.direct_updates import make_policy, route_dispatch_to

# -- architectures -------------------------------------------------------------


class _Builds(_Host):
    """Scripted hosts whose packages are installed per architecture, possibly at
    several revisions of one."""

    def __init__(self) -> None:
        super().__init__()
        self.builds: Dict[int, Dict[Tuple[str, str], List[str]]] = {}
        # Architectures the install actually moves; None moves every one named.
        self.moving: Optional[Set[str]] = None

    def apply_command(self, db, system_id: int, command: str) -> None:
        installed = self.builds[system_id]
        for token in command.split():
            if "=" not in token:
                continue
            spec, version = token.split("=")
            name, _, arch = spec.partition(":")
            arch = arch or "amd64"
            if self.moving is None or arch in self.moving:
                installed[(name, arch)] = [version]

    def run_listing(self, db, system_id: int) -> Dict[str, Any]:
        lines = "".join(
            f"{name}\t{version}\tinstall ok installed\t{arch}\t{name}\n"
            for (name, arch), versions in self.builds[system_id].items()
            for version in versions
        )
        return {"status": "success", "exit_code": 0, "stdout": lines, "stderr": ""}

    def rescan(self, service, system_id: int) -> Dict[str, Any]:
        for pkg in service.db.query(Package).filter_by(system_id=system_id):
            versions = self.builds[system_id].get((pkg.name, pkg.architecture))
            if versions:
                pkg.installed_version = versions[-1]
        service.db.flush()
        return {"status": "success"}


@pytest.fixture
def builds(monkeypatch, db) -> _Builds:
    t = _Builds()
    t.install(monkeypatch, db)
    route_dispatch_to(monkeypatch, lambda _db: _FakeSSH(t, db))
    return t


def _pending(db, system, arch: str, version: str = "2.0", kind: str = "security"):
    pkg = (
        db.query(Package)
        .filter_by(system_id=system.id, name="libssl3", architecture=arch)
        .one()
    )
    db.add(
        PackageUpdate(
            package_id=pkg.id,
            system_id=system.id,
            available_version=version,
            available_arch=arch,
            update_type=kind,
            discovered_on=datetime.utcnow(),
        )
    )
    db.commit()


def _multiarch(
    db, builds, seed_distro, group, cred, n: int = 1, pending=("amd64", "i386")
):
    system = _host(
        db,
        seed_distro,
        group,
        cred,
        f"pra406-multi-{n}.example.com",
        f"10.0.46.{100 + n}",
        {},
    )
    for arch in ("amd64", "i386"):
        db.add(
            Package(
                system_id=system.id,
                name="libssl3",
                architecture=arch,
                installed_version="1.0",
                package_type="apt",
            )
        )
    db.commit()
    for arch in pending:
        _pending(db, system, arch)
    builds.builds[system.id] = {
        ("libssl3", "amd64"): ["1.0"],
        ("libssl3", "i386"): ["1.0"],
    }
    return system


_BOTH = "apt-get install -y --no-install-recommends libssl3:amd64=2.0 libssl3:i386=2.0"


def test_every_approved_architecture_is_named_installed_and_judged(
    db, authed_client, admin_user, builds, seed_distro, group, cred
):
    make_policy(db, admin_user)
    system = _multiarch(db, builds, seed_distro, group, cred)

    [view] = _preview(authed_client, [system.id]).json()["hosts"]
    [package] = view["packages"]
    assert [b["installed_architecture"] for b in package["builds"]] == [
        "amd64",
        "i386",
    ]

    res = _update(authed_client, system.id)

    assert res.status_code == 200, res.text
    assert res.json()["packages_updated"] == 2
    assert _installs(builds) == [_BOTH]
    assert [h.status for h in db.query(PackageHistory)] == ["completed"] * 2
    assert _hosts_by_system(db)[system.id].state == "succeeded"


def test_a_mixed_architecture_partial_install_does_not_advance(
    db, authed_client, admin_user, builds, seed_distro, group, cred, fleet_ops
):
    window = _window(db, admin_user)
    make_policy(
        db,
        admin_user,
        failure_policy="pause_fleet",
        reboot_policy="if_required",
        reboot_window_id=window.id,
    )
    first, second = (
        _multiarch(db, builds, seed_distro, group, cred, n) for n in (1, 2)
    )
    builds.probe = "true"
    builds.moving = {"amd64"}

    res = _bulk(authed_client, [first, second], max_parallel=1)

    rows = _hosts_by_system(db)
    assert (rows[first.id].state, rows[second.id].state) == ("failed", "pending")
    assert len(_installs(builds)) == 1
    assert {r.state for r in db.query(PatchUpdateExecutionReboot)} <= {"skipped"}
    [view, _other] = _record(authed_client, res.json()["operation_id"])["hosts"]
    assert view["verification"]["status"] == "partial"
    assert "libssl3 (i386 at 1.0)" in view["message"]
    result = (
        db.query(PatchUpdateExecutionHostPackage)
        .filter_by(execution_host_id=rows[first.id].id)
        .one()
    )
    assert (result.outcome, result.error_code, result.installed_version_after) == (
        "failed",
        "version_not_reached",
        "1.0",
    )
    assert sorted(h.status for h in db.query(PackageHistory)) == [
        "completed",
        "failed",
    ]


@pytest.mark.parametrize(
    "found,state",
    [
        ({"amd64": ["2.0"], "i386": ["1.0"]}, "failed"),
        # The revision on one architecture proves nothing about the other, and
        # older revisions of the same architecture may stay beside it.
        ({"amd64": ["1.0", "2.0"], "i386": ["1.0"]}, "failed"),
        ({"amd64": ["1.0", "2.0"], "i386": ["1.0", "2.0"]}, "succeeded"),
        ({"amd64": ["2.0"], "i386": ["2.0"]}, "succeeded"),
    ],
)
def test_a_recovered_run_is_settled_per_architecture(
    db,
    authed_client,
    admin_user,
    builds,
    seed_distro,
    group,
    cred,
    monkeypatch,
    found,
    state,
):
    make_policy(db, admin_user)
    system = _multiarch(db, builds, seed_distro, group, cred)
    system_id = system.id
    _no_answer(monkeypatch, {system_id})
    _update(authed_client, system_id)
    assert _hosts_by_system(db)[system_id].state == "running"
    for arch, versions in found.items():
        builds.builds[system_id][("libssl3", arch)] = versions

    direct_update_service.reconcile(db)

    assert _hosts_by_system(db)[system_id].state == state


def test_architectures_offered_different_revisions_are_not_selected(
    db, authed_client, admin_user, builds, seed_distro, group, cred
):
    make_policy(db, admin_user)
    system = _multiarch(db, builds, seed_distro, group, cred, pending=("amd64",))
    _pending(db, system, "i386", version="2.1")

    [view] = _preview(authed_client, [system.id]).json()["hosts"]

    [package] = view["packages"]
    assert package["state"] == "blocked"
    assert "different revisions" in package["message"]


def test_security_only_needs_every_pending_architecture_classified(
    db, authed_client, admin_user, builds, seed_distro, group, cred
):
    make_policy(db, admin_user)
    system = _multiarch(db, builds, seed_distro, group, cred, pending=("amd64",))
    _pending(db, system, "i386", kind="normal")

    [view] = _preview(authed_client, [system.id], security_only=True).json()["hosts"]

    [package] = view["packages"]
    assert package["state"] == "blocked"
    assert "another installed architecture" in package["message"]


def test_an_architecture_that_appears_after_confirmation_is_refused(
    db, authed_client, admin_user, builds, seed_distro, group, cred
):
    system = _multiarch(db, builds, seed_distro, group, cred, pending=("amd64",))
    _waiting_for_window(db, authed_client, admin_user, [system])
    _pending(db, system, "i386")

    direct_update_service.reconcile(db, clock=_inside_window)

    assert _installs(builds) == []
    row = _hosts_by_system(db)[system.id]
    assert row.state == "failed"
    assert "architecture_added" in {
        b["code"] for f in row.error_details["failures"] for b in f["blockers"]
    }


# -- a command without a result ------------------------------------------------


def _later(hours: float):
    moment = datetime.utcnow() + timedelta(hours=hours)
    return lambda: moment


def _unresolved(db, client, user, monkeypatch, host, host_b, **policy) -> int:
    """Two hosts, one at a time; the first host's command never answers."""
    make_policy(db, user, **policy)
    _no_answer(monkeypatch, {host.id})
    res = _bulk(client, [host, host_b], max_parallel=1)
    assert res.status_code == 202, res.text
    return res.json()["operation_id"]


@pytest.mark.parametrize("installed", [True, False])
def test_a_host_that_is_still_updating_is_never_released_by_time(
    db,
    authed_client,
    admin_user,
    host,
    host_b,
    transport,
    fleet_ops,
    monkeypatch,
    installed,
):
    window = _window(db, admin_user)
    first, second = host.id, host_b.id
    transport.probe = "true"
    transport.busy[first] = ["apt-get 4242", "dpkg 4250"]
    operation_id = _unresolved(
        db,
        authed_client,
        admin_user,
        monkeypatch,
        host,
        host_b,
        reboot_policy="if_required",
        reboot_window_id=window.id,
    )
    # The host answers and even lists the new revisions while it still works.
    if installed:
        transport.state(db, first).update({"openssl": "1.1", "curl": "2.1"})

    for hours in (0, 0.6, 26):
        direct_update_service.reconcile(db, clock=_later(hours))

    rows = _hosts_by_system(db)
    assert (rows[first].state, rows[second].state) == ("running", "pending")
    assert _installs(transport) == []
    assert db.query(PatchUpdateExecutionReboot).count() == 0
    view, waiting = _record(authed_client, operation_id)["hosts"]
    assert view["pending_action"]["code"] == "send_unconfirmed"
    assert "apt-get 4242" in view["pending_action"]["message"]
    assert view["host_check"]["state"] == "busy"
    assert waiting["pending_action"]["code"] == "waiting_capacity"

    del transport.busy[first]
    direct_update_service.reconcile(db, clock=_later(27))
    direct_update_service.reconcile(db, clock=_later(27))

    rows = _hosts_by_system(db)
    assert rows[first].state == ("succeeded" if installed else "failed")
    assert rows[second].state == "succeeded"
    assert len(_installs(transport)) == 1
    rebooting = {s for s, r in _reboots(db).items() if r.state != "skipped"}
    assert second in rebooting
    assert (first in rebooting) is installed


@pytest.mark.parametrize("fault", ["refused", "truncated", "versions"])
def test_a_host_that_cannot_be_read_in_full_stays_unresolved(
    db,
    authed_client,
    admin_user,
    host,
    host_b,
    transport,
    fleet_ops,
    monkeypatch,
    fault,
):
    first = host.id
    if fault == "refused":
        transport.activity_unreadable.add(first)
    elif fault == "truncated":
        monkeypatch.setattr(
            transport,
            "activity",
            lambda _id: {"status": "success", "exit_code": 0, "stdout": ""},
        )
    operation_id = _unresolved(db, authed_client, admin_user, monkeypatch, host, host_b)
    if fault == "versions":
        transport.listing_fails_before = True

    direct_update_service.reconcile(db, clock=_later(48))

    assert _hosts_by_system(db)[first].state == "running"
    view = _record(authed_client, operation_id)["hosts"][0]
    assert view["host_check"]["state"] == (
        "versions_unreadable" if fault == "versions" else "unknown"
    )


def test_a_host_is_not_rebooted_while_a_command_on_it_is_unresolved(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="always", reboot_window_id=window.id)
    system_id = host.id
    assert _update(authed_client, system_id, package_names=["openssl"]).status_code
    execution_id = db.query(PatchUpdateExecutionReboot.execution_id).scalar()
    _no_answer(monkeypatch, {system_id})
    transport.busy[system_id] = ["dpkg 99"]
    _update(authed_client, system_id, package_names=["curl"])
    rebooter = _Rebooter()

    held = rebooter.dispatch(db, execution_id, admin_user, now=_inside_window())

    assert rebooter.sent == []
    assert held.pause_reason == "package_work_unresolved"

    del transport.busy[system_id]
    direct_update_service.reconcile(db)
    rebooter.dispatch(db, execution_id, admin_user, now=_inside_window())
    assert rebooter.sent == [system_id]


def test_a_late_result_of_a_canceled_run_gets_its_reboot_decision(
    db, authed_client, admin_user, host, transport, monkeypatch
):
    window = _window(db, admin_user)
    make_policy(db, admin_user, reboot_policy="if_required", reboot_window_id=window.id)
    system_id = host.id
    transport.probe = "true"
    transport.busy[system_id] = ["apt-get 1"]
    _no_answer(monkeypatch, {system_id})
    operation_id = _update(authed_client, system_id).json()["operation_id"]
    res = authed_client.post(f"/packages/operations/{operation_id}/cancel")
    assert res.status_code == 200, res.text
    transport.state(db, system_id).update({"openssl": "1.1", "curl": "2.1"})
    direct_update_service.reconcile(db, clock=_later(2))
    assert _hosts_by_system(db)[system_id].state == "running"

    del transport.busy[system_id]
    direct_update_service.reconcile(db, clock=_later(3))

    assert _hosts_by_system(db)[system_id].state == "succeeded"
    row = _reboots(db)[system_id]
    assert (row.state, row.started_at) == ("scheduled", None)
    [view] = _record(authed_client, operation_id)["hosts"]
    assert view["execution_state"] == "canceled"
    assert view["reboot"]["state"] == "scheduled"


# -- an administrator's resolution ---------------------------------------------


def _resolve(client, operation_id: int, system_id: int, **body: Any):
    return client.post(
        f"/packages/operations/{operation_id}/hosts/{system_id}/resolve",
        json={
            "reason": "console shows the host was reinstalled",
            "no_package_work_confirmed": True,
            **body,
        },
    )


def test_only_an_administrator_resolves_and_only_with_a_confirmation(
    db,
    client,
    authed_client,
    admin_user,
    maintainer_user,
    host,
    host_b,
    transport,
    fleet_ops,
    monkeypatch,
):
    first = host.id
    transport.activity_unreadable.add(first)
    operation_id = _unresolved(db, authed_client, admin_user, monkeypatch, host, host_b)

    res = _resolve(authed_client, operation_id, first, no_package_work_confirmed=False)
    assert res.status_code == 409, res.text
    assert res.json()["detail"]["code"] == "confirmation_required"
    assert _resolve(authed_client, operation_id, first, reason="x").status_code == 422
    _grant(db, maintainer_user, host)
    _login(client, maintainer_user)
    assert _resolve(client, operation_id, first).status_code in (403, 404)
    assert _hosts_by_system(db)[first].state == "running"


def test_a_resolution_is_refused_while_package_work_is_running(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops, monkeypatch
):
    first = host.id
    transport.busy[first] = ["dnf 7"]
    operation_id = _unresolved(db, authed_client, admin_user, monkeypatch, host, host_b)

    res = _resolve(authed_client, operation_id, first)

    assert res.status_code == 409, res.text
    assert res.json()["detail"]["code"] == "package_work_running"
    rows = _hosts_by_system(db)
    assert (rows[first].state, rows[host_b.id].state) == ("running", "pending")
    [event] = _events(db, "package.direct_update.unresolved_host_resolution", "denied")
    assert event["result"] == "refused_package_work_running"


def test_closing_a_host_that_cannot_be_read_claims_nothing_and_releases_it(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops, monkeypatch
):
    window = _window(db, admin_user)
    first, second = host.id, host_b.id
    transport.activity_unreadable.add(first)
    operation_id = _unresolved(
        db,
        authed_client,
        admin_user,
        monkeypatch,
        host,
        host_b,
        reboot_policy="always",
        reboot_window_id=window.id,
    )

    res = _resolve(authed_client, operation_id, first)

    assert res.status_code == 200, res.text
    rows = _hosts_by_system(db)
    assert (rows[first].state, rows[second].state) == ("failed", "succeeded")
    assert rows[first].error_details["code"] == "closed_unresolved"
    assert {s for s, r in _reboots(db).items() if r.state != "skipped"} == {second}
    view = res.json()["hosts"][0]
    assert view["verification"]["status"] == "unavailable"
    assert view["pending_action"]["code"] == "closed_unresolved"
    assert {p["installed_after"] for p in view["packages"]} == {None}
    history = db.query(PackageHistory).filter_by(system_id=first)
    assert {h.status for h in history} == {"failed"}
    [event] = _events(db, "package.direct_update.unresolved_host_resolution", "success")
    assert (event["result"], event["host_check"]) == ("closed_unresolved", "unknown")
    assert "reinstalled" in event["reason"]
    assert len(_events(db, "patch_update_execution.host_failed")) == 1
    outcomes = _events(db, "package.update", "failure")
    assert [o["execution_id"] for o in outcomes] == [rows[first].execution_id]
    assert len(_installs(transport)) == 1
    again = _resolve(authed_client, operation_id, first)
    assert again.json()["detail"]["code"] == "not_unresolved"


def test_an_unresolved_host_removed_from_inventory_can_still_be_closed(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops, monkeypatch
):
    first, second = host.id, host_b.id
    transport.busy[first] = ["dpkg 5"]
    operation_id = _unresolved(db, authed_client, admin_user, monkeypatch, host, host_b)
    deleted = authed_client.delete(f"/systems/{first}")
    assert deleted.status_code in (200, 204), deleted.text
    db.expire_all()

    direct_update_service.reconcile(db, clock=_later(48))
    assert _hosts_by_system(db)[first].state == "running"
    res = _resolve(authed_client, operation_id, first)

    assert res.status_code == 200, res.text
    rows = _hosts_by_system(db)
    assert (rows[first].state, rows[second].state) == ("failed", "succeeded")
    assert rows[first].error_details["code"] == "closed_unresolved"


def test_a_resolution_settles_a_readable_host_from_what_it_reports(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops, monkeypatch
):
    first = host.id
    operation_id = _unresolved(db, authed_client, admin_user, monkeypatch, host, host_b)
    transport.state(db, first).update({"openssl": "1.1", "curl": "2.1"})

    res = _resolve(authed_client, operation_id, first)

    assert res.status_code == 200, res.text
    assert _hosts_by_system(db)[first].state == "succeeded"
    [event] = _events(db, "package.direct_update.unresolved_host_resolution", "success")
    assert event["result"] == "settled_from_host"


def test_work_that_starts_during_a_resolution_still_refuses_it(
    db, authed_client, admin_user, host, host_b, transport, fleet_ops, monkeypatch
):
    first = host.id
    operation_id = _unresolved(db, authed_client, admin_user, monkeypatch, host, host_b)
    real = transport.activity

    def _starting(system_id):
        answer = real(system_id)
        transport.busy[first] = ["dpkg 5"]
        return answer

    monkeypatch.setattr(transport, "activity", _starting)

    res = _resolve(authed_client, operation_id, first)

    assert res.json()["detail"]["code"] == "package_work_running", res.text
    assert _hosts_by_system(db)[first].state == "running"


# -- the window is judged last -------------------------------------------------


@pytest.mark.parametrize("during", ["validation", "commit"])
@pytest.mark.parametrize("transported", ["injected", "default"])
def test_a_window_that_closes_during_the_final_check_stops_the_command(
    db, authed_client, admin_user, host, transport, monkeypatch, during, transported
):
    _over_ssh(db, host)
    _waiting_for_window(db, authed_client, admin_user, [host])
    clock = _Clock()
    connected: List[bool] = []
    if transported == "default":
        _Below(monkeypatch, db, transport, connect=lambda: connected.append(True))
    validated: List[bool] = []
    gates: List[bool] = []
    armed: List[bool] = []
    real_revalidate = direct_update_service.revalidate_row
    real_gate = direct_update_service.command_window_gate
    real_commit = db.commit

    def _revalidate(*args, **kwargs):
        found = real_revalidate(*args, **kwargs)
        validated.append(True)
        # The check made while connected, or the one after the host was read
        # (two rows were validated before that).
        final = bool(connected) if transported == "default" else len(validated) > 2
        if during == "validation" and final:
            clock.close()
        return found

    def _gate(*args, **kwargs):
        judged = real_gate(*args, **kwargs)
        gates.append(True)
        final = bool(connected) if transported == "default" else len(gates) == 1
        if during == "commit" and final:
            armed.append(True)
        return judged

    def _commit():
        real_commit()
        if armed:
            clock.close()

    monkeypatch.setattr(direct_update_service, "revalidate_row", _revalidate)
    monkeypatch.setattr(direct_update_service, "command_window_gate", _gate)
    monkeypatch.setattr(db, "commit", _commit)

    direct_update_service.reconcile(db, clock=clock)

    assert clock.closed
    assert [c for c in transport.commands if "apt-get install" in c] == []
    row = _hosts_by_system(db)[host.id]
    assert (row.state, row.mutation_intent) == ("pending", None)
    assert db.query(PackageHistory).count() == 0


@pytest.mark.parametrize("during", ["validation", "commit"])
@pytest.mark.parametrize("transported", ["injected", "default"])
def test_a_window_that_closes_during_the_final_check_stops_the_reboot(
    db, authed_client, admin_user, host, transport, monkeypatch, during, transported
):
    execution_id = _scheduled_reboots(db, authed_client, admin_user, [host])
    clock = _Clock()
    connected: List[bool] = []
    sent: List[Any] = []

    async def _run_command(_wire, cmd, **_kw):
        sent.append(cmd)
        return CommandResult(exit_code=0, stdout=b"", stderr=b"", duration_ms=1)

    rebooter = _Rebooter()
    send = None
    if transported == "injected":
        send = rebooter.send
    else:
        monkeypatch.setattr(SSHTransport, "run_command", _run_command)
        monkeypatch.setattr(
            ssh_service.SSHService,
            "get_connection",
            lambda *_a, **_kw: connected.append(True) or (None, False),
        )
    checks: List[bool] = []
    gates: List[bool] = []
    armed: List[bool] = []
    real_unresolved = direct_update_service.unresolved_send
    real_gate = direct_update_service.reboot_window_gate
    real_commit = db.commit

    def _unresolved_send(*args):
        checks.append(True)
        # The check made with the claim, or the one made while connected.
        final = bool(connected) if transported == "default" else len(checks) == 2
        if during == "validation" and final:
            clock.close()
        return real_unresolved(*args)

    def _gate(*args):
        judged = real_gate(*args)
        gates.append(True)
        final = bool(connected) if transported == "default" else len(gates) == 1
        if during == "commit" and final:
            armed.append(True)
        return judged

    def _commit():
        real_commit()
        if armed:
            clock.close()

    monkeypatch.setattr(direct_update_service, "unresolved_send", _unresolved_send)
    monkeypatch.setattr(direct_update_service, "reboot_window_gate", _gate)
    monkeypatch.setattr(db, "commit", _commit)

    summary = patch_reboot_dispatch_service.dispatch_due_reboots(
        db,
        execution_id,
        actor_user_id=admin_user.id,
        dispatch_callable=send,
        facts_callable=_facts,
        clock=clock,
    )

    assert clock.closed
    assert (sent, rebooter.sent) == ([], [])
    assert summary.pause_reason == "reboot_window_closed"
    [row] = _reboots(db).values()
    assert (row.state, row.started_at, row.dispatch_details) == ("scheduled", None, {})
