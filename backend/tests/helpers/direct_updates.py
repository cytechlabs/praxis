"""Support for tests of governed direct package updates.

Direct updates run as patch plans, so a test needs an effective patch policy and
a dispatch transport. The transport is routed to the same fake SSH service the
package service reads the host through, so the command that changes the host and
the readings that verify it agree.
"""

from __future__ import annotations

import itertools
from typing import Any, Callable

from app.db.models import Package, PackageUpdate, PatchPolicy, System, User
from app.services import direct_update_service
from app.services import patch_execution_dispatch_service as dispatch
from app.services import patch_policy_service, transport_control
from app.services.ssh_service import SSHConnectionError
from tests.helpers.third_party import manual_finding

# The fake transport stands in for SSH, which cannot deliver a command late.
SSH = "ssh"

_slugs = itertools.count(1)


def make_policy(
    db, actor: User, *, fleet_default: bool = True, **overrides: Any
) -> PatchPolicy:
    """A patch policy that, unless overridden, runs immediately: no approval, no
    window, no reboot, hosts independent of each other."""
    n = next(_slugs)
    fields = {
        "slug": f"direct-test-{n}",
        "name": f"Direct test policy {n}",
        "scope_kind": "full",
        "reboot_policy": "never",
        "requires_approval": False,
        "failure_policy": "continue",
    }
    fields.update(overrides)
    policy = patch_policy_service.create_policy(db, actor_user_id=actor.id, **fields)
    if fleet_default:
        patch_policy_service.set_fleet_default(db, policy.id, actor_user_id=actor.id)
    return policy


def advise(db, system_id: int, *names: str) -> list:
    """An applicable security advisory for the pending security update of each
    named package of a host (all of them when none is named), which is what a
    security-only update selects from."""
    query = (
        db.query(PackageUpdate, Package)
        .join(Package, Package.id == PackageUpdate.package_id)
        .filter(PackageUpdate.system_id == system_id)
    )
    if names:
        query = query.filter(Package.name.in_(names))
    else:
        query = query.filter(PackageUpdate.update_type == "security")
    system = db.query(System).filter(System.id == system_id).one()
    advisories = [
        manual_finding(
            db,
            system,
            package,
            f"DSA-DIRECT-{next(_slugs)}",
            update.available_version,
        )
        for update, package in query.order_by(Package.name)
    ]
    db.commit()
    return advisories


def run_background_inline(monkeypatch) -> None:
    """Do background work in the caller's session as it is handed over, so a
    test inside one transaction sees it finish."""

    def _now(db, plan_ids):
        for plan_id in list(plan_ids):
            direct_update_service.process_plan(db, plan_id)

    monkeypatch.setattr(direct_update_service, "schedule_work", _now)


def route_dispatch_to(monkeypatch, ssh_factory: Callable[[Any], Any]) -> None:
    """Send plan dispatch through ``ssh_factory(db).execute_privileged_command``,
    reporting failures the way the real transport bridge does, and run the
    background work inline."""
    run_background_inline(monkeypatch)

    def _dispatch(db, system, cmd):
        control = transport_control.current()
        if control is not None and control.on_transport is not None:
            control.on_transport(SSH)
        try:
            result = ssh_factory(db).execute_privileged_command(
                system.id, " ".join(cmd)
            )
        except SSHConnectionError as exc:
            return dispatch.DispatchResult(
                exit_code=-1,
                error=dispatch.ERROR_CODE_TRANSPORT_UNAVAILABLE,
                stderr=str(exc),
            )
        return dispatch.DispatchResult(
            exit_code=int(result.get("exit_code", -1)),
            stdout=result.get("stdout", ""),
            stderr=result.get("stderr", ""),
            transport_name=SSH,
        )

    monkeypatch.setattr(dispatch, "default_dispatch", _dispatch)
