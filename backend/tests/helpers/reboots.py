"""Shared setup for reboot queue tests: reboot windows relative to the real
clock, and queue rows in the state a successful run leaves them."""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta
from types import SimpleNamespace
from typing import Dict, List, Optional

from app.db.models import (
    Credential,
    Distro,
    Group,
    MaintenanceWindow,
    Package,
    PackageUpdate,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionReboot,
    System,
)
from app.services import (
    patch_execution_service,
    patch_policy_service,
    patch_reboot_service,
    patch_update_plan_service,
)
from app.services.patch_reboot_dispatch_service import RebootDispatchResult
from app.services.patch_reboot_verify_service import RebootHealthProbeResult
from app.services.transport.base import CommandResult
from tests.conftest import unique_test_ip


def window_schedule(*, open_now: bool, now: Optional[datetime] = None) -> dict:
    """A daily window around ``now``, or one that is hours away from it."""
    now = now or datetime.utcnow()
    offset = timedelta(hours=-2) if open_now else timedelta(hours=4)
    start, end = now + offset, now + offset + timedelta(hours=4)
    return {
        "day_of_week": [0, 1, 2, 3, 4, 5, 6],
        "start_time": start.strftime("%H:%M"),
        "end_time": end.strftime("%H:%M"),
    }


def make_window(
    db,
    user,
    name: str,
    *,
    open_now: bool = True,
    enabled: bool = True,
    now: Optional[datetime] = None,
) -> MaintenanceWindow:
    window = MaintenanceWindow(
        name=name,
        target_type="all",
        target_id=None,
        schedule=json.dumps(window_schedule(open_now=open_now, now=now)),
        enabled=enabled,
        created_by=user.id,
    )
    db.add(window)
    db.commit()
    return window


def queue_as_due(
    db, execution_id: int, *, offset_seconds: int = -60
) -> List[PatchUpdateExecutionReboot]:
    """Leave every queue row of an ``always`` execution as a successful run
    would: its host succeeded and its reboot is scheduled."""
    rows = (
        db.query(PatchUpdateExecutionReboot)
        .filter(PatchUpdateExecutionReboot.execution_id == execution_id)
        .order_by(PatchUpdateExecutionReboot.id)
        .all()
    )
    due = datetime.utcnow() + timedelta(seconds=offset_seconds)
    for row in rows:
        host = db.get(PatchUpdateExecutionHost, row.execution_host_id)
        host.state = "succeeded"
        host.completed_at = datetime.utcnow()
        row.state = "scheduled"
        row.decision_code = "policy_always"
        row.scheduled_for_at = due
    db.commit()
    return rows


class FakeHosts:
    """The hosts as the reboot transports see them: each has a boot that a
    reboot replaces. Nothing is ever sent anywhere."""

    def __init__(self) -> None:
        self.boots: Dict[int, datetime] = {}
        self.sent: List[int] = []
        # What a send reports, and whether the host really reboots.
        self.signal = "connection_lost_clean"
        self.exit_code: Optional[int] = None
        self.reboots = True
        self.reachable = True
        self.collectable = True

    def _boot(self, system_id: int, now: datetime) -> datetime:
        return self.boots.setdefault(system_id, now - timedelta(days=3))

    def facts(self, _db, system, *, now: Optional[datetime] = None):
        if not self.collectable:
            return None
        now = now or datetime.utcnow()
        return {
            "system_id": system.id,
            "uptime_seconds": int((now - self._boot(system.id, now)).total_seconds()),
            "kernel_version": "6.1.0-test",
            "collected_at": now.isoformat() + "Z",
        }

    def dispatch(self, system, _cmd):
        now = datetime.utcnow()
        self._boot(system.id, now)
        self.sent.append(system.id)
        if self.reboots:
            self.boots[system.id] = now + timedelta(seconds=1)
        return RebootDispatchResult(
            exit_signal_kind=self.signal,
            exit_code=self.exit_code,
            transport_name="fake",
        )

    def probe(self, clock):
        def _probe(system, _pre):
            if not self.reachable:
                return RebootHealthProbeResult(
                    reachable=False, reason="reachability_failed"
                )
            return RebootHealthProbeResult(
                reachable=True,
                post_reboot_facts=self.facts(None, system, now=clock()) or {},
            )

        return _probe

    def seams(self, clock=datetime.utcnow):
        return {
            "clock": clock,
            "dispatch_callable": self.dispatch,
            "facts_callable": lambda db, system: self.facts(db, system, now=clock()),
            "health_check_callable": self.probe(clock),
        }


def make_hosts(db, count: int, *, label: str = "rb") -> List[System]:
    distro = db.query(Distro).filter_by(name="Ubuntu", version="22.04").first()
    if distro is None:
        distro = Distro(
            name="Ubuntu",
            version="22.04",
            release_date=date(2022, 4, 21),
            end_of_life_date=date(2027, 4, 21),
        )
        db.add(distro)
        db.flush()
    group = Group(name=f"{label}-group", description="t")
    credential = Credential(
        name=f"{label}-cred", auth_method="password", username="root", vault_path="x"
    )
    db.add_all([group, credential])
    db.flush()
    hosts = []
    for index in range(count):
        host = System(
            hostname=f"{label}-{index}.example.com",
            ip_address=unique_test_ip(),
            distro_id=distro.id,
            os_version="22.04",
            status="Active",
            group_id=group.id,
            credentials_id=credential.id,
        )
        db.add(host)
        db.flush()
        package = Package(
            system_id=host.id,
            name=f"{label}-pkg-{index}",
            installed_version="1.0",
            package_type="apt",
        )
        db.add(package)
        db.flush()
        db.add(
            PackageUpdate(
                package_id=package.id,
                system_id=host.id,
                available_version="1.1",
                update_type="security",
                discovered_on=datetime.utcnow(),
            )
        )
        hosts.append(host)
    db.commit()
    return hosts


def completed_run(
    db,
    user,
    hosts: List[System],
    *,
    label: str,
    reboot_policy: str = "always",
    max_parallel: int = 10,
    threshold: Optional[int] = None,
    window: Optional[MaintenanceWindow] = None,
    evidence_runner=None,
    due: bool = True,
    approve=None,
    after_approval=None,
    required_approvals: int = 1,
):
    """A run whose package work succeeded on every host, with its reboot queue
    built and, when ``due``, scheduled in the past. ``approve(plan)`` replaces
    the direct approval, with a policy that requires approval, and
    ``after_approval(plan)`` runs before the run starts. Returns
    ``(execution, rows, window, policy)``."""
    window = window or make_window(db, user, f"{label}-window")
    policy = patch_policy_service.create_policy(
        db,
        actor_user_id=user.id,
        slug=label,
        name=label,
        scope_kind="full",
        rollout_cadence="immediate",
        reboot_policy=reboot_policy,
        reboot_window_id=window.id,
        requires_approval=approve is not None,
        required_approvals=required_approvals,
    )
    for host in hosts:
        patch_policy_service.bind_host(
            db, policy_id=policy.id, system_id=host.id, actor_user_id=user.id
        )
    plan = patch_update_plan_service.create_plan(
        db,
        actor_user_id=user.id,
        policy_id=policy.id,
        name=f"{label}-plan",
        target_system_ids=[h.id for h in hosts],
    )
    if approve is None:
        patch_update_plan_service.approve_directly(db, plan.id, actor_user_id=user.id)
    else:
        approve(plan)
    if after_approval is not None:
        after_approval(plan)
    execution = patch_execution_service.start_execution(
        db,
        plan_id=plan.id,
        actor_user_id=user.id,
        max_parallel_per_wave=max_parallel,
        failure_threshold_percent=threshold,
    )
    now = datetime.utcnow()
    for host in db.query(PatchUpdateExecutionHost).filter(
        PatchUpdateExecutionHost.execution_id == execution.id
    ):
        host.state = "succeeded"
        host.completed_at = now - timedelta(seconds=5)
    execution.state = "succeeded"
    execution.completed_at = now
    db.commit()
    patch_reboot_service.reconcile_reboot_queue(
        db, execution.id, evidence_runner=evidence_runner, promote=True
    )
    rows = (
        db.query(PatchUpdateExecutionReboot)
        .filter(PatchUpdateExecutionReboot.execution_id == execution.id)
        .order_by(PatchUpdateExecutionReboot.system_id_snapshot)
        .all()
    )
    if due:
        for row in rows:
            if row.state == "scheduled":
                row.scheduled_for_at = now - timedelta(seconds=30)
        db.commit()
    return execution, rows, window, policy


def fake_ssh(monkeypatch, db, hosts: List[System]) -> SimpleNamespace:
    """Replace only the SSH layer under the product reboot transport. What would
    reach a host is collected in ``commands``; ``connecting`` runs while a
    session opens. Nothing is ever sent anywhere."""
    for host in hosts:
        db.get(Credential, host.credentials_id).sudo_method = "nopasswd"
    db.commit()
    wire = SimpleNamespace(commands=[], connecting=lambda: None)

    class _Service:
        def __init__(self, *_args, **_kwargs):
            """Accepts whatever the real service is built with."""

        def get_connection(self, _system_id):
            wire.connecting()
            return ("fake-client", False)

        def close_all_connections(self):
            return None

    async def _run_command(_self, cmd, *, stdin=None, timeout_seconds=None):
        wire.commands.append(list(cmd))
        return CommandResult(exit_code=0, stdout=b"", stderr=b"", duration_ms=1)

    monkeypatch.setattr("app.services.ssh_service.SSHService", _Service)
    monkeypatch.setattr(
        "app.services.transport.ssh.SSHTransport.run_command", _run_command
    )
    return wire


def still_running(db, execution, rows, *, waiting: int, earlier=()) -> None:
    """Put a finished run back under way: the host of ``rows[waiting]`` has not
    run yet. The rows named in ``earlier`` are an earlier, finished wave; every
    other row shares the wave of the waiting host."""
    for index, row in enumerate(rows):
        host = db.get(PatchUpdateExecutionHost, row.execution_host_id)
        host.wave_index = row.wave_index = 0 if index in earlier else 1
        if index == waiting:
            host.state = "pending"
            host.completed_at = None
    execution.state = "running"
    execution.completed_at = None
    db.commit()
