"""A stand-in for the package manager transport that answers like a Debian host.

The dispatcher asks the host, read-only, whether a package is held and what APT
would install, immediately before it changes anything. This answers those
questions from the inventory rows unless a test says the host differs, and
records only the mutating commands in ``calls`` so a test can count installs.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from app.db.models import Package, PackageUpdate
from app.services import patch_execution_dispatch_service as dispatch


class AptHost:
    """Answers ``apt-mark showhold`` and ``apt-cache policy`` for the packages the
    inventory knows, and records everything else as a mutating call."""

    def __init__(self, db, on_install: Optional[Callable[..., Any]] = None):
        self.db = db
        self.on_install = on_install
        self.calls: List[Tuple[int, List[str]]] = []
        self.probes: List[Tuple[int, List[str]]] = []
        self.result = dispatch.DispatchResult(exit_code=0)
        self.held: Set[str] = set()
        self.candidate: Dict[str, Optional[str]] = {}
        self.installed: Dict[str, Optional[str]] = {}
        self.priority: Dict[str, int] = {}
        self.probe_failure: Optional[dispatch.DispatchResult] = None
        # Runs once, right after the host has answered its policy probe: the
        # moment between the live query and the last check before the install.
        self.after_probe: Optional[Callable[[], None]] = None

    def override(
        self,
        name: str = "libc6",
        *,
        held: bool = False,
        candidate: Optional[str] = None,
        installed: Optional[str] = None,
        priority: Optional[int] = None,
        probe_failure: bool = False,
    ) -> None:
        """Make the host differ from the inventory, as an out-of-band change on
        the host itself would."""
        if held:
            self.held.add(name)
        if candidate is not None:
            self.candidate[name] = candidate
        if installed is not None:
            self.installed[name] = installed
        if priority is not None:
            self.priority[name] = priority
        if probe_failure:
            self.probe_failure = dispatch.DispatchResult(
                exit_code=100, stderr="apt-cache: cannot read the package lists"
            )

    def __call__(self, db, system, cmd):
        argv = list(cmd)
        if argv[:2] == ["apt-mark", "showhold"]:
            self.probes.append((system.id, argv))
            if self.probe_failure is not None:
                return self.probe_failure
            return dispatch.DispatchResult(
                exit_code=0, stdout="".join(f"{n}\n" for n in sorted(self.held))
            )
        if argv[:2] == ["apt-cache", "policy"]:
            self.probes.append((system.id, argv))
            if self.probe_failure is not None:
                return self.probe_failure
            answer = dispatch.DispatchResult(
                exit_code=0, stdout=self._policy(db, system.id, argv[-1])
            )
            hook, self.after_probe = self.after_probe, None
            if hook is not None:
                hook()
            return answer
        self.calls.append((system.id, argv))
        if self.on_install is not None:
            return self.on_install(db, system, argv)
        return self.result

    def _policy(self, db, system_id: int, identity: str) -> str:
        name, _, arch = identity.partition(":")
        db = db or self.db
        package = (
            db.query(Package)
            .filter(
                Package.system_id == system_id,
                Package.name == name,
                Package.architecture == (arch or None),
            )
            .first()
        )
        if package is None:
            return ""
        update = (
            db.query(PackageUpdate)
            .filter(PackageUpdate.package_id == package.id)
            .first()
        )
        installed = self.installed.get(name, package.installed_version)
        candidate = self.candidate.get(
            name, update.available_version if update is not None else None
        )
        priority = self.priority.get(name, 500)
        lines = [
            f"{name}:",
            f"  Installed: {installed or '(none)'}",
            f"  Candidate: {candidate or '(none)'}",
            "  Version table:",
        ]
        if candidate:
            lines += [
                f"     {candidate} {priority}",
                f"        {priority} http://deb.example.test/debian bookworm/main {arch} Packages",
            ]
        lines += [f" *** {installed} 100", "        100 /var/lib/dpkg/status", ""]
        return "\n".join(lines)


def grant_plan_hosts(db, user, plan, name="pra460-approver"):
    """Give ``user`` a fleet grant on every host the plan covers, as an operator
    who is allowed to act on those hosts would have."""
    from app.db.models import AccessGrant, FleetRole, PatchUpdatePlanHost

    role = db.query(FleetRole).filter_by(name=name).one_or_none()
    if role is None:
        role = FleetRole(
            name=name,
            login_mode="per_user",
            allowed_actions_json="[]",
            os_groups_json="[]",
        )
        db.add(role)
        db.flush()
    for (system_id,) in db.query(PatchUpdatePlanHost.system_id).filter(
        PatchUpdatePlanHost.plan_id == plan.id
    ):
        if system_id is None:
            continue
        db.add(
            AccessGrant(
                user_id=user.id,
                system_id=system_id,
                fleet_role_id=role.id,
                login=user.username,
            )
        )
    db.flush()
