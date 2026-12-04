"""The installed builds of a package that a direct update covers.

A package can be installed for several architectures, and an install-only
package at several revisions of one architecture. A direct update approves a
revision for each architecture that has a pending update, and every one of those
architectures has to show it. Other revisions of the same architecture may stay
beside it; the same revision on another architecture proves nothing.

A build is ``{"installed_architecture", "target_architecture",
"installed_version", "target_version", "rpm"}``. An architecture is ``None`` only
when the inventory never recorded one.

Versions here are revisions as they are confirmed, sent and compared. An RPM
revision carries its epoch when that is not zero (``1:2.0-1``), so ``2.0-1`` and
``1:2.0-1`` are different revisions. The inventory, advisory and plan columns
keep RPM versions without it; ``listed`` gives that form. A Debian version
already contains its epoch.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from sqlalchemy.orm import Session

from ..db.models import (
    Package,
    PackageHistory,
    PackageUpdate,
    PatchUpdatePlanSelectedPackage,
)

# Installed versions as a host reports them: name -> architecture ("" when the
# listing named none) -> every installed revision. Stored as JSON.
Observed = Dict[str, Dict[str, List[str]]]

_BUILD_KEY = "builds"
_UNKNOWN_EPOCH = "?"


def revision(version: str, epoch: Optional[int], rpm: bool) -> str:
    """The revision of a listed version. An RPM epoch that was never recorded is
    marked ``?``, which matches nothing a host reports."""
    if not rpm:
        return version
    if epoch is None:
        return f"{_UNKNOWN_EPOCH}:{version}"
    return f"{epoch}:{version}" if epoch else version


def listed(version: str, rpm: bool) -> str:
    """A revision as the inventory and plan columns record it."""
    return version.split(":", 1)[-1] if rpm else version


def explicit(version: str, rpm: bool) -> str:
    """A revision naming its epoch even when that is zero, so a package manager
    cannot read it as a revision of another epoch."""
    return f"0:{version}" if rpm and ":" not in version else version


def is_rpm(package: Package) -> bool:
    return package.package_type == "rpm"


def installed_revision(package: Package) -> str:
    return revision(package.installed_version, package.epoch, is_rpm(package))


def offered_revision(update: PackageUpdate, package: Package) -> str:
    return revision(update.available_version, update.available_epoch, is_rpm(package))


def from_updates(pairs: Iterable[Tuple[PackageUpdate, Package]]) -> List[Dict]:
    """One build per installed architecture with a pending update, taking the
    first pending update recorded for each."""
    builds: Dict[int, Dict[str, Any]] = {}
    for upd, pkg in pairs:
        builds.setdefault(
            pkg.id,
            {
                "installed_architecture": pkg.architecture or None,
                "target_architecture": upd.available_arch or pkg.architecture or None,
                "installed_version": installed_revision(pkg),
                "target_version": offered_revision(upd, pkg),
                "rpm": is_rpm(pkg),
            },
        )
    return sorted(
        builds.values(),
        key=lambda b: (b["installed_architecture"] or "", b["target_version"]),
    )


def unusable(builds: Sequence[Dict]) -> Optional[str]:
    """Why the recorded revisions cannot identify what is to change, or
    ``None``."""
    for build in builds:
        pair = (build["installed_version"], build["target_version"])
        if any(v.startswith(f"{_UNKNOWN_EPOCH}:") for v in pair):
            return "the RPM epoch of this package is not recorded; scan the host again"
        if pair[0] == pair[1]:
            return (
                "the recorded pending revision is the installed one; scan the host "
                "again"
            )
    return None


def revisions_differ(builds: Sequence[Dict]) -> Optional[str]:
    """Why the builds cannot be approved as one package row, or ``None``."""
    if len({b["target_version"] for b in builds}) <= 1:
        return None
    offered = ", ".join(
        f"{b['installed_architecture'] or 'unnamed'}: {b['target_version']}"
        for b in builds
    )
    return (
        f"the installed architectures are offered different revisions ({offered}), "
        "and a plan row carries one version"
    )


def identity(builds: Optional[Sequence[Dict]]) -> List[Tuple[str, str, str]]:
    """What a confirmation binds to: which architectures get which revision."""
    return sorted(
        (
            b["installed_architecture"] or "",
            b["target_architecture"] or "",
            b["target_version"],
        )
        for b in builds or []
    )


def of_row(selected: PatchUpdatePlanSelectedPackage) -> List[Dict]:
    """The builds a plan row approved."""
    recorded = (selected.details or {}).get(_BUILD_KEY)
    if recorded:
        return list(recorded)
    return [
        {
            "installed_architecture": None,
            "target_architecture": None,
            "installed_version": selected.installed_version_snapshot,
            "target_version": selected.available_version_snapshot,
            "rpm": False,
        }
    ]


def install_specs(
    db: Session,
    system_id: int,
    selected: PatchUpdatePlanSelectedPackage,
    family: str,
) -> List[Tuple[str, Optional[str]]]:
    """What the install command names for a row: the confirmed revision, with an
    RPM epoch always stated. A package installed for more than one architecture
    is named once per approved architecture, so none is left to the package
    manager's default."""
    name = selected.package_name
    approved = of_row(selected)
    version = explicit(approved[0]["target_version"], approved[0]["rpm"])
    installed = {
        arch
        for (arch,) in db.query(Package.architecture).filter(
            Package.system_id == system_id, Package.name == name
        )
    }
    arches = [b["target_architecture"] for b in approved]
    if len(installed) < 2 or not all(arches):
        return [(name, version)]
    if family == "apt":
        return [(f"{name}:{arch}", version) for arch in sorted(set(arches))]
    return [(name, f"{version}.{arch}") for arch in sorted(set(arches))]


def observed(packages: Iterable[Dict[str, str]]) -> Observed:
    """Group a host's installed package entries by name and architecture."""
    grouped: Dict[str, Dict[str, Set[str]]] = {}
    for entry in packages:
        found = revision(
            entry["version"], entry.get("epoch"), entry.get("type") == "rpm"
        )
        grouped.setdefault(entry["name"], {}).setdefault(
            entry.get("architecture") or "", set()
        ).add(found)
    return {
        name: {arch: sorted(versions) for arch, versions in arches.items()}
        for name, arches in grouped.items()
    }


def holds(readings: Observed, name: str, arch: Optional[str], version: str) -> bool:
    """Whether a build is installed at ``version``. Where no architecture was
    recorded for it, every architecture the host reports has to hold it."""
    arches = readings.get(name) or {}
    if arch:
        return version in arches.get(arch, [])
    return bool(arches) and all(version in versions for versions in arches.values())


def versions_of(readings: Observed, name: str, arch: Optional[str]) -> List[str]:
    arches = readings.get(name) or {}
    if arch:
        return list(arches.get(arch, []))
    return sorted({v for versions in arches.values() for v in versions})


def lagging(
    selected: Sequence[PatchUpdatePlanSelectedPackage], readings: Observed
) -> Dict[str, List[Dict]]:
    """The approved builds that are not at their revision, by package name."""
    out: Dict[str, List[Dict]] = {}
    for row in selected:
        for build in of_row(row):
            if not holds(
                readings,
                row.package_name,
                build["target_architecture"],
                build["target_version"],
            ):
                out.setdefault(row.package_name, []).append(build)
    return out


def describe_lagging(
    selected: Sequence[PatchUpdatePlanSelectedPackage], readings: Observed
) -> List[str]:
    """``name``, or ``name (arch at version)`` for a package approved or
    installed for several architectures."""
    out: List[str] = []
    for name, builds in sorted(lagging(selected, readings).items()):
        several = len(readings.get(name) or {}) > 1 or any(
            len(of_row(r)) > 1 for r in selected if r.package_name == name
        )
        if not several:
            out.append(name)
            continue
        for build in builds:
            arch = build["target_architecture"]
            found = ", ".join(versions_of(readings, name, arch))
            state = f"at {found}" if found else "not installed"
            out.append(f"{name} ({arch or 'unnamed'} {state})")
    return out


def reported_version(
    row: PatchUpdatePlanSelectedPackage, readings: Observed
) -> Optional[str]:
    """The installed version to record for a package row: the approved revision
    when every approved build holds it, otherwise what a lagging build holds."""
    behind = lagging([row], readings).get(row.package_name)
    if not behind:
        return of_row(row)[0]["target_version"]
    found = versions_of(readings, row.package_name, behind[0]["target_architecture"])
    return found[-1] if found else None


def settle_history(
    entries: Sequence[PackageHistory],
    selected: Sequence[PatchUpdatePlanSelectedPackage],
    before: Optional[Observed],
    after: Optional[Observed],
) -> Tuple[int, Optional[int]]:
    """Settle each build's history entry against the host's readings. Returns
    ``(completed, failed)``; ``failed`` is None when there is no reading after
    the command."""
    targets = {
        (row.package_name, build["installed_architecture"] or ""): build[
            "target_architecture"
        ]
        for row in selected
        for build in of_row(row)
    }
    completed = 0
    failed: Optional[int] = None if after is None else 0
    for entry in entries:
        name = entry.package.name
        installed = entry.package.architecture or ""
        arch = targets.get((name, installed), targets.get((name, "")))
        if after is None:
            entry.status = "failed"
            entry.error_message = (
                "Update could not be verified: the installed package list "
                "was unavailable after the update"
            )
        elif holds(after, name, arch, entry.new_version):
            entry.status = "completed"
            if before is not None and not holds(before, name, arch, entry.new_version):
                completed += 1
        else:
            entry.status = "failed"
            entry.error_message = "Package version unchanged after update"
            failed = (failed or 0) + 1
    return completed, failed


def unapproved_changes(
    selected: Sequence[PatchUpdatePlanSelectedPackage],
    before: Observed,
    after: Observed,
) -> int:
    """Installed builds outside the approval whose revisions moved."""
    approved: Set[Tuple[str, Optional[str]]] = {
        (row.package_name, build["target_architecture"])
        for row in selected
        for build in of_row(row)
    }
    count = 0
    for name, arches in before.items():
        if name not in after or (name, None) in approved:
            continue
        for arch, versions in arches.items():
            if (name, arch) not in approved and after[name].get(arch) != versions:
                count += 1
    return count
