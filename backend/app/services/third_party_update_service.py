"""Repository-based update discovery and explicit candidate validation.

Discovery reads what the inventory already holds: the installed package, the
candidate the host's repositories offered, and where each came from. It adds the
operator's repository trust, the package hold, the freshness of the listing, the
native version ordering and any application mapping.

Two paths exist and a plan row records, when it is approved, which one selected
it. The *repository* path applies to an identifiable third-party candidate: one
whose repository an operator trusted-origin entry names (enabled or not) or
whose package an application mapping lists. It fails closed: the candidate must
be a real upgrade, must not be held, must come from an enabled trusted origin
and a verified recent listing, must not be offered by several sources of one
version, must have an acceptable installed origin, and must satisfy its mapping.
The *ordinary* path is every other update, a distribution package from a
repository nobody has configured, and it keeps the behaviour it always had. A
finding the operator imported by hand and that nothing governs is the
*operator import* path. The recorded path is never downgraded, so withdrawing
trust cannot turn a repository row into an ordinary or legacy one.

The origin of the installed revision is kept apart from the offered origin. It is
known only when the package manager recorded it for the exact installed
identity, never inferred from a repository carrying the same version.

Nothing here connects to a host. The pre-dispatch probe only builds the
read-only commands and judges their output; the dispatcher runs them.
"""

from __future__ import annotations

import re
import shlex
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from sqlalchemy import and_
from sqlalchemy.orm import Session, object_session

from ..db.models import Package, PackageUpdate, System, UpdateOriginTrust
from . import application_mapping_service as mappings
from . import gitlab_update_service, grafana_update_service
from . import package_version_compare as native
from . import update_origin_service as origins

# How old a listing may be before a governed candidate stops being selectable.
# Matches the age the advisory evidence applies to repository observations.
LISTING_MAX_AGE = timedelta(hours=72)

METADATA_FRESH = "fresh"
METADATA_STALE = "stale"
METADATA_UNVERIFIED = "unverified"
METADATA_MISSING = "missing"

BLOCK_HELD = "held"
BLOCK_UNTRUSTED = "untrusted_origin"
BLOCK_UNKNOWN_ORIGIN = "unknown_origin"
BLOCK_STALE = "stale_metadata"
BLOCK_UNVERIFIED = "unverified_metadata"
BLOCK_MISSING = "missing_metadata"
BLOCK_CAPABILITY = "capability_unsupported"
BLOCK_NOT_QUALIFIED = "not_qualified"
BLOCK_NOT_OFFERED = "candidate_not_offered"
BLOCK_CHANGED = "candidate_changed"
BLOCK_ORIGIN_CHANGED = "origin_changed"
BLOCK_PROBE_FAILED = "probe_failed"
BLOCK_INSTALLED_CHANGED = "installed_changed"
BLOCK_PIN_CHANGED = "pin_changed"
BLOCK_AMBIGUOUS_ORIGIN = "ambiguous_origin"
BLOCK_AMBIGUOUS_ARCH = "ambiguous_architecture"
BLOCK_IDENTITY = "identity_incomplete"
BLOCK_DOWNGRADE = "downgrade"
BLOCK_SAME_VERSION = "same_version"
BLOCK_VERSION_UNREADABLE = "version_unreadable"
BLOCK_EPOCH_UNKNOWN = "epoch_unknown"
BLOCK_INSTALLED_ORIGIN_UNKNOWN = "installed_origin_unknown"
BLOCK_INSTALLED_ORIGIN_DIFFERS = "installed_origin_differs"
BLOCK_INSTALLED_ORIGIN_CHANGED = "installed_origin_changed"

POLICY_REPOSITORY = "repository"
POLICY_OPERATOR_IMPORT = "operator_import"
POLICY_ORDINARY = "ordinary"
BLOCK_IDENTITY_ADDED = "identity_added"
BLOCK_IDENTITY_MISSING = "identity_missing"
BLOCK_NOT_APPROVED = "identity_not_approved"
BLOCK_INCOMPLETE_ORIGIN = "incomplete_origin_evidence"
BLOCK_ARTIFACT = "installed_artifact_unverified"
BLOCK_GOVERNANCE_CHANGED = "governance_changed"


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


def metadata_state(
    observed_at: Optional[datetime],
    listing_state: Optional[str],
    now: datetime,
    system: Optional[System] = None,
) -> Tuple[str, str]:
    """``(state, detail)`` for the listing a candidate came from.

    The host's latest listing attempt overrides what a retained candidate row
    says about itself: a failed, partial or cached listing leaves earlier rows in
    place as last-known data, and those rows must not keep vouching for a
    candidate the latest check could not confirm.
    """
    latest = system.update_listing_state if system is not None else None
    if latest is not None and latest != "fresh":
        return (
            METADATA_UNVERIFIED,
            f"the host's latest update listing was {latest}, so this candidate is last-known data",
        )
    if observed_at is None or listing_state is None:
        return (
            METADATA_MISSING,
            "no listing observation was recorded for this candidate",
        )
    if listing_state != "fresh":
        return METADATA_UNVERIFIED, f"the listing was {listing_state}, not verified"
    if now - observed_at > LISTING_MAX_AGE:
        hours = int(LISTING_MAX_AGE.total_seconds() // 3600)
        return METADATA_STALE, f"the listing is older than {hours} hours"
    return METADATA_FRESH, ""


# Product-specific assessors, by the name a mapping gives them. An assessor reads
# inventory and stored evidence, adds blockers the generic checks cannot know,
# and builds the read-only host checks that run before an install.
_ASSESSORS = {"gitlab": gitlab_update_service, "grafana": grafana_update_service}


def _assessor(doc: Dict[str, Any]) -> Any:
    name = doc.get("assessor")
    return _ASSESSORS.get(name) if name else None


def revoke_changed_acquisitions(
    db: Session,
    system_id: int,
    inventory: Sequence[Dict[str, Any]],
    *,
    observed_at: datetime,
    complete: bool,
) -> None:
    """Have every assessor withdraw the governed installations of its own
    application that this listing shows the host has left."""
    for assessor in _ASSESSORS.values():
        assessor.revoke_changed_acquisitions(
            db, system_id, inventory, observed_at=observed_at, complete=complete
        )


def _application(
    manager: Optional[str],
    pkg: Package,
    upd: PackageUpdate,
    system: Optional[System] = None,
) -> Optional[Dict[str, Any]]:
    found = mappings.find_mapping_for_package(manager, pkg.name)
    if found is None:
        return None
    doc, edition = found
    capabilities = {
        cap: doc["capabilities"][cap]["status"] for cap in mappings.CAPABILITIES
    }
    qualification = mappings.qualify_update(
        doc,
        manager or "",
        pkg.installed_version,
        upd.available_version,
        installed_epoch=pkg.epoch,
        candidate_epoch=upd.available_epoch,
    )
    assessment = None
    if doc.get("assessor"):
        assessor = _assessor(doc)
        session = object_session(pkg)
        if assessor is None or session is None:
            # A mapping that names an assessor is never judged without it.
            assessment = {
                "route": "blocked",
                "blockers": [
                    {
                        "code": "not_qualified",
                        "message": "the product assessment is unavailable for this candidate",
                    }
                ],
                "fix_claim": None,
            }
        else:
            assessment = assessor.assess(
                session,
                doc,
                manager=manager or "",
                pkg=pkg,
                upd=upd,
                system=system,
                qualification=qualification,
            )
    return {
        "mapping_id": doc["id"],
        "product": doc["product"],
        "edition": edition["name"],
        "capabilities": capabilities,
        "qualification": qualification,
        "assessment": assessment,
    }


_SCHEME = {
    origins.MANAGER_APT: native.SCHEME_DEB,
    origins.MANAGER_RPM: native.SCHEME_RPM,
}


def native_order_blocker(
    manager: Optional[str],
    installed_version: str,
    installed_epoch: Optional[int],
    offered_version: str,
    offered_epoch: Optional[int],
) -> Optional[Dict[str, str]]:
    """A blocker unless the offered revision is newer than the installed one
    under the package manager's own ordering, epochs and packaging revisions
    included. An RPM epoch must be recorded on both sides: it is never assumed."""
    scheme = _SCHEME.get(manager or "")
    if scheme is None:
        return {
            "code": BLOCK_VERSION_UNREADABLE,
            "message": "the package manager is not supported for version ordering",
        }
    if manager == origins.MANAGER_RPM:
        if installed_epoch is None or offered_epoch is None:
            return {
                "code": BLOCK_EPOCH_UNKNOWN,
                "message": "the epoch of the installed or offered package is not recorded; scan the host again",
            }
        left, right = (
            f"{installed_epoch}:{installed_version}",
            f"{offered_epoch}:{offered_version}",
        )
    else:
        left, right = installed_version, offered_version
    try:
        order = native.compare_versions(scheme, right, left)
    except native.InvalidPackageVersion:
        return {
            "code": BLOCK_VERSION_UNREADABLE,
            "message": "the installed or offered version is not valid for the package manager",
        }
    if order < 0:
        return {
            "code": BLOCK_DOWNGRADE,
            "message": f"{offered_version} is older than the installed {installed_version}",
        }
    if order == 0:
        return {
            "code": BLOCK_SAME_VERSION,
            "message": "the offered revision is the installed one",
        }
    return None


def installed_origin_view(pkg: Package, offered_repo: Optional[str]) -> Dict[str, Any]:
    """Where the installed revision came from, kept apart from the offered
    origin. Known only when the package manager recorded it for exactly the
    identity installed now; a version that merely also appears in a repository,
    or a record made for an earlier revision, is not evidence."""
    repo = pkg.install_origin_repo
    identity = origins.package_identity(
        pkg.package_type, pkg.epoch, pkg.installed_version, pkg.architecture
    )
    # Only the package manager's own history is origin history here. A record
    # another component made from a governed installation is judged by that
    # component, with its own checks, and never relaxes this gate.
    if (
        not repo
        or identity is None
        or pkg.install_origin_identity != identity
        or pkg.install_origin_evidence != "dnf_from_repo"
    ):
        repo = None
    if not repo:
        state = "unknown"
    elif offered_repo and repo == offered_repo:
        state = "same"
    else:
        state = "different"
    return {
        "repository": repo,
        "evidence": pkg.install_origin_evidence if repo else None,
        "state": state,
    }


def offered_instances(upd: PackageUpdate) -> List[Tuple[str, Optional[str]]]:
    """Every ``(repository, channel)`` instance that offers exactly this
    candidate. A row recorded before the full set was kept has only its first."""
    sources = [
        (item.get("repo"), item.get("channel"))
        for item in (upd.origin_sources or [])
        if isinstance(item, dict) and item.get("repo")
    ]
    if sources:
        return sources
    return [(upd.origin_repo, upd.origin_channel)] if upd.origin_repo else []


def _package_blockers(
    manager: Optional[str], pkg: Package, upd: PackageUpdate
) -> List[Dict[str, str]]:
    """Reasons that follow from the installed package and the offer itself: a
    hold, the native ordering and how well the offering repositories are
    known."""
    blockers: List[Dict[str, str]] = []
    if pkg.is_held:
        blockers.append(_blocker(BLOCK_HELD, "the package is held"))
    order = native_order_blocker(
        manager,
        pkg.installed_version,
        pkg.epoch,
        upd.available_version,
        upd.available_epoch,
    )
    if order is not None:
        blockers.append(order)
    if upd.origin_sources_complete is False:
        blockers.append(
            _blocker(
                BLOCK_INCOMPLETE_ORIGIN,
                "the repositories that offer this version could not all be "
                "established (too many sources, an unreadable source or a "
                "lookup cut short), so it cannot be treated as an ordinary "
                "update or approved; scan the host again",
            )
        )
    if upd.origin_instances is not None and upd.origin_instances > 1:
        blockers.append(
            _blocker(
                BLOCK_AMBIGUOUS_ORIGIN,
                "this exact version is offered by more than one repository or "
                "channel, so the source it would be installed from is ambiguous",
            )
        )
    return blockers


def _origin_trust_blockers(
    trust: str,
    entry: Optional[UpdateOriginTrust],
    trust_reason: str,
    installed_origin: Dict[str, Any],
) -> List[Dict[str, str]]:
    """Reasons from the trust in the offered origin and, for a trusted one, from
    whether it may replace the origin of the installed revision."""
    if trust == origins.TRUST_UNKNOWN:
        return [_blocker(BLOCK_UNKNOWN_ORIGIN, trust_reason)]
    if trust != origins.TRUST_TRUSTED:
        return [_blocker(BLOCK_UNTRUSTED, trust_reason)]
    if installed_origin["state"] == "same" or (
        entry is not None and entry.allow_installed_origin_change
    ):
        return []
    if installed_origin["state"] == "unknown":
        return [
            _blocker(
                BLOCK_INSTALLED_ORIGIN_UNKNOWN,
                "the package manager did not record where the installed "
                "revision came from; an administrator must review this "
                "repository before it can replace it",
            )
        ]
    return [
        _blocker(
            BLOCK_INSTALLED_ORIGIN_DIFFERS,
            f"the installed revision came from {installed_origin['repository']}, "
            "not this repository; an administrator must review the change",
        )
    ]


def _metadata_blockers(meta_state: str, meta_detail: str) -> List[Dict[str, str]]:
    """The reason a listing that is not fresh cannot vouch for its candidate."""
    if meta_state == METADATA_STALE:
        return [_blocker(BLOCK_STALE, meta_detail)]
    if meta_state == METADATA_UNVERIFIED:
        return [_blocker(BLOCK_UNVERIFIED, meta_detail)]
    if meta_state == METADATA_MISSING:
        return [_blocker(BLOCK_MISSING, meta_detail)]
    return []


def _add_application_blockers(
    blockers: List[Dict[str, str]], application: Optional[Dict[str, Any]]
) -> None:
    """Append what the application mapping and its assessor say against the
    candidate. An assessor reason already listed is not repeated."""
    if application is None:
        return
    if application["capabilities"]["package_update"] == "unsupported":
        blockers.append(
            _blocker(
                BLOCK_CAPABILITY,
                "the application mapping does not support package updates",
            )
        )
    elif not application["qualification"]["qualified"]:
        blockers.append(
            _blocker(BLOCK_NOT_QUALIFIED, application["qualification"]["reason"])
        )
    assessment = application["assessment"]
    if assessment is not None:
        for blocker in assessment["blockers"]:
            if blocker not in blockers:
                blockers.append(blocker)


def _origin_view(
    upd: PackageUpdate,
    trust: str,
    entry: Optional[UpdateOriginTrust],
    trust_reason: str,
) -> Dict[str, Any]:
    """The offered origin of a candidate and the trust placed in it."""
    return {
        "repository": upd.origin_repo,
        "channel": upd.origin_channel,
        "priority": upd.origin_priority,
        "sources": [
            {"repo": repo, "channel": channel}
            for repo, channel in offered_instances(upd)
        ],
        "sources_complete": upd.origin_sources_complete,
        "trust": trust,
        "trust_id": entry.id if entry is not None else None,
        "trust_label": entry.label if entry is not None else None,
        "trust_reason": trust_reason or None,
        "accepts_installed_origin_change": bool(
            entry is not None and entry.allow_installed_origin_change
        ),
    }


def _fix_claim_view(application: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The assessor's fix claim; without one an update claims only that it is
    available."""
    assessment = application["assessment"] if application is not None else None
    if assessment is not None and assessment["fix_claim"]:
        return assessment["fix_claim"]
    return {"claimed": False, "basis": "update_availability_only"}


def assess_candidate(
    entries: Sequence[UpdateOriginTrust],
    pkg: Package,
    upd: PackageUpdate,
    *,
    system: Optional[System] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """The discovery view of one candidate.

    ``governed`` says whether an operator trusted-origin entry or an
    application mapping names the candidate, which puts it on the repository
    path: only then do ``blockers`` apply and ``eligible`` depend on them.
    ``strict_blockers`` is what the repository path says about any candidate,
    and is what explicit validation and dispatch of a repository row use.
    """
    now = now or datetime.utcnow()
    manager = origins.package_manager_for_type(pkg.package_type)
    trust, entry, trust_reason = origins.evaluate_trust(
        entries, manager, upd.origin_repo, upd.origin_channel
    )
    application = _application(manager, pkg, upd, system)
    # Every offering instance counts: a candidate is on the repository path if
    # any of them is named by a trusted-origin entry, whichever is listed first.
    instance_trust = [
        (repo, origins.evaluate_trust(entries, manager, repo, channel))
        for repo, channel in offered_instances(upd)
    ]
    # Origin evidence that could not be established in full never lets a
    # candidate fall to the ordinary path: a trusted instance may be the one
    # that was not seen, or trust may be configured after the scan.
    incomplete_origin = upd.origin_sources_complete is False
    governed = (
        entry is not None
        or application is not None
        or incomplete_origin
        or any(result[1] is not None for _repo, result in instance_trust)
    )
    meta_state, meta_detail = metadata_state(
        upd.observed_at, upd.listing_state, now, system
    )
    installed_origin = installed_origin_view(pkg, upd.origin_repo)

    blockers = _package_blockers(manager, pkg, upd)
    blockers.extend(
        _origin_trust_blockers(trust, entry, trust_reason, installed_origin)
    )
    blockers.extend(
        _blocker(BLOCK_UNTRUSTED, f"also offered by {repo}: {instance_reason}")
        for repo, (instance_state, _entry, instance_reason) in instance_trust[1:]
        if instance_state != origins.TRUST_TRUSTED
    )
    blockers.extend(_metadata_blockers(meta_state, meta_detail))
    _add_application_blockers(blockers, application)

    return {
        "system_id": pkg.system_id,
        "package_id": pkg.id,
        "name": pkg.name,
        "architecture": pkg.architecture,
        "package_manager": manager,
        "installed_version": pkg.installed_version,
        "installed_epoch": pkg.epoch,
        "installed_origin": installed_origin,
        "offered_version": upd.available_version,
        "offered_epoch": upd.available_epoch,
        "offered_architecture": upd.available_arch,
        "update_type": upd.update_type,
        "origin": _origin_view(upd, trust, entry, trust_reason),
        "observed_at": _iso(upd.observed_at),
        "listing_state": upd.listing_state,
        "metadata": {"state": meta_state, "detail": meta_detail or None},
        "held": bool(pkg.is_held),
        # An APT pin priority of 1000 or more can force a version regardless of
        # the candidate ordering. It is shown, not treated as a block.
        "pinned": upd.origin_priority is not None and upd.origin_priority >= 1000,
        "application": application,
        "fix_claim": _fix_claim_view(application),
        "governed": governed,
        "path": POLICY_REPOSITORY if governed else POLICY_ORDINARY,
        # The repository path's reasons. An ordinary update keeps its established
        # behaviour, so they are information for it, not blockers.
        "strict_blockers": blockers,
        "eligible": not (blockers if governed else []),
        "blockers": blockers if governed else [],
    }


def list_candidates(
    db: Session,
    *,
    system_ids: Optional[Set[int]] = None,
    system_id: Optional[int] = None,
    governed_only: bool = False,
    limit: int = 100,
    offset: int = 0,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Candidates within the caller's fleet scope.

    ``system_ids`` is the fleet scope: ``None`` is tenant-wide and an empty set
    yields nothing. Every candidate is listed, with the reasons it is blocked;
    ``governed_only`` narrows the list to candidates a trusted-origin entry or
    an application mapping names.
    """
    now = now or datetime.utcnow()
    if system_ids is not None and not system_ids:
        return {"items": [], "total": 0, "limit": limit, "offset": offset}
    query = (
        db.query(PackageUpdate, Package, System)
        .join(Package, Package.id == PackageUpdate.package_id)
        .join(System, System.id == PackageUpdate.system_id)
        .filter(Package.system_id == PackageUpdate.system_id)
    )
    if system_id is not None:
        query = query.filter(PackageUpdate.system_id == system_id)
    if system_ids is not None:
        query = query.filter(PackageUpdate.system_id.in_(system_ids))
    entries = origins.list_trusts(db)
    items: List[Dict[str, Any]] = []
    for upd, pkg, host in query.order_by(
        PackageUpdate.system_id, Package.name, Package.architecture
    ):
        view = assess_candidate(entries, pkg, upd, system=host, now=now)
        if governed_only and not view["governed"]:
            continue
        view["hostname"] = host.hostname
        items.append(view)
    total = len(items)
    return {
        "items": items[offset : offset + limit],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def _mapping_suggestions() -> Dict[Tuple[str, str], str]:
    """The mapping that suggests each ``(manager, origin)``."""
    suggestions: Dict[Tuple[str, str], str] = {}
    for doc in mappings.list_mappings():
        for item in doc["trusted_origins"]:
            suggestions[(item["manager"], item["origin"])] = doc["id"]
    return suggestions


def _repository_groups(
    rows: Iterable[Tuple[PackageUpdate, Package]],
) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    """Hosts and package names per ``(manager, repository, suite)`` that offers
    a candidate."""
    groups: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for upd, pkg in rows:
        manager = origins.package_manager_for_type(pkg.package_type)
        if manager is None:
            continue
        # Every instance that offers the candidate is a repository the fleet
        # draws from, not only the one APT lists first.
        for repo, channel in offered_instances(upd):
            suite = (channel or "").split("/", 1)[0]
            group = groups.setdefault(
                (manager, repo, suite),
                {
                    "package_manager": manager,
                    "repository": repo,
                    "channel": suite or None,
                    "systems": set(),
                    "packages": set(),
                },
            )
            group["systems"].add(upd.system_id)
            group["packages"].add(pkg.name)
    return groups


def _suggesting_mapping(
    suggestions: Dict[Tuple[str, str], str], manager: str, repo: str
) -> Optional[str]:
    """The mapping whose suggested origin covers the repository; the last one
    listed wins. An APT origin also covers the paths below it."""
    suggested_by = None
    for (s_manager, s_origin), mapping_id in suggestions.items():
        if s_manager == manager and (
            repo == s_origin
            or (manager == origins.MANAGER_APT and repo.startswith(s_origin + "/"))
        ):
            suggested_by = mapping_id
    return suggested_by


def observed_origins(
    db: Session, *, system_ids: Optional[Set[int]] = None
) -> List[Dict[str, Any]]:
    """Repositories the fleet's candidates come from, with their trust state and
    whether an application mapping suggests them. Suggestion never trusts."""
    if system_ids is not None and not system_ids:
        return []
    query = (
        db.query(PackageUpdate, Package)
        .join(Package, Package.id == PackageUpdate.package_id)
        .filter(
            Package.system_id == PackageUpdate.system_id,
            PackageUpdate.origin_repo.isnot(None),
        )
    )
    if system_ids is not None:
        query = query.filter(PackageUpdate.system_id.in_(system_ids))
    entries = origins.list_trusts(db)
    suggestions = _mapping_suggestions()
    result = []
    for (manager, repo, suite), group in sorted(_repository_groups(query).items()):
        trust, entry, reason = origins.evaluate_trust(
            entries, manager, repo, f"{suite}/" if suite else None
        )
        result.append(
            {
                "package_manager": manager,
                "repository": repo,
                "channel": group["channel"],
                "system_count": len(group["systems"]),
                "package_count": len(group["packages"]),
                "trust": trust,
                "trust_id": entry.id if entry is not None else None,
                "trust_reason": reason or None,
                "suggested_by_mapping": _suggesting_mapping(suggestions, manager, repo),
            }
        )
    return result


def _find_candidate(
    db: Session, system_id: int, name: str, architecture: Optional[str]
) -> Tuple[Optional[Package], Optional[PackageUpdate], Optional[Dict[str, str]]]:
    """The one installed row and its candidate, or the reason there is not one.

    A package name installed for several architectures is ambiguous unless the
    architecture is named; evidence of one row is never used for another.
    """
    query = db.query(Package).filter(
        Package.system_id == system_id, Package.name == name
    )
    if architecture:
        query = query.filter(Package.architecture == architecture)
    pkgs = query.all()
    if len(pkgs) > 1:
        return (
            None,
            None,
            {
                "code": BLOCK_AMBIGUOUS_ARCH,
                "message": f"{name} is installed for several architectures; name the one to update",
            },
        )
    if not pkgs:
        return None, None, None
    upd = (
        db.query(PackageUpdate)
        .filter(
            PackageUpdate.system_id == system_id,
            PackageUpdate.package_id == pkgs[0].id,
        )
        .first()
    )
    return pkgs[0], upd, None


def current_governance(
    db: Session, system_id: int, name: str
) -> Tuple[bool, List[Dict[str, Any]]]:
    """``(governed, views)`` for ``name`` from the inventory as it is now: one
    view per installed architecture that has a candidate. Used at dispatch, so a
    transition since selection counts, and for plans made before candidate
    evidence was recorded, which must not slip past trust, hold or mapping
    rules."""
    pkgs = (
        db.query(Package)
        .filter(Package.system_id == system_id, Package.name == name)
        .order_by(Package.architecture)
        .all()
    )
    if not pkgs:
        return False, []
    host = db.query(System).filter(System.id == system_id).first()
    entries = origins.list_trusts(db)
    views = []
    mapped = False
    for pkg in pkgs:
        manager = origins.package_manager_for_type(pkg.package_type)
        mapped = mapped or mappings.find_mapping_for_package(manager, name) is not None
        upd = (
            db.query(PackageUpdate)
            .filter(
                PackageUpdate.system_id == system_id,
                PackageUpdate.package_id == pkg.id,
            )
            .first()
        )
        if upd is not None:
            views.append(assess_candidate(entries, pkg, upd, system=host))
    return mapped or any(v["governed"] for v in views), views


def _selection_blockers(
    upd: PackageUpdate,
    version: str,
    epoch: Optional[int],
    architecture: Optional[str],
) -> List[Dict[str, str]]:
    """How the current offer departs from the explicitly named candidate."""
    blockers: List[Dict[str, str]] = []
    if upd.available_version != version or (
        epoch is not None and upd.available_epoch not in (None, epoch)
    ):
        blockers.append(
            _blocker(
                BLOCK_CHANGED,
                f"the inventory now offers {upd.available_version}, not {version}",
            )
        )
    if architecture and upd.available_arch not in (None, architecture):
        blockers.append(
            _blocker(
                BLOCK_CHANGED,
                "the offered architecture differs from the selected one",
            )
        )
    return blockers


def _installed_snapshot_blockers(
    snapshot: Dict[str, Any], pkg: Package, view: Dict[str, Any]
) -> List[Dict[str, str]]:
    """How the installed revision and its origin moved since the snapshot."""
    blockers: List[Dict[str, str]] = []
    reviewed_installed = snapshot.get("installed_version")
    if reviewed_installed and reviewed_installed != pkg.installed_version:
        blockers.append(
            _blocker(
                BLOCK_INSTALLED_CHANGED,
                "the installed revision changed since the candidate was selected",
            )
        )
    if (
        "installed_origin_repo" in snapshot
        and snapshot["installed_origin_repo"] != view["installed_origin"]["repository"]
    ):
        blockers.append(
            _blocker(
                BLOCK_INSTALLED_ORIGIN_CHANGED,
                "the recorded origin of the installed revision changed since the candidate was selected",
            )
        )
    return blockers


def _offer_snapshot_blockers(
    snapshot: Dict[str, Any], upd: PackageUpdate
) -> List[Dict[str, str]]:
    """How the offer, its repositories and its priority moved since the
    snapshot."""
    blockers: List[Dict[str, str]] = []
    if snapshot.get("origin_repo") and upd.origin_repo != snapshot["origin_repo"]:
        blockers.append(
            _blocker(
                BLOCK_ORIGIN_CHANGED,
                "the candidate no longer comes from the repository that was selected",
            )
        )
    if (
        "origin_sources_complete" in snapshot
        and snapshot["origin_sources_complete"] != upd.origin_sources_complete
    ):
        blockers.append(
            _blocker(
                BLOCK_ORIGIN_CHANGED,
                "how completely the offering repositories were established changed since approval",
            )
        )
    if "origin_sources" in snapshot and {
        (x.get("repo"), x.get("channel")) for x in snapshot["origin_sources"]
    } != set(offered_instances(upd)):
        blockers.append(
            _blocker(
                BLOCK_ORIGIN_CHANGED,
                "the set of repositories offering the candidate changed since it was approved",
            )
        )
    if snapshot.get("offered_version") and (
        upd.available_version != snapshot["offered_version"]
        or upd.available_epoch != snapshot.get("offered_epoch")
    ):
        blockers.append(
            _blocker(
                BLOCK_CHANGED, "the offered revision differs from the approved one"
            )
        )
    if (
        snapshot.get("origin_priority") is not None
        and upd.origin_priority != snapshot["origin_priority"]
    ):
        blockers.append(
            _blocker(
                BLOCK_PIN_CHANGED,
                "the repository priority changed since the candidate was selected",
            )
        )
    return blockers


def _unique_blockers(blockers: Iterable[Dict[str, str]]) -> List[Dict[str, str]]:
    """The first blocker of each ``(code, message)``, in order."""
    seen: Set[Tuple[str, str]] = set()
    unique = []
    for blocker in blockers:
        key = (blocker["code"], blocker["message"])
        if key not in seen:
            seen.add(key)
            unique.append(blocker)
    return unique


def validate_candidate(
    db: Session,
    *,
    system_id: int,
    name: str,
    version: str,
    architecture: Optional[str] = None,
    epoch: Optional[int] = None,
    snapshot: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Whether the explicit candidate ``name=version`` is still selectable.

    The inventory must still offer exactly this version (and epoch and
    architecture when given), the installed revision must be the one that was
    reviewed, the package must not be held, and a governed candidate must still
    pass trust, freshness and mapping checks. When a ``snapshot`` of the earlier
    selection is given, the origin must be the one that was reviewed.
    """
    pkg, upd, ambiguous = _find_candidate(db, system_id, name, architecture)
    if ambiguous is not None:
        return {"valid": False, "candidate": None, "blockers": [ambiguous]}
    if pkg is None or upd is None:
        return {
            "valid": False,
            "candidate": None,
            "blockers": [
                _blocker(
                    BLOCK_NOT_OFFERED,
                    "the host's inventory no longer offers an update for this package",
                )
            ],
        }
    host = db.query(System).filter(System.id == system_id).first()
    entries = origins.list_trusts(db)
    view = assess_candidate(entries, pkg, upd, system=host, now=now)
    # An explicit request is a request for the repository path, so the strict
    # reasons apply whether or not anything names the candidate yet.
    blockers: List[Dict[str, str]] = list(view["strict_blockers"])
    blockers.extend(_selection_blockers(upd, version, epoch, architecture))
    if snapshot:
        blockers.extend(_installed_snapshot_blockers(snapshot, pkg, view))
        blockers.extend(_offer_snapshot_blockers(snapshot, upd))
        blockers.extend(_assessment_change_blockers(snapshot, view["application"]))
    unique = _unique_blockers(blockers)
    return {"valid": not unique, "candidate": view, "blockers": unique}


def _topology_assessor(app: Optional[Dict[str, Any]]) -> Any:
    """The assessor behind a verdict that rests on an installation topology, or
    None when there is no such verdict."""
    if not app or not app.get("assessment"):
        return None
    doc = mappings.get_mapping(app["mapping_id"])
    assessor = _assessor(doc) if doc else None
    if assessor is None or "topology" not in app["assessment"]:
        return None
    return assessor


def _assessment_change_blockers(
    snapshot: Dict[str, Any], app: Optional[Dict[str, Any]]
) -> List[Dict[str, str]]:
    """How the product assessor's verdict moved since the snapshot."""
    assessor = _topology_assessor(app)
    if assessor is None:
        return []
    return list(assessor.changed_since(snapshot.get("assessment"), app["assessment"]))


def _assessment_snapshot(app: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """What the product assessor's verdict rested on, recorded at approval."""
    assessor = _topology_assessor(app)
    if assessor is None:
        return None
    return assessor.snapshot(app["assessment"])


def candidate_snapshot(
    view: Dict[str, Any], policy: str = POLICY_REPOSITORY
) -> Dict[str, Any]:
    """The evidence recorded on a selected plan row so it can be checked again.
    ``policy`` records which rule selected it."""
    origin = view["origin"]
    app = view["application"]
    return {
        "policy": policy,
        "installed_origin_repo": view["installed_origin"]["repository"],
        "installed_origin_evidence": view["installed_origin"]["evidence"],
        "package_manager": view["package_manager"],
        "package_architecture": view["architecture"],
        "installed_version": view["installed_version"],
        "installed_epoch": view["installed_epoch"],
        "offered_version": view["offered_version"],
        "offered_epoch": view["offered_epoch"],
        "offered_architecture": view["offered_architecture"],
        "origin_repo": origin["repository"],
        "origin_channel": origin["channel"],
        "origin_priority": origin["priority"],
        "origin_sources": origin["sources"],
        "origin_sources_complete": origin["sources_complete"],
        "trust": origin["trust"],
        "trust_id": origin["trust_id"],
        "governed": view["governed"],
        "observed_at": view["observed_at"],
        "listing_state": view["listing_state"],
        "held": view["held"],
        "pinned": view["pinned"],
        "mapping_id": app["mapping_id"] if app else None,
        "assessment": _assessment_snapshot(app),
        "fix_claim": view["fix_claim"],
    }


# -- pre-dispatch probe ------------------------------------------------------


def _probe_arch(snapshot: Dict[str, Any]) -> Optional[str]:
    return snapshot.get("package_architecture") or snapshot.get("offered_architecture")


def probe_argvs(
    manager: str, name: str, snapshot: Dict[str, Any]
) -> Optional[List[List[str]]]:
    """Read-only argvs that ask the host about exactly this package identity.

    APT answers installed revision, Candidate, every repository and priority for
    ``name:arch`` in one command. RPM needs the installed identity and the
    offered NEVRA with its repository id.
    """
    base = _base_probe_argvs(manager, name, snapshot)
    extra = _assessor_argvs(name, snapshot)
    if base is None or extra is None:
        return None
    return base + extra


def _assessor_for(snapshot: Dict[str, Any]) -> Tuple[Any, Dict[str, Any]]:
    """``(assessor, mapping)`` for a candidate snapshot, ``(None, {})`` when the
    candidate's mapping names no assessor."""
    doc = mappings.get_mapping(snapshot.get("mapping_id") or "")
    if doc is None or not doc.get("assessor"):
        return None, {}
    return _assessor(doc), doc


def _assessor_argvs(name: str, snapshot: Dict[str, Any]) -> Optional[List[List[str]]]:
    """The assessor's read-only checks. A mapping that names an assessor that is
    not available has no valid check, which fails the probe closed."""
    assessor, doc = _assessor_for(snapshot)
    if doc == {}:
        return []
    if assessor is None:
        return None
    try:
        return assessor.pre_install_argvs(
            assessor.config(doc),
            manager=snapshot.get("package_manager"),
            candidate={
                "name": name,
                "architecture": _probe_arch(snapshot),
                "installed_version": snapshot.get("installed_version"),
                "installed_epoch": snapshot.get("installed_epoch"),
                "offered_version": snapshot.get("offered_version"),
                "offered_epoch": snapshot.get("offered_epoch"),
            },
        )
    except ValueError:
        return None


def _base_probe_argvs(
    manager: str, name: str, snapshot: Dict[str, Any]
) -> Optional[List[List[str]]]:
    arch = _probe_arch(snapshot)
    if not arch:
        return None
    if manager == origins.MANAGER_APT:
        identity = origins.apt_policy_identity(name, arch)
        return [["apt-cache", "policy", "--", identity]] if identity else None
    if manager == origins.MANAGER_RPM:
        if not origins.apt_policy_identity(name, arch):
            return None
        return [
            [
                "rpm",
                "-q",
                "--qf",
                "%{name}\t%{arch}\t%{epoch}\t%{version}-%{release}\n",
                f"{name}.{arch}",
            ],
            [
                "dnf",
                "-q",
                "repoquery",
                "--installed",
                "--arch",
                arch,
                "--qf",
                "%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{from_repo}\n",
                name,
            ],
            [
                "dnf",
                "-q",
                "repoquery",
                "--upgrades",
                "--arch",
                arch,
                "--qf",
                "%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{repoid}\n",
                name,
            ],
        ]
    return None


# -- live probe for ordinary distribution packages ---------------------------

# Exit text of ``dnf versionlock`` on a host where the plugin is not installed:
# no lock can be in force there, so the absence of the plugin is not a failure.
VERSIONLOCK_ABSENT = ("no such command", "unknown command", "no such plugin")


def live_argvs(
    manager: str, name: str, snapshot: Dict[str, Any]
) -> Optional[List[List[str]]]:
    """Read-only argvs that ask the host, right now, whether the package is held,
    what is installed and which exact revision would be installed.

    The inventory only knows holds Praxis applied, so an out-of-band
    ``apt-mark hold`` or versionlock is visible only here."""
    arch = _probe_arch(snapshot)
    identity = origins.apt_policy_identity(name, arch) if arch else None
    if identity is None:
        return None
    if manager == origins.MANAGER_APT:
        return [["apt-mark", "showhold"], ["apt-cache", "policy", "--", identity]]
    if manager == origins.MANAGER_RPM:
        if snapshot.get("offered_epoch") is None or not snapshot.get("offered_version"):
            return None
        return [
            [
                "rpm",
                "-q",
                "--qf",
                "%{name}\t%{arch}\t%{epoch}\t%{version}-%{release}\n",
                f"{name}.{arch}",
            ],
            ["dnf", "-q", "versionlock", "list"],
            [
                "dnf",
                "-q",
                "repoquery",
                "--upgrades",
                "--arch",
                arch,
                "--qf",
                "%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{repoid}\n",
                name,
            ],
            # What the package manager would actually do for the exact spec that
            # will be sent, resolved and aborted before anything is changed.
            ["dnf", "--assumeno", "install", _rpm_spec(name, snapshot, arch)],
        ]
    return None


def _rpm_spec(name: str, snapshot: Dict[str, Any], arch: str) -> str:
    return f"{name}-{snapshot.get('offered_epoch')}:{snapshot.get('offered_version')}.{arch}"


# Sections of a dnf transaction table that change or remove something other than
# an install or upgrade of what was asked for.
_RESOLUTION_REFUSED_SECTIONS = ("removing", "downgrading", "reinstalling")
DNF_ABORTED = "operation aborted"
_VERBS = {"removing": "remove", "downgrading": "downgrade", "reinstalling": "reinstall"}


def parse_dnf_resolution(text: str) -> List[Tuple[str, str, str, str]]:
    """``(section, name, arch, version)`` for each package row of a dnf
    transaction table. The version is as dnf prints it, with the epoch only when
    it is not zero. A long name is printed on a line of its own, and its columns
    on the next."""
    rows: List[Tuple[str, str, str, str]] = []
    section = ""
    pending = ""
    for line in (text or "").splitlines():
        if not line.strip():
            section, pending = "", ""
            continue
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            section, pending = line.strip().rstrip(":").lower(), ""
            continue
        if not section or not line.startswith(" "):
            continue
        parts = line.split()
        if pending:
            parts = [pending] + parts
            pending = ""
        if len(parts) == 1:
            pending = parts[0]
            continue
        if len(parts) >= 3:
            rows.append((section, parts[0], parts[1], parts[2]))
    return rows


def _resolution_blockers(
    outputs_text: str, name: str, arch: str, epoch: Optional[int], version: str
) -> List[Dict[str, str]]:
    """Blockers from a dry-run of the exact install spec: it must resolve the
    package to exactly the approved revision, and must not remove, downgrade or
    reinstall anything. Dependencies the install pulls in are not judged."""
    rows = parse_dnf_resolution(outputs_text)
    shown = version if not epoch else f"{epoch}:{version}"
    mine = [r for r in rows if r[1] == name and r[2] == arch]
    blockers: List[Dict[str, str]] = []
    if not mine:
        return [
            _blocker(
                BLOCK_PROBE_FAILED,
                f"the host's package manager did not resolve {name}.{arch}",
            )
        ]
    for section, _n, _a, got in mine:
        if got != shown or section.split()[0] in ("removing", "downgrading"):
            blockers.append(
                _blocker(
                    BLOCK_CHANGED,
                    f"the package manager would install {name} {got}, not the "
                    f"approved {shown}",
                )
            )
    for section, row_name, _a, _v in rows:
        if section.split()[0] in _RESOLUTION_REFUSED_SECTIONS:
            blockers.append(
                _blocker(
                    BLOCK_CHANGED,
                    f"the install would also {_VERBS[section.split()[0]]} {row_name}",
                )
            )
    return blockers


def _held_by_listing(listing: str, name: str, arch: Optional[str]) -> bool:
    """Whether a hold or lock listing names this package. APT prints ``name`` or
    ``name:arch``; versionlock prints NEVRA patterns such as ``name-1:2.3-4.arch``
    or ``name-*``. A lock on any architecture of the name counts: a held package
    is never changed, and the conservative reading is the safe one."""
    pattern = re.compile(rf"^{re.escape(name)}-(?:\*|(?:\d+:)?\d\S*)$")
    for line in (listing or "").splitlines():
        fields = line.strip().split()
        if not fields:
            continue
        entry = fields[0]
        if entry == name or (arch and entry == f"{name}:{arch}"):
            return True
        if pattern.match(entry):
            return True
    return False


def _output(outputs: Sequence[str], index: int) -> str:
    """What the command at ``index`` printed, empty when there is no answer."""
    return outputs[index] if len(outputs) > index else ""


def _installed_rpm_rows(stdout: str, name: str, arch: Optional[str]) -> List[List[str]]:
    """The ``rpm -q`` rows for exactly this package identity."""
    return [r for r in _rows(stdout, 4) if r[0] == name and r[1] == arch]


def _installed_rpm_epoch(raw_epoch: str) -> Optional[int]:
    """The epoch ``rpm -q`` printed. An installed package without an Epoch tag
    has epoch 0 in RPM semantics; anything else must be a number, and None means
    it could not be read."""
    if raw_epoch == "(none)":
        return 0
    return int(raw_epoch) if raw_epoch.isdigit() else None


def _not_one_installed(name: str, arch: Optional[str]) -> Dict[str, str]:
    return _blocker(
        BLOCK_INSTALLED_CHANGED,
        f"the host does not report exactly one installed {name}.{arch}",
    )


def _live_apt_entry_blockers(
    entry: Any, name: str, version: str, snapshot: Dict[str, Any]
) -> List[Dict[str, str]]:
    """What APT's current policy for the package says against the approval."""
    blockers: List[Dict[str, str]] = []
    reviewed = snapshot.get("installed_version")
    if not reviewed or entry.installed != reviewed:
        blockers.append(
            _blocker(
                BLOCK_INSTALLED_CHANGED,
                f"the host has {entry.installed or 'nothing'} installed, not the approved {reviewed}",
            )
        )
    if entry.candidate != version:
        blockers.append(
            _blocker(
                BLOCK_CHANGED,
                f"APT's Candidate is {entry.candidate or 'none'}, not the approved {version}",
            )
        )
    row = entry.versions.get(version)
    if row is None:
        blockers.append(
            _blocker(BLOCK_NOT_OFFERED, f"no repository offers {name} {version}")
        )
    elif (
        snapshot.get("origin_priority") is not None
        and row.priority != snapshot["origin_priority"]
    ):
        blockers.append(
            _blocker(
                BLOCK_PIN_CHANGED,
                f"the priority of this version is {row.priority}, not the approved {snapshot['origin_priority']}",
            )
        )
    return blockers


def _evaluate_live_apt(
    name: str, version: str, snapshot: Dict[str, Any], outputs: Sequence[str]
) -> List[Dict[str, str]]:
    """Blockers from ``apt-mark showhold`` and ``apt-cache policy``."""
    arch = _probe_arch(snapshot)
    blockers: List[Dict[str, str]] = []
    if _held_by_listing(_output(outputs, 0), name, arch):
        blockers.append(
            _blocker(BLOCK_HELD, f"{name} is held on the host (apt-mark hold)")
        )
    policy = origins.parse_apt_policy(_output(outputs, 1))
    entry = origins.apt_policy_entry(policy, name, arch)
    if entry is None:
        blockers.append(
            _blocker(BLOCK_NOT_OFFERED, f"the host reports no package {name}:{arch}")
        )
        return blockers
    blockers.extend(_live_apt_entry_blockers(entry, name, version, snapshot))
    return blockers


def _live_rpm_installed_blockers(
    name: str, arch: Optional[str], snapshot: Dict[str, Any], stdout: str
) -> List[Dict[str, str]]:
    """Whether the host still has exactly the approved installed revision."""
    installed_rows = _installed_rpm_rows(stdout, name, arch)
    if len(installed_rows) != 1:
        return [_not_one_installed(name, arch)]
    raw_epoch, evr = installed_rows[0][2], installed_rows[0][3]
    live_epoch = _installed_rpm_epoch(raw_epoch)
    if evr != snapshot.get("installed_version") or live_epoch != snapshot.get(
        "installed_epoch"
    ):
        return [
            _blocker(
                BLOCK_INSTALLED_CHANGED,
                "the installed revision or epoch changed since approval",
            )
        ]
    return []


def _live_rpm_offer_blockers(
    name: str, arch: Optional[str], epoch: Optional[int], version: str, stdout: str
) -> List[Dict[str, str]]:
    """Whether the upgrade listing still offers the approved revision and
    nothing newer. A revision that cannot be ordered blocks."""
    blockers: List[Dict[str, str]] = []
    offered = False
    newer: List[str] = []
    for row in _rows(stdout, 4):
        if row[0] != name or row[1] != arch:
            continue
        raw_epoch, _, evr = row[2].partition(":")
        if not raw_epoch.isdigit():
            continue
        if evr == version and int(raw_epoch) == epoch:
            offered = True
            continue
        try:
            if (
                native.compare_versions(
                    native.SCHEME_RPM, f"{raw_epoch}:{evr}", f"{epoch}:{version}"
                )
                > 0
            ):
                newer.append(f"{raw_epoch}:{evr}")
        except native.PackageVersionError:
            blockers.append(
                _blocker(
                    BLOCK_VERSION_UNREADABLE,
                    f"the host offers a revision of {name} that cannot be ordered",
                )
            )
    if not offered:
        blockers.append(
            _blocker(
                BLOCK_NOT_OFFERED,
                f"the host no longer offers {name}-{epoch}:{version}.{arch}",
            )
        )
    if newer:
        blockers.append(
            _blocker(
                BLOCK_CHANGED,
                f"the repositories now also offer {name} {max(newer)}, newer than "
                f"the approved {epoch}:{version}",
            )
        )
    return blockers


def _evaluate_live_rpm(
    name: str, version: str, snapshot: Dict[str, Any], outputs: Sequence[str]
) -> List[Dict[str, str]]:
    """Blockers from the installed identity, the version locks, the upgrade
    listing and the dry run of the exact spec."""
    arch = _probe_arch(snapshot)
    epoch = snapshot.get("offered_epoch")
    blockers = _live_rpm_installed_blockers(name, arch, snapshot, _output(outputs, 0))
    if _held_by_listing(_output(outputs, 1), name, arch):
        blockers.append(
            _blocker(BLOCK_HELD, f"{name} is locked on the host (dnf versionlock)")
        )
    blockers.extend(
        _live_rpm_offer_blockers(name, arch, epoch, version, _output(outputs, 2))
    )
    # The package manager's own resolution of the exact spec, which is what
    # would be sent. A candidate that the listings show can still resolve
    # differently, so the list is not taken as the answer.
    blockers.extend(
        _resolution_blockers(_output(outputs, 3), name, arch, epoch, version)
    )
    return blockers


def evaluate_live(
    *,
    manager: str,
    name: str,
    version: str,
    snapshot: Dict[str, Any],
    outputs: Sequence[str],
) -> List[Dict[str, str]]:
    """Blockers from the live answers, empty only when the host confirms that the
    package is not held, still has the approved installed revision and would
    install exactly the approved candidate. The origin is not judged here: an
    ordinary package is installed from whatever the host's own configuration
    offers, and the exact identity is what must not move."""
    if manager == origins.MANAGER_APT:
        return _evaluate_live_apt(name, version, snapshot, outputs)
    if manager == origins.MANAGER_RPM:
        return _evaluate_live_rpm(name, version, snapshot, outputs)
    return [
        _blocker(
            BLOCK_PROBE_FAILED, "no repository check exists for this package manager"
        )
    ]


def probe_command_text(argv: Sequence[str]) -> str:
    return " ".join(shlex.quote(a) for a in argv)


def install_spec(
    manager: str, name: str, version: str, snapshot: Dict[str, Any]
) -> Optional[Tuple[str, str]]:
    """The ``(name, version)`` spec that installs exactly the verified identity:
    ``name:arch=version`` for APT and ``name-epoch:version-release.arch`` for
    RPM. None when the identity is incomplete."""
    arch = _probe_arch(snapshot)
    if not arch:
        return None
    if manager == origins.MANAGER_APT:
        return f"{name}:{arch}", version
    if manager == origins.MANAGER_RPM:
        epoch = snapshot.get("offered_epoch")
        if epoch is None:
            return None
        return name, f"{epoch}:{version}.{arch}"
    return None


def _blocker(code: str, message: str) -> Dict[str, str]:
    return {"code": code, "message": message}


def _apt_source_blockers(
    entries: Sequence[UpdateOriginTrust],
    name: str,
    version: str,
    sources: Sequence[Any],
) -> List[Dict[str, str]]:
    """Blockers from the set of sources that offer the version."""
    blockers: List[Dict[str, str]] = []
    # Priorities say which instance APT prefers today, not which one a later
    # pin or a new source will prefer, and Praxis cannot bind the install to
    # one instance. A version offered by more than one source or channel is
    # therefore ambiguous whatever their priorities are.
    instances = {(s.repo, s.channel) for s in sources}
    if len(instances) > 1:
        blockers.append(
            _blocker(
                BLOCK_AMBIGUOUS_ORIGIN,
                "this exact version is offered by more than one repository or channel, "
                "so the source it would be installed from is ambiguous",
            )
        )
    for source in sources:
        trust, _entry, reason = origins.evaluate_trust(
            entries, origins.MANAGER_APT, source.repo, source.channel
        )
        if trust != origins.TRUST_TRUSTED:
            blockers.append(
                _blocker(
                    BLOCK_UNTRUSTED,
                    f"{name} {version} is offered by {source.repo}: {reason}",
                )
            )
    return blockers


def _apt_reviewed_origin_blockers(
    snapshot: Dict[str, Any], row: Any
) -> List[Dict[str, str]]:
    """How the source APT lists first and the priority of the version differ
    from what was reviewed."""
    blockers: List[Dict[str, str]] = []
    primary = row.sources[0]
    if snapshot.get("origin_repo") and primary.repo != snapshot["origin_repo"]:
        blockers.append(
            _blocker(
                BLOCK_ORIGIN_CHANGED,
                "APT would install the candidate from a different repository than the one selected",
            )
        )
    if snapshot.get("origin_channel") and primary.channel != snapshot["origin_channel"]:
        blockers.append(
            _blocker(
                BLOCK_ORIGIN_CHANGED,
                "APT would install the candidate from a different channel than the one selected",
            )
        )
    if (
        snapshot.get("origin_priority") is not None
        and row.priority != snapshot["origin_priority"]
    ):
        blockers.append(
            _blocker(
                BLOCK_PIN_CHANGED,
                f"the priority of this version is {row.priority}, not the reviewed {snapshot['origin_priority']}",
            )
        )
    return blockers


def _evaluate_apt(
    entries: Sequence[UpdateOriginTrust],
    name: str,
    version: str,
    snapshot: Dict[str, Any],
    stdout: str,
) -> List[Dict[str, str]]:
    arch = _probe_arch(snapshot)
    policy = origins.parse_apt_policy(stdout)
    entry = origins.apt_policy_entry(policy, name, arch)
    if entry is None:
        return [
            _blocker(BLOCK_NOT_OFFERED, f"the host reports no package {name}:{arch}")
        ]
    blockers: List[Dict[str, str]] = []
    reviewed_installed = snapshot.get("installed_version")
    if not reviewed_installed or entry.installed != reviewed_installed:
        blockers.append(
            _blocker(
                BLOCK_INSTALLED_CHANGED,
                f"the host has {entry.installed or 'nothing'} installed, not the reviewed {reviewed_installed}",
            )
        )
    if entry.candidate != version:
        blockers.append(
            _blocker(
                BLOCK_CHANGED,
                f"APT's Candidate is {entry.candidate}, not the selected {version}",
            )
        )
    row = entry.versions.get(version)
    if (row is not None and not row.complete) or (stdout and not stdout.endswith("\n")):
        blockers.append(
            _blocker(
                BLOCK_INCOMPLETE_ORIGIN,
                "the host's answer about the sources of this version could not be read in full",
            )
        )
    if row is None or not row.sources:
        blockers.append(
            _blocker(BLOCK_NOT_OFFERED, f"no repository offers {name} {version}")
        )
        return blockers
    blockers.extend(_apt_source_blockers(entries, name, version, row.sources))
    blockers.extend(_apt_reviewed_origin_blockers(snapshot, row))
    return blockers


def _rows(stdout: str, width: int) -> List[List[str]]:
    rows = []
    for line in (stdout or "").splitlines():
        parts = line.rstrip("\r").split("\t")
        if len(parts) >= width and parts[0]:
            rows.append(parts)
    return rows


def _selected_rpm_installed_blockers(
    name: str, arch: str, snapshot: Dict[str, Any], stdout: str
) -> List[Dict[str, str]]:
    """Whether the host still has exactly the reviewed installed revision. An
    epoch that cannot be read never matches."""
    installed_rows = _installed_rpm_rows(stdout, name, arch)
    if len(installed_rows) != 1:
        return [_not_one_installed(name, arch)]
    _n, _a, raw_epoch, evr = installed_rows[0][:4]
    live_epoch = _installed_rpm_epoch(raw_epoch)
    if (
        evr != snapshot.get("installed_version")
        or live_epoch is None
        or live_epoch != snapshot.get("installed_epoch")
    ):
        return [
            _blocker(
                BLOCK_INSTALLED_CHANGED,
                "the installed revision or epoch changed since the candidate was selected",
            )
        ]
    return []


def _rpm_installed_origin_blockers(
    name: str, arch: str, snapshot: Dict[str, Any], stdout: str
) -> List[Dict[str, str]]:
    """Whether DNF's own record of where the installed revision came from, bound
    to the exact identity it names, is still the reviewed origin. An answer for
    another identity, a missing answer and an empty one are all an unknown
    origin, which must still be the origin that was reviewed."""
    live_origin: Optional[str] = None
    origin_rows = []
    for line in stdout.splitlines():
        parts = line.rstrip("\r").split("\t")
        if len(parts) >= 3 and parts[0] == name and parts[1] == arch:
            origin_rows.append(parts)
    if len(origin_rows) == 1:
        row = origin_rows[0]
        expected = (
            f"{snapshot.get('installed_epoch')}:{snapshot.get('installed_version')}"
        )
        if row[2] == expected and len(row) > 3:
            live_origin = origins.normalize_rpm_repo_id(row[3])
    if len(origin_rows) > 1 or live_origin != snapshot.get("installed_origin_repo"):
        return [
            _blocker(
                BLOCK_INSTALLED_ORIGIN_CHANGED,
                "the recorded origin of the installed revision is not the one that was reviewed",
            )
        ]
    return []


def _rpm_offering_repositories(
    name: str, arch: str, epoch: int, version: str, stdout: str
) -> List[str]:
    """The repositories whose upgrade listing offers exactly this revision,
    sorted and without repeats."""
    offered = set()
    for row in _rows(stdout, 4):
        if row[0] != name or row[1] != arch:
            continue
        raw_epoch, _, evr = row[2].partition(":")
        if not raw_epoch.isdigit() or evr != version or int(raw_epoch) != epoch:
            continue
        repo = origins.normalize_rpm_repo_id(row[3])
        if repo is not None:
            offered.add(repo)
    return sorted(offered)


def _rpm_repository_blockers(
    entries: Sequence[UpdateOriginTrust],
    name: str,
    version: str,
    snapshot: Dict[str, Any],
    repos: List[str],
) -> List[Dict[str, str]]:
    """Blockers from which repositories offer the revision: it must be one, each
    must be trusted, and it must be the selected one."""
    blockers: List[Dict[str, str]] = []
    if len(repos) > 1:
        blockers.append(
            _blocker(
                BLOCK_AMBIGUOUS_ORIGIN,
                "several repositories offer this exact revision, so the source is ambiguous",
            )
        )
    for repo in repos:
        trust, _entry, reason = origins.evaluate_trust(
            entries, origins.MANAGER_RPM, repo, None
        )
        if trust != origins.TRUST_TRUSTED:
            blockers.append(
                _blocker(
                    BLOCK_UNTRUSTED,
                    f"{name} {version} is offered by {repo}: {reason}",
                )
            )
    reviewed_repo = snapshot.get("origin_repo")
    if reviewed_repo and repos != [reviewed_repo]:
        blockers.append(
            _blocker(
                BLOCK_ORIGIN_CHANGED,
                "the host offers the candidate from a different repository than the one selected",
            )
        )
    return blockers


def _evaluate_rpm(
    entries: Sequence[UpdateOriginTrust],
    name: str,
    version: str,
    snapshot: Dict[str, Any],
    outputs: Sequence[str],
) -> List[Dict[str, str]]:
    arch = _probe_arch(snapshot)
    epoch = snapshot.get("offered_epoch")
    if not arch or epoch is None:
        return [
            _blocker(
                BLOCK_IDENTITY,
                "the epoch or architecture of the candidate is not recorded; scan the host again",
            )
        ]
    blockers = _selected_rpm_installed_blockers(
        name, arch, snapshot, _output(outputs, 0)
    )
    blockers.extend(
        _rpm_installed_origin_blockers(name, arch, snapshot, _output(outputs, 1))
    )
    repos = _rpm_offering_repositories(name, arch, epoch, version, _output(outputs, 2))
    if not repos:
        blockers.append(
            _blocker(
                BLOCK_NOT_OFFERED,
                f"the host no longer offers {name}-{epoch}:{version}.{arch} from any repository",
            )
        )
        return blockers
    blockers.extend(_rpm_repository_blockers(entries, name, version, snapshot, repos))
    return blockers


def evaluate_probe(
    entries: Sequence[UpdateOriginTrust],
    *,
    manager: str,
    name: str,
    version: str,
    snapshot: Dict[str, Any],
    outputs: Sequence[str],
) -> List[Dict[str, str]]:
    """Blockers found in the probe output, empty only when the host confirms the
    reviewed installed revision, the exact candidate identity, one reviewed
    trusted origin and an unchanged priority. Anything else fails closed."""
    if manager == origins.MANAGER_APT:
        base = _evaluate_apt(
            entries, name, version, snapshot, outputs[0] if outputs else ""
        )
        used = 1
    elif manager == origins.MANAGER_RPM:
        base = _evaluate_rpm(entries, name, version, snapshot, outputs)
        used = 3
    else:
        base, used = None, 0
    if base is not None:
        assessor, doc = _assessor_for(snapshot)
        if assessor is not None:
            base = base + assessor.evaluate_pre_install(
                assessor.config(doc),
                list(outputs)[used:],
                installed_version=snapshot.get("installed_version"),
                manager=manager,
                name=name,
                offered_version=version,
            )
        elif doc:
            base = base + [
                _blocker(BLOCK_PROBE_FAILED, "the product assessment is unavailable")
            ]
        return base
    return [
        _blocker(
            BLOCK_PROBE_FAILED, "no repository check exists for this package manager"
        )
    ]


# -- applications on a host ---------------------------------------------------


_Inventory = List[Tuple[Package, Optional[PackageUpdate]]]


def _read_inventory(
    db: Session, system_id: int, *, refresh: bool = False
) -> _Inventory:
    """Every installed row of the host with its offer, read by one statement.
    ``refresh`` overwrites rows the session already holds: sessions keep loaded
    attributes across commits, so without it a change made elsewhere is missed."""
    query = (
        db.query(Package, PackageUpdate)
        .outerjoin(
            PackageUpdate,
            and_(
                PackageUpdate.package_id == Package.id,
                PackageUpdate.system_id == system_id,
            ),
        )
        .filter(Package.system_id == system_id)
        .order_by(Package.id, PackageUpdate.id)
    )
    if refresh:
        query = query.populate_existing()
    rows: Dict[int, Tuple[Package, Optional[PackageUpdate]]] = {}
    for pkg, upd in query:
        rows.setdefault(pkg.id, (pkg, upd))
    return list(rows.values())


def _packages_by_manager(inventory: _Inventory) -> Dict[str, List[Package]]:
    by_manager: Dict[str, List[Package]] = {}
    for pkg, _offer in inventory:
        manager = origins.package_manager_for_type(pkg.package_type)
        if manager is not None:
            by_manager.setdefault(manager, []).append(pkg)
    return by_manager


def _server_assessment(
    db: Session,
    system: System,
    doc: Dict[str, Any],
    *,
    manager: str,
    matches: Sequence[Package],
    offers: Dict[int, Optional[PackageUpdate]],
) -> Tuple[Any, Any]:
    """``(assessment, verification)`` of a detected installation from the one
    installed row that carries its package name."""
    assessor = _assessor(doc)
    # A detected installation names a package, not a row. With several rows of
    # that name (one per architecture) nothing says which one it is, so no row's
    # evidence is used.
    if assessor is None or len(matches) != 1:
        return None, None
    pkg = matches[0]
    upd = offers[pkg.id]
    qualification = (
        mappings.qualify_update(
            doc,
            manager,
            pkg.installed_version,
            upd.available_version,
            installed_epoch=pkg.epoch,
            candidate_epoch=upd.available_epoch,
        )
        if upd is not None
        else None
    )
    assessment = assessor.assess(
        db,
        doc,
        manager=manager,
        pkg=pkg,
        upd=upd,
        system=system,
        qualification=qualification,
    )
    verification = assessor.verification_status(
        db,
        system.id,
        pkg.installed_version,
        pkg.last_audited,
        installed_epoch=pkg.epoch,
        architecture=pkg.architecture,
    )
    return assessment, verification


def _installations(
    db: Session,
    system: System,
    doc: Dict[str, Any],
    *,
    manager: str,
    rows: Sequence[Package],
    offers: Dict[int, Optional[PackageUpdate]],
) -> List[Dict[str, Any]]:
    """Installations of the product among one package manager's rows."""
    installed = [(p.name, p.installed_version) for p in rows]
    items = mappings.detect_installations(doc, manager, installed)
    for item in items:
        item["capabilities"] = {
            cap: doc["capabilities"][cap]["status"] for cap in mappings.CAPABILITIES
        }
        if doc.get("assessor"):
            item["role"] = "server"
            item["assessment"], item["verification"] = _server_assessment(
                db,
                system,
                doc,
                manager=manager,
                matches=[p for p in rows if p.name == item["package"]],
                offers=offers,
            )
    return items


def _excluded_components(
    doc: Dict[str, Any], manager: str, rows: Sequence[Package]
) -> List[Dict[str, Any]]:
    """Packages the mapping lists as not the product itself."""
    excluded: List[Dict[str, Any]] = []
    for pkg in rows:
        component = mappings.find_component_for_package(manager, pkg.name)
        if component is None or component[0]["id"] != doc["id"]:
            continue
        excluded.append(
            {
                "mapping_id": doc["id"],
                "product": doc["product"],
                "role": "excluded_component",
                "package": pkg.name,
                "component_role": component[1]["role"],
                "installed_version": pkg.installed_version,
                "excluded_reason": component[1]["reason"],
                "installation_type": "package",
            }
        )
    return excluded


def describe_applications(
    db: Session, system: System, *, inventory: Optional[_Inventory] = None
) -> List[Dict[str, Any]]:
    """Mapped applications on a host: installations of the product, with the
    assessor's view where the mapping has one, and packages the mapping lists as
    not the product itself, which are excluded from findings. A caller that has
    already read the ``inventory`` has the answer drawn from that read."""
    if inventory is None:
        inventory = _read_inventory(db, system.id)
    offers = {pkg.id: upd for pkg, upd in inventory}
    by_manager = _packages_by_manager(inventory)
    found: List[Dict[str, Any]] = []
    for doc in mappings.list_mappings():
        for manager, rows in by_manager.items():
            found.extend(
                _installations(
                    db, system, doc, manager=manager, rows=rows, offers=offers
                )
            )
            found.extend(_excluded_components(doc, manager, rows))
    return found


class VerificationError(Exception):
    """A host check or verification that cannot be attempted; ``code`` is a
    stable reason."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _server_package(db: Session, system: System, mapping_id: str) -> Package:
    """The one installed server package of the application on the host."""
    return _only_server_package(
        db.query(Package).filter(Package.system_id == system.id), mapping_id
    )


def _only_server_package(rows: Iterable[Package], mapping_id: str) -> Package:
    """The one row of ``rows`` that is a server package of the application."""
    found = []
    for candidate in rows:
        manager = origins.package_manager_for_type(candidate.package_type)
        match = mappings.find_mapping_for_package(manager, candidate.name)
        if match is not None and match[0]["id"] == mapping_id:
            found.append(candidate)
    if not found:
        raise VerificationError(
            "not_installed", "no server package of this application is installed"
        )
    if len(found) > 1:
        raise VerificationError(
            "ambiguous",
            "several server packages of this application are listed as installed; "
            "scan the host again",
        )
    return found[0]


def _answers(run: Any, system: System, argvs: Sequence[Sequence[str]]) -> List[Any]:
    """What each read-only command printed, None for one that did not run."""
    outputs: List[Any] = []
    for argv in argvs:
        try:
            result = run(system, argv)
        except Exception:  # pylint: disable=broad-except
            result = None
        if result is None or result.error or result.exit_code != 0:
            outputs.append(None)
        else:
            outputs.append(result.stdout or "")
    return outputs


def _rpm_answer_incomplete(
    name: str, version: str, snapshot: Dict[str, Any], outputs: Sequence[str]
) -> bool:
    """Whether an RPM answer cannot be taken as complete: output cut off inside a
    line, a row about the package that does not name its repository, or a row for
    this architecture and version whose epoch cannot be read. Any of these could
    hide another repository that offers the same revision."""
    if any(text and not text.endswith("\n") for text in outputs):
        return True
    for line in (outputs[2] if len(outputs) > 2 else "").splitlines():
        parts = line.rstrip("\r").split("\t")
        if parts[0] != name:
            continue
        if len(parts) < 4:
            return True
        # Split at the last colon, so that a row without an epoch or with a
        # malformed one still shows which version it is about.
        epoch, _, evr = parts[2].rpartition(":")
        if (
            parts[1] == _probe_arch(snapshot)
            and evr == version
            and (
                not re.fullmatch("[0-9]+", epoch)
                or origins.normalize_rpm_repo_id(parts[3]) is None
            )
        ):
            return True
    return False


def _offer_blockers(
    entries: Sequence[UpdateOriginTrust],
    manager: str,
    name: str,
    version: str,
    snapshot: Dict[str, Any],
    outputs: Sequence[str],
) -> List[Dict[str, str]]:
    """What the package manager's own answers say against the pinned offer."""
    if manager != origins.MANAGER_RPM:
        return _evaluate_apt(entries, name, version, snapshot, outputs[0])
    incomplete = (
        [
            _blocker(
                BLOCK_INCOMPLETE_ORIGIN,
                "the host's answer about the sources of this version could not be "
                "read in full",
            )
        ]
        if _rpm_answer_incomplete(name, version, snapshot, outputs)
        else []
    )
    return incomplete + _evaluate_rpm(entries, name, version, snapshot, outputs)


def _qualification_state(
    checks: Sequence[Dict[str, str]], answers: Sequence[Optional[str]]
) -> str:
    """Failed when any requirement failed; passed only when every requirement
    passed and every command ran."""
    statuses = {c["status"] for c in checks}
    if "fail" in statuses:
        return "failed"
    if statuses == {"pass"} and None not in answers:
        return "passed"
    return "unknown"


def _host_results(
    entries: Sequence[UpdateOriginTrust],
    assessor: Any,
    doc: Dict[str, Any],
    *,
    manager: str,
    name: str,
    version: str,
    snapshot: Dict[str, Any],
    answers: Sequence[Optional[str]],
    artifact: Dict[str, str],
) -> Tuple[str, List[Dict[str, str]]]:
    """``(state, checks)`` of a host qualification from what each probe command
    printed, None for one that did not run. The package manager's answer is
    judged from its own commands only, so another requirement that fails or
    cannot be asked does not decide it."""
    used = 3 if manager == origins.MANAGER_RPM else 1
    outputs = [a or "" for a in answers]
    if len(answers) < used or any(a is None for a in answers[:used]):
        offer = ("unknown", "the package manager did not answer on the host")
    else:
        refused = _offer_blockers(
            entries, manager, name, version, snapshot, outputs[:used]
        )
        if any(b["code"] == BLOCK_INCOMPLETE_ORIGIN for b in refused):
            offer = ("unknown", "; ".join(b["message"] for b in refused)[:1000])
        elif refused:
            offer = ("fail", "; ".join(b["message"] for b in refused)[:1000])
        else:
            offer = (
                "pass",
                "the host confirmed the installed revision and pinned offer",
            )
    checks = [
        artifact,
        {"id": "package_manager_offer", "status": offer[0], "detail": offer[1]},
    ] + assessor.host_checks(
        assessor.config(doc),
        outputs[used:],
        installed_version=snapshot.get("installed_version"),
        manager=manager,
        name=name,
        offered_version=version,
    )
    return _qualification_state(checks, answers), checks


def _artifact_check(
    assessor: Any, doc: Dict[str, Any], *, name: str, snapshot: Dict[str, Any]
) -> Any:
    """The assessor's comparison of the installed files with the official
    artifact, with the artifact already fetched and authenticated."""
    return assessor.ArtifactCheck(
        assessor.config(doc),
        manager=str(snapshot.get("package_manager") or ""),
        name=name,
        version=snapshot.get("installed_version"),
        epoch=snapshot.get("installed_epoch"),
        architecture=snapshot.get("package_architecture"),
    )


def _artifact_answer(
    run: Any, system: System, comparison: Any
) -> Tuple[Dict[str, str], Dict[str, Any]]:
    """``(check, evidence)`` of the artifact comparison on the host."""
    answer = None
    if comparison.argv is not None:
        answer = _answers(run, system, [comparison.argv])[0]
    return comparison.judge(answer)


def has_host_check(snapshot: Dict[str, Any]) -> bool:
    """Whether the candidate's product records what its host checks find."""
    assessor, _doc = _assessor_for(snapshot)
    return assessor is not None and hasattr(assessor, "host_checks")


def qualify_for_dispatch(  # pylint: disable=too-many-arguments,too-many-locals
    db: Session,
    system: System,
    *,
    name: str,
    version: str,
    snapshot: Dict[str, Any],
    entries: Sequence[UpdateOriginTrust],
    run: Any,
    actor: Dict[str, Any],
) -> List[Dict[str, str]]:
    """The host qualification immediately before an install, for a product that
    records it. Returns the blockers. When there are any, the result of every
    requirement is recorded for this installation and offer, so that reports and
    plan validation use it until a fresh host check passes."""
    assessor, doc = _assessor_for(snapshot)
    manager = str(snapshot.get("package_manager") or "")
    binding = None
    pkg = next(
        (
            p
            for p in db.query(Package).filter(
                Package.system_id == system.id, Package.name == name
            )
            if p.architecture in (None, snapshot.get("package_architecture"))
        ),
        None,
    )
    if pkg is not None:
        upd = (
            db.query(PackageUpdate)
            .filter(
                PackageUpdate.system_id == system.id,
                PackageUpdate.package_id == pkg.id,
            )
            .first()
        )
        found = mappings.find_mapping_for_package(manager, name)
        if upd is not None and found is not None:
            # Fixed before the host is asked, as for an operator's check.
            binding = assessor.host_check_binding(
                pkg, upd, manager=manager, edition_id=found[1]["id"]
            )
    # The artifact is fetched before the host is asked, so that what the host
    # answers is as close to the install as possible.
    comparison = _artifact_check(assessor, doc, name=name, snapshot=snapshot)
    argvs = probe_argvs(manager, name, snapshot)
    answers: List[Optional[str]] = []
    artifact, evidence = _artifact_answer(run, system, comparison)
    if argvs is None:
        blockers = [
            _blocker(
                BLOCK_PROBE_FAILED,
                "no repository check exists for this package identity",
            )
        ]
    else:
        # Every command is asked even after one fails: what the others establish
        # is recorded on its own.
        answers = _answers(run, system, argvs)
        if None in answers:
            blockers = [
                _blocker(
                    BLOCK_PROBE_FAILED,
                    "the host could not confirm the candidate and its repositories",
                )
            ]
        else:
            blockers = evaluate_probe(
                entries,
                manager=manager,
                name=name,
                version=version,
                snapshot=snapshot,
                outputs=answers,
            )
            if manager == origins.MANAGER_RPM and _rpm_answer_incomplete(
                name, version, snapshot, answers[:3]
            ):
                blockers = [
                    _blocker(
                        BLOCK_INCOMPLETE_ORIGIN,
                        "the host's answer about the sources of this version could "
                        "not be read in full",
                    )
                ] + blockers
    if artifact["status"] != "pass":
        blockers = blockers + [_blocker(BLOCK_ARTIFACT, artifact["detail"])]
    if blockers and binding is not None:
        state, checks = _host_results(
            entries,
            assessor,
            doc,
            manager=manager,
            name=name,
            version=version,
            snapshot=snapshot,
            answers=answers,
            artifact=artifact,
        )
        assessor.record_dispatch_refusal(
            system=system,
            binding=binding,
            state="failed" if state == "passed" else state,
            checks=checks,
            actor=actor,
            artifact=evidence,
        )
    return blockers


def _assessment_after_check(
    db: Session,
    system: System,
    doc: Dict[str, Any],
    assessor: Any,
    binding: Any,
) -> Any:
    """The assessment of the checked installation, given only while the
    inventory, read afresh, still holds exactly what ``binding`` describes, and
    drawn from that same read."""
    inventory = _read_inventory(db, system.id, refresh=True)
    current = _only_server_package((row for row, _offer in inventory), doc["id"])
    offer = {row.id: upd for row, upd in inventory}[current.id]
    if offer is None:
        raise VerificationError(
            "no_offer", "no update is offered for the installed server package"
        )
    current_manager = origins.package_manager_for_type(current.package_type)
    if binding != assessor.host_check_binding(
        current,
        offer,
        manager=current_manager,
        edition_id=mappings.find_mapping_for_package(current_manager, current.name)[1][
            "id"
        ],
    ):
        raise VerificationError(
            "changed",
            "the installed package or its offer changed while the host was being "
            "checked; scan the host again",
        )
    item = next(
        (
            i
            for i in describe_applications(db, system, inventory=inventory)
            if i["mapping_id"] == doc["id"] and i.get("package") == current.name
        ),
        None,
    )
    if item is None:
        raise RuntimeError(
            "the checked server package is not among the host's applications"
        )
    return item.get("assessment")


def check_application_host(  # pylint: disable=too-many-locals
    db: Session,
    system: System,
    mapping_id: str,
    *,
    run: Any,
    actor: Dict[str, Any],
) -> Dict[str, Any]:
    """Run the read-only checks an update of the application depends on, before
    anything is planned, and record the result for exactly this installation and
    pinned offer. The same checks run again immediately before an install."""
    doc = mappings.get_mapping(mapping_id)
    assessor = _assessor(doc) if doc else None
    if doc is None or assessor is None or not hasattr(assessor, "host_checks"):
        raise VerificationError("unsupported", "this application has no host check")
    pkg = _server_package(db, system, doc["id"])
    upd = (
        db.query(PackageUpdate)
        .filter(
            PackageUpdate.system_id == system.id, PackageUpdate.package_id == pkg.id
        )
        .first()
    )
    if upd is None:
        raise VerificationError(
            "no_offer", "no update is offered for the installed server package"
        )
    manager = origins.package_manager_for_type(pkg.package_type)
    edition_id = mappings.find_mapping_for_package(manager, pkg.name)[1]["id"]
    entries = origins.list_trusts(db)
    view = assess_candidate(entries, pkg, upd, system=system)
    snap = candidate_snapshot(view)
    # What is being checked is fixed before the host is asked, so a scan in the
    # meantime leaves a record that no longer applies.
    binding = assessor.host_check_binding(
        pkg, upd, manager=manager, edition_id=edition_id
    )
    version = upd.available_version
    argvs = probe_argvs(manager, pkg.name, snap)
    if argvs is None:
        raise VerificationError(
            "identity",
            "the identity of the installed or offered package is incomplete; scan "
            "the host again",
        )
    started = datetime.utcnow()
    artifact, evidence = _artifact_answer(
        run, system, _artifact_check(assessor, doc, name=pkg.name, snapshot=snap)
    )
    state, checks = _host_results(
        entries,
        assessor,
        doc,
        manager=manager,
        name=pkg.name,
        version=version,
        snapshot=snap,
        answers=_answers(run, system, argvs),
        artifact=artifact,
    )
    assessor.record_host_check(
        db,
        system=system,
        binding=binding,
        state=state,
        checks=checks,
        actor=actor,
        started_at=started,
        artifact=evidence,
    )
    # The record is committed and stands, whether or not the assessment below
    # can still be given.
    assessment = _assessment_after_check(db, system, doc, assessor, binding)
    return {"state": state, "checks": checks, "assessment": assessment}


def verify_application(
    db: Session,
    system: System,
    mapping_id: str,
    *,
    run: Any,
    actor: Dict[str, Any],
) -> Dict[str, Any]:
    """Run the assessor's read-only checks on the host and record the result.

    ``run(system, argv)`` returns an object with ``exit_code``, ``stdout`` and
    ``error``. A command that did not run leaves the result pending, never
    verified. The result is recorded in the audit trail, which is what later
    reads of the verification state use."""
    doc = mappings.get_mapping(mapping_id)
    assessor = _assessor(doc) if doc else None
    if doc is None or assessor is None:
        raise VerificationError("unsupported", "this application has no verification")
    pkg = _server_package(db, system, doc["id"])
    # After a successful deployment the inventory may still show the previous
    # release; the check must confirm the release that was deployed.
    target = assessor.verification_target(
        db,
        system.id,
        pkg.installed_version,
        pkg.last_audited,
        installed_epoch=pkg.epoch,
        architecture=pkg.architecture,
    )
    expected = target["version"]
    deployment = target["deployment"]
    manager = origins.package_manager_for_type(pkg.package_type)
    # A deployment of the other server package is checked under its own name.
    package = target.get("package") or pkg.name
    argvs = assessor.verification_argvs(
        assessor.config(doc), manager=manager, name=package
    )
    outputs = [a or "" for a in _answers(run, system, argvs)]
    verdict = assessor.evaluate_verification(
        assessor.config(doc),
        mappings.upstream_version(doc, expected),
        outputs,
        expected_revision=expected,
        expected_epoch=target["epoch"],
        expected_architecture=target["architecture"],
        manager=manager,
        audited=assessor.audited_revision(
            assessor.config(doc),
            installed_version=pkg.installed_version,
            installed_epoch=pkg.epoch,
            audited_at=pkg.last_audited,
            expected=expected,
            expected_epoch=target["epoch"],
            deployed_at=deployment["at"] if deployment else None,
        ),
    )
    found = mappings.find_mapping_for_package(manager, pkg.name)
    acquisition = assessor.record_acquisition(
        db,
        pkg,
        cfg=assessor.config(doc),
        edition_id=found[1]["id"] if found is not None else None,
        manager=manager,
        verdict=verdict,
        target=target,
    )
    assessor.record_verification(
        db,
        system=system,
        installed_version=expected,
        result={**verdict, "acquisition": acquisition["state"]},
        actor=actor,
        epoch=target["epoch"],
        architecture=target["architecture"],
        package=package,
    )
    return {
        **verdict,
        "acquisition": acquisition,
        "installed_version": expected,
        "verification": assessor.verification_status(
            db,
            system.id,
            pkg.installed_version,
            pkg.last_audited,
            installed_epoch=pkg.epoch,
            architecture=pkg.architecture,
        ),
    }


def _application_hosts(
    db: Session, doc: Dict[str, Any], system_ids: Optional[Set[int]]
) -> List[System]:
    """Hosts in scope that carry any package the mapping names."""
    if system_ids is not None and not system_ids:
        return []
    names = {pkg["name"] for ed in doc["editions"] for pkg in ed["packages"]} | {
        c["name"] for c in doc.get("non_server_components", [])
    }
    query = (
        db.query(System)
        .join(Package, Package.system_id == System.id)
        .filter(Package.name.in_(names))
        .distinct()
        .order_by(System.hostname)
    )
    if system_ids is not None:
        query = query.filter(System.id.in_(system_ids))
    return query.all()


def _split_application_hosts(
    db: Session, hosts: Sequence[System], mapping_id: str
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """``(servers, excluded)``: hosts with a server installation, and hosts that
    carry only excluded components."""
    servers: List[Dict[str, Any]] = []
    excluded: List[Dict[str, Any]] = []
    for host in hosts:
        items = [
            i for i in describe_applications(db, host) if i["mapping_id"] == mapping_id
        ]
        row_servers = [i for i in items if i.get("role") != "excluded_component"]
        row_excluded = [i for i in items if i.get("role") == "excluded_component"]
        if row_servers:
            servers.append(
                {"system_id": host.id, "hostname": host.hostname, "items": row_servers}
            )
        elif row_excluded:
            excluded.append(
                {"system_id": host.id, "hostname": host.hostname, "items": row_excluded}
            )
    return servers, excluded


def fleet_applications(
    db: Session, mapping_id: str, *, system_ids: Optional[Set[int]] = None
) -> Dict[str, Any]:
    """Per-host view of one application across the caller's fleet scope: hosts
    with a server installation (installed, offered and fixed versions), hosts
    carrying only excluded components, and what the inventory cannot see. A host
    with no mapped package is not listed; whether it runs the product as a
    container, chart or source build is unknown, and ``coverage`` says so."""
    doc = mappings.get_mapping(mapping_id)
    if doc is None:
        return {}
    hosts = _application_hosts(db, doc, system_ids)
    servers, excluded = _split_application_hosts(db, hosts, mapping_id)
    assessor = _assessor(doc)
    return {
        "mapping_id": doc["id"],
        "product": doc["product"],
        "servers": servers,
        "excluded_hosts": excluded,
        "coverage": assessor.coverage(doc) if assessor is not None else None,
        "release_notices": (
            assessor.release_notice_status(db)
            if assessor is not None and hasattr(assessor, "release_notice_status")
            else None
        ),
    }
