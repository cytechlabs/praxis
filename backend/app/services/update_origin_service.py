"""Where a package update candidate comes from, and which origins are trusted.

Two concerns live here because they decide the same question, whether a
repository candidate may be offered for a patch plan:

* Reading origin evidence from the host's package manager. APT reports it
  through ``apt-cache policy``: each version lists the repositories that carry
  it, with their pin priority. DNF and YUM name the repository id next to every
  candidate in ``check-update``.
* Operator trust. Only an administrator creates, enables or removes a trusted
  origin. Nothing observed on a host, and no application mapping, grants trust.

Origins are stored without credentials, queries or fragments. An origin the host
did not report stays unknown; it is never assumed to be trusted or untrusted.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy.orm import Session

from ..db.models import UpdateOriginTrust
from .audit_event_service import safe_emit
from .origin_normalize import (  # noqa: F401; pylint: disable=unused-import
    _RPM_REPO_ID_RE,
    _SAFE_PACKAGE_NAME_RE,
    _SUITE_RE,
    MANAGER_APT,
    MANAGER_RPM,
    MAX_CHANNEL_LENGTH,
    MAX_CHANNELS,
    MAX_ORIGIN_LENGTH,
    VALID_MANAGERS,
    OriginTrustError,
    deb_identity,
    normalize_apt_origin,
    normalize_rpm_repo_id,
    package_identity,
    package_manager_for_type,
    rpm_identity,
    validate_origin,
)

TRUST_TRUSTED = "trusted"
TRUST_UNTRUSTED = "untrusted"
TRUST_UNKNOWN = "unknown"

AUDIT_TRUST_CREATED = "update_origin_trust.created"
AUDIT_TRUST_UPDATED = "update_origin_trust.updated"
AUDIT_TRUST_DELETED = "update_origin_trust.deleted"

# One ``apt-cache policy`` call covers this many packages, and a scan makes at
# most MAX_POLICY_CALLS of them, so a host with thousands of pending updates
# cannot turn a scan into an unbounded number of remote commands. A package
# beyond the cap is recorded as having incomplete origin evidence, never as
# having none.
# Distinct repository and channel instances kept per candidate. A candidate with
# more is recorded as incomplete, never as a shorter complete list.
MAX_ORIGIN_SOURCES = 20
POLICY_BATCH_SIZE = 50
MAX_POLICY_CALLS = 40

_ARCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")


# -- APT policy evidence ------------------------------------------------------


def apt_policy_identity(name: str, arch: Optional[str]) -> Optional[str]:
    """``name:arch`` as passed to ``apt-cache policy``, or None when either part
    is not a plain identifier. The architecture is always named, so a multiarch
    host answers for the exact package and never for a sibling."""
    if not _SAFE_PACKAGE_NAME_RE.match(name or ""):
        return None
    if arch is not None and not _ARCH_RE.match(arch):
        return None
    return f"{name}:{arch}" if arch else name


def apt_policy_plan(
    packages: Iterable[Tuple[str, Optional[str]]],
) -> Tuple[List[Tuple[str, List[str]]], List[str]]:
    """``(batches, unqueried)`` for ``(name, arch)`` pairs.

    Each batch is ``(command, identities)``: a quoted ``apt-cache policy`` call
    over at most POLICY_BATCH_SIZE identities, and at most MAX_POLICY_CALLS of
    them. ``unqueried`` lists the identities that will have no answer because
    they are not plain identifiers or fall beyond the cap. They are reported, not
    dropped, so the caller can record that their origin evidence is incomplete.
    """
    identities: List[str] = []
    unqueried: List[str] = []
    seen = set()
    for name, arch in packages:
        identity = apt_policy_identity(name, arch)
        if identity is None:
            unqueried.append(f"{name}:{arch}" if arch else str(name))
            continue
        if identity in seen:
            continue
        seen.add(identity)
        identities.append(identity)
    cap = POLICY_BATCH_SIZE * MAX_POLICY_CALLS
    unqueried.extend(identities[cap:])
    identities = identities[:cap]
    batches = []
    for start in range(0, len(identities), POLICY_BATCH_SIZE):
        chunk = identities[start : start + POLICY_BATCH_SIZE]
        quoted = " ".join(shlex.quote(i) for i in chunk)
        batches.append((f"LC_ALL=C apt-cache policy -- {quoted} 2>/dev/null", chunk))
    return batches, unqueried


def apt_policy_commands(packages: Iterable[Tuple[str, Optional[str]]]) -> List[str]:
    """The ``apt-cache policy`` commands of :func:`apt_policy_plan`."""
    return [command for command, _ids in apt_policy_plan(packages)[0]]


_DPKG_STATUS = "/var/lib/dpkg/status"

_POLICY_HEADER_RE = re.compile(r"^(\S+):\s*$")
_POLICY_FIELD_RE = re.compile(r"^\s+(Installed|Candidate):\s*(\S+)\s*$")
_POLICY_VERSION_RE = re.compile(r"^\s*(?:\*\*\*\s+)?(\S+)\s+(-?\d+)\s*$")
# ``PRIORITY URL SUITE/COMPONENT ARCH Packages`` for a normal repository,
# ``PRIORITY URL ./ Packages`` for a flat one, ``PRIORITY /var/lib/dpkg/status``
# for the installed record.
_POLICY_SOURCE_RE = re.compile(
    r"^\s+(-?\d+)\s+(\S+)(?:\s+(\S+)(?:\s+(\S+))?\s+Packages)?\s*$"
)


@dataclass(frozen=True)
class PolicySource:
    """One repository carrying a version, as ``apt-cache policy`` lists it."""

    priority: int
    repo: str
    channel: Optional[str]


@dataclass
class PolicyVersion:
    """A version in the table: its effective priority (after pins) and the
    repositories that carry it."""

    version: str
    priority: int
    sources: List[PolicySource]
    # False when a source line of this version could not be read in full, so the
    # list of sources may be missing one.
    complete: bool = True


@dataclass
class PolicyEntry:
    """What ``apt-cache policy`` says about one package identity."""

    installed: Optional[str]
    candidate: Optional[str]
    versions: Dict[str, PolicyVersion]


def parse_apt_policy(output: str) -> Dict[str, PolicyEntry]:
    """``{header: PolicyEntry}`` keyed by the header APT printed.

    The native architecture is printed as ``name`` and any other as
    ``name:arch``; use :func:`apt_policy_entry` to look one up. The local dpkg
    status line carries no repository and is ignored. Sources are ordered by
    descending priority.
    """
    result: Dict[str, PolicyEntry] = {}
    entry: Optional[PolicyEntry] = None
    version: Optional[PolicyVersion] = None
    in_table = False
    for line in (output or "").splitlines():
        header = _POLICY_HEADER_RE.match(line)
        if header and not line.startswith(" "):
            entry = PolicyEntry(None, None, {})
            result[header.group(1)] = entry
            version = None
            in_table = False
            continue
        if entry is None:
            continue
        field = _POLICY_FIELD_RE.match(line)
        if field and not in_table:
            value = None if field.group(2) == "(none)" else field.group(2)
            if field.group(1) == "Installed":
                entry.installed = value
            else:
                entry.candidate = value
            continue
        if line.strip() == "Version table:":
            in_table = True
            continue
        if not in_table:
            continue
        ver = _POLICY_VERSION_RE.match(line)
        if ver:
            version = PolicyVersion(ver.group(1), int(ver.group(2)), [])
            entry.versions[version.version] = version
            continue
        src = _POLICY_SOURCE_RE.match(line)
        if src and version is not None:
            repo = normalize_apt_origin(src.group(2))
            if repo is None:
                # The installed record names a local file, not a repository; any
                # other source that cannot be read is a source we do not know.
                if src.group(2) != _DPKG_STATUS:
                    version.complete = False
                continue
            channel = src.group(3)
            if channel and len(channel) > MAX_CHANNEL_LENGTH:
                channel = channel[:MAX_CHANNEL_LENGTH]
                version.complete = False
            version.sources.append(PolicySource(int(src.group(1)), repo, channel))
        elif version is not None and line.strip():
            # A line in the version table that is neither a version nor a source
            # we understand: the table is not fully read.
            version.complete = False
    for item in result.values():
        for ver in item.versions.values():
            ver.sources.sort(key=lambda s: -s.priority)
    return result


def apt_policy_entry(
    policy: Dict[str, PolicyEntry], name: str, arch: Optional[str]
) -> Optional[PolicyEntry]:
    """The entry for ``name`` of architecture ``arch`` from a policy listing
    requested with :func:`apt_policy_commands`: the ``name:arch`` header when the
    architecture is not the native one, otherwise the bare name."""
    if arch and f"{name}:{arch}" in policy:
        return policy[f"{name}:{arch}"]
    return policy.get(name)


def apt_origin_for(
    policy: Dict[str, PolicyEntry], name: str, arch: Optional[str], version: str
) -> Optional[PolicyVersion]:
    """The table row APT would install ``name=version`` from, if it names a
    repository."""
    entry = apt_policy_entry(policy, name, arch)
    row = entry.versions.get(version) if entry else None
    return row if row is not None and row.sources else None


def distinct_sources(
    row: PolicyVersion, cap: int = MAX_ORIGIN_SOURCES
) -> Tuple[List[PolicySource], int, bool]:
    """``(kept, distinct, complete)`` for a version's sources.

    Identities are the ``(repository, channel)`` pairs, so one instance listed
    several times (for example once per architecture) counts once, at its
    highest priority. At most ``cap`` are kept, highest priority first;
    ``distinct`` is the full count. ``complete`` is false when the list could be
    missing an instance: more distinct instances than ``cap``, or a source line
    that was not read in full.
    """
    seen = set()
    unique: List[PolicySource] = []
    for source in row.sources:
        key = (source.repo, source.channel)
        if key not in seen:
            seen.add(key)
            unique.append(source)
    # A version with no readable source at all is not "offered by nothing": the
    # answer was empty or unreadable, so it establishes nothing.
    return unique[:cap], len(unique), row.complete and 0 < len(unique) <= cap


def top_sources(row: PolicyVersion) -> List[PolicySource]:
    """The sources tied at the highest priority for a version."""
    if not row.sources:
        return []
    best = row.sources[0].priority
    return [s for s in row.sources if s.priority == best]


# -- trust -------------------------------------------------------------------


def _clean_channels(channels: Optional[Sequence[str]]) -> Optional[List[str]]:
    if channels is None:
        return None
    if not isinstance(channels, (list, tuple)):
        raise OriginTrustError("channels must be a list of suite names")
    cleaned: List[str] = []
    for item in channels:
        if not isinstance(item, str) or not _SUITE_RE.match(item.strip()):
            raise OriginTrustError(f"invalid channel {item!r}")
        if item.strip() not in cleaned:
            cleaned.append(item.strip())
    if len(cleaned) > MAX_CHANNELS:
        raise OriginTrustError(f"at most {MAX_CHANNELS} channels are allowed")
    return cleaned or None


def trust_to_read(row: UpdateOriginTrust) -> Dict[str, Any]:
    return {
        "id": row.id,
        "label": row.label,
        "package_manager": row.package_manager,
        "origin": row.origin,
        "channels": list(row.channels or []),
        "enabled": bool(row.enabled),
        "allow_installed_origin_change": bool(row.allow_installed_origin_change),
        "notes": row.notes,
        "created_by": row.created_by,
        "updated_by": row.updated_by,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def list_trusts(db: Session) -> List[UpdateOriginTrust]:
    return (
        db.query(UpdateOriginTrust)
        .order_by(UpdateOriginTrust.package_manager, UpdateOriginTrust.origin)
        .all()
    )


def _emit(
    db: Session,
    action: str,
    row: UpdateOriginTrust,
    actor: Dict[str, Any],
    **extra: Any,
) -> None:
    safe_emit(
        db=db,
        action=action,
        outcome="success",
        actor_user_id=actor.get("user_id"),
        actor_username=actor.get("username"),
        actor_ip=actor.get("ip"),
        target_kind="update_origin_trust",
        target_id=str(row.id),
        context={
            "package_manager": row.package_manager,
            "origin": row.origin,
            "label": row.label,
            "enabled": bool(row.enabled),
            "allow_installed_origin_change": bool(row.allow_installed_origin_change),
            "channels": list(row.channels or []),
            **extra,
        },
    )


def create_trust(
    db: Session,
    *,
    label: str,
    package_manager: str,
    origin: str,
    channels: Optional[Sequence[str]] = None,
    enabled: bool = True,
    allow_installed_origin_change: bool = False,
    notes: Optional[str] = None,
    actor: Optional[Dict[str, Any]] = None,
) -> UpdateOriginTrust:
    actor = actor or {}
    label = (label or "").strip()
    if not label or len(label) > 120:
        raise OriginTrustError("label is required and at most 120 characters")
    if notes is not None and len(notes) > 500:
        raise OriginTrustError("notes are at most 500 characters")
    canonical = validate_origin(package_manager, origin)
    cleaned = _clean_channels(channels)
    if cleaned and package_manager != MANAGER_APT:
        raise OriginTrustError("channels apply to APT origins only")
    exists = (
        db.query(UpdateOriginTrust)
        .filter(
            UpdateOriginTrust.package_manager == package_manager,
            UpdateOriginTrust.origin == canonical,
        )
        .first()
    )
    if exists is not None:
        raise OriginTrustError("that origin is already configured", code="conflict")
    row = UpdateOriginTrust(
        label=label,
        package_manager=package_manager,
        origin=canonical,
        channels=cleaned,
        enabled=bool(enabled),
        allow_installed_origin_change=bool(allow_installed_origin_change),
        notes=notes,
        created_by=actor.get("user_id"),
        updated_by=actor.get("user_id"),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    _emit(db, AUDIT_TRUST_CREATED, row, actor)
    return row


def update_trust(
    db: Session,
    trust_id: int,
    *,
    changes: Dict[str, Any],
    actor: Optional[Dict[str, Any]] = None,
) -> UpdateOriginTrust:
    """Apply the fields named in ``changes``. The identity (manager and origin)
    is fixed; replace an origin by deleting it and adding another."""
    actor = actor or {}
    row = db.query(UpdateOriginTrust).filter(UpdateOriginTrust.id == trust_id).first()
    if row is None:
        raise OriginTrustError("trusted origin not found", code="not_found")
    changed: Dict[str, Any] = {}
    if "label" in changes:
        label = (changes["label"] or "").strip()
        if not label or len(label) > 120:
            raise OriginTrustError("label is required and at most 120 characters")
        if label != row.label:
            changed["label"] = [row.label, label]
            row.label = label
    if "notes" in changes:
        notes = changes["notes"]
        if notes is not None and len(notes) > 500:
            raise OriginTrustError("notes are at most 500 characters")
        if notes != row.notes:
            changed["notes"] = True
            row.notes = notes
    if "channels" in changes:
        cleaned = _clean_channels(changes["channels"])
        if cleaned and row.package_manager != MANAGER_APT:
            raise OriginTrustError("channels apply to APT origins only")
        if (cleaned or []) != list(row.channels or []):
            changed["channels"] = [list(row.channels or []), cleaned or []]
            row.channels = cleaned
    if "enabled" in changes and changes["enabled"] is not None:
        enabled = bool(changes["enabled"])
        if enabled != bool(row.enabled):
            changed["enabled"] = [bool(row.enabled), enabled]
            row.enabled = enabled
    if (
        "allow_installed_origin_change" in changes
        and changes["allow_installed_origin_change"] is not None
    ):
        allow = bool(changes["allow_installed_origin_change"])
        if allow != bool(row.allow_installed_origin_change):
            changed["allow_installed_origin_change"] = [
                bool(row.allow_installed_origin_change),
                allow,
            ]
            row.allow_installed_origin_change = allow
    if not changed:
        return row
    row.updated_by = actor.get("user_id")
    db.commit()
    db.refresh(row)
    _emit(db, AUDIT_TRUST_UPDATED, row, actor, changes=changed)
    return row


def delete_trust(
    db: Session, trust_id: int, *, actor: Optional[Dict[str, Any]] = None
) -> None:
    actor = actor or {}
    row = db.query(UpdateOriginTrust).filter(UpdateOriginTrust.id == trust_id).first()
    if row is None:
        raise OriginTrustError("trusted origin not found", code="not_found")
    _emit(db, AUDIT_TRUST_DELETED, row, actor)
    db.delete(row)
    db.commit()


def _origin_covers(entry_origin: str, origin: str) -> bool:
    return origin == entry_origin or origin.startswith(entry_origin + "/")


def evaluate_trust(
    entries: Iterable[UpdateOriginTrust],
    package_manager: Optional[str],
    origin_repo: Optional[str],
    origin_channel: Optional[str],
) -> Tuple[str, Optional[UpdateOriginTrust], str]:
    """``(state, entry, reason)`` for a candidate's origin.

    ``trusted`` needs an enabled entry for the same package manager that covers
    the origin (an APT URL prefix on a path-segment boundary, or an exact RPM
    repository id) and, when the entry names channels, a channel whose suite is
    listed. An origin that is known but not covered is ``untrusted``. A candidate
    with no origin evidence is ``unknown``, which callers treat as not trusted.
    """
    if package_manager is None or not origin_repo:
        return TRUST_UNKNOWN, None, "the repository the candidate comes from is unknown"
    suite = (origin_channel or "").split("/", 1)[0]
    disabled_match: Optional[UpdateOriginTrust] = None
    channel_miss: Optional[UpdateOriginTrust] = None
    for entry in entries:
        if entry.package_manager != package_manager:
            continue
        if package_manager == MANAGER_APT:
            covered = _origin_covers(entry.origin, origin_repo)
        else:
            covered = entry.origin == origin_repo
        if not covered:
            continue
        if not entry.enabled:
            disabled_match = disabled_match or entry
            continue
        if entry.channels and suite not in entry.channels:
            channel_miss = channel_miss or entry
            continue
        return TRUST_TRUSTED, entry, ""
    if channel_miss is not None:
        return (
            TRUST_UNTRUSTED,
            channel_miss,
            f"channel {suite or '(none)'!r} is not trusted for this repository",
        )
    if disabled_match is not None:
        return TRUST_UNTRUSTED, disabled_match, "the trusted origin is disabled"
    return TRUST_UNTRUSTED, None, "the repository is not a trusted origin"
