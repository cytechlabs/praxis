"""Native distribution advisory ingestion + storage (PRA-163 slices 1+2).

Metadata-only. No package-manager execution, no live network fetch,
no plan generation, no preflight, no probes, no reboot/rollback,
no mirror rebuild/re-sign, no airgap changes.

Slice 1 (advisory storage + native-source import foundation):

* Normalizes per-source-kind raw payloads into a canonical
  advisory shape (`normalize_ubuntu_usn`, `normalize_redhat_updateinfo`,
  `normalize_debian_security`).
* Computes a deterministic ``digest`` from the canonical-JSON raw
  payload.
* Upserts advisory rows by ``(source_kind, source_advisory_id)`` —
  if the digest is unchanged the row is left alone (true no-op,
  no audit, counted as ``unchanged``); if the digest changed the
  row is refreshed and ``patch_advisory.refreshed`` fires; if the
  row is new ``patch_advisory.imported`` fires.
* Replaces the advisory's fixed-package set on every refresh
  (delete-then-insert by ``advisory_id``).
* Records a single :class:`PatchAdvisoryImport` row per call with
  imported/refreshed/unchanged/error counts and per-payload error
  details.

Slice 2 (host-applicability resolver):

* ``compute_host_applicability(db, system_id)`` joins
  ``HostFacts.distro_id_facts`` / ``HostFacts.distro_release`` and
  ``Package.name`` / ``Package.installed_version`` against Slice 1
  ``patch_advisory_fixed_packages`` rows. Per-host replace-all keeps
  the materialized row set in
  ``patch_advisory_host_applicability`` deterministic.
* Distro-release alias map (``_RELEASE_ALIASES``) bridges Ubuntu
  codenames (``jammy``/``noble``/...) ↔ versions (``22.04``/...) and
  Debian codenames (``bookworm``/...) ↔ majors. RHEL matches on
  major version segment.
* Local ``_compare_versions`` is a numeric-segment heuristic with
  optional epoch (``:`` prefix) handling — fixture-defensible for
  PRA-163 USN/DSA/RHSA shapes; documented as a known limitation if
  PRA-164 needs full distro-native comparison.
* ``recompute_after_advisory_import`` is the targeted fanout —
  collect ``(distro_id, distro_release, package_name)`` tuples
  touched by imported/refreshed advisories and recompute only the
  hosts whose facts and installed packages intersect those targets.
  Wired into ``import_advisories`` after audit emit so a digest-equal
  no-op import does not trigger applicability churn.
* ``patch_advisory.applicable_recomputed`` audit fires per host
  only when the row delta is non-zero.

Design locks (carry-forward from PRA-161/PRA-162):

* Local exception class so this service stays independent.
* ``safe_emit`` audit emission with no ``db=`` argument so it opens
  its own ``SessionLocal`` per ``feedback_safe_emit_session_boundary.md``.
* Audit happens AFTER the service's own commit. No audit on
  digest-equal or row-delta-zero no-ops.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import case, or_, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..db.models import (
    HostFacts,
    Package,
    PackageUpdate,
    PatchAdvisory,
    PatchAdvisoryFixedPackage,
    PatchAdvisoryHostApplicability,
    PatchAdvisoryHostAssessment,
    PatchAdvisoryImport,
    PatchAdvisoryRecomputeQueue,
    System,
    User,
)
from .audit_event_service import safe_emit
from .package_version_compare import (
    SCHEME_DEB,
    SCHEME_RPM,
    InvalidPackageVersion,
    compare_versions,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Local exception class
# ---------------------------------------------------------------------------


class PatchAdvisoryError(ValueError):
    """Raised when a payload normalization or import is rejected for
    semantic reasons (unknown source_kind, invalid vocabulary, missing
    required field, unknown actor, etc.).

    Subclasses ``ValueError`` so route layers (when added in Slice 4)
    can map the family to HTTP 422.
    """


# ---------------------------------------------------------------------------
# Audit event-type strings
# ---------------------------------------------------------------------------

AUDIT_PATCH_ADVISORY_IMPORTED = "patch_advisory.imported"
AUDIT_PATCH_ADVISORY_REFRESHED = "patch_advisory.refreshed"
AUDIT_PATCH_ADVISORY_APPLICABLE_RECOMPUTED = "patch_advisory.applicable_recomputed"


# ---------------------------------------------------------------------------
# Vocabularies (must mirror DB CHECK constraints in the migration)
# ---------------------------------------------------------------------------

SOURCE_KIND_UBUNTU_USN = "ubuntu_usn"
SOURCE_KIND_DEBIAN_SECURITY = "debian_security"
SOURCE_KIND_REDHAT_UPDATEINFO = "redhat_updateinfo"
VALID_SOURCE_KINDS = {
    SOURCE_KIND_UBUNTU_USN,
    SOURCE_KIND_DEBIAN_SECURITY,
    SOURCE_KIND_REDHAT_UPDATEINFO,
}

ADVISORY_CLASS_SECURITY = "security"
ADVISORY_CLASS_BUGFIX = "bugfix"
ADVISORY_CLASS_ENHANCEMENT = "enhancement"
ADVISORY_CLASS_OTHER = "other"
VALID_ADVISORY_CLASSES = {
    ADVISORY_CLASS_SECURITY,
    ADVISORY_CLASS_BUGFIX,
    ADVISORY_CLASS_ENHANCEMENT,
    ADVISORY_CLASS_OTHER,
}

SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"
SEVERITY_NEGLIGIBLE = "negligible"
SEVERITY_UNKNOWN = "unknown"
VALID_SEVERITIES = {
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_LOW,
    SEVERITY_NEGLIGIBLE,
    SEVERITY_UNKNOWN,
}

DISTRO_FAMILY_DEBIAN = "debian"
DISTRO_FAMILY_RHEL = "rhel"
VALID_DISTRO_FAMILIES = {DISTRO_FAMILY_DEBIAN, DISTRO_FAMILY_RHEL}

IMPORT_STATUS_SUCCESS = "success"
IMPORT_STATUS_PARTIAL = "partial"
IMPORT_STATUS_FAILED = "failed"
VALID_IMPORT_STATUSES = {
    IMPORT_STATUS_SUCCESS,
    IMPORT_STATUS_PARTIAL,
    IMPORT_STATUS_FAILED,
}


# ---------------------------------------------------------------------------
# Severity normalization map
# ---------------------------------------------------------------------------
#
# Native sources use overlapping but distinct severity vocabularies:
#
# * Ubuntu USN: "Critical", "High", "Medium", "Low", "Negligible".
# * Debian security tracker: "important", "high", "medium", "low".
# * Red Hat updateinfo / dnf: "Critical", "Important", "Moderate", "Low".
#
# Normalize to the canonical set so PRA-164 plan generation sees one
# vocabulary regardless of upstream source.

_SEVERITY_ALIASES: Dict[str, str] = {
    # USN / generic
    "critical": SEVERITY_CRITICAL,
    "high": SEVERITY_HIGH,
    "medium": SEVERITY_MEDIUM,
    "moderate": SEVERITY_MEDIUM,
    "low": SEVERITY_LOW,
    "negligible": SEVERITY_NEGLIGIBLE,
    "important": SEVERITY_HIGH,  # Red Hat / Debian
    "none": SEVERITY_NEGLIGIBLE,
    "unknown": SEVERITY_UNKNOWN,
    "unspecified": SEVERITY_UNKNOWN,
    "": SEVERITY_UNKNOWN,
}


def normalize_severity(value: Any) -> str:
    """Map a native severity string to the canonical vocabulary.

    Unrecognized values fall through to ``unknown`` rather than
    raising — operators can still see the raw value via the JSONB
    ``raw`` column on the advisory row.
    """
    if value is None:
        return SEVERITY_UNKNOWN
    key = str(value).strip().lower()
    return _SEVERITY_ALIASES.get(key, SEVERITY_UNKNOWN)


# ---------------------------------------------------------------------------
# Canonical payload shape
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class CanonicalAdvisoryPayload:
    """Source-neutral advisory shape consumed by :func:`import_advisories`.

    Per-source-kind ``normalize_*`` helpers turn a raw native dict into
    one or more of these. ``raw`` retains the original payload as JSONB
    so the source-of-truth context is never lost.
    """

    source_kind: str
    source_advisory_id: str
    advisory_class: str
    severity: str
    title: str
    distro_family: str
    summary: Optional[str] = None
    published_at: Optional[datetime] = None
    source_updated_at: Optional[datetime] = None
    cve_ids: Optional[List[str]] = None
    external_refs: Optional[List[str]] = None
    raw: Optional[Dict[str, Any]] = None
    fixed_packages: List[Dict[str, Any]] = dataclasses.field(default_factory=list)
    # ``feed`` payloads come from a publisher sync and may later be withdrawn by
    # it; ``manual`` payloads come from operator import.
    origin: str = "manual"
    source_revision: Optional[str] = None


VALID_ORIGINS = {"manual", "feed"}
VALID_PACKAGE_KINDS = {"binary", "source"}
VALID_VENDOR_STATES = {"fixed", "affected", "not_affected"}
VALID_BACKPORTS = {"vendor_backport", "upstream"}


# ---------------------------------------------------------------------------
# Payload validation + digest
# ---------------------------------------------------------------------------


def _parse_dt(value: Any) -> Optional[datetime]:
    if value is None or isinstance(value, datetime):
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        # Accept "Z" and bare datetimes; reject silently to None on
        # malformed values rather than dying mid-import.
        try:
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            return datetime.fromisoformat(s)
        except ValueError:
            return None
    return None


def _validate_payload(payload: CanonicalAdvisoryPayload) -> None:
    if payload.source_kind not in VALID_SOURCE_KINDS:
        raise PatchAdvisoryError(
            f"source_kind={payload.source_kind!r} not in {sorted(VALID_SOURCE_KINDS)}"
        )
    if not payload.source_advisory_id or not isinstance(
        payload.source_advisory_id, str
    ):
        raise PatchAdvisoryError("source_advisory_id is required")
    if len(payload.source_advisory_id) > 128:
        raise PatchAdvisoryError("source_advisory_id exceeds 128 characters")
    if payload.advisory_class not in VALID_ADVISORY_CLASSES:
        raise PatchAdvisoryError(
            f"advisory_class={payload.advisory_class!r} not in "
            f"{sorted(VALID_ADVISORY_CLASSES)}"
        )
    if payload.severity not in VALID_SEVERITIES:
        raise PatchAdvisoryError(
            f"severity={payload.severity!r} not in {sorted(VALID_SEVERITIES)}"
        )
    if payload.distro_family not in VALID_DISTRO_FAMILIES:
        raise PatchAdvisoryError(
            f"distro_family={payload.distro_family!r} not in "
            f"{sorted(VALID_DISTRO_FAMILIES)}"
        )
    if not payload.title or not isinstance(payload.title, str):
        raise PatchAdvisoryError("title is required")
    if len(payload.title) > 512:
        raise PatchAdvisoryError("title exceeds 512 characters")

    seen: set = set()
    for entry in payload.fixed_packages:
        if not isinstance(entry, dict):
            raise PatchAdvisoryError("fixed_packages entries must be dicts")
        for key in ("distro_id", "distro_release", "package_name"):
            v = entry.get(key)
            if not v or not isinstance(v, str):
                raise PatchAdvisoryError(
                    f"fixed_packages entry missing required string {key!r}"
                )
        kind = entry.get("package_kind") or "binary"
        vendor_state = entry.get("vendor_state") or (
            "fixed" if entry.get("fixed_version") else "affected"
        )
        backport = entry.get("backport")
        arch = entry.get("arch") or ""
        if kind not in VALID_PACKAGE_KINDS:
            raise PatchAdvisoryError(f"fixed_packages package_kind {kind!r} invalid")
        if vendor_state not in VALID_VENDOR_STATES:
            raise PatchAdvisoryError(
                f"fixed_packages vendor_state {vendor_state!r} invalid"
            )
        if backport is not None and backport not in VALID_BACKPORTS:
            raise PatchAdvisoryError(f"fixed_packages backport {backport!r} invalid")
        if not isinstance(arch, str) or len(arch) > 32:
            raise PatchAdvisoryError("fixed_packages arch must be a short string")
        if vendor_state == "fixed" and not entry.get("fixed_version"):
            raise PatchAdvisoryError("a fixed target must name its fixed_version")
        key_tuple = (
            entry["distro_id"],
            entry["distro_release"],
            entry["package_name"],
            kind,
            arch,
            entry.get("module") or "",
        )
        if key_tuple in seen:
            raise PatchAdvisoryError(f"duplicate fixed_packages target {key_tuple!r}")
        seen.add(key_tuple)
    if payload.origin not in VALID_ORIGINS:
        raise PatchAdvisoryError(f"origin={payload.origin!r} invalid")


def _compute_digest(raw: Optional[Dict[str, Any]]) -> str:
    """Sha256 of canonical-JSON ``raw`` payload, hex-encoded.

    ``sort_keys=True`` makes the digest deterministic across dict
    iteration orders. ``default=str`` is a defensive fallback for
    any non-JSON-serializable values that snuck into ``raw``.
    """
    blob = json.dumps(raw if raw is not None else {}, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _iso_or_none(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value is not None else None


def _payload_digest(payload: "CanonicalAdvisoryPayload") -> str:
    """Sha256 over everything an advisory stores, not only its raw document.

    A correction to severity, CVE references, title, description, links, dates or
    any target field (version, state, architecture, module, backport or the
    vendor evidence) changes the digest, so a metadata-only republication is
    refreshed rather than mistaken for an unchanged advisory.
    """
    targets = sorted(
        (
            {
                "distro_id": t["distro_id"],
                "distro_release": t["distro_release"],
                "package_name": t["package_name"],
                "package_kind": t.get("package_kind") or "binary",
                "arch": t.get("arch") or "",
                "module": t.get("module") or "",
                "fixed_version": t.get("fixed_version"),
                "vendor_state": t.get("vendor_state")
                or ("fixed" if t.get("fixed_version") else "affected"),
                "backport": t.get("backport"),
                "evidence": t.get("evidence"),
            }
            for t in payload.fixed_packages
        ),
        key=lambda t: json.dumps(t, sort_keys=True, default=str),
    )
    blob = json.dumps(
        {
            "raw": payload.raw if payload.raw is not None else {},
            "advisory_class": payload.advisory_class,
            "severity": payload.severity,
            "title": payload.title,
            "summary": payload.summary,
            "distro_family": payload.distro_family,
            "published_at": _iso_or_none(payload.published_at),
            "source_updated_at": _iso_or_none(payload.source_updated_at),
            "cve_ids": payload.cve_ids,
            "external_refs": payload.external_refs,
            "targets": targets,
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Per-source-kind normalizers
# ---------------------------------------------------------------------------
#
# Each accepts a single raw payload dict and returns one
# CanonicalAdvisoryPayload. Real callers (future fetcher slices) will
# stream native payloads through these. Keep them small and pure.


def normalize_ubuntu_usn(raw: Dict[str, Any]) -> CanonicalAdvisoryPayload:
    """Normalize a single Ubuntu USN payload.

    Expected raw shape (mirrors ``ubuntu.com/security/notices`` JSON):

        {
          "id": "USN-7234-1",
          "title": "OpenSSL vulnerabilities",
          "summary": "...",
          "cves": ["CVE-2024-1234"],
          "references": ["https://..."],
          "published": "2026-04-12T00:00:00Z",
          "release_packages": {
            "jammy": [{"name": "openssl", "version": "3.0.2-0ubuntu1.15"}],
            "noble": [{"name": "openssl", "version": "3.0.13-0ubuntu1"}],
          },
        }
    """
    if not isinstance(raw, dict):
        raise PatchAdvisoryError("ubuntu_usn payload must be a dict")
    advisory_id = raw.get("id")
    if not advisory_id:
        raise PatchAdvisoryError("ubuntu_usn payload missing 'id'")

    fixed: List[Dict[str, Any]] = []
    release_packages = raw.get("release_packages")
    if release_packages is None:
        release_packages = {}
    if not isinstance(release_packages, dict):
        raise PatchAdvisoryError(
            "ubuntu_usn 'release_packages' must be a dict release→[pkg]"
        )
    for release, pkgs in release_packages.items():
        if not isinstance(pkgs, list):
            continue
        for pkg in pkgs:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name")
            if not name:
                continue
            fixed.append(
                {
                    "distro_id": "ubuntu",
                    "distro_release": str(release),
                    "package_name": str(name),
                    "fixed_version": pkg.get("version"),
                }
            )

    return CanonicalAdvisoryPayload(
        source_kind=SOURCE_KIND_UBUNTU_USN,
        source_advisory_id=str(advisory_id),
        advisory_class=ADVISORY_CLASS_SECURITY,  # USNs are security advisories
        severity=normalize_severity(raw.get("severity")),
        title=str(raw.get("title") or advisory_id),
        summary=raw.get("summary"),
        distro_family=DISTRO_FAMILY_DEBIAN,
        published_at=_parse_dt(raw.get("published")),
        source_updated_at=_parse_dt(raw.get("updated") or raw.get("published")),
        cve_ids=list(raw.get("cves") or []) or None,
        external_refs=list(raw.get("references") or []) or None,
        raw=raw,
        fixed_packages=fixed,
    )


def normalize_debian_security(raw: Dict[str, Any]) -> CanonicalAdvisoryPayload:
    """Normalize a single Debian Security Advisory payload (DSA / DLA).

    Expected raw shape (mirrors Debian security tracker per-DSA JSON):

        {
          "id": "DSA-5512-1",
          "title": "openssl - security update",
          "description": "...",
          "cves": ["CVE-2024-1234"],
          "date": "2026-04-12",
          "releases": {
            "bookworm": {
              "fixed_version": "3.0.13-1~deb12u1",
              "packages": ["openssl"]
            }
          }
        }
    """
    if not isinstance(raw, dict):
        raise PatchAdvisoryError("debian_security payload must be a dict")
    advisory_id = raw.get("id")
    if not advisory_id:
        raise PatchAdvisoryError("debian_security payload missing 'id'")

    fixed: List[Dict[str, Any]] = []
    releases = raw.get("releases")
    if releases is None:
        releases = {}
    if not isinstance(releases, dict):
        raise PatchAdvisoryError(
            "debian_security 'releases' must be a dict release→info"
        )
    for release, info in releases.items():
        if not isinstance(info, dict):
            continue
        version = info.get("fixed_version")
        for pkg in info.get("packages") or []:
            if not pkg:
                continue
            fixed.append(
                {
                    "distro_id": "debian",
                    "distro_release": str(release),
                    "package_name": str(pkg),
                    "fixed_version": version,
                }
            )

    return CanonicalAdvisoryPayload(
        source_kind=SOURCE_KIND_DEBIAN_SECURITY,
        source_advisory_id=str(advisory_id),
        advisory_class=ADVISORY_CLASS_SECURITY,
        severity=normalize_severity(raw.get("severity")),
        title=str(raw.get("title") or advisory_id),
        summary=raw.get("description") or raw.get("summary"),
        distro_family=DISTRO_FAMILY_DEBIAN,
        published_at=_parse_dt(raw.get("date") or raw.get("published")),
        source_updated_at=_parse_dt(raw.get("updated") or raw.get("date")),
        cve_ids=list(raw.get("cves") or []) or None,
        external_refs=list(raw.get("references") or []) or None,
        raw=raw,
        fixed_packages=fixed,
    )


# Red Hat updateinfo "type" → canonical advisory_class.
_RHSA_TYPE_TO_CLASS: Dict[str, str] = {
    "security": ADVISORY_CLASS_SECURITY,
    "bugfix": ADVISORY_CLASS_BUGFIX,
    "enhancement": ADVISORY_CLASS_ENHANCEMENT,
    "newpackage": ADVISORY_CLASS_OTHER,
}


def normalize_redhat_updateinfo(raw: Dict[str, Any]) -> CanonicalAdvisoryPayload:
    """Normalize a single dnf/yum updateinfo entry (RHSA/RHBA/RHEA).

    Expected raw shape (mirrors ``updateinfo.xml`` parsed to dict):

        {
          "id": "RHSA-2024:1234",
          "type": "security",        # security|bugfix|enhancement|newpackage
          "severity": "Important",
          "title": "Important: openssl security update",
          "description": "...",
          "issued": "2026-04-12",
          "updated": "2026-04-13",
          "release": "9",            # major release; falls back to per-pkg
          "distro_id": "rhel",       # optional; defaults to 'rhel'
          "references": [
            {"type": "cve", "id": "CVE-2024-1234", "href": "https://..."},
            {"type": "self", "href": "https://..."}
          ],
          "packages": [
            {
              "name": "openssl",
              "version": "3.0.7-25.el9_3",
              "release": "9"   # optional per-pkg release override
            }
          ]
        }
    """
    if not isinstance(raw, dict):
        raise PatchAdvisoryError("redhat_updateinfo payload must be a dict")
    advisory_id = raw.get("id")
    if not advisory_id:
        raise PatchAdvisoryError("redhat_updateinfo payload missing 'id'")

    rhsa_type = str(raw.get("type") or "").strip().lower()
    advisory_class = _RHSA_TYPE_TO_CLASS.get(rhsa_type, ADVISORY_CLASS_OTHER)

    distro_id = str(raw.get("distro_id") or "rhel")
    default_release = raw.get("release")

    fixed: List[Dict[str, Any]] = []
    for pkg in raw.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        if not name:
            continue
        rel = pkg.get("release") or default_release
        if not rel:
            # Skip packages with no release context — the index demands it.
            continue
        fixed.append(
            {
                "distro_id": distro_id,
                "distro_release": str(rel),
                "package_name": str(name),
                "fixed_version": pkg.get("version"),
            }
        )

    cves: List[str] = []
    external: List[str] = []
    for ref in raw.get("references") or []:
        if isinstance(ref, dict):
            ref_type = (ref.get("type") or "").lower()
            if ref_type == "cve" and ref.get("id"):
                cves.append(str(ref["id"]))
            href = ref.get("href")
            if href:
                external.append(str(href))
        elif isinstance(ref, str):
            external.append(ref)

    return CanonicalAdvisoryPayload(
        source_kind=SOURCE_KIND_REDHAT_UPDATEINFO,
        source_advisory_id=str(advisory_id),
        advisory_class=advisory_class,
        severity=normalize_severity(raw.get("severity")),
        title=str(raw.get("title") or advisory_id),
        summary=raw.get("description") or raw.get("summary"),
        distro_family=DISTRO_FAMILY_RHEL,
        published_at=_parse_dt(raw.get("issued") or raw.get("published")),
        source_updated_at=_parse_dt(raw.get("updated") or raw.get("issued")),
        cve_ids=cves or None,
        external_refs=external or None,
        raw=raw,
        fixed_packages=fixed,
    )


# ---------------------------------------------------------------------------
# Read helpers
# ---------------------------------------------------------------------------


def get_advisory(db: Session, advisory_id: int) -> Optional[PatchAdvisory]:
    return db.query(PatchAdvisory).filter(PatchAdvisory.id == advisory_id).first()


def get_advisory_by_source(
    db: Session, *, source_kind: str, source_advisory_id: str
) -> Optional[PatchAdvisory]:
    return (
        db.query(PatchAdvisory)
        .filter(
            PatchAdvisory.source_kind == source_kind,
            PatchAdvisory.source_advisory_id == source_advisory_id,
        )
        .first()
    )


def list_advisories(
    db: Session,
    *,
    source_kind: Optional[str] = None,
    advisory_class: Optional[str] = None,
    severity: Optional[str] = None,
    distro_family: Optional[str] = None,
    status: str = "active",
    kev_listed: Optional[bool] = None,
    limit: int = 100,
    offset: int = 0,
) -> List[PatchAdvisory]:
    """List advisories newest-first by ``source_updated_at`` (then id).

    ``status`` is ``active`` (default), ``withdrawn`` or ``all``. ``kev_listed``
    keeps the advisories whose exploitation standing is ``listed`` (true) or
    ``not_listed`` (false), joined by exact CVE identifier. ``not_listed`` is that
    exact standing: an advisory with no CVE identifier, one whose listing the
    catalog dropped, and every advisory while no catalog has been loaded are in
    neither.
    """
    q = db.query(PatchAdvisory)
    if status == "active":
        q = q.filter(PatchAdvisory.withdrawn_at.is_(None))
    elif status == "withdrawn":
        q = q.filter(PatchAdvisory.withdrawn_at.isnot(None))
    elif status != "all":
        raise PatchAdvisoryError("status must be one of active, withdrawn, all")
    if source_kind is not None:
        q = q.filter(PatchAdvisory.source_kind == source_kind)
    if advisory_class is not None:
        q = q.filter(PatchAdvisory.advisory_class == advisory_class)
    if severity is not None:
        q = q.filter(PatchAdvisory.severity == severity)
    if distro_family is not None:
        q = q.filter(PatchAdvisory.distro_family == distro_family)
    if kev_listed is not None:
        from .advisory_feeds.kev import standing_filter

        q = q.filter(standing_filter(db, listed=kev_listed))
    return (
        q.order_by(
            PatchAdvisory.source_updated_at.desc().nullslast(),
            PatchAdvisory.id.desc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )


def list_fixed_packages(
    db: Session, advisory_id: int
) -> List[PatchAdvisoryFixedPackage]:
    return (
        db.query(PatchAdvisoryFixedPackage)
        .filter(PatchAdvisoryFixedPackage.advisory_id == advisory_id)
        .order_by(
            PatchAdvisoryFixedPackage.distro_id.asc(),
            PatchAdvisoryFixedPackage.distro_release.asc(),
            PatchAdvisoryFixedPackage.package_name.asc(),
        )
        .all()
    )


def list_import_runs(
    db: Session,
    *,
    source_kind: Optional[str] = None,
    limit: int = 50,
) -> List[PatchAdvisoryImport]:
    q = db.query(PatchAdvisoryImport)
    if source_kind is not None:
        q = q.filter(PatchAdvisoryImport.source_kind == source_kind)
    return (
        q.order_by(PatchAdvisoryImport.started_at.desc(), PatchAdvisoryImport.id.desc())
        .limit(limit)
        .all()
    )


# ---------------------------------------------------------------------------
# Core import
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class ImportOutcome:
    """Per-payload outcome returned by :func:`import_advisories`.

    ``action`` is one of ``imported`` / ``refreshed`` / ``unchanged`` /
    ``error``. Caller maps these into the ``PatchAdvisoryImport`` row's
    counts; tests inspect them directly.
    """

    source_advisory_id: str
    action: str
    advisory_id: Optional[int] = None
    error: Optional[str] = None


def _replace_fixed_packages(
    db: Session,
    advisory: PatchAdvisory,
    entries: Iterable[Dict[str, Any]],
) -> None:
    """Delete-then-insert the advisory's fixed-package set.

    Replace-all is intentional: per-row diff would have to handle
    add/remove/version-change for every (distro_id, release, package)
    tuple. Replace-all is one DELETE + N INSERTs and keeps the model
    free of stale rows.
    """
    db.query(PatchAdvisoryFixedPackage).filter(
        PatchAdvisoryFixedPackage.advisory_id == advisory.id
    ).delete(synchronize_session=False)
    for entry in entries:
        fixed_version = entry.get("fixed_version")
        db.add(
            PatchAdvisoryFixedPackage(
                advisory_id=advisory.id,
                distro_id=entry["distro_id"],
                distro_release=entry["distro_release"],
                package_name=entry["package_name"],
                fixed_version=fixed_version,
                package_kind=entry.get("package_kind") or "binary",
                arch=entry.get("arch") or "",
                module=entry.get("module") or "",
                vendor_state=entry.get("vendor_state")
                or ("fixed" if fixed_version else "affected"),
                backport=entry.get("backport"),
                evidence=entry.get("evidence"),
            )
        )


def _emit_advisory_audit(
    *,
    action: str,
    advisory: PatchAdvisory,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str],
    fixed_count: int,
) -> None:
    safe_emit(
        action=action,
        outcome="success",
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        target_kind="patch_advisory",
        target_id=str(advisory.id),
        context={
            "source_kind": advisory.source_kind,
            "source_advisory_id": advisory.source_advisory_id,
            "advisory_class": advisory.advisory_class,
            "severity": advisory.severity,
            "fixed_packages": fixed_count,
        },
    )


def _target_keys(entries: Iterable[Dict[str, Any]]) -> Set[Tuple[str, str, str]]:
    return {(e["distro_id"], e["distro_release"], e["package_name"]) for e in entries}


def upsert_payload(
    db: Session, payload: CanonicalAdvisoryPayload
) -> Tuple[str, PatchAdvisory, Set[Tuple[str, str, str]]]:
    """Validate-free core upsert shared by operator import and feed sync.

    Returns ``(action, advisory, touched_targets)`` where ``action`` is
    ``imported``, ``refreshed`` (including an advisory restored after a
    withdrawal), ``unchanged`` or ``skipped_manual`` (a publisher advisory whose
    identity collides with an operator-imported one, which is left untouched). ``touched_targets`` carries both the new and
    the replaced target set so hosts that only matched the old targets are
    recomputed. The caller commits.
    """
    digest = _payload_digest(payload)
    existing = (
        db.query(PatchAdvisory)
        .filter(
            PatchAdvisory.source_kind == payload.source_kind,
            PatchAdvisory.source_advisory_id == payload.source_advisory_id,
        )
        .first()
    )
    new_targets = _target_keys(payload.fixed_packages)

    if (
        existing is not None
        and existing.origin == "manual"
        and payload.origin == "feed"
    ):
        # An operator-imported record is theirs: a publisher advisory with the
        # same identity never overwrites, takes over or later withdraws it.
        return "skipped_manual", existing, set()

    if existing is None:
        advisory = PatchAdvisory(
            source_kind=payload.source_kind,
            source_advisory_id=payload.source_advisory_id,
            advisory_class=payload.advisory_class,
            severity=payload.severity,
            title=payload.title,
            summary=payload.summary,
            distro_family=payload.distro_family,
            published_at=payload.published_at,
            source_updated_at=payload.source_updated_at,
            cve_ids=payload.cve_ids,
            external_refs=payload.external_refs,
            raw=payload.raw,
            digest=digest,
            origin=payload.origin,
            source_revision=payload.source_revision,
        )
        db.add(advisory)
        db.flush()  # need advisory.id for fixed_packages FK
        _replace_fixed_packages(db, advisory, payload.fixed_packages)
        return "imported", advisory, new_targets

    if (
        existing.digest == digest
        and existing.withdrawn_at is None
        and existing.origin == payload.origin
    ):
        return "unchanged", existing, set()

    # Capture OLD targets BEFORE replacing them so the host fanout also visits
    # hosts that were only affected by the prior target set.
    old_targets = {
        (row.distro_id, row.distro_release, row.package_name)
        for row in db.query(
            PatchAdvisoryFixedPackage.distro_id,
            PatchAdvisoryFixedPackage.distro_release,
            PatchAdvisoryFixedPackage.package_name,
        )
        .filter(PatchAdvisoryFixedPackage.advisory_id == existing.id)
        .all()
    }
    existing.advisory_class = payload.advisory_class
    existing.severity = payload.severity
    existing.title = payload.title
    existing.summary = payload.summary
    existing.distro_family = payload.distro_family
    existing.published_at = payload.published_at
    existing.source_updated_at = payload.source_updated_at
    existing.cve_ids = payload.cve_ids
    existing.external_refs = payload.external_refs
    existing.raw = payload.raw
    existing.digest = digest
    existing.origin = payload.origin
    existing.source_revision = payload.source_revision
    existing.withdrawn_at = None
    existing.withdrawn_reason = None
    _replace_fixed_packages(db, existing, payload.fixed_packages)
    return "refreshed", existing, new_targets | old_targets


def mark_vendor_observed(
    db: Session,
    *,
    source_kind: str,
    when: datetime,
    source_advisory_ids: Optional[Iterable[str]] = None,
) -> int:
    """Date the publisher statements a refresh has just read and is committing.

    ``source_advisory_ids`` limits it to those advisories (one batch of an
    incremental feed); ``None`` covers every active publisher advisory of the
    source (a complete snapshot that withdrew whatever it no longer lists).
    Operator imports and withdrawn advisories are never touched, ``updated_at``
    is left alone, and the caller commits with the change it describes.
    """
    db.flush()  # pending withdrawals must be visible to the update below
    values = {
        "vendor_observed_at": when,
        "updated_at": PatchAdvisory.updated_at,
    }
    base = PatchAdvisory.__table__.update().values(**values)
    cond = [
        PatchAdvisory.source_kind == source_kind,
        PatchAdvisory.origin == "feed",
        PatchAdvisory.withdrawn_at.is_(None),
    ]
    if source_advisory_ids is None:
        return db.execute(base.where(*cond)).rowcount
    ids = list(source_advisory_ids)
    total = 0
    for start in range(0, len(ids), 500):
        total += db.execute(
            base.where(
                *cond, PatchAdvisory.source_advisory_id.in_(ids[start : start + 500])
            )
        ).rowcount
    return total


def withdraw_feed_advisories(
    db: Session,
    *,
    source_kind: str,
    source_advisory_ids: Iterable[str],
    reason: str,
    now: Optional[datetime] = None,
) -> Tuple[int, Set[Tuple[str, str, str]]]:
    """Mark feed-owned advisories as withdrawn by the publisher.

    Only ``origin='feed'`` rows are touched, so an operator-imported advisory is
    never withdrawn by a sync. Already-withdrawn rows are left alone. Returns
    ``(withdrawn_count, touched_targets)``; the caller commits and fans out.
    """
    ids = list(source_advisory_ids)
    if not ids:
        return 0, set()
    stamp = now or datetime.utcnow()
    touched: Set[Tuple[str, str, str]] = set()
    count = 0
    for start in range(0, len(ids), 500):
        rows = (
            db.query(PatchAdvisory)
            .filter(
                PatchAdvisory.source_kind == source_kind,
                PatchAdvisory.origin == "feed",
                PatchAdvisory.withdrawn_at.is_(None),
                PatchAdvisory.source_advisory_id.in_(ids[start : start + 500]),
            )
            .all()
        )
        for row in rows:
            row.withdrawn_at = stamp
            row.withdrawn_reason = reason[:255]
            count += 1
            for d, r, n in (
                db.query(
                    PatchAdvisoryFixedPackage.distro_id,
                    PatchAdvisoryFixedPackage.distro_release,
                    PatchAdvisoryFixedPackage.package_name,
                )
                .filter(PatchAdvisoryFixedPackage.advisory_id == row.id)
                .all()
            ):
                touched.add((d, r, n))
    return count, touched


def import_advisories(
    db: Session,
    *,
    source_kind: str,
    payloads: List[CanonicalAdvisoryPayload],
    actor_user_id: int,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
) -> Tuple[PatchAdvisoryImport, List[ImportOutcome]]:
    """Import a batch of canonical advisory payloads.

    All payloads must declare the same ``source_kind`` as the
    enclosing import run; mismatches raise before any DB write.
    Per-payload errors are captured into the run's ``error_details``
    rather than aborting the entire batch — partial imports leave the
    successful rows in place and the run is recorded with status
    ``partial``.
    """
    if source_kind not in VALID_SOURCE_KINDS:
        raise PatchAdvisoryError(
            f"source_kind={source_kind!r} not in {sorted(VALID_SOURCE_KINDS)}"
        )
    if not db.query(User.id).filter(User.id == actor_user_id).first():
        raise PatchAdvisoryError(
            f"actor_user_id={actor_user_id} does not reference a user"
        )
    for p in payloads:
        if p.source_kind != source_kind:
            raise PatchAdvisoryError(
                f"payload source_kind={p.source_kind!r} does not match "
                f"run source_kind={source_kind!r}"
            )

    started_at = datetime.utcnow()
    outcomes: List[ImportOutcome] = []
    audit_queue: List[Tuple[str, PatchAdvisory, int]] = []
    touched_targets: Set[Tuple[str, str, str]] = set()

    for payload in payloads:
        try:
            _validate_payload(payload)
        except PatchAdvisoryError as err:
            outcomes.append(
                ImportOutcome(
                    source_advisory_id=str(payload.source_advisory_id or ""),
                    action="error",
                    error=str(err),
                )
            )
            continue

        action, advisory, touched = upsert_payload(db, payload)
        touched_targets |= touched
        outcomes.append(
            ImportOutcome(
                source_advisory_id=payload.source_advisory_id,
                action=action,
                advisory_id=advisory.id,
            )
        )
        if action == "imported":
            audit_queue.append(
                (AUDIT_PATCH_ADVISORY_IMPORTED, advisory, len(payload.fixed_packages))
            )
        elif action == "refreshed":
            audit_queue.append(
                (AUDIT_PATCH_ADVISORY_REFRESHED, advisory, len(payload.fixed_packages))
            )

    imported_count = sum(1 for o in outcomes if o.action == "imported")
    refreshed_count = sum(1 for o in outcomes if o.action == "refreshed")
    unchanged_count = sum(1 for o in outcomes if o.action == "unchanged")
    error_count = sum(1 for o in outcomes if o.action == "error")
    error_details: Optional[List[Dict[str, Any]]] = None
    if error_count:
        error_details = [
            {"source_advisory_id": o.source_advisory_id, "error": o.error}
            for o in outcomes
            if o.action == "error"
        ]

    if error_count == 0:
        status = IMPORT_STATUS_SUCCESS
    elif imported_count or refreshed_count or unchanged_count:
        status = IMPORT_STATUS_PARTIAL
    else:
        status = IMPORT_STATUS_FAILED

    finished_at = datetime.utcnow()
    run = PatchAdvisoryImport(
        source_kind=source_kind,
        status=status,
        started_at=started_at,
        finished_at=finished_at,
        imported_count=imported_count,
        refreshed_count=refreshed_count,
        unchanged_count=unchanged_count,
        error_count=error_count,
        error_details=error_details,
        created_by=actor_user_id,
    )
    db.add(run)
    # The hosts to recompute are recorded in the same transaction as the catalog
    # change, so an interruption after this commit still leaves them queued.
    enqueue_hosts_for_targets(db, touched_targets, "import")
    db.commit()
    db.refresh(run)

    # Audit AFTER commit, no db= per safe_emit session boundary rule.
    for action, advisory, fixed_count in audit_queue:
        _emit_advisory_audit(
            action=action,
            advisory=advisory,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
            fixed_count=fixed_count,
        )

    # Recompute the queued hosts. Failure leaves them queued for the next drain;
    # it never fails the import that already committed.
    try:
        drain_recompute_queue(
            db,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
        )
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.warning("applicability recompute after advisory import failed: %s", exc)

    return run, outcomes


# ---------------------------------------------------------------------------
# Slice 2: host-applicability resolver
# ---------------------------------------------------------------------------


# Applicability state vocabulary (mirrors the DB CHECK constraint).
APPLICABILITY_STATE_APPLICABLE = "applicable"
APPLICABILITY_STATE_FIXED = "fixed"
APPLICABILITY_STATE_NOT_APPLICABLE = "not_applicable"
APPLICABILITY_STATE_UNKNOWN = "unknown"
VALID_APPLICABILITY_STATES = {
    APPLICABILITY_STATE_APPLICABLE,
    APPLICABILITY_STATE_FIXED,
    APPLICABILITY_STATE_NOT_APPLICABLE,
    APPLICABILITY_STATE_UNKNOWN,
}


# Distro release alias map: native sources use either codenames
# (Ubuntu USN: ``jammy``/``noble``; Debian DSA: ``bookworm``) or
# version numbers (Ubuntu host facts: ``22.04``; Debian host facts:
# ``12``). The resolver matches a fixed-package target's release
# against a host's release if either string appears in the other's
# alias set. RHEL major-version matching is handled separately
# (``9.3`` host vs ``9`` source) because RHEL releases use a
# major.minor scheme.
_RELEASE_ALIASES: Dict[Tuple[str, str], Set[str]] = {
    # Ubuntu codename ↔ version
    ("ubuntu", "16.04"): {"16.04", "xenial"},
    ("ubuntu", "xenial"): {"16.04", "xenial"},
    ("ubuntu", "18.04"): {"18.04", "bionic"},
    ("ubuntu", "bionic"): {"18.04", "bionic"},
    ("ubuntu", "20.04"): {"20.04", "focal"},
    ("ubuntu", "focal"): {"20.04", "focal"},
    ("ubuntu", "22.04"): {"22.04", "jammy"},
    ("ubuntu", "jammy"): {"22.04", "jammy"},
    ("ubuntu", "24.04"): {"24.04", "noble"},
    ("ubuntu", "noble"): {"24.04", "noble"},
    ("ubuntu", "25.04"): {"25.04", "plucky"},
    ("ubuntu", "plucky"): {"25.04", "plucky"},
    ("ubuntu", "25.10"): {"25.10", "questing"},
    ("ubuntu", "questing"): {"25.10", "questing"},
    ("ubuntu", "26.04"): {"26.04", "resolute"},
    ("ubuntu", "resolute"): {"26.04", "resolute"},
    # Debian codename ↔ version
    ("debian", "10"): {"10", "buster"},
    ("debian", "buster"): {"10", "buster"},
    ("debian", "11"): {"11", "bullseye"},
    ("debian", "bullseye"): {"11", "bullseye"},
    ("debian", "12"): {"12", "bookworm"},
    ("debian", "bookworm"): {"12", "bookworm"},
    ("debian", "13"): {"13", "trixie"},
    ("debian", "trixie"): {"13", "trixie"},
    ("debian", "14"): {"14", "forky"},
    ("debian", "forky"): {"14", "forky"},
}


def _release_matches(distro_id: str, host_release: str, source_release: str) -> bool:
    """Decide whether a host release equates to a source release for
    advisory applicability.

    * Exact string equality always matches.
    * For ``ubuntu``/``debian`` the bidirectional codename↔version map
      makes ``jammy`` equivalent to ``22.04``, ``bookworm`` equivalent
      to ``12``, etc.
    * For ``rhel`` the leading major-version segment is compared
      (``9.3`` host equates to ``9`` source).
    * Unknown distro_ids fall back to exact equality.
    """
    if not host_release or not source_release:
        return False
    if host_release == source_release:
        return True
    aliases = _RELEASE_ALIASES.get((distro_id, host_release))
    if aliases and source_release in aliases:
        return True
    aliases = _RELEASE_ALIASES.get((distro_id, source_release))
    if aliases and host_release in aliases:
        return True
    if distro_id == "rhel":
        host_major = host_release.split(".", 1)[0]
        source_major = source_release.split(".", 1)[0]
        if host_major and host_major == source_major:
            return True
    return False


# Numeric-segment comparator for fixture-defensible ordering.
# Limitations (documented for PRA-164): epoch (``1:3.0.7``) is compared
# as a leading integer; non-numeric pre-release suffixes (``rc1``,
# ``beta``) are stripped; Debian-style revision (``-1~deb12u1``)
# reduces to its remaining digits. Sufficient for the USN/DSA/RHSA
# fixture shapes; PRA-164 may need a distro-native comparator.

_VERSION_TOKEN_RE = re.compile(r"\d+")


def _parse_version_segments(version: str) -> Optional[Tuple[int, List[int]]]:
    """Return ``(epoch, [int_segments])`` or ``None`` if unparseable."""
    if not version or not isinstance(version, str):
        return None
    epoch_part, _, rest = version.partition(":")
    if rest:
        try:
            epoch = int(epoch_part)
        except ValueError:
            return None
        body = rest
    else:
        epoch = 0
        body = epoch_part
    tokens = _VERSION_TOKEN_RE.findall(body)
    if not tokens:
        return None
    try:
        segments = [int(t) for t in tokens]
    except ValueError:  # pragma: no cover - regex guarantees digits
        return None
    return epoch, segments


def _compare_versions(a: str, b: str) -> Optional[int]:
    """Return -1/0/1 (a vs b), or None when either side is unparseable.

    Pads the shorter segment list with zeros so ``3.0.2`` and
    ``3.0.2.0`` compare equal.
    """
    parsed_a = _parse_version_segments(a)
    parsed_b = _parse_version_segments(b)
    if parsed_a is None or parsed_b is None:
        return None
    epoch_a, segs_a = parsed_a
    epoch_b, segs_b = parsed_b
    if epoch_a != epoch_b:
        return -1 if epoch_a < epoch_b else 1
    width = max(len(segs_a), len(segs_b))
    padded_a = segs_a + [0] * (width - len(segs_a))
    padded_b = segs_b + [0] * (width - len(segs_b))
    if padded_a < padded_b:
        return -1
    if padded_a > padded_b:
        return 1
    return 0


# ---------------------------------------------------------------------------
# Resolver result shape
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class ApplicabilityResult:
    """Outcome of one ``compute_host_applicability`` call.

    ``host_facts_missing`` is set when the host has no
    ``HostFacts.distro_id_facts`` — the resolver writes zero rows in
    that case but still emits the audit so operators can see the host
    is unresolvable.

    ``rows_added`` / ``rows_updated`` / ``rows_removed`` count the
    delta against pre-existing rows so an idempotent recompute
    (zero delta) suppresses audit emission.
    """

    system_id: int
    counts: Dict[str, int] = dataclasses.field(default_factory=dict)
    rows_added: int = 0
    rows_updated: int = 0
    rows_removed: int = 0
    advisories_touched: int = 0
    host_facts_missing: bool = False

    @property
    def changed(self) -> bool:
        return bool(self.rows_added or self.rows_updated or self.rows_removed)


# ---------------------------------------------------------------------------
# Native version comparison + evidence
# ---------------------------------------------------------------------------

_DEB_DISTROS = {"ubuntu", "debian"}
_RPM_DISTROS = {
    "rhel",
    "centos",
    "rocky",
    "almalinux",
    "alma",
    "fedora",
    "ol",
    "oracle",
    "amzn",
}

# A repository observation older than this is treated as unknown rather than as
# evidence that a candidate is, or is not, available.
REPOSITORY_OBSERVATION_MAX_AGE = timedelta(hours=72)

REASON_NO_FIX = "no published fix"
REASON_VERSION_FAILED = "version compare failed"
REASON_INSTALLED_MISSING = "installed_version missing"
REASON_NOT_INSTALLED = "package not installed"

_EPOCH_PREFIX = re.compile(r"^\d+:")


def _scheme_for(distro_id: str, package_type: Optional[str]) -> Optional[str]:
    if distro_id in _DEB_DISTROS:
        return SCHEME_DEB
    if distro_id in _RPM_DISTROS:
        return SCHEME_RPM
    return {"deb": SCHEME_DEB, "rpm": SCHEME_RPM}.get(package_type or "")


def _compare_native(scheme: Optional[str], left: str, right: str) -> Optional[int]:
    """Order two versions under the distro's own grammar; ``None`` when either
    side does not parse. Without a known scheme the legacy numeric heuristic is
    used so unrecognized distributions keep their previous behavior."""
    if scheme is None:
        return _compare_versions(left, right)
    try:
        return compare_versions(scheme, left, right)
    except InvalidPackageVersion:
        return None


def _installed_revision(
    scheme: Optional[str],
    package: Package,
    target: PatchAdvisoryFixedPackage,
) -> Tuple[Optional[str], Optional[str]]:
    """The installed revision to compare with ``target`` or a reason it cannot
    be established.

    * Source targets compare the recorded source version; a package whose
      source mapping was never collected is unknown, not guessed.
    * RPM revisions include the epoch. A fix that states an epoch cannot be
      compared with an installed package whose epoch was never recorded.
    """
    if target.package_kind == "source":
        if package.source_name is None:
            return None, "source package mapping not recorded; rescan inventory"
        version = package.source_version or package.installed_version
    else:
        version = package.installed_version
    if not version:
        return None, REASON_INSTALLED_MISSING
    if scheme == SCHEME_RPM:
        fixed_has_epoch = bool(
            target.fixed_version and _EPOCH_PREFIX.match(target.fixed_version)
        )
        if fixed_has_epoch:
            if package.epoch is None:
                return None, "installed epoch not recorded; rescan inventory"
            return f"{package.epoch}:{version}", None
    return version, None


def _classify(
    *,
    installed_version: Optional[str],
    required_version: Optional[str],
    scheme: Optional[str] = None,
) -> Tuple[str, Optional[str]]:
    """Return ``(state, reason)`` for one (host, fixed_package_target).

    Caller has already established that the package is installed on
    the host. ``required_version`` is the source's published fix
    (may be ``None`` for advisories with no fix yet).
    """
    if not installed_version:
        return APPLICABILITY_STATE_UNKNOWN, REASON_INSTALLED_MISSING
    if required_version is None:
        return APPLICABILITY_STATE_APPLICABLE, REASON_NO_FIX
    cmp_result = _compare_native(scheme, installed_version, required_version)
    if cmp_result is None:
        return APPLICABILITY_STATE_UNKNOWN, REASON_VERSION_FAILED
    if cmp_result >= 0:
        return APPLICABILITY_STATE_FIXED, None
    return APPLICABILITY_STATE_APPLICABLE, None


def _release_matches_alias(
    distro_id: str, host_release: str, source_release: str
) -> bool:
    aliases = _RELEASE_ALIASES.get((distro_id, host_release))
    if aliases and source_release in aliases:
        return True
    aliases = _RELEASE_ALIASES.get((distro_id, source_release))
    return bool(aliases and host_release in aliases)


def _release_affirmative(
    distro_id: str, host_release: str, target_release: str
) -> bool:
    """Whether a target's release is an affirmative match for the host.

    An exact or aliased release is. For RHEL the minor release must be the same
    stream: a fix published for ``9.4`` says nothing about a ``9.2`` host, and a
    host that reports only ``9`` cannot be matched to a minor stream. A target
    with no minor (an operator import for the major release) applies to every
    minor of that major.
    """
    if not host_release or not target_release:
        return False
    if host_release == target_release or _release_matches_alias(
        distro_id, host_release, target_release
    ):
        return True
    if distro_id == "rhel":
        host_major, _, _host_minor = host_release.partition(".")
        target_major, _, target_minor = target_release.partition(".")
        return host_major == target_major and not target_minor
    return False


def host_release_matches(
    distro_id: str, host_release: str, target_release: str
) -> bool:
    """Whether a host on ``host_release`` is affirmatively matched by a catalog
    target for ``target_release``: the rule assessment itself applies."""
    return _release_affirmative(distro_id, host_release, target_release)


def _release_rank(distro_id: str, host_release: str, target_release: str) -> int:
    """Exact (or aliased) release first, then a major-only operator target."""
    if target_release == host_release or _release_matches_alias(
        distro_id, host_release, target_release
    ):
        return 0
    return 1


def _vendor_evidence(
    advisory: PatchAdvisory,
    target: PatchAdvisoryFixedPackage,
    host_release: str,
) -> Dict[str, Any]:
    detail = dict(target.evidence or {})
    return {
        "source_kind": advisory.source_kind,
        "source_advisory_id": advisory.source_advisory_id,
        "source_revision": advisory.source_revision,
        "origin": advisory.origin,
        "distro_id": target.distro_id,
        "release": target.distro_release,
        "release_exact": _release_rank(
            target.distro_id, host_release, target.distro_release
        )
        == 0,
        "state": target.vendor_state,
        "package_kind": target.package_kind,
        "package_name": target.package_name,
        "arch": target.arch or None,
        "module": target.module or None,
        "fixed_version": target.fixed_version,
        "backport": target.backport,
        "publisher": detail.get("publisher"),
        "urgency": detail.get("urgency"),
        # When this statement was last observed, captured with its revision so
        # a finding that later turns out to be superseded still shows the two
        # as they were when it was evaluated.
        "observed_at": _iso(
            advisory.vendor_observed_at
            if advisory.origin == "feed"
            else advisory.updated_at
        ),
    }


def _installed_evidence(
    package: Package, distro_id: str, host_release: str, revision: Optional[str]
) -> Dict[str, Any]:
    return {
        "name": package.name,
        "version": package.installed_version,
        "epoch": package.epoch,
        "architecture": package.architecture,
        "source_name": package.source_name,
        "source_version": package.source_version,
        "compared_revision": revision,
        "distro_id": distro_id,
        "release": host_release,
    }


# ---------------------------------------------------------------------------
# Core resolver
# ---------------------------------------------------------------------------

_NAME_CHUNK = 2000


def _chunks(values: List[str], size: int) -> Iterable[List[str]]:
    for start in range(0, len(values), size):
        yield values[start : start + size]


def _candidate_targets(
    db: Session, distro_id: str, names: Set[str]
) -> List[Tuple[PatchAdvisoryFixedPackage, PatchAdvisory]]:
    """Targets that can apply to a host of ``distro_id`` with these installed
    binary and source package names.

    Operator-imported advisories are returned in full so a host that lacks the
    package still gets its ``not_applicable`` row; feed advisories cover the
    whole distribution, so only targets naming an installed package are read.
    Withdrawn advisories never contribute.
    """
    base = (
        db.query(PatchAdvisoryFixedPackage, PatchAdvisory)
        .join(PatchAdvisory, PatchAdvisory.id == PatchAdvisoryFixedPackage.advisory_id)
        .filter(
            PatchAdvisoryFixedPackage.distro_id == distro_id,
            PatchAdvisory.withdrawn_at.is_(None),
        )
    )
    out = list(base.filter(PatchAdvisory.origin == "manual").all())
    for chunk in _chunks(sorted(names), _NAME_CHUNK):
        out.extend(
            base.filter(
                PatchAdvisory.origin == "feed",
                PatchAdvisoryFixedPackage.package_name.in_(chunk),
            ).all()
        )
    return out


def _select_target(
    candidates: List[PatchAdvisoryFixedPackage],
    package: Package,
    distro_id: str,
    host_release: str,
) -> Tuple[Optional[PatchAdvisoryFixedPackage], Optional[str]]:
    """Pick the vendor target that affirmatively applies to one installed
    package, or a reason the publisher's coverage does not establish an answer.

    Every step demands a positive match: the architecture the package reports,
    the host's release stream, and (for a modular fix) a module stream the host
    cannot yet be shown to have enabled. Without one the result is unknown.
    """
    arch_ok = [t for t in candidates if not t.arch or t.arch == package.architecture]
    if not arch_ok:
        if package.architecture is None:
            return None, "installed architecture not recorded; rescan inventory"
        return None, f"publisher lists no fix for architecture {package.architecture}"
    release_ok = [
        t
        for t in arch_ok
        if _release_affirmative(distro_id, host_release, t.distro_release)
    ]
    if not release_ok:
        listed = ", ".join(sorted({t.distro_release for t in arch_ok}))
        return None, (
            f"publisher lists fixes for release {listed} but none for {host_release}"
        )
    usable = [t for t in release_ok if not t.module]
    if not usable:
        return None, (
            "the fix is for an RPM module stream and the host's enabled "
            "streams are not recorded"
        )
    usable.sort(
        key=lambda t: (
            _release_rank(distro_id, host_release, t.distro_release),
            t.id or 0,
        )
    )
    return usable[0], None


def _catalog_coverage(db: Session) -> Set[Tuple[str, str]]:
    """Every ``(distro_id, release)`` that has an active target in the catalog."""
    return {
        (row[0], row[1])
        for row in db.query(
            PatchAdvisoryFixedPackage.distro_id,
            PatchAdvisoryFixedPackage.distro_release,
        )
        .join(PatchAdvisory, PatchAdvisory.id == PatchAdvisoryFixedPackage.advisory_id)
        .filter(PatchAdvisory.withdrawn_at.is_(None))
        .distinct()
    }


def _catalog_covers(db: Session, distro_id: str, host_release: str) -> bool:
    """Whether the catalog holds an active target for this distribution and a
    release the host affirmatively matches."""
    releases = [
        row[0]
        for row in db.query(PatchAdvisoryFixedPackage.distro_release)
        .join(PatchAdvisory, PatchAdvisory.id == PatchAdvisoryFixedPackage.advisory_id)
        .filter(
            PatchAdvisoryFixedPackage.distro_id == distro_id,
            PatchAdvisory.withdrawn_at.is_(None),
        )
        .distinct()
    ]
    return any(_release_affirmative(distro_id, host_release, r) for r in releases)


_HOST_ASSESSMENT_LOCK_NAMESPACE = 0x4148  # ASCII "AH"

# Queue reasons that ask for part of a host's work. Coverage is a coverage-only
# assessment; enrichment refreshes the CVE record evidence; the combined reason
# is both. Every other reason (catalog, scope, import) is a full recompute of the
# host and already includes both parts.
COVERAGE_REASON = "coverage"
ENRICHMENT_QUEUE_REASON = "enrichment"
COVERAGE_AND_ENRICHMENT_REASON = "coverage+enrichment"
_PARTIAL_REASONS = (
    COVERAGE_REASON,
    ENRICHMENT_QUEUE_REASON,
    COVERAGE_AND_ENRICHMENT_REASON,
)


def _lock_host_assessment(db: Session, system_id: int) -> None:
    """Serialize the computations of one host for the rest of the transaction.

    A computation reads the catalog after it holds the lock and commits its rows
    and assessment together, so a slower, older computation can never commit
    over a newer one: whichever runs second reads the state the first left.
    """
    db.execute(
        text("SELECT pg_advisory_xact_lock(:ns, :sid)"),
        {"ns": _HOST_ASSESSMENT_LOCK_NAMESPACE, "sid": system_id},
    )


def _record_host_assessment(
    db: Session,
    system_id: int,
    *,
    distro_id: Optional[str],
    release: Optional[str],
    covered: bool,
    counts: Optional[Dict[str, int]],
    now: datetime,
) -> None:
    row = (
        db.query(PatchAdvisoryHostAssessment)
        .filter(PatchAdvisoryHostAssessment.system_id == system_id)
        .one_or_none()
    )
    if row is None:
        row = PatchAdvisoryHostAssessment(system_id=system_id)
        db.add(row)
    row.assessed_at = now
    row.inventory_at = (
        db.query(System.last_audited).filter(System.id == system_id).scalar()
    )
    row.distro_id = distro_id
    row.release = release
    row.covered = covered
    row.counts = counts
    db.commit()


def compute_host_applicability(
    db: Session,
    system_id: int,
    *,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    emit_audit: bool = True,
) -> ApplicabilityResult:
    """Materialize the applicability state for one host, then refresh the host's
    CVE record evidence so a changed vendor verdict immediately re-ranks any
    upstream match for the same CVE. See ``_compute_host_applicability``."""
    result = _compute_host_applicability(
        db,
        system_id,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        emit_audit=emit_audit,
    )
    from .cve_enrichment_service import recompute_host_cve_matches

    recompute_host_cve_matches(db, system_id)
    _observe_findings(db, system_id)
    return result


def _observe_findings(db: Session, system_id: int) -> None:
    """Record what Praxis now observes about the host's findings (first
    detected, fix first offered). Isolated: the timeline is history about a
    finished evaluation, so a failure here is logged and never undoes it."""
    from .patch_findings_service import observe_host

    try:
        observe_host(db, system_id)
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.warning(
            "finding timeline update failed for system %s: %s", system_id, exc
        )


def _compute_host_applicability(
    db: Session,
    system_id: int,
    *,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    emit_audit: bool = True,
) -> ApplicabilityResult:
    """Materialize the applicability state for one host.

    Reads only stored DB metadata: ``System``, ``HostFacts``,
    ``Package``, and the advisory tables. Never calls a package
    manager, runs a probe, opens an SSH session, or fetches over
    the network.

    Replace-all per host: the resolver computes the desired row set
    against the host's pre-existing applicability rows, deletes
    obsolete rows, inserts new rows, updates rows whose state /
    versions / reason / evidence changed, and commits. If the row delta is
    zero, no audit is emitted. Every completed run records the host's
    assessment, including a run with no findings.

    ``actor_user_id`` is informational for audit context - the
    resolver does not enforce actor identity (recompute is allowed
    from internal hooks without an operator).
    """
    if db.query(System.id).filter(System.id == system_id).first() is None:
        raise PatchAdvisoryError(f"system_id={system_id} does not reference a system")
    _lock_host_assessment(db, system_id)

    facts = db.query(HostFacts).filter(HostFacts.system_id == system_id).one_or_none()
    existing_rows = (
        db.query(PatchAdvisoryHostApplicability)
        .filter(PatchAdvisoryHostApplicability.system_id == system_id)
        .all()
    )

    if facts is None or not facts.distro_id_facts or not facts.distro_release:
        # Host has no usable facts. Drop any stale applicability rows
        # (the host's distro/release may have become unknown since the
        # last recompute) and any recorded assessment, so operators see a
        # clean slate and the host is not counted as assessed.
        result = ApplicabilityResult(
            system_id=system_id,
            counts={s: 0 for s in VALID_APPLICABILITY_STATES},
            host_facts_missing=True,
        )
        for row in existing_rows:
            db.delete(row)
        result.rows_removed = len(existing_rows)
        db.query(PatchAdvisoryHostAssessment).filter(
            PatchAdvisoryHostAssessment.system_id == system_id
        ).delete(synchronize_session=False)
        db.commit()
        # Audit only when there's a real delta. A host that was already
        # unresolvable and stays unresolvable is a no-op.
        if emit_audit and result.changed:
            _emit_applicable_recomputed(
                system_id=system_id,
                result=result,
                actor_user_id=actor_user_id,
                actor_username=actor_username,
                actor_ip=actor_ip,
            )
        if result.changed:
            _recompute_advisory_smart_groups(db)
        return result

    distro_id = facts.distro_id_facts
    host_release = facts.distro_release

    packages = db.query(Package).filter(Package.system_id == system_id).all()
    by_name: Dict[str, List[Package]] = defaultdict(list)
    by_source: Dict[str, List[Package]] = defaultdict(list)
    for pkg in packages:
        by_name[pkg.name].append(pkg)
        if pkg.source_name:
            by_source[pkg.source_name].append(pkg)

    candidates = _candidate_targets(db, distro_id, set(by_name) | set(by_source))

    # Group the release-matching targets by (advisory, installed package).
    grouped: Dict[Tuple[int, int], List[PatchAdvisoryFixedPackage]] = defaultdict(list)
    advisories: Dict[int, PatchAdvisory] = {}
    pkg_by_id: Dict[int, Package] = {p.id: p for p in packages}
    not_installed: Dict[Tuple[int, str], PatchAdvisoryFixedPackage] = {}
    for target, advisory in candidates:
        if not _release_matches(distro_id, host_release, target.distro_release):
            continue
        advisories[advisory.id] = advisory
        if target.package_kind == "source":
            installed = list(by_source.get(target.package_name, []))
            installed += [
                p for p in by_name.get(target.package_name, []) if p.source_name is None
            ]
        else:
            installed = list(by_name.get(target.package_name, []))
        if not installed:
            not_installed.setdefault((advisory.id, target.package_name), target)
            continue
        for pkg in installed:
            grouped[(advisory.id, pkg.id)].append(target)

    desired: Dict[Tuple[int, str, str], Dict[str, Any]] = {}
    for (advisory_id, package_id), targets in grouped.items():
        pkg = pkg_by_id[package_id]
        advisory = advisories[advisory_id]
        key = (advisory_id, pkg.name, pkg.architecture or "")
        target, coverage_reason = _select_target(targets, pkg, distro_id, host_release)
        if target is None:
            desired[key] = _row(
                advisory,
                None,
                pkg,
                APPLICABILITY_STATE_UNKNOWN,
                coverage_reason,
                None,
                _installed_evidence(pkg, distro_id, host_release, None),
                None,
            )
            continue
        scheme = _scheme_for(distro_id, pkg.package_type)
        revision, why = _installed_revision(scheme, pkg, target)
        vendor = _vendor_evidence(advisory, target, host_release)
        if target.vendor_state == "not_affected":
            state, reason = (
                APPLICABILITY_STATE_NOT_APPLICABLE,
                "vendor reports not affected",
            )
        elif revision is None:
            state, reason = APPLICABILITY_STATE_UNKNOWN, why
        else:
            state, reason = _classify(
                installed_version=revision,
                required_version=target.fixed_version,
                scheme=scheme,
            )
        desired[key] = _row(
            advisory,
            target,
            pkg,
            state,
            reason,
            vendor,
            _installed_evidence(pkg, distro_id, host_release, revision),
            target.fixed_version,
        )

    for (advisory_id, name), target in not_installed.items():
        if target.package_kind == "source" or any(
            k[0] == advisory_id and k[1] == name for k in desired
        ):
            continue
        advisory = advisories[advisory_id]
        desired[(advisory_id, name, "")] = {
            "advisory_id": advisory_id,
            "package_name": name,
            "package_arch": "",
            "fixed_package_id": target.id,
            "installed_version": None,
            "required_version": target.fixed_version,
            "state": APPLICABILITY_STATE_NOT_APPLICABLE,
            "reason": REASON_NOT_INSTALLED,
            "evidence": {
                "vendor": _vendor_evidence(advisory, target, host_release),
                "installed": None,
            },
            "advisory_revision": advisory.source_revision,
        }

    existing_map: Dict[Tuple[int, str, str], PatchAdvisoryHostApplicability] = {
        (row.advisory_id, row.package_name, row.package_arch or ""): row
        for row in existing_rows
    }
    desired_keys = set(desired.keys())
    existing_keys = set(existing_map.keys())

    rows_added = 0
    rows_updated = 0
    rows_removed = 0
    now = datetime.utcnow()

    for key in existing_keys - desired_keys:
        db.delete(existing_map[key])
        rows_removed += 1

    for key in desired_keys - existing_keys:
        d = desired[key]
        db.add(
            PatchAdvisoryHostApplicability(
                system_id=system_id,
                advisory_id=d["advisory_id"],
                fixed_package_id=d["fixed_package_id"],
                package_name=d["package_name"],
                package_arch=d["package_arch"],
                installed_version=d["installed_version"],
                required_version=d["required_version"],
                state=d["state"],
                reason=d["reason"],
                evidence=d["evidence"],
                advisory_revision=d["advisory_revision"],
                evaluated_at=now,
            )
        )
        rows_added += 1

    for key in desired_keys & existing_keys:
        d = desired[key]
        row = existing_map[key]
        if (
            row.fixed_package_id != d["fixed_package_id"]
            or row.installed_version != d["installed_version"]
            or row.required_version != d["required_version"]
            or row.state != d["state"]
            or row.reason != d["reason"]
            or _evidence_differs(row.evidence, d["evidence"])
            or row.advisory_revision != d["advisory_revision"]
        ):
            row.fixed_package_id = d["fixed_package_id"]
            row.installed_version = d["installed_version"]
            row.required_version = d["required_version"]
            row.state = d["state"]
            row.reason = d["reason"]
            row.evidence = d["evidence"]
            row.advisory_revision = d["advisory_revision"]
            row.evaluated_at = now
            rows_updated += 1

    counts = {s: 0 for s in VALID_APPLICABILITY_STATES}
    for d in desired.values():
        counts[d["state"]] += 1

    result = ApplicabilityResult(
        system_id=system_id,
        counts=counts,
        rows_added=rows_added,
        rows_updated=rows_updated,
        rows_removed=rows_removed,
        advisories_touched=len({d["advisory_id"] for d in desired.values()}),
    )

    # The assessment completed whether or not any row changed.
    _record_host_assessment(
        db,
        system_id,
        distro_id=distro_id,
        release=host_release,
        covered=_catalog_covers(db, distro_id, host_release),
        counts=counts,
        now=now,
    )
    if result.changed:
        if emit_audit:
            _emit_applicable_recomputed(
                system_id=system_id,
                result=result,
                actor_user_id=actor_user_id,
                actor_username=actor_username,
                actor_ip=actor_ip,
            )
        _recompute_advisory_smart_groups(db)
    # No-op recompute -> no audit and no smart-group recompute.
    return result


def _without_observation(evidence: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    out = dict(evidence or {})
    if isinstance(out.get("vendor"), dict):
        out["vendor"] = {k: v for k, v in out["vendor"].items() if k != "observed_at"}
    return out


def _evidence_differs(
    stored: Optional[Dict[str, Any]], desired: Optional[Dict[str, Any]]
) -> bool:
    """Whether a row's evidence needs rewriting. Re-observing an unchanged
    statement moves only its observation time, which alone is not a reason to
    rewrite a finding (and to audit and fan out a change that is not one)."""
    return _without_observation(stored) != _without_observation(desired)


def _row(
    advisory: PatchAdvisory,
    target: Optional[PatchAdvisoryFixedPackage],
    pkg: Package,
    state: str,
    reason: Optional[str],
    vendor: Optional[Dict[str, Any]],
    installed: Dict[str, Any],
    required: Optional[str],
) -> Dict[str, Any]:
    return {
        "advisory_id": advisory.id,
        "package_name": pkg.name,
        "package_arch": pkg.architecture or "",
        "fixed_package_id": target.id if target is not None else None,
        "installed_version": pkg.installed_version or None,
        "required_version": required,
        "state": state,
        "reason": reason,
        "evidence": {"vendor": vendor, "installed": installed},
        "advisory_revision": advisory.source_revision,
    }


def _recompute_advisory_smart_groups(db: Session) -> None:
    """Lazy hook into smart_group_service after applicability rows
    actually change.

    Imported at call time so this module stays free of a hard
    dependency on smart_group_service (which already lazy-imports
    *this* module inside ``compute_advisory_index``). Exceptions are
    swallowed and logged — smart-group cache staleness is a
    background-sweep concern, not a reason to fail the resolver
    that already committed (mirrors the
    ``_recompute_ring_smart_groups`` pattern in patch_ring_service).
    """
    try:
        from . import smart_group_service  # pylint: disable=import-outside-toplevel

        smart_group_service.recompute_advisory_groups(db)
    except Exception as exc:  # pylint: disable=broad-except
        logger.warning("recompute_advisory_groups follow-on failed: %s", exc)


def _emit_applicable_recomputed(
    *,
    system_id: int,
    result: ApplicabilityResult,
    actor_user_id: Optional[int],
    actor_username: Optional[str],
    actor_ip: Optional[str],
) -> None:
    safe_emit(
        action=AUDIT_PATCH_ADVISORY_APPLICABLE_RECOMPUTED,
        outcome="success",
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        target_system_id=system_id,
        target_kind="system",
        target_id=str(system_id),
        context={
            "counts": result.counts,
            "rows_added": result.rows_added,
            "rows_updated": result.rows_updated,
            "rows_removed": result.rows_removed,
            "advisories_touched": result.advisories_touched,
            "host_facts_missing": result.host_facts_missing,
        },
    )


# ---------------------------------------------------------------------------
# Targeted recompute fanout (advisory-import driven)
# ---------------------------------------------------------------------------


_PREFILTER_LIMIT = 6000
_QUEUE_BATCH = 50


def _host_has_package(db: Session, system_id: int, names: Set[str]) -> bool:
    for chunk in _chunks(sorted(names), _NAME_CHUNK):
        found = (
            db.query(Package.id)
            .filter(Package.system_id == system_id)
            .filter(or_(Package.name.in_(chunk), Package.source_name.in_(chunk)))
            .first()
        )
        if found is not None:
            return True
    return False


def _active_applicability(query):
    """Restrict a query on host applicability rows to advisories that are still
    active. A withdrawn advisory contributes to no count or list, even while the
    stored rows built from it wait for their host's reassessment."""
    return query.join(
        PatchAdvisory, PatchAdvisory.id == PatchAdvisoryHostApplicability.advisory_id
    ).filter(PatchAdvisory.withdrawn_at.is_(None))


def assess_coverage_only(db: Session, system_id: int) -> None:
    """Record a host's assessment without recomputing its findings.

    For a host that holds none of the packages a catalog change touched: its
    existing findings cannot have changed, so only the assessment record (and
    whether the catalog now covers its release) is brought up to date.
    """
    _lock_host_assessment(db, system_id)
    facts = db.query(HostFacts).filter(HostFacts.system_id == system_id).one_or_none()
    if facts is None or not facts.distro_id_facts or not facts.distro_release:
        return
    counts = {s: 0 for s in VALID_APPLICABILITY_STATES}
    for state in (
        row[0]
        for row in _active_applicability(
            db.query(PatchAdvisoryHostApplicability.state)
        ).filter(PatchAdvisoryHostApplicability.system_id == system_id)
    ):
        counts[state] += 1
    _record_host_assessment(
        db,
        system_id,
        distro_id=facts.distro_id_facts,
        release=facts.distro_release,
        covered=_catalog_covers(db, facts.distro_id_facts, facts.distro_release),
        counts=counts,
        now=datetime.utcnow(),
    )


def recompute_host_after_inventory_change(
    db: Session, system_id: int
) -> Optional[ApplicabilityResult]:
    """Recompute one host after its inventory or facts changed.

    Best effort: a failure is logged and never propagates into the scan or
    facts ingest that triggered it, because the stored inventory already
    committed and the next change or a manual recompute repairs the rows.
    """
    try:
        result = compute_host_applicability(db, system_id)
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.warning(
            "applicability recompute after inventory change failed for system %s: %s",
            system_id,
            exc,
        )
        return None
    _evaluate_remediation(db, {system_id}, "inventory")
    return result


def _evaluate_remediation(
    db: Session, system_ids: Optional[Set[int]], trigger: str
) -> None:
    """Let enabled remediation rules react to changed evidence. Best effort: it
    never raises into the recompute, and the periodic sweep repairs a miss."""
    from . import patch_remediation_rules_service

    patch_remediation_rules_service.evaluate_after_change(
        db, system_ids, trigger=trigger
    )


# ---------------------------------------------------------------------------
# Durable recompute queue
# ---------------------------------------------------------------------------


def affected_system_ids(
    db: Session, touched_targets: Iterable[Tuple[str, str, str]]
) -> Tuple[List[int], List[int]]:
    """Hosts a catalog change concerns.

    Returns ``(recompute, coverage_only)``. A host to recompute has a matching
    distribution and release and at least one touched package installed (by
    binary name or recorded source package); a very large touched set skips the
    package prefilter. A matching host with none of the touched packages cannot
    gain or lose a finding, so it keeps the narrow fanout contract and is not
    recomputed; if it has no completed assessment, or only one made while its
    release was uncovered, it is listed for a ``coverage_only`` assessment so a
    clean result is still recorded.
    """
    targets = list(touched_targets)
    if not targets:
        return [], []

    distro_ids: Set[str] = {t[0] for t in targets}
    package_names: Set[str] = {t[2] for t in targets}
    releases_by_distro: Dict[str, Set[str]] = {}
    for distro_id, release, _pkg in targets:
        releases_by_distro.setdefault(distro_id, set()).add(release)

    candidate_systems = (
        db.query(
            System.id,
            HostFacts.distro_id_facts,
            HostFacts.distro_release,
            PatchAdvisoryHostAssessment.covered,
        )
        .join(HostFacts, HostFacts.system_id == System.id)
        .outerjoin(
            PatchAdvisoryHostAssessment,
            PatchAdvisoryHostAssessment.system_id == System.id,
        )
        .filter(HostFacts.distro_id_facts.in_(distro_ids))
        .filter(HostFacts.distro_release.isnot(None))
        .all()
    )
    recompute: List[int] = []
    coverage_only: List[int] = []
    for system_id, host_distro, host_release, was_covered in candidate_systems:
        candidate_releases = releases_by_distro.get(host_distro, set())
        if not any(
            _release_matches(host_distro, host_release, r) for r in candidate_releases
        ):
            continue
        if len(package_names) > _PREFILTER_LIMIT or _host_has_package(
            db, system_id, package_names
        ):
            recompute.append(system_id)
        elif was_covered is not True:
            coverage_only.append(system_id)
    return recompute, coverage_only


def enqueue_hosts(
    db: Session, system_ids: Iterable[int], reason: str = "catalog"
) -> int:
    """Queue hosts for recomputation. Does not commit: the caller commits it
    together with the change that made the recomputation necessary, so the work
    is recorded if and only if the change is."""
    ids = sorted(set(system_ids))
    if not ids:
        return 0
    now = datetime.utcnow()
    for start in range(0, len(ids), 1000):
        chunk = ids[start : start + 1000]
        stmt = pg_insert(PatchAdvisoryRecomputeQueue).values(
            [
                {
                    "system_id": sid,
                    "reason": reason,
                    "generation": 1,
                    "queued_at": now,
                    "attempts": 0,
                    "created_at": now,
                    "updated_at": now,
                }
                for sid in chunk
            ]
        )
        queue = PatchAdvisoryRecomputeQueue.__table__
        # An already queued host gets a new generation, so a recompute that is
        # running against the older catalog cannot acknowledge this work. A full
        # reason (catalog, scope or import) replaces whatever is queued and is
        # never narrowed by a partial one. Two different partial requests, in
        # either arrival order, are kept together as both.
        incoming, queued = stmt.excluded.reason, queue.c.reason
        db.execute(
            stmt.on_conflict_do_update(
                index_elements=["system_id"],
                set_={
                    "generation": queue.c.generation + 1,
                    "reason": case(
                        (incoming.notin_(_PARTIAL_REASONS), incoming),
                        (queued.notin_(_PARTIAL_REASONS), queued),
                        (incoming == queued, queued),
                        else_=COVERAGE_AND_ENRICHMENT_REASON,
                    ),
                    "attempts": 0,
                    "last_error": None,
                    "updated_at": now,
                },
            )
        )
    return len(ids)


def enqueue_hosts_for_targets(
    db: Session,
    touched_targets: Iterable[Tuple[str, str, str]],
    reason: str = "catalog",
) -> int:
    recompute, coverage_only = affected_system_ids(db, touched_targets)
    queued = enqueue_hosts(db, coverage_only, COVERAGE_REASON)
    return queued + enqueue_hosts(db, recompute, reason)


def pending_recompute_count(db: Session) -> int:
    return db.query(PatchAdvisoryRecomputeQueue).count()


def drain_recompute_queue(
    db: Session,
    *,
    limit: Optional[int] = None,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
) -> List[ApplicabilityResult]:
    """Recompute queued hosts, oldest first, removing each from the queue once
    its rows are committed. A host that fails stays queued with its error and
    attempt count and does not stop the others. A crash leaves the unfinished
    hosts queued, so the next call resumes them.
    """
    results: List[ApplicabilityResult] = []
    handled = 0
    attempted: Set[int] = set()
    while limit is None or handled < limit:
        batch = (
            db.query(PatchAdvisoryRecomputeQueue)
            .order_by(PatchAdvisoryRecomputeQueue.id.asc())
            .filter(~PatchAdvisoryRecomputeQueue.system_id.in_(attempted or {0}))
            .limit(_QUEUE_BATCH)
            .all()
        )
        if not batch:
            break
        for item in batch:
            if limit is not None and handled >= limit:
                break
            system_id = item.system_id
            # The row's own identity and generation: a job that was deleted and
            # queued again is a different row, so this drain can neither
            # acknowledge nor mark failed work it never read.
            item_id = item.id
            generation = item.generation
            reason = item.reason
            attempted.add(system_id)
            handled += 1
            try:
                if reason in _PARTIAL_REASONS:
                    if reason != ENRICHMENT_QUEUE_REASON:
                        assess_coverage_only(db, system_id)
                    if reason != COVERAGE_REASON:
                        from .cve_enrichment_service import recompute_host_cve_matches

                        recompute_host_cve_matches(db, system_id)
                    # An evidence-only or coverage-only recompute can open a
                    # finding as well as a full one, so it is observed too.
                    _observe_findings(db, system_id)
                else:
                    results.append(
                        compute_host_applicability(
                            db,
                            system_id,
                            actor_user_id=actor_user_id,
                            actor_username=actor_username,
                            actor_ip=actor_ip,
                        )
                    )
                # Acknowledge exactly what was recomputed: an enqueue that raced
                # with the recompute carries a newer generation and stays.
                db.query(PatchAdvisoryRecomputeQueue).filter(
                    PatchAdvisoryRecomputeQueue.id == item_id,
                    PatchAdvisoryRecomputeQueue.system_id == system_id,
                    PatchAdvisoryRecomputeQueue.generation == generation,
                ).delete(synchronize_session=False)
                db.commit()
            except Exception as exc:  # pylint: disable=broad-except
                db.rollback()
                logger.warning(
                    "queued recompute failed for system %s: %s", system_id, exc
                )
                db.query(PatchAdvisoryRecomputeQueue).filter(
                    PatchAdvisoryRecomputeQueue.id == item_id,
                    PatchAdvisoryRecomputeQueue.system_id == system_id,
                    PatchAdvisoryRecomputeQueue.generation == generation,
                ).update(
                    {
                        "attempts": PatchAdvisoryRecomputeQueue.attempts + 1,
                        "last_error": str(exc)[:500],
                    },
                    synchronize_session=False,
                )
                db.commit()
    if attempted:
        _evaluate_remediation(db, set(attempted), "advisory")
    return results


def recompute_after_advisory_import(
    db: Session,
    touched_targets: Iterable[Tuple[str, str, str]],
    *,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
) -> List[ApplicabilityResult]:
    """Queue and recompute the hosts affected by ``touched_targets``.

    The fanout is intentionally narrow - never the whole fleet - and durable:
    the hosts are committed to the queue first, so work that does not finish is
    resumed by the next drain rather than lost.
    """
    enqueue_hosts_for_targets(db, touched_targets, "catalog")
    db.commit()
    return drain_recompute_queue(
        db,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
    )


# ---------------------------------------------------------------------------
# Read helpers
# ---------------------------------------------------------------------------


def list_host_advisories(
    db: Session,
    system_id: int,
    *,
    state: Optional[str] = None,
    limit: int = 200,
    offset: int = 0,
) -> List[PatchAdvisoryHostApplicability]:
    q = (
        db.query(PatchAdvisoryHostApplicability)
        .join(
            PatchAdvisory,
            PatchAdvisory.id == PatchAdvisoryHostApplicability.advisory_id,
        )
        .filter(
            PatchAdvisoryHostApplicability.system_id == system_id,
            # A withdrawn advisory is gone from the host's findings at once.
            PatchAdvisory.withdrawn_at.is_(None),
        )
    )
    if state is not None:
        if state not in VALID_APPLICABILITY_STATES:
            raise PatchAdvisoryError(
                f"state={state!r} not in {sorted(VALID_APPLICABILITY_STATES)}"
            )
        q = q.filter(PatchAdvisoryHostApplicability.state == state)
    return (
        q.order_by(
            PatchAdvisoryHostApplicability.advisory_id.asc(),
            PatchAdvisoryHostApplicability.package_name.asc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )


ELIGIBILITY_ELIGIBLE = "eligible"
ELIGIBILITY_AWAITING_VENDOR_FIX = "awaiting_vendor_fix"
ELIGIBILITY_REPOSITORY_BEHIND = "repository_behind"
ELIGIBILITY_REPOSITORY_UNKNOWN = "repository_unknown"
ELIGIBILITY_NOT_NEEDED = "not_needed"
ELIGIBILITY_NOT_APPLICABLE = "not_applicable"
ELIGIBILITY_UNKNOWN = "unknown"
ELIGIBILITY_PENDING_REASSESSMENT = "pending_reassessment"


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


def _repository_observation(
    system: System, now: datetime
) -> Tuple[str, Optional[str], Optional[datetime]]:
    """``(state, reason, observed_at)`` for the host's available-updates
    listing. Only a fresh, recent listing can say what the repositories
    offer; anything else is unknown, never an assumed absence."""
    state = system.update_listing_state
    observed = system.update_listing_observed_at
    if state is None or observed is None:
        return "unknown", "no repository observation recorded", observed
    if state != "fresh":
        return "unknown", f"latest repository listing was {state}", observed
    if now - observed > REPOSITORY_OBSERVATION_MAX_AGE:
        hours = int(REPOSITORY_OBSERVATION_MAX_AGE.total_seconds() // 3600)
        return "unknown", f"repository observation is older than {hours}h", observed
    return "observed", None, observed


def _eligibility(
    row: PatchAdvisoryHostApplicability,
    scheme: Optional[str],
    repo: Dict[str, Any],
) -> str:
    if row.state == APPLICABILITY_STATE_FIXED:
        return ELIGIBILITY_NOT_NEEDED
    if row.state == APPLICABILITY_STATE_NOT_APPLICABLE:
        return ELIGIBILITY_NOT_APPLICABLE
    if row.state != APPLICABILITY_STATE_APPLICABLE:
        return ELIGIBILITY_UNKNOWN
    if row.required_version is None:
        return ELIGIBILITY_AWAITING_VENDOR_FIX
    if repo["state"] == "unknown":
        return ELIGIBILITY_REPOSITORY_UNKNOWN
    candidate = repo.get("candidate_version")
    if not candidate:
        return ELIGIBILITY_REPOSITORY_BEHIND
    left, right = candidate, row.required_version
    if scheme == SCHEME_RPM:
        epoch = repo.get("candidate_epoch")
        if _EPOCH_PREFIX.match(right):
            # The candidate's own epoch decides; it is never borrowed from the
            # installed package, so an unreported epoch cannot be compared.
            if epoch is None:
                return ELIGIBILITY_REPOSITORY_UNKNOWN
            left = f"{epoch}:{left}"
        elif _EPOCH_PREFIX.match(left):
            left = _EPOCH_PREFIX.sub("", left, count=1)
    result = _compare_native(scheme, left, right)
    if result is None:
        return ELIGIBILITY_REPOSITORY_UNKNOWN
    return ELIGIBILITY_ELIGIBLE if result >= 0 else ELIGIBILITY_REPOSITORY_BEHIND


def _candidate_evidence(
    repo_state: str,
    repo_reason: Optional[str],
    repo_observed: Optional[datetime],
    update: Optional[PackageUpdate],
) -> Dict[str, Any]:
    """The repository section for one installed package.

    A candidate row counts only when the listing that produced it was verified
    (``fresh``). A row left by a partial or cached scan, or by a scan that could
    not vouch for it, is unknown rather than evidence either way.
    """
    out: Dict[str, Any] = {
        "state": repo_state,
        "reason": repo_reason,
        "observed_at": _iso(repo_observed),
        "candidate_version": None,
        "candidate_epoch": None,
        "candidate_arch": None,
        "update_type": None,
        "source": None,
    }
    if repo_state != "observed":
        return out
    if update is None:
        out["state"] = "none"
        return out
    out["source"] = update.source
    out["observed_at"] = _iso(update.observed_at) or out["observed_at"]
    if update.listing_state != "fresh":
        out["state"] = "unknown"
        out["reason"] = (
            "the candidate came from a listing that was "
            f"{update.listing_state or 'not verified'}"
        )
        return out
    out.update(
        state="candidate",
        candidate_version=update.available_version,
        candidate_epoch=update.available_epoch,
        candidate_arch=update.available_arch,
        update_type=update.update_type,
    )
    return out


def _vendor_observation_times(
    db: Session, advisory_ids: Set[int]
) -> Dict[int, Optional[datetime]]:
    """When the vendor data behind each advisory was last observed.

    A publisher advisory carries its own time: when a refresh that read its
    statement committed it. That is not the feed's source-wide freshness, so a
    partial incremental run that failed later still dates the statements it did
    commit, and a later batch for other documents leaves it alone. An operator
    import was observed when it was imported. An advisory no refresh has
    committed has no observation time.
    """
    if not advisory_ids:
        return {}
    out: Dict[int, Optional[datetime]] = {}
    for adv in db.query(
        PatchAdvisory.id,
        PatchAdvisory.origin,
        PatchAdvisory.vendor_observed_at,
        PatchAdvisory.updated_at,
    ).filter(PatchAdvisory.id.in_(advisory_ids)):
        out[adv.id] = adv.vendor_observed_at if adv.origin == "feed" else adv.updated_at
    return out


def current_target_versions(
    db: Session, advisory_ids: Iterable[int]
) -> Dict[int, Optional[str]]:
    """``{target id: fixed version}`` for the advisories' targets as they are now."""
    ids = set(advisory_ids)
    if not ids:
        return {}
    return {
        target_id: fixed_version
        for target_id, fixed_version in db.query(
            PatchAdvisoryFixedPackage.id, PatchAdvisoryFixedPackage.fixed_version
        ).filter(PatchAdvisoryFixedPackage.advisory_id.in_(ids))
    }


def superseded_reason(
    row: PatchAdvisoryHostApplicability,
    advisory: PatchAdvisory,
    current_targets: Dict[int, Optional[str]],
) -> Optional[str]:
    """Why a publisher finding no longer describes its advisory, or ``None``.

    A refresh replaces an advisory's targets, so a finding that was matched to a
    target stays trustworthy only while that target still exists with the same
    fix version. The host evidence and the plan preview both ask this one
    question, so they cannot disagree about a finding that is waiting for its
    host's reassessment. Operator imports are not judged by it.

    A finding that never matched a target (the release, architecture or module
    is not covered, so it was recorded as unknown with the reason the coverage
    gives) has nothing to be superseded: its stored vendor evidence is empty and
    it stays unknown with its original reason. A deleted target leaves
    ``fixed_package_id`` null just as an unmatched evaluation does, so the
    stored vendor evidence, not the null id, tells the two apart.
    """
    if advisory.origin != "feed":
        return None
    if not (row.evidence or {}).get("vendor"):
        return None  # never matched a target: nothing it was built from changed
    target_id = row.fixed_package_id
    if target_id is None or target_id not in current_targets:
        return (
            "the publisher corrected this advisory and the host has not "
            "been reassessed against it yet"
        )
    if current_targets[target_id] != row.required_version:
        return (
            "the vendor fix changed to "
            f"{current_targets[target_id] or 'no published fix'} and the "
            "host has not been reassessed against it yet"
        )
    return None


def build_host_evidence(
    db: Session,
    system_id: int,
    rows: List[PatchAdvisoryHostApplicability],
    *,
    now: Optional[datetime] = None,
) -> Dict[int, Dict[str, Any]]:
    """Separate vendor, repository and installed evidence for applicability rows.

    The vendor and installed-identity sections were captured when the row was
    evaluated. The repository candidate and the observation times are read live
    here, so a listing that has since gone stale or failed is reported as
    unknown instead of being frozen at its last good value.
    """
    now = now or datetime.utcnow()
    system = db.query(System).filter(System.id == system_id).one_or_none()
    facts = db.query(HostFacts).filter(HostFacts.system_id == system_id).one_or_none()
    packages = {
        (p.name, p.architecture or ""): p
        for p in db.query(Package).filter(Package.system_id == system_id)
    }
    updates = {
        u.package_id: u
        for u in db.query(PackageUpdate).filter(PackageUpdate.system_id == system_id)
    }
    repo_state, repo_reason, repo_observed = (
        _repository_observation(system, now)
        if system is not None
        else ("unknown", "host not found", None)
    )
    host = {
        "distro_id": facts.distro_id_facts if facts else None,
        "release": facts.distro_release if facts else None,
        "facts_collected_at": _iso(facts.collected_at) if facts else None,
    }
    advisory_ids = {r.advisory_id for r in rows}
    vendor_seen = _vendor_observation_times(db, advisory_ids)
    advisories = {
        a.id: a
        for a in db.query(PatchAdvisory).filter(
            PatchAdvisory.id.in_(advisory_ids or {0})
        )
    }
    current_targets = current_target_versions(db, advisory_ids)
    out: Dict[int, Dict[str, Any]] = {}
    for row in rows:
        stored = row.evidence or {}
        package = packages.get((row.package_name, row.package_arch or ""))
        installed = dict(stored.get("installed") or {})
        installed["observed_at"] = _iso(package.last_audited) if package else None
        repo = _candidate_evidence(
            repo_state,
            repo_reason,
            repo_observed,
            updates.get(package.id) if package is not None else None,
        )
        distro = (
            (stored.get("vendor") or {}).get("distro_id") or host["distro_id"] or ""
        )
        scheme = _scheme_for(distro, package.package_type if package else None)
        vendor = stored.get("vendor")
        advisory = advisories.get(row.advisory_id)
        pending = (
            superseded_reason(row, advisory, current_targets)
            if advisory is not None
            else None
        )
        extra: Dict[str, Any] = {}
        if pending is not None:
            # The finding still describes the statement it was evaluated
            # against, so its revision, fix and observation time are shown
            # together as they were, marked superseded, and the statement now
            # published is named separately with its own revision and time.
            if vendor is not None:
                vendor = {**vendor, "superseded": True}
            extra["pending"] = {
                "reason": pending,
                "current": {
                    "source_revision": advisory.source_revision,
                    "observed_at": _iso(advisory.vendor_observed_at),
                },
            }
            eligibility = ELIGIBILITY_PENDING_REASSESSMENT
        else:
            if vendor is not None:
                # When Praxis last observed the vendor's statement: its own
                # time, separate from the advisory revision, the installed
                # package's observation and the repository listing's.
                vendor = {
                    **vendor,
                    "observed_at": _iso(vendor_seen.get(row.advisory_id)),
                }
            eligibility = _eligibility(row, scheme, repo)
        out[row.id] = {
            "host": host,
            "vendor": vendor,
            "repository": repo,
            "installed": installed or None,
            "eligibility": eligibility,
            **extra,
        }
    return out


def get_last_assessment_at(
    db: Session, scope_system_ids: Optional[Set[int]] = None
) -> Optional[datetime]:
    """The latest completed host assessment inside the caller's scope.
    ``None`` scope is tenant-wide; an empty scope has no assessment."""
    from sqlalchemy import func

    if scope_system_ids is not None and not scope_system_ids:
        return None
    query = db.query(func.max(PatchAdvisoryHostAssessment.assessed_at))
    if scope_system_ids is not None:
        query = query.filter(
            PatchAdvisoryHostAssessment.system_id.in_(scope_system_ids)
        )
    return query.scalar()


def assessed_system_ids(db: Session, host_ids: Set[int]) -> Set[int]:
    """The hosts among ``host_ids`` that count as assessed.

    Coverage is read from the catalog as it is now, so a release whose last
    target was withdrawn stops counting at once, without waiting for every host
    to be reassessed. Assessed means a completed assessment, made from a
    completed package inventory, that found the catalog covering the host's
    release, and that the catalog still covers. A host with only facts, one whose
    assessment was made while its release was uncovered (even if the recompute
    that would refresh it is still queued) and one never inventoried are not
    counted.
    """
    if not host_ids:
        return set()
    covered_pairs = _catalog_coverage(db)
    return {
        row.system_id
        for row in db.query(
            PatchAdvisoryHostAssessment.system_id,
            PatchAdvisoryHostAssessment.distro_id,
            PatchAdvisoryHostAssessment.release,
        ).filter(
            PatchAdvisoryHostAssessment.system_id.in_(host_ids),
            PatchAdvisoryHostAssessment.covered.is_(True),
            PatchAdvisoryHostAssessment.inventory_at.isnot(None),
        )
        if row.distro_id
        and row.release
        and any(
            distro == row.distro_id
            and _release_affirmative(row.distro_id, row.release, target_release)
            for distro, target_release in covered_pairs
        )
    }


def assessment_summary(
    db: Session, scope_system_ids: Optional[Set[int]] = None
) -> Dict[str, Any]:
    """Affected coverage and the last completed assessment, for the activity
    menu. A host counts only when a completed assessment exists that was made
    from a completed package inventory and found the catalog covering its
    distribution and release (and the catalog still covers it). A host with zero
    findings in a covered release is assessed; a host with only facts, an
    uncovered release or no inventory is not, and none of its findings or
    timestamps are counted. Every number and the timestamp are limited to
    ``scope_system_ids`` (``None`` is tenant-wide; an empty set yields zeros and
    no timestamp)."""
    from sqlalchemy import func

    zero: Dict[str, Any] = {
        "hosts_total": 0,
        "hosts_assessed": 0,
        "hosts_affected": 0,
        "hosts_unknown": 0,
        "findings": {s: 0 for s in VALID_APPLICABILITY_STATES},
        "awaiting_vendor_fix": 0,
        "coverage_ratio": None,
        "last_assessment_at": None,
        "kev": {"findings": 0, "hosts": 0},
    }
    if scope_system_ids is not None and not scope_system_ids:
        return zero

    systems = db.query(System.id).filter(System.status != "Decommissioned")
    if scope_system_ids is not None:
        systems = systems.filter(System.id.in_(scope_system_ids))
    host_ids = {row[0] for row in systems.all()}
    if not host_ids:
        return zero
    assessed = assessed_system_ids(db, host_ids)
    counts = {s: 0 for s in VALID_APPLICABILITY_STATES}
    for state, count in (
        _active_applicability(
            db.query(
                PatchAdvisoryHostApplicability.state,
                func.count(PatchAdvisoryHostApplicability.id),
            )
        )
        .filter(PatchAdvisoryHostApplicability.system_id.in_(assessed or {0}))
        .group_by(PatchAdvisoryHostApplicability.state)
    ):
        counts[state] = count

    def _distinct_hosts(state: str) -> int:
        return (
            _active_applicability(
                db.query(
                    func.count(func.distinct(PatchAdvisoryHostApplicability.system_id))
                )
            )
            .filter(
                PatchAdvisoryHostApplicability.system_id.in_(assessed or {0}),
                PatchAdvisoryHostApplicability.state == state,
            )
            .scalar()
            or 0
        )

    awaiting = (
        _active_applicability(db.query(func.count(PatchAdvisoryHostApplicability.id)))
        .filter(
            PatchAdvisoryHostApplicability.system_id.in_(assessed or {0}),
            PatchAdvisoryHostApplicability.state == APPLICABILITY_STATE_APPLICABLE,
            PatchAdvisoryHostApplicability.required_version.is_(None),
        )
        .scalar()
        or 0
    )
    return {
        "hosts_total": len(host_ids),
        "hosts_assessed": len(assessed),
        "hosts_affected": _distinct_hosts(APPLICABILITY_STATE_APPLICABLE),
        "hosts_unknown": _distinct_hosts(APPLICABILITY_STATE_UNKNOWN),
        "findings": counts,
        "awaiting_vendor_fix": awaiting,
        "coverage_ratio": round(len(assessed) / len(host_ids), 4),
        "last_assessment_at": get_last_assessment_at(db, assessed),
        "kev": _kev_exposure(db, assessed),
    }


def _kev_exposure(db: Session, system_ids: Set[int]) -> Dict[str, int]:
    """Applicable findings, and the hosts holding them, whose advisory names a
    CVE the CISA catalog currently lists. Prioritization only: the findings were
    already decided by vendor package evidence."""
    from sqlalchemy import func

    from .advisory_feeds.kev import active_kev_ids, advisory_names

    listed = active_kev_ids(db)
    if not listed or not system_ids:
        return {"findings": 0, "hosts": 0}
    findings, hosts = (
        _active_applicability(
            db.query(
                func.count(PatchAdvisoryHostApplicability.id),
                func.count(func.distinct(PatchAdvisoryHostApplicability.system_id)),
            )
        )
        .filter(
            PatchAdvisoryHostApplicability.system_id.in_(system_ids),
            PatchAdvisoryHostApplicability.state == APPLICABILITY_STATE_APPLICABLE,
            advisory_names(listed, "exposure_ids"),
        )
        .one()
    )
    return {"findings": findings or 0, "hosts": hosts or 0}


def count_host_advisories_by_state(db: Session, system_id: int) -> Dict[str, int]:
    """Return ``{state: count}`` for one host across all states.

    Always includes a key for every state in
    :data:`VALID_APPLICABILITY_STATES` so callers can render zero
    counts without a lookup miss.
    """
    counts = {s: 0 for s in VALID_APPLICABILITY_STATES}
    rows = (
        _active_applicability(db.query(PatchAdvisoryHostApplicability.state))
        .filter(PatchAdvisoryHostApplicability.system_id == system_id)
        .all()
    )
    for (state,) in rows:
        if state in counts:
            counts[state] += 1
    return counts


def count_fleet_applicable_by_severity(
    db: Session, scope_system_ids: Optional[Set[int]] = None
) -> Dict[str, Any]:
    """Return fleet-wide counts of ``state='applicable'`` advisory rows
    grouped by severity AND by advisory_class (PRA-163 Slice 4).

    Used by the dashboard tile and the ``GET /patch/advisories/counts``
    route. Always returns one entry per
    :data:`VALID_SEVERITIES` and per :data:`VALID_ADVISORY_CLASSES`
    (defaulting to zero) so the operator UI can render the full grid
    without a lookup miss.

    Distinct host counts AT a severity / class are intentionally NOT
    de-duplicated — one host with three applicable critical advisories
    contributes 3 to ``severity['critical']``. Operators wanting "hosts
    with at least one critical applicable advisory" should use the
    Slice 3 ``advisory.applicable_critical_count > 0`` smart-group
    predicate instead.

    PRA-281: ``scope_system_ids`` constrains the applicability rows to the
    caller's fleet scope. ``None`` = tenant-wide (admin); an explicit set is an
    allow-list; an empty set yields all-zero counts, so an out-of-scope host's
    applicability never contributes to (or is revealed by) the fleet counts.
    """
    severity_counts: Dict[str, int] = {s: 0 for s in VALID_SEVERITIES}
    class_counts: Dict[str, int] = {c: 0 for c in VALID_ADVISORY_CLASSES}
    if scope_system_ids is not None and not scope_system_ids:
        # Empty scope: no accessible systems, so no applicability contributes.
        return {"severity": severity_counts, "advisory_class": class_counts, "total": 0}
    query = (
        db.query(
            PatchAdvisory.severity,
            PatchAdvisory.advisory_class,
        )
        .join(
            PatchAdvisoryHostApplicability,
            PatchAdvisoryHostApplicability.advisory_id == PatchAdvisory.id,
        )
        .filter(
            PatchAdvisoryHostApplicability.state == APPLICABILITY_STATE_APPLICABLE,
            PatchAdvisory.withdrawn_at.is_(None),
        )
    )
    if scope_system_ids is not None:
        query = query.filter(
            PatchAdvisoryHostApplicability.system_id.in_(scope_system_ids)
        )
    rows = query.all()
    total = 0
    for severity, advisory_class in rows:
        total += 1
        if severity in severity_counts:
            severity_counts[severity] += 1
        if advisory_class in class_counts:
            class_counts[advisory_class] += 1
    return {
        "severity": severity_counts,
        "advisory_class": class_counts,
        "total": total,
    }
