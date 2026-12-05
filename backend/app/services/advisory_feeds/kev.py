"""CISA Known Exploited Vulnerabilities (KEV) catalog.

Source: ``known_exploited_vulnerabilities.json``. The catalog is a complete
snapshot, so one refresh parses it fully and applies it, with its removals, in a
single transaction.

What a listing means here: it is exploitation evidence for an exact CVE
identifier and it informs prioritization. It never decides whether a host is
affected; that stays with the vendor package evidence. Nothing is joined by
product name or by guesswork, only by the exact CVE identifier.

Handling of the catalog's life cycle:

* An entry the catalog stops listing keeps its row with ``removed_at`` set and
  stops prioritizing; a later listing restores it.
* A catalog that is empty, whose declared count does not match, that states no
  valid release timestamp (or one in the future), or that is older than the one
  already applied is refused and the last good catalog is kept.
* A reader never loses what was learned while offline: the stored catalog keeps
  answering, marked with its age and freshness, and a CVE is reported as
  ``unknown`` rather than ``not_listed`` until a catalog has been loaded at all.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import ARRAY, String, and_, bindparam, false, text
from sqlalchemy.orm import Session

from ...db.models import CisaKevEntry, PatchAdvisoryFeedSource
from .common import (
    CVE_ID_PATTERN,
    CVE_ID_WHITESPACE,
    MAX_KEV_BYTES,
    FeedParseError,
    FeedPlan,
    bounded_text,
    clean_cve_ids,
    is_offline_mode,
    parse_utc,
)
from .fetcher import Fetcher
from .freshness_state import derive_freshness

SOURCE_KIND_CISA_KEV = "cisa_kev"
DEFAULT_BASE_URL = "https://www.cisa.gov/sites/default/files/feeds"
CATALOG_FILE = "known_exploited_vulnerabilities.json"
MAX_ENTRIES = 50000
# More malformed entries than this share of the catalog means the document is not
# the catalog it claims to be.
MAX_BAD_ENTRY_FRACTION = 0.05
MAX_BAD_ENTRY_FLOOR = 10
# A release time this far ahead of now is a publisher error; accepting it would
# make every later, correct catalog look older.
MAX_FUTURE_SKEW_SECONDS = 86400

KEV_LISTED = "listed"
KEV_REMOVED = "removed"
KEV_NOT_LISTED = "not_listed"
KEV_UNKNOWN = "unknown"
KEV_NO_CVE = "no_cve_id"


def default_scope(now: Optional[datetime] = None) -> Dict[str, Any]:  # noqa: ARG001
    return {"releases": [], "options": {}}


@dataclasses.dataclass
class KevEntryPayload:
    cve_id: str
    vendor_project: Optional[str]
    product: Optional[str]
    vulnerability_name: Optional[str]
    date_added: Optional[datetime]
    short_description: Optional[str]
    required_action: Optional[str]
    due_date: Optional[datetime]
    known_ransomware_use: Optional[str]
    notes: Optional[str]
    cwes: List[str]
    digest: str


@dataclasses.dataclass
class KevCatalog:
    revision: Optional[str]
    released_at: Optional[datetime]
    entries: List[KevEntryPayload]
    errors: List[Dict[str, str]]
    declared_count: Optional[int]


def _digest(fields: Dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _entry(item: Any) -> KevEntryPayload:
    if not isinstance(item, dict):
        raise ValueError("entry is not an object")
    ids = clean_cve_ids([item.get("cveID")])
    if not ids:
        raise ValueError("entry has no valid CVE identifier")
    cwes_raw = item.get("cwes")
    cwes = [str(c)[:32] for c in cwes_raw[:50]] if isinstance(cwes_raw, list) else []
    fields = {
        "cve_id": ids[0],
        "vendor_project": bounded_text(item.get("vendorProject"), 255),
        "product": bounded_text(item.get("product"), 255),
        "vulnerability_name": bounded_text(item.get("vulnerabilityName"), 512),
        "date_added": bounded_text(item.get("dateAdded"), 40),
        "short_description": bounded_text(item.get("shortDescription"), 4000),
        "required_action": bounded_text(item.get("requiredAction"), 2000),
        "due_date": bounded_text(item.get("dueDate"), 40),
        "known_ransomware_use": bounded_text(
            item.get("knownRansomwareCampaignUse"), 16
        ),
        "notes": bounded_text(item.get("notes"), 2000),
        "cwes": cwes,
    }
    return KevEntryPayload(
        cve_id=fields["cve_id"],
        vendor_project=fields["vendor_project"],
        product=fields["product"],
        vulnerability_name=fields["vulnerability_name"],
        date_added=parse_utc(fields["date_added"]),
        short_description=fields["short_description"],
        required_action=fields["required_action"],
        due_date=parse_utc(fields["due_date"]),
        known_ransomware_use=fields["known_ransomware_use"],
        notes=fields["notes"],
        cwes=cwes,
        digest=_digest(fields),
    )


def _catalog_document(data: Any) -> Dict[str, Any]:
    if isinstance(data, (bytes, bytearray)):
        if len(data) > MAX_KEV_BYTES:
            raise FeedParseError("KEV catalog exceeds the size limit")
        try:
            data = json.loads(bytes(data).decode("utf-8"))
        except ValueError as exc:
            raise FeedParseError("KEV catalog is not valid JSON") from exc
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise FeedParseError("KEV catalog has no vulnerabilities list")
    return data


def _catalog_items(data: Dict[str, Any]) -> Tuple[List[Any], Optional[int]]:
    """The bounded entry list and the publisher's matching declared count."""
    items = data["vulnerabilities"]
    if not items:
        raise FeedParseError("KEV catalog lists no vulnerabilities")
    if len(items) > MAX_ENTRIES:
        raise FeedParseError("KEV catalog has more entries than the supported bound")
    declared = data.get("count")
    declared = declared if isinstance(declared, int) and declared >= 0 else None
    if declared is not None and declared != len(items):
        raise FeedParseError(
            "KEV catalog entry count does not match the entries received"
        )
    return items, declared


def _catalog_entries(
    items: List[Any],
) -> Tuple[List[KevEntryPayload], List[Dict[str, str]]]:
    entries: Dict[str, KevEntryPayload] = {}
    errors: List[Dict[str, str]] = []
    for index, item in enumerate(items):
        try:
            payload = _entry(item)
        except ValueError as exc:
            errors.append({"entry": str(index), "error": str(exc)})
            continue
        if payload.cve_id in entries:
            errors.append({"entry": payload.cve_id, "error": "duplicate entry ignored"})
            continue
        entries[payload.cve_id] = payload
    if len(errors) > max(MAX_BAD_ENTRY_FLOOR, int(len(items) * MAX_BAD_ENTRY_FRACTION)):
        raise FeedParseError("KEV catalog has too many malformed entries")
    if not entries:
        raise FeedParseError("KEV catalog has no usable entries")
    return list(entries.values()), errors


def _release_time(released: Any) -> datetime:
    released_at = parse_utc(released) if isinstance(released, str) else None
    if released_at is None:
        # Without a release time the catalog cannot be ordered against the one
        # already applied, so it could silently bring back what a newer one removed.
        raise FeedParseError("KEV catalog has no valid release timestamp")
    if (released_at - datetime.utcnow()).total_seconds() > MAX_FUTURE_SKEW_SECONDS:
        raise FeedParseError("KEV catalog release timestamp is in the future")
    return released_at


def parse_catalog(data: Any) -> KevCatalog:
    """Parse a KEV catalog document (bytes, text or an already decoded object).

    Raises ``FeedParseError`` for a document that is not a usable catalog."""
    data = _catalog_document(data)
    items, declared = _catalog_items(data)
    entries, errors = _catalog_entries(items)
    version = data.get("catalogVersion")
    released_at = _release_time(data.get("dateReleased"))
    return KevCatalog(
        revision=bounded_text(version, 128) if version is not None else None,
        released_at=released_at,
        entries=entries,
        errors=errors[:50],
        declared_count=declared,
    )


def build_plan(
    fetcher: Fetcher, scope: Dict[str, Any], validators: Dict[str, Dict[str, str]]
) -> FeedPlan:
    options = scope.get("options") or {}
    base = str(options.get("base_url") or DEFAULT_BASE_URL).rstrip("/")
    url = f"{base}/{CATALOG_FILE}"
    result = fetcher.get(
        url,
        max_transfer_bytes=MAX_KEV_BYTES,
        max_decoded_bytes=MAX_KEV_BYTES,
        validators=validators.get(url),
    )
    if result.not_modified:
        return FeedPlan(unchanged=True, validators={url: validators.get(url, {})})
    catalog = parse_catalog(result.body or b"")
    return FeedPlan(
        complete=True,
        payload=catalog,
        source_timestamp=catalog.released_at,
        revision=catalog.revision,
        validators={url: result.validators()},
        bytes_fetched=result.transferred_bytes,
    )


@dataclasses.dataclass
class ApplyCounts:
    imported: int = 0
    refreshed: int = 0
    unchanged: int = 0
    removed: int = 0


def apply_catalog(
    db: Session,
    catalog: KevCatalog,
    *,
    now: datetime,
    origin: str,
    allow_shrink: bool = False,
) -> ApplyCounts:
    """Store a complete catalog snapshot. Does not commit.

    Entries absent from the snapshot are marked removed (history kept); entries
    that return are restored. A snapshot that would remove more than half of the
    active entries is refused as a probable bad publish, unless the operator
    changed scope on purpose."""
    counts = ApplyCounts()
    existing = {row.cve_id: row for row in db.query(CisaKevEntry).all()}
    present = {e.cve_id for e in catalog.entries}
    active = {cve for cve, row in existing.items() if row.removed_at is None}
    missing = sorted(active - present)
    if not allow_shrink and len(active) >= 20 and len(present) < len(active) * 0.5:
        raise FeedParseError(
            "catalog is less than half the size of the last good catalog; "
            "no entries were removed"
        )
    for entry in catalog.entries:
        row = existing.get(entry.cve_id)
        values = {
            "vendor_project": entry.vendor_project,
            "product": entry.product,
            "vulnerability_name": entry.vulnerability_name,
            "date_added": entry.date_added,
            "short_description": entry.short_description,
            "required_action": entry.required_action,
            "due_date": entry.due_date,
            "known_ransomware_use": entry.known_ransomware_use,
            "notes": entry.notes,
            "cwes": entry.cwes,
            "digest": entry.digest,
            "catalog_revision": catalog.revision,
            "origin": origin,
            "last_seen_at": now,
        }
        if row is None:
            db.add(
                CisaKevEntry(
                    cve_id=entry.cve_id,
                    first_seen_at=now,
                    **values,
                )
            )
            counts.imported += 1
            continue
        restored = row.removed_at is not None
        if row.digest == entry.digest and not restored:
            # Same content: only the observation moves, so provenance stays
            # accurate without counting a change.
            row.last_seen_at = now
            row.catalog_revision = catalog.revision
            counts.unchanged += 1
            continue
        for key, value in values.items():
            setattr(row, key, value)
        row.removed_at = None
        row.removed_reason = None
        counts.refreshed += 1
    for cve_id in missing:
        row = existing[cve_id]
        row.removed_at = now
        row.removed_reason = "no longer listed in the catalog"
        counts.removed += 1
    return counts


# -- reading ------------------------------------------------------------------


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def entry_to_dict(row: CisaKevEntry) -> Dict[str, Any]:
    return {
        "cve_id": row.cve_id,
        "vendor_project": row.vendor_project,
        "product": row.product,
        "vulnerability_name": row.vulnerability_name,
        "date_added": _iso(row.date_added),
        "due_date": _iso(row.due_date),
        "known_ransomware_use": row.known_ransomware_use,
        "required_action": row.required_action,
        "short_description": row.short_description,
        "notes": row.notes,
        "cwes": list(row.cwes or []),
        "catalog_revision": row.catalog_revision,
        "origin": row.origin,
        "first_seen_at": _iso(row.first_seen_at),
        "last_seen_at": _iso(row.last_seen_at),
        "removed_at": _iso(row.removed_at),
        "removed_reason": row.removed_reason,
    }


def catalog_state(db: Session, *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Provenance and freshness of the stored catalog, for every reader.

    ``known`` is false until a catalog has been loaded; only then can a CVE be
    called not listed. ``freshness`` is the feed's own derived state, so a stale
    or offline catalog keeps answering with its age instead of being hidden."""
    now = now or datetime.utcnow()
    source = (
        db.query(PatchAdvisoryFeedSource)
        .filter(PatchAdvisoryFeedSource.source_kind == SOURCE_KIND_CISA_KEV)
        .one_or_none()
    )
    has_entries = db.query(CisaKevEntry.id).first() is not None
    if source is None:
        return {
            "known": has_entries,
            "enabled": False,
            "freshness": "disabled",
            "revision": None,
            "released_at": None,
            "last_success_at": None,
            "offline": is_offline_mode(),
        }
    return {
        "known": has_entries or source.last_success_at is not None,
        "enabled": source.enabled,
        "freshness": derive_freshness(source, now),
        "revision": source.last_revision,
        "released_at": _iso(source.last_source_timestamp),
        "last_success_at": _iso(source.last_success_at),
        "offline": is_offline_mode(),
    }


def _standing(
    items: List[str],
    rows: Dict[str, CisaKevEntry],
    catalog: Dict[str, Any],
) -> Dict[str, Any]:
    """The KEV standing of one normalized CVE list against the stored rows."""
    listed = [rows[c] for c in items if c in rows and rows[c].removed_at is None]
    removed = [rows[c] for c in items if c in rows and rows[c].removed_at is not None]
    if not items:
        status = KEV_NO_CVE
    elif listed:
        status = KEV_LISTED
    elif removed:
        status = KEV_REMOVED
    elif catalog["known"]:
        status = KEV_NOT_LISTED
    else:
        status = KEV_UNKNOWN
    return {
        "kev": {
            "status": status,
            "entries": [entry_to_dict(r) for r in listed],
            "removed_entries": [entry_to_dict(r) for r in removed],
            "catalog": catalog,
        }
    }


def prioritization_for_cves(
    db: Session,
    cve_lists: Iterable[Optional[Iterable[str]]],
    *,
    catalog: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """The KEV standing of each CVE list, joined by exact identifier only.

    Returns one ``{"kev": {...}}`` per input list, in order. ``status`` is
    ``listed`` (at least one CVE is currently listed), ``removed`` (a CVE was
    listed and the catalog dropped it), ``not_listed`` (a catalog is loaded and
    none lists it), ``unknown`` (no catalog has ever been loaded) or
    ``no_cve_id`` (the advisory names no CVE to join on)."""
    lists = [clean_cve_ids(items) for items in cve_lists]
    catalog = catalog if catalog is not None else catalog_state(db)
    wanted: Set[str] = {cve for items in lists for cve in items}
    rows: Dict[str, CisaKevEntry] = {}
    if wanted:
        rows = {
            r.cve_id: r
            for r in db.query(CisaKevEntry).filter(CisaKevEntry.cve_id.in_(wanted))
        }
    return [_standing(items, rows, catalog) for items in lists]


def active_kev_ids(db: Session) -> List[str]:
    return [
        r[0]
        for r in db.query(CisaKevEntry.cve_id).filter(CisaKevEntry.removed_at.is_(None))
    ]


def removed_kev_ids(db: Session) -> List[str]:
    return [
        r[0]
        for r in db.query(CisaKevEntry.cve_id).filter(
            CisaKevEntry.removed_at.isnot(None)
        )
    ]


# The identifiers an advisory names are compared in their normalized form (trimmed
# and upper-cased, as ``clean_cve_ids`` reads them), so an identifier an operator
# imported with stray whitespace or in lower case joins, filters and counts the
# same way it is displayed. The join stays exact on the normalized value.
_TRIM = " || ".join(f"chr({ord(c)})" for c in CVE_ID_WHITESPACE)
_NORMALIZED = f"upper(btrim(e.v, {_TRIM}))"
_ELEMENTS = (
    "jsonb_array_elements_text(CASE WHEN jsonb_typeof(patch_advisories.cve_ids) = "
    "'array' THEN patch_advisories.cve_ids ELSE '[]'::jsonb END) AS e(v)"
)
_WELL_FORMED = f"^{CVE_ID_PATTERN}$"


def _names_one_of(param: str, ids: List[str]):
    """An advisory names at least one of ``ids`` (normalized comparison)."""
    return text(
        f"EXISTS (SELECT 1 FROM {_ELEMENTS} WHERE {_NORMALIZED} = ANY(:{param}))"
    ).bindparams(bindparam(param, value=ids, type_=ARRAY(String)))


def _names_none_of(param: str, ids: List[str]):
    return text(
        f"NOT EXISTS (SELECT 1 FROM {_ELEMENTS} WHERE {_NORMALIZED} = ANY(:{param}))"
    ).bindparams(bindparam(param, value=ids, type_=ARRAY(String)))


def _names_a_cve():
    return text(
        f"EXISTS (SELECT 1 FROM {_ELEMENTS} WHERE {_NORMALIZED} ~ '{_WELL_FORMED}')"
    )


def advisory_names(ids: List[str], param: str = "ids"):
    """Criterion on ``PatchAdvisory``: it names one of ``ids`` (CVE identifiers)."""
    return _names_one_of(param, ids) if ids else false()


def standing_filter(db: Session, *, listed: bool):
    """A criterion on ``PatchAdvisory`` that selects exactly the advisories whose
    standing (see ``prioritization_for_cves``) is ``listed``, or ``not_listed``.

    ``not_listed`` is narrower than "does not name a listed CVE": it needs a
    loaded catalog, at least one well-formed CVE identifier, and none of them
    listed or removed. An advisory with no CVE, any removed listing, or a
    catalog that was never loaded has another standing and is excluded."""
    active = active_kev_ids(db)
    if listed:
        return advisory_names(active, "kev_active")
    if not catalog_state(db)["known"]:
        return false()
    touched = active + removed_kev_ids(db)
    if not touched:
        return _names_a_cve()
    return and_(_names_a_cve(), _names_none_of("kev_touched", touched))


def advisory_cve_ids(db: Session) -> Set[str]:
    """Every well-formed CVE identifier named by an active advisory, normalized,
    in one pass."""
    rows = db.execute(
        text(
            f"SELECT DISTINCT {_NORMALIZED} FROM patch_advisories "
            f"CROSS JOIN LATERAL {_ELEMENTS} "
            "WHERE patch_advisories.withdrawn_at IS NULL "
            f"AND {_NORMALIZED} ~ '{_WELL_FORMED}'"
        )
    )
    return {r[0] for r in rows}


def join_summary(db: Session) -> Dict[str, Any]:
    """How the stored catalog joins to advisories: how many active listings name
    a CVE some active advisory carries, and which listings join to nothing."""
    active = set(active_kev_ids(db))
    named = advisory_cve_ids(db)
    joined = active & named
    removed = db.query(CisaKevEntry.id).filter(CisaKevEntry.removed_at.isnot(None))
    return {
        "active": len(active),
        "removed": removed.count(),
        "joined_to_advisories": len(joined),
        "unmatched": len(active - named),
    }
