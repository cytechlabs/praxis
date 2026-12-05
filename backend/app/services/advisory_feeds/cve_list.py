"""Structured CVE records (CVE List V5).

Source: the CVE List V5 repository. Its ``cves/deltaLog.json`` lists, in order,
which records changed and when; each record is then read from its conventional
path. Records are normalized to the fields host matching needs: the product and
package identifiers, version ranges with their version scheme, the default
status, platforms, the CPE product names, aliases and the record's revision.

Contract:

* **Bounded.** Every refresh reads at most a configured number of records
  (default 500, hard maximum 5000) and resumes from a cursor, so a long
  publisher backlog is worked through over several runs, each of which is
  conditional and rate limited.
* **No document is skipped.** A record that cannot be fetched or does not parse
  stops the refresh in front of it; everything before it is kept and the next
  run retries it. A record URL is built from the identifier and the configured
  base, never taken from the publisher's data.
* **Corrections and rejections.** A changed record replaces the stored one only
  when its revision timestamp is not older; a record with no usable revision
  timestamp never replaces a stored one, and a publication never replaces a
  rejection of the same revision. A rejected record is kept as rejected, with
  its reason and any replacement, and contributes no match. The change log is
  followed for every stored identifier, even one outside the configured years,
  so a later correction or rejection still reaches it.
* **Nothing is silently cut.** A version statement or list longer than what is
  kept, or a value that is not text, is stored flagged as incomplete; matching
  then reports ``unknown`` for it instead of a verdict from a partial reading.
* **A malformed change log fails the refresh.** It advances neither freshness nor
  validators. An empty log, or deltas that name no record, is valid and quiet.
* **Candidates are not findings.** The product keywords stored here only
  nominate candidate packages. Whether a host finding exists is decided by
  ``cve_enrichment_service`` from an exact installed-package identity.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from sqlalchemy.orm import Session

from ...db.models import CveRecord, CveRecordProduct
from .common import (
    MAX_CVE_DELTA_BYTES,
    MAX_CVE_RECORD_BYTES,
    FeedError,
    FeedNotFound,
    FeedParseError,
    FeedPlan,
    FeedUnavailable,
    bounded_text,
    clean_cve_ids,
    parse_utc,
)
from .fetcher import Fetcher

SOURCE_KIND_CVE_LIST_V5 = "cve_list_v5"
DEFAULT_BASE_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main"
DELTA_LOG_PATH = "cves/deltaLog.json"
DEFAULT_MAX_DOCUMENTS = 500
HARD_MAX_DOCUMENTS = 5000
BATCH_SIZE = 50
MAX_AFFECTED_ENTRIES = 200
MAX_VERSION_STATEMENTS = 500
MAX_LIST_ITEMS = 50
MAX_KEYS_PER_RECORD = 400
MAX_IMPORT_RECORDS = 5000
# Bumped when the stored shape or its reading changes, so a record seen again is
# stored again under the new reading even at an unchanged revision.
NORMALIZATION = 2
# A revision timestamp this far ahead of now is a publisher error, not a revision.
MAX_FUTURE_SKEW_SECONDS = 86400

_CVE_PATH_ID = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
_GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.I)
_KEY_SHAPE = re.compile(r"^[a-z0-9][a-z0-9 ._+\-]*$")
_CPE_SPLIT = re.compile(r"(?<!\\):")


def default_scope(now: Optional[datetime] = None) -> Dict[str, Any]:  # noqa: ARG001
    return {
        "releases": [],
        "options": {
            "max_documents_per_run": DEFAULT_MAX_DOCUMENTS,
            "requests_per_second": 4,
        },
    }


class CveRecordError(FeedParseError):
    """One record could not be used; the message names the record."""


# -- normalization ----------------------------------------------------------


def key_variants(text: Any) -> Set[str]:
    """Normalized lookup forms of a product or package keyword."""
    if not isinstance(text, str):
        return set()
    base = " ".join(text.strip().lower().split())
    if not base or len(base) > 200 or base in ("n/a", "-", "*", "unspecified"):
        return set()
    if not _KEY_SHAPE.match(base):
        return set()
    return {
        base,
        base.replace(" ", "-"),
        base.replace(" ", "_"),
        base.replace("_", "-"),
    }


def _text(value: Any, limit: int = 255) -> Optional[str]:
    return bounded_text(value, limit) if isinstance(value, (str, int, float)) else None


def _text_list(value: Any, limit: int = 255) -> List[str]:
    if not isinstance(value, list):
        return []
    out = [_text(v, limit) for v in value[:MAX_LIST_ITEMS]]
    return [v for v in out if v]


def _exact(value: Any, limit: int, problems: List[str], what: str) -> Optional[str]:
    """Text kept exactly or not at all: a non-text value or one longer than
    ``limit`` is recorded as a problem instead of being cut or coerced."""
    if value is None:
        return None
    if not isinstance(value, str):
        problems.append(f"{what} is not text")
        return None
    text = value.strip()
    if len(text) > limit:
        problems.append(f"{what} is longer than {limit} characters")
        return None
    return text or None


def _checked_list(
    value: Any, limit: int, incomplete: List[str], what: str
) -> List[str]:
    """A list of exact text items. Anything not kept in full (a longer list, an
    item that is not text or is too long) is recorded as incomplete."""
    if value is None:
        return []
    if not isinstance(value, list):
        incomplete.append(f"{what} is not a list")
        return []
    if len(value) > MAX_LIST_ITEMS:
        incomplete.append(f"{what} lists more than {MAX_LIST_ITEMS} items")
    problems: List[str] = []
    out: List[str] = []
    for item in value[:MAX_LIST_ITEMS]:
        text = _exact(item, limit, problems, f"an item of {what}")
        if text:
            out.append(text)
    incomplete.extend(problems[:1])
    return out


def _restriction_list(
    value: Any, key: Optional[str], incomplete: List[str], what: str
) -> List[str]:
    """Modules, program files or routines. Their presence limits an affected
    entry, so a non-empty list is never reduced to nothing. ``key`` names the
    field of an object item that holds its name."""
    if value is None or value == []:
        return []
    if not isinstance(value, list):
        incomplete.append(f"{what} is not a list")
        return ["(unreadable)"]
    names: List[str] = []
    for item in value[:MAX_LIST_ITEMS]:
        raw = item.get(key) if key and isinstance(item, dict) else item
        text = _text(raw, 255) if isinstance(raw, str) else None
        names.append(text or "(unnamed)")
    if len(value) > MAX_LIST_ITEMS:
        incomplete.append(f"{what} lists more than {MAX_LIST_ITEMS} items")
    return names


def _version_statement(raw: Any) -> Dict[str, Any]:
    problems: List[str] = []
    if not isinstance(raw, dict):
        return {
            "version": None,
            "status": "unknown",
            "less_than": None,
            "less_than_or_equal": None,
            "version_type": None,
            "changes": [],
            "malformed": "a version statement is not an object",
        }
    changes: List[Dict[str, Any]] = []
    raw_changes = raw.get("changes")
    if raw_changes is not None and not isinstance(raw_changes, list):
        problems.append("status changes are not a list")
        raw_changes = []
    for change in raw_changes or []:
        if len(changes) >= MAX_LIST_ITEMS:
            problems.append(f"more than {MAX_LIST_ITEMS} status changes")
            break
        if isinstance(change, dict):
            changes.append(
                {
                    "at": _exact(change.get("at"), 128, problems, "a status change"),
                    "status": _exact(
                        change.get("status"), 16, problems, "a change status"
                    ),
                }
            )
        else:
            problems.append("a status change is not an object")
    status = _exact(raw.get("status"), 16, problems, "a version status")
    return {
        "version": _exact(raw.get("version"), 128, problems, "a version"),
        "status": (status or "unknown").lower(),
        "less_than": _exact(raw.get("lessThan"), 128, problems, "a lessThan bound"),
        "less_than_or_equal": _exact(
            raw.get("lessThanOrEqual"), 128, problems, "a lessThanOrEqual bound"
        ),
        "version_type": _exact(raw.get("versionType"), 32, problems, "a versionType"),
        "changes": changes,
        **({"malformed": "; ".join(problems[:2])} if problems else {}),
    }


def _affected_entry(raw: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    incomplete: List[str] = []
    versions: List[Dict[str, Any]] = []
    raw_versions = raw.get("versions")
    if raw_versions is not None and not isinstance(raw_versions, list):
        incomplete.append("the version list is not a list")
        raw_versions = []
    if len(raw_versions or []) > MAX_VERSION_STATEMENTS:
        incomplete.append(
            f"the entry lists more than {MAX_VERSION_STATEMENTS} version statements"
        )
    for item in (raw_versions or [])[:MAX_VERSION_STATEMENTS]:
        versions.append(_version_statement(item))
    default_status = _text(raw.get("defaultStatus"), 16)
    return {
        "vendor": _text(raw.get("vendor")),
        "product": _text(raw.get("product")),
        "package_name": _text(raw.get("packageName")),
        "collection_url": _text(raw.get("collectionURL"), 300),
        "default_status": default_status.lower() if default_status else None,
        "platforms": _checked_list(raw.get("platforms"), 128, incomplete, "platforms"),
        "cpes": _checked_list(raw.get("cpes"), 300, incomplete, "cpes"),
        "modules": _restriction_list(raw.get("modules"), None, incomplete, "modules"),
        "program_files": _restriction_list(
            raw.get("programFiles"), None, incomplete, "programFiles"
        ),
        "program_routines": _restriction_list(
            raw.get("programRoutines"), "name", incomplete, "programRoutines"
        ),
        "versions": versions,
        **({"incomplete": sorted(set(incomplete))} if incomplete else {}),
    }


def cpe_product(cpe: str) -> Optional[str]:
    """The product name of an application CPE (2.3 or 2.2 URI), else ``None``."""
    text = cpe.strip()
    if text.lower().startswith("cpe:2.3:"):
        parts = _CPE_SPLIT.split(text)
        if len(parts) > 4 and parts[2].lower() == "a":
            product = parts[4]
        else:
            return None
    elif text.lower().startswith("cpe:/"):
        parts = _CPE_SPLIT.split(text)
        if len(parts) > 3 and parts[1].lower() == "/a":
            product = parts[3]
        else:
            return None
    else:
        return None
    product = product.replace("\\", "")
    return None if product in ("", "*", "-") else product


def index_keys(affected: List[Dict[str, Any]]) -> List[Tuple[str, str, int]]:
    """``(key, kind, affected_index)`` for every product keyword of a record."""
    keys: List[Tuple[str, str, int]] = []
    seen: Set[Tuple[str, str, int]] = set()

    def add(text: Any, kind: str, index: int) -> None:
        for key in sorted(key_variants(text)):
            item = (key, kind, index)
            if item not in seen and len(keys) < MAX_KEYS_PER_RECORD:
                seen.add(item)
                keys.append(item)

    for index, entry in enumerate(affected):
        add(entry.get("package_name"), "package_name", index)
        for cpe in entry.get("cpes") or []:
            add(cpe_product(cpe), "cpe_product", index)
        add(entry.get("product"), "product", index)
    return keys


@dataclasses.dataclass
class CveRecordPayload:
    cve_id: str
    state: str
    record_revision: Optional[str]
    assigner: Optional[str]
    title: Optional[str]
    description: Optional[str]
    date_published: Optional[datetime]
    date_updated: Optional[datetime]
    date_rejected: Optional[datetime]
    rejected_reason: Optional[str]
    replaced_by: List[str]
    aliases: List[str]
    affected: List[Dict[str, Any]]
    digest: str

    @property
    def revision_at(self) -> Optional[datetime]:
        """When this revision of the record was made, as the record states it."""
        return revision_time(self.date_updated, self.date_rejected, self.date_published)

    @property
    def keys(self) -> List[Tuple[str, str, int]]:
        return index_keys(self.affected) if self.state == "published" else []


def revision_time(
    updated: Optional[datetime],
    rejected: Optional[datetime],
    published: Optional[datetime],
) -> Optional[datetime]:
    """The revision timestamp of a record: its latest update or rejection, else
    its publication. ``None`` means the record states none."""
    stated = [d for d in (updated, rejected) if d is not None]
    return max(stated) if stated else published


def _timestamp(meta: Dict[str, Any], field: str, cve_id: str) -> Optional[datetime]:
    """A record timestamp that is either absent or valid and not in the future."""
    raw = meta.get(field)
    if raw is None or raw == "":
        return None
    value = parse_utc(raw) if isinstance(raw, str) else None
    if value is None:
        raise CveRecordError(f"{cve_id}: {field} is not a valid timestamp")
    if (value - datetime.utcnow()).total_seconds() > MAX_FUTURE_SKEW_SECONDS:
        raise CveRecordError(f"{cve_id}: {field} is in the future")
    return value


def _english(values: Any) -> Optional[str]:
    if not isinstance(values, list):
        return None
    texts = [
        v for v in values if isinstance(v, dict) and isinstance(v.get("value"), str)
    ]
    for item in texts:
        if str(item.get("lang") or "").lower().startswith("en"):
            return item["value"]
    return texts[0]["value"] if texts else None


def _record_identity(
    document: Any, expected_id: Optional[str]
) -> Tuple[Dict[str, Any], str, str, Dict[str, Any]]:
    """``(metadata, cve_id, state, cna_container)`` of a usable record."""
    if not isinstance(document, dict):
        raise CveRecordError("record is not a JSON object")
    meta = document.get("cveMetadata")
    if not isinstance(meta, dict):
        raise CveRecordError("record has no cveMetadata")
    ids = clean_cve_ids([meta.get("cveId")])
    if not ids:
        raise CveRecordError("record has no valid CVE identifier")
    cve_id = ids[0]
    if expected_id is not None and cve_id != expected_id:
        raise CveRecordError(f"{expected_id}: the record is for a different CVE")
    state = str(meta.get("state") or "").upper()
    if state not in ("PUBLISHED", "REJECTED"):
        raise CveRecordError(f"{cve_id}: unsupported record state")
    containers = document.get("containers")
    cna = containers.get("cna") if isinstance(containers, dict) else None
    if not isinstance(cna, dict):
        raise CveRecordError(f"{cve_id}: record has no CNA container")
    return meta, cve_id, state, cna


def _affected_entries(raw_affected: Any) -> List[Dict[str, Any]]:
    """The bounded affected statements; every kept entry is marked incomplete
    when anything beside it had to be dropped."""
    if not isinstance(raw_affected, list):
        raw_affected = []
    affected: List[Dict[str, Any]] = []
    dropped: List[str] = []
    if len(raw_affected) > MAX_AFFECTED_ENTRIES:
        dropped.append(
            f"the record lists more than {MAX_AFFECTED_ENTRIES} affected entries"
        )
    for item in raw_affected[:MAX_AFFECTED_ENTRIES]:
        entry = _affected_entry(item)
        if entry is None:
            dropped.append("an affected entry is not an object")
        else:
            affected.append(entry)
    if dropped:
        # What was not kept might include the statement that clears a host.
        for entry in affected:
            entry["incomplete"] = sorted(
                set(entry.get("incomplete") or []) | set(dropped)
            )
    return affected


def _add_reference_aliases(refs: Any, aliases: List[str]) -> None:
    """Append the advisory identifiers the record's references name, bounded."""
    if not isinstance(refs, list):
        return
    for ref in refs[:200]:
        if not isinstance(ref, dict):
            continue
        for field in ("url", "name"):
            for match in _GHSA.findall(str(ref.get(field) or "")):
                value = "GHSA" + match[4:].lower()
                if value not in aliases and len(aliases) < MAX_LIST_ITEMS:
                    aliases.append(value)


def normalize_cve_record(
    document: Any, *, expected_id: Optional[str] = None
) -> CveRecordPayload:
    """Normalize one CVE List V5 record. Raises ``CveRecordError``."""
    meta, cve_id, state, cna = _record_identity(document, expected_id)

    date_updated = _timestamp(meta, "dateUpdated", cve_id)
    date_published = _timestamp(meta, "datePublished", cve_id)
    date_rejected = _timestamp(meta, "dateRejected", cve_id)
    revision = _text(meta.get("dateUpdated"), 64) or _text(
        meta.get("datePublished"), 64
    )
    replaced_by = clean_cve_ids(cna.get("replacedBy"))[:MAX_LIST_ITEMS]
    rejected_reason = None
    affected: List[Dict[str, Any]] = []
    aliases: List[str] = list(replaced_by)
    if state == "REJECTED":
        rejected_reason = bounded_text(_english(cna.get("rejectedReasons")), 2000)
    else:
        affected = _affected_entries(cna.get("affected"))
    _add_reference_aliases(cna.get("references"), aliases)
    fields = {
        "cve_id": cve_id,
        "state": state.lower(),
        "revision": revision,
        "assigner": _text(meta.get("assignerShortName"))
        or _text(meta.get("assignerOrgId")),
        "title": _text(cna.get("title"), 512),
        "description": bounded_text(_english(cna.get("descriptions")), 4000),
        "published": _text(meta.get("datePublished"), 64),
        "rejected": _text(meta.get("dateRejected"), 64),
        "normalization": NORMALIZATION,
        "rejected_reason": rejected_reason,
        "replaced_by": replaced_by,
        "aliases": aliases,
        "affected": affected,
    }
    digest = hashlib.sha256(
        json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return CveRecordPayload(
        cve_id=cve_id,
        state=fields["state"],
        record_revision=revision,
        assigner=fields["assigner"],
        title=fields["title"],
        description=fields["description"],
        date_published=date_published,
        date_updated=date_updated,
        date_rejected=date_rejected,
        rejected_reason=rejected_reason,
        replaced_by=replaced_by,
        aliases=aliases,
        affected=affected,
        digest=digest,
    )


def records_from_document(document: Any) -> List[Any]:
    """The records in an operator-supplied file: one record, a list of records,
    or an object with a ``records`` or ``cves`` list. Bounded."""
    if isinstance(document, list):
        items = document
    elif isinstance(document, dict) and (
        "cveMetadata" in document or "containers" in document
    ):
        items = [document]
    elif isinstance(document, dict):
        items = document.get("records")
        if items is None:
            items = document.get("cves")
        if not isinstance(items, list):
            raise FeedParseError("no CVE records found in the document")
    else:
        raise FeedParseError("no CVE records found in the document")
    if not items:
        raise FeedParseError("the document holds no CVE records")
    if len(items) > MAX_IMPORT_RECORDS:
        raise FeedParseError(
            f"at most {MAX_IMPORT_RECORDS} records can be imported at once"
        )
    return items


# -- delta log ---------------------------------------------------------------


@dataclasses.dataclass
class EnrichmentBatch:
    """Normalized records applied in one transaction, with the cursor to persist
    once they are committed."""

    records: List[CveRecordPayload]
    cursor: Optional[Dict[str, Any]] = None
    skipped: int = 0
    errors: List[Dict[str, str]] = dataclasses.field(default_factory=list)


Position = Tuple[str, int]


@dataclasses.dataclass
class DeltaLog:
    """A parsed change log: the changes in order, and the span it covers."""

    items: List[Tuple[str, int, str]]
    oldest: Optional[str] = None
    newest: Optional[str] = None
    publisher_errors: int = 0


def _log_time(value: Any, what: str) -> Optional[datetime]:  # noqa: ARG001
    """A change log timestamp that is valid and not in the future, else ``None``
    for an invalid one. A time further ahead than a clock difference explains
    raises: moving the cursor to it would hide every real change after it."""
    parsed = parse_utc(value) if isinstance(value, str) else None
    if parsed is None:
        return None
    if (parsed - datetime.utcnow()).total_seconds() > MAX_FUTURE_SKEW_SECONDS:
        raise FeedParseError(f"CVE delta log {what} is in the future")
    return parsed


def _delta_document(data: bytes) -> List[Any]:
    try:
        document = json.loads(data.decode("utf-8"))
    except ValueError as exc:
        raise FeedParseError("CVE delta log is not valid JSON") from exc
    if not isinstance(document, list):
        raise FeedParseError("CVE delta log is not a list of deltas")
    return document


def _delta_stamp(index: int, delta: Any) -> str:
    if not isinstance(delta, dict):
        raise FeedParseError(f"CVE delta log entry {index} is not an object")
    fetched = _log_time(delta.get("fetchTime"), f"entry {index} fetchTime")
    if fetched is None:
        raise FeedParseError(f"CVE delta log entry {index} has no valid fetchTime")
    return fetched.isoformat()


def _change_cve_id(index: int, entry: Any) -> str:
    """The CVE one change names, after checking the change could have happened."""
    found = clean_cve_ids([entry.get("cveId")]) if isinstance(entry, dict) else []
    if not found:
        raise FeedParseError(
            f"CVE delta log entry {index} names a change without a "
            "valid CVE identifier"
        )
    if int(found[0].split("-")[1]) > datetime.utcnow().year + 1:
        raise FeedParseError(
            f"CVE delta log entry {index} names {found[0]}, which cannot exist yet"
        )
    if entry.get("dateUpdated") is not None and (
        _log_time(entry.get("dateUpdated"), f"{found[0]} dateUpdated") is None
    ):
        raise FeedParseError(
            f"CVE delta log entry {index} has an invalid dateUpdated for {found[0]}"
        )
    return found[0]


def _delta_changes(index: int, delta: Dict[str, Any]) -> Tuple[List[str], int]:
    """``(distinct identifiers, changes listed)`` of one delta."""
    ids: List[str] = []
    listed = 0
    for group in ("new", "updated"):
        changes = delta.get(group)
        if changes is None:
            continue
        if not isinstance(changes, list):
            raise FeedParseError(
                f"CVE delta log entry {index} has a {group} list that is not a list"
            )
        for entry in changes:
            cve_id = _change_cve_id(index, entry)
            listed += 1
            if cve_id not in ids:
                ids.append(cve_id)
    return ids, listed


def _delta_error_count(index: int, delta: Dict[str, Any]) -> int:
    errors = delta.get("error")
    if errors is not None and not isinstance(errors, list):
        raise FeedParseError(f"CVE delta log entry {index} has an invalid error list")
    return len(errors or [])


def _check_declared_changes(index: int, delta: Dict[str, Any], listed: int) -> None:
    declared = delta.get("numberOfChanges")
    if declared is None:
        return
    if not isinstance(declared, int) or isinstance(declared, bool):
        raise FeedParseError(
            f"CVE delta log entry {index} has an invalid numberOfChanges"
        )
    if declared != listed:
        raise FeedParseError(
            f"CVE delta log entry {index} declares {declared} changes but lists "
            f"{listed}"
        )


def _delta_items(data: bytes) -> DeltaLog:
    """Every ``(fetch_time, position, cve_id)`` of the delta log, oldest first.

    The position is the index within its delta, so a run that stopped part way
    through one delta resumes exactly after the last record it handled.

    The log is read strictly: a document that is not a list of deltas, a delta
    without a valid ``fetchTime``, a change that names no valid CVE identifier,
    a ``numberOfChanges`` that disagrees with the ``new`` and ``updated`` lists,
    an ``error`` entry that is not a list, or a fetch time, change time or CVE
    year that cannot have happened yet, fails the whole refresh, because
    trusting it would silently skip records or move the cursor past real work.
    An empty log, and deltas that name no record, are valid."""
    items: List[Tuple[str, int, str]] = []
    stamps: List[str] = []
    reported_errors = 0
    for index, delta in enumerate(_delta_document(data)):
        stamp = _delta_stamp(index, delta)
        stamps.append(stamp)
        ids, listed = _delta_changes(index, delta)
        reported_errors += _delta_error_count(index, delta)
        _check_declared_changes(index, delta, listed)
        items.extend((stamp, pos, cve) for pos, cve in enumerate(ids))
    items.sort(key=lambda item: (item[0], item[1]))
    return DeltaLog(
        items=items,
        oldest=min(stamps) if stamps else None,
        newest=max(stamps) if stamps else None,
        publisher_errors=reported_errors,
    )


def record_url(base: str, cve_id: str) -> str:
    match = _CVE_PATH_ID.match(cve_id)
    if not match:
        raise CveRecordError(f"{cve_id}: not a CVE identifier")
    year, number = match.group(1), int(match.group(2))
    return f"{base}/cves/{year}/{number // 1000}xxx/{cve_id}.json"


def _after(item: Tuple[str, int, str], cursor: Optional[Position]) -> bool:
    return cursor is None or (item[0], item[1]) > cursor


def _cursor_position(cursor: Dict[str, Any]) -> Optional[Position]:
    stamp = cursor.get("changes_at")
    pos = cursor.get("changes_pos")
    if isinstance(stamp, str) and isinstance(pos, int):
        return stamp, pos
    return None


def _plan_bounds(options: Dict[str, Any]) -> Tuple[Optional[int], int]:
    """``(since_year, records_per_run)`` from the configured options."""
    since_year = options.get("since_year")
    since_year = since_year if isinstance(since_year, int) else None
    limit = max(
        1,
        min(
            int(options.get("max_documents_per_run") or DEFAULT_MAX_DOCUMENTS),
            HARD_MAX_DOCUMENTS,
        ),
    )
    return since_year, limit


def _select_in_scope(
    fresh: List[Tuple[str, int, str]],
    since_year: Optional[int],
    stored_ids: Optional[Callable[[Iterable[str]], Set[str]]],
) -> Tuple[List[Tuple[str, int, str]], int, int]:
    """``(selected, skipped_outside_scope, followed_outside_scope)``."""
    outside_ids = {
        i[2]
        for i in fresh
        if since_year is not None and int(i[2].split("-")[1]) < since_year
    }
    followed: Set[str] = set()
    if outside_ids and stored_ids is not None:
        followed = stored_ids(sorted(outside_ids))
    selected = [i for i in fresh if i[2] not in outside_ids or i[2] in followed]
    return selected, len(fresh) - len(selected), len(followed)


def build_plan(
    fetcher: Fetcher,
    scope: Dict[str, Any],
    validators: Dict[str, Dict[str, str]],
    cursor: Optional[Dict[str, Any]],
    stored_ids: Optional[Callable[[Iterable[str]], Set[str]]] = None,
) -> FeedPlan:
    """Plan one bounded refresh from the change log.

    ``stored_ids`` names which of some identifiers are already stored. A stored
    record is followed even when its year falls outside the configured scope, so
    a correction or rejection still reaches evidence recorded earlier."""
    options = scope.get("options") or {}
    base = str(options.get("base_url") or DEFAULT_BASE_URL).rstrip("/")
    since_year, limit = _plan_bounds(options)
    cursor = dict(cursor or {})
    after = _cursor_position(cursor)
    backlog = int(cursor.get("backlog") or 0)
    url = f"{base}/{DELTA_LOG_PATH}"
    # Outstanding records mean the log must be re-read even if it did not change.
    result = fetcher.get(
        url,
        max_transfer_bytes=MAX_CVE_DELTA_BYTES,
        max_decoded_bytes=MAX_CVE_DELTA_BYTES,
        validators=None if backlog else validators.get(url),
    )
    if result.not_modified:
        return FeedPlan(unchanged=True, validators={url: validators.get(url, {})})
    log = _delta_items(result.body or b"")
    gap = bool(after is not None and log.oldest is not None and log.oldest > after[0])
    fresh = [i for i in log.items if _after(i, after)]
    selected, skipped_scope, followed = _select_in_scope(fresh, since_year, stored_ids)
    chosen = selected[:limit]
    remaining = len(selected) - len(chosen)
    newest = parse_utc(log.newest) if log.newest else None
    plan = FeedPlan(
        complete=False,
        source_timestamp=newest,
        revision=log.newest,
        validators={url: result.validators()},
        coverage={
            "since_year": since_year,
            "delta_log_gap": gap,
            "records_per_run": limit,
            "skipped_outside_scope": skipped_scope,
            "followed_outside_scope": followed,
            "publisher_reported_errors": log.publisher_errors,
        },
        bytes_fetched=result.transferred_bytes,
        remaining=remaining,
    )
    # When everything new is outside the configured years the cursor still moves
    # past it, so the same entries are not read again on every run.
    move_to: Optional[Position] = (
        (fresh[-1][0], fresh[-1][1]) if fresh and not chosen else None
    )
    plan.batches = _record_batches(
        fetcher,
        base,
        chosen,
        plan,
        remaining=remaining,
        last_position=after,
        move_to=move_to,
    )
    return plan


def _record_batches(
    fetcher: Fetcher,
    base: str,
    chosen: List[Tuple[str, int, str]],
    plan: FeedPlan,
    *,
    remaining: int,
    last_position: Optional[Position],
    move_to: Optional[Position] = None,
) -> Iterator[EnrichmentBatch]:
    """Fetch and normalize the chosen records, one batch at a time.

    The cursor reported with a batch is the position of the last record it fully
    handled. A record that cannot be fetched or read stops the refresh: the
    records before it are committed, then the failure is raised and the cursor
    stays in front of it so the next run retries it."""
    if move_to is not None:
        yield EnrichmentBatch(records=[], cursor=_cursor(move_to, 0))
        return
    batch: List[CveRecordPayload] = []
    last: Optional[Position] = last_position
    handled = 0
    for index, (stamp, pos, cve_id) in enumerate(chosen):
        try:
            fetched = fetcher.get(
                record_url(base, cve_id),
                max_transfer_bytes=MAX_CVE_RECORD_BYTES,
                max_decoded_bytes=MAX_CVE_RECORD_BYTES,
            )
            plan.bytes_fetched += fetched.transferred_bytes
            document = json.loads((fetched.body or b"").decode("utf-8"))
            payload = normalize_cve_record(document, expected_id=cve_id)
        except FeedNotFound as exc:
            failure: FeedError = CveRecordError(f"{cve_id}: record not found")
            failure.__cause__ = exc
        except FeedUnavailable:
            if handled:
                yield EnrichmentBatch(
                    records=batch,
                    cursor=_cursor(last, remaining + len(chosen) - index),
                )
            raise
        except CveRecordError as exc:
            failure = exc
        except FeedParseError as exc:
            failure = CveRecordError(f"{cve_id}: {str(exc)[:160]}")
            failure.__cause__ = exc
        except ValueError as exc:
            failure = CveRecordError(f"{cve_id}: record is not valid JSON")
            failure.__cause__ = exc
        else:
            batch.append(payload)
            handled += 1
            last = (stamp, pos)
            if len(batch) >= BATCH_SIZE:
                yield EnrichmentBatch(
                    records=batch,
                    cursor=_cursor(last, remaining + len(chosen) - index - 1),
                )
                batch = []
            continue
        if batch or handled:
            yield EnrichmentBatch(
                records=batch,
                cursor=_cursor(last, remaining + len(chosen) - index),
            )
        raise failure
    if batch or handled:
        yield EnrichmentBatch(records=batch, cursor=_cursor(last, remaining))


def _cursor(position: Optional[Position], backlog: int) -> Dict[str, Any]:
    out: Dict[str, Any] = {"backlog": backlog}
    if position is not None:
        out["changes_at"] = position[0]
        out["changes_pos"] = position[1]
    return out


# -- storage ------------------------------------------------------------------


@dataclasses.dataclass
class RecordAction:
    action: str  # imported | refreshed | unchanged
    keys: Set[str]
    note: Optional[str] = None


def _record_values(
    payload: CveRecordPayload, now: datetime, origin: str
) -> Dict[str, Any]:
    return {
        "state": payload.state,
        "record_revision": payload.record_revision,
        "assigner": payload.assigner,
        "title": payload.title,
        "description": payload.description,
        "date_published": payload.date_published,
        "date_updated": payload.date_updated,
        "date_rejected": payload.date_rejected,
        "rejected_reason": payload.rejected_reason,
        "replaced_by": payload.replaced_by or None,
        "aliases": payload.aliases or None,
        "affected": payload.affected or None,
        "digest": payload.digest,
        "origin": origin,
        "observed_at": now,
    }


def _add_products(db: Session, row: CveRecord, payload: CveRecordPayload) -> None:
    for key, kind, index in payload.keys:
        db.add(
            CveRecordProduct(
                record_id=row.id, key=key, key_kind=kind, affected_index=index
            )
        )


def _stored_revision(row: CveRecord) -> Optional[datetime]:
    return revision_time(row.date_updated, row.date_rejected, row.date_published)


def _not_replaceable(row: CveRecord, payload: CveRecordPayload) -> Optional[str]:
    """Why the stored record must be kept over ``payload``, or ``None``.

    A revision replaces what is stored only when it provably is not older. A
    record that states no revision timestamp proves nothing, and a publication
    at the same revision as a stored rejection never undoes the rejection."""
    incoming = payload.revision_at
    stored = _stored_revision(row)
    if incoming is None:
        return "a record without a revision timestamp cannot replace a stored record"
    if stored is None:
        return None
    if incoming < stored:
        return "an older revision than the stored record was ignored"
    if incoming == stored and row.state == "rejected" and payload.state != "rejected":
        return "a publication at the revision of a stored rejection was ignored"
    return None


def upsert_record(
    db: Session, payload: CveRecordPayload, *, now: datetime, origin: str
) -> RecordAction:
    """Store one record. Does not commit. ``keys`` are the product keywords whose
    hosts must be reassessed because the record's candidates changed."""
    row = db.query(CveRecord).filter(CveRecord.cve_id == payload.cve_id).one_or_none()
    new_keys = {key for key, _kind, _index in payload.keys}
    if row is None:
        row = CveRecord(cve_id=payload.cve_id, **_record_values(payload, now, origin))
        db.add(row)
        db.flush()
        _add_products(db, row, payload)
        return RecordAction("imported", new_keys)
    if row.digest == payload.digest:
        row.observed_at = now
        return RecordAction("unchanged", set())
    kept = _not_replaceable(row, payload)
    if kept is not None:
        return RecordAction("unchanged", set(), kept)
    old_keys = {
        r[0]
        for r in db.query(CveRecordProduct.key).filter(
            CveRecordProduct.record_id == row.id
        )
    }
    for key, value in _record_values(payload, now, origin).items():
        setattr(row, key, value)
    db.query(CveRecordProduct).filter(CveRecordProduct.record_id == row.id).delete(
        synchronize_session=False
    )
    db.flush()
    _add_products(db, row, payload)
    return RecordAction("refreshed", old_keys | new_keys)


def stored_cve_ids(db: Session, cve_ids: Iterable[str]) -> Set[str]:
    """Which of ``cve_ids`` already have a stored record."""
    wanted = sorted(set(cve_ids))
    found: Set[str] = set()
    for start in range(0, len(wanted), 2000):
        chunk = wanted[start : start + 2000]
        found.update(
            r[0] for r in db.query(CveRecord.cve_id).filter(CveRecord.cve_id.in_(chunk))
        )
    return found
