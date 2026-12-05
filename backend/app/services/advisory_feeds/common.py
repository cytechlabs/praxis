"""Shared types and limits for publisher advisory feeds."""

from __future__ import annotations

import dataclasses
import os
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional
from urllib.parse import SplitResult, urlsplit

from ..advisory_payload import CanonicalAdvisoryPayload

OFFLINE_ENV = "ADVISORY_FEEDS_OFFLINE"
ALLOW_PRIVATE_ENV = "ADVISORY_FEED_ALLOW_PRIVATE_TARGETS"

MIB = 1024 * 1024

# Hard upper bounds. They are deliberately not operator configurable: a
# compromised or misconfigured publisher must not be able to exhaust memory or
# disk through a larger body or a compression bomb.
MAX_INDEX_BYTES = 16 * MIB
MAX_DEBIAN_TRANSFER_BYTES = 128 * MIB
MAX_DEBIAN_DECODED_BYTES = 512 * MIB
MAX_OVAL_TRANSFER_BYTES = 128 * MIB
MAX_OVAL_DECODED_BYTES = 512 * MIB
# All release files of one refresh together; each is parsed and released in turn.
MAX_OVAL_AGGREGATE_DECODED_BYTES = 1024 * MIB
MAX_CSAF_DOCUMENT_BYTES = 48 * MIB
MAX_KEV_BYTES = 32 * MIB
# The publisher's change log covers about a month of changes and grows with it.
MAX_CVE_DELTA_BYTES = 128 * MIB
MAX_CVE_RECORD_BYTES = 8 * MIB

# Longest advisory description kept on the advisory row.
MAX_SUMMARY_CHARS = 4000


class FeedError(Exception):
    """Base class for feed failures. The message is operator-safe: it never
    carries credentials, response bodies or local paths."""


class FeedUnavailable(FeedError):
    """The publisher could not be reached or answered with a transient error.
    The last good snapshot is retained and the refresh is retried later."""


class FeedNotFound(FeedUnavailable):
    """The publisher answered 404 for a document it previously indexed."""


class FeedParseError(FeedError):
    """The publisher answered, but the document is malformed or exceeds a
    bound. The last good snapshot is retained."""


class FeedOffline(FeedError):
    """Offline mode forbids outbound requests."""


def is_offline_mode() -> bool:
    """True when advisory feeds are configured to make no outbound request.

    This setting belongs to advisory feeds alone; it does not affect any other
    outbound connection, and manual advisory import never depends on it."""
    return os.getenv(OFFLINE_ENV, "").strip().lower() in ("1", "true", "yes")


def allow_private_targets() -> bool:
    """Opt-in for feed mirrors on private addresses. Independent of every other
    outbound escape hatch."""
    return os.getenv(ALLOW_PRIVATE_ENV, "").strip().lower() in ("1", "true", "yes")


@dataclasses.dataclass
class FeedBatch:
    """A group of normalized advisories applied in one transaction.

    ``cursor`` is the resume position persisted once the batch is committed;
    ``None`` leaves the stored cursor unchanged.
    """

    advisories: List[CanonicalAdvisoryPayload]
    cursor: Optional[Dict[str, Any]] = None
    skipped: int = 0
    errors: List[Dict[str, str]] = dataclasses.field(default_factory=list)
    # Publisher documents this batch handled that now have no supported target.
    # Any advisory previously imported from one is withdrawn in the same
    # transaction as the batch's cursor, so a correction never leaves its old
    # targets or the host findings built from them behind.
    withdraw_ids: List[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class FeedPlan:
    """What an adapter produced for one refresh.

    ``unchanged`` means the publisher reported nothing new (for example every
    conditional request returned 304); no batch is applied. ``complete`` marks a
    full catalog snapshot: feed advisories of this source that are absent from it
    are withdrawn. Incremental sources set ``complete`` false and name their
    withdrawals explicitly in ``withdrawn_ids``.
    """

    unchanged: bool = False
    complete: bool = False
    batches: Any = None  # iterator of FeedBatch, consumed by the orchestrator
    withdrawn_ids: List[str] = dataclasses.field(default_factory=list)
    source_timestamp: Optional[datetime] = None
    revision: Optional[str] = None
    validators: Dict[str, Dict[str, str]] = dataclasses.field(default_factory=dict)
    coverage: Dict[str, Any] = dataclasses.field(default_factory=dict)
    bytes_fetched: int = 0
    remaining: int = 0
    cursor: Optional[Dict[str, Any]] = None
    # Withdrawal (deletion) progress, persisted in the same transaction as the
    # withdrawals it describes, and how many deletions were left over the cap.
    deletions_cursor: Optional[Dict[str, Any]] = None
    deletions_remaining: int = 0
    # What an enrichment source (CISA KEV, CVE records) parsed for this refresh.
    # Advisory sources leave it empty and use ``batches``.
    payload: Any = None


# The characters trimmed from around a CVE identifier, and the identifier shape,
# are spelled out (ASCII only) so Python and the SQL that joins stored
# identifiers (``kev.py``) apply exactly the same rule.
CVE_ID_WHITESPACE = " \t\n\r\f\v"
CVE_ID_PATTERN = r"CVE-[0-9]{4}-[0-9]{4,}"
_CVE_RE = re.compile(CVE_ID_PATTERN)


def normalize_cve_id(value: Any) -> Optional[str]:
    """``value`` trimmed of ASCII whitespace and upper-cased when it is then a
    well-formed CVE identifier, else ``None``."""
    if not isinstance(value, str):
        return None
    text = value.strip(CVE_ID_WHITESPACE).upper()
    return text if _CVE_RE.fullmatch(text) else None


def clean_cve_ids(values: Any) -> List[str]:
    """Distinct, well-formed CVE identifiers in first-seen order."""
    seen: List[str] = []
    for value in values or []:
        text = normalize_cve_id(value)
        if text and text not in seen:
            seen.append(text)
    return seen


def bounded_text(value: Any, limit: int = MAX_SUMMARY_CHARS) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return text if len(text) <= limit else text[: limit - 3] + "..."


def parse_utc(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 or HTTP date into a naive UTC datetime, or None."""
    if not value:
        return None
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _split_base_url(value: Any) -> SplitResult:
    """``value`` parsed, once it is short printable ASCII with a usable port."""
    if not isinstance(value, str) or not value or len(value) > 300:
        raise ValueError("base_url must be a short URL string")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in value):
        raise ValueError("base_url must not contain whitespace or non-ASCII characters")
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError as exc:
        raise ValueError("base_url is not a valid URL") from exc
    return parts


def _require_allowed_endpoint(parts: SplitResult) -> None:
    if not (
        parts.scheme == "https" or (parts.scheme == "http" and allow_private_targets())
    ):
        raise ValueError("base_url must be an https:// URL")
    if not parts.hostname:
        raise ValueError("base_url must include a host")


def _reject_secret_bearing_parts(value: str, parts: SplitResult) -> None:
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError(
            "base_url must not contain credentials; authenticated mirrors are not supported"
        )
    if parts.query or "?" in value:
        raise ValueError("base_url must not contain a query string")
    if parts.fragment or "#" in value:
        raise ValueError("base_url must not contain a fragment")


def validate_base_url(value: Any) -> str:
    """A mirror or publisher base URL that is safe to store, log and audit.

    Rejected before it is persisted: anything but ``https`` (``http`` only when
    private targets were explicitly opted in), credentials in the URL, a query
    string (which can carry tokens) and a fragment. Raises ``ValueError`` with
    text that never repeats the rejected value.
    """
    parts = _split_base_url(value)
    _require_allowed_endpoint(parts)
    _reject_secret_bearing_parts(value, parts)
    return value.rstrip("/")
