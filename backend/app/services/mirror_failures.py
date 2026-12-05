"""Fixed failure categories for mirror operations, and the only forms of a
mirror's recorded errors and alerts that may leave the database.

Stored free text cannot be shown to be free of an upstream credential: it may
predate the URL checks, and the mirror's URL may since have been edited or the
mirror removed. Output is therefore chosen from a closed set, and stored text
only selects a member of that set by exact equality. Stored records are never
modified here.
"""

from __future__ import annotations

import enum
import logging
import re
from typing import NamedTuple, Optional

from ..db.models import MirrorRepo
from .mirror_url_credentials import redact_urls_in_text, url_is_sensitive


class MirrorFailure(str, enum.Enum):
    """Every message a mirror run or alert may report for a failure."""

    CREDENTIAL_URL = (
        "sync refused: the stored upstream URL carries credentials. Replace "
        "upstream_url with a credential-free URL, sync again, then rotate the "
        "old credential."
    )
    STAGING_CREDENTIAL = (
        "publish refused: the staging tree's project/trace holds an entry that "
        "names an upstream with credentials or cannot be checked. In the "
        "mirror's work directory, move aside the file it names or leads to "
        "before removing any link, then sync again."
    )
    PUBLISHED_TRACE = (
        "signing refused: the published tree's project/trace holds an entry "
        "that names an upstream with credentials or cannot be checked. In the "
        "mirror's live and work directories, move aside the file it names or "
        "leads to before removing any link, then sync or sign again."
    )
    INVALID_CONFIGURATION = (
        "sync refused: the mirror configuration is not usable by the sync tool"
    )
    DISK_SPACE = "free-space gate refused: not enough free space or disk budget"
    TOOL_MISSING = "sync failed: a required mirror tool is not installed"
    TIMEOUT = "sync failed: the sync tool exceeded its time limit"
    UPSTREAM_SYNC = "sync failed: the upstream download did not complete"
    UPSTREAM_SIGNATURE = (
        "upstream signature invalid: the repository could not be verified with "
        "the configured trust keys"
    )
    SIGNING = "signing failed"
    PUBLISH = "publishing failed: the new tree could not be published"
    NOTHING_TO_SIGN = "signing refused: the published tree is empty or missing"
    STALE = "stale: scheduler restarted before completion"
    INTERNAL = "mirror operation failed with an internal error"
    UNRECORDED = "mirror operation failed; recorded detail is not available"


_BY_MESSAGE = {failure.value: failure for failure in MirrorFailure}


def failure_for(text: Optional[str]) -> MirrorFailure:
    """The category whose message is exactly ``text``, else ``UNRECORDED``."""
    return _BY_MESSAGE.get(text or "", MirrorFailure.UNRECORDED)


def public_error_text(text: Optional[str]) -> Optional[str]:
    """The form of a stored mirror error that an API response may carry."""
    if not text:
        return text
    return failure_for(text).value


def log_failure(
    log: logging.Logger, slug: str, failure: MirrorFailure, detail: Optional[str]
) -> None:
    """Record the diagnostic behind a category in the application log, with
    URL credentials removed. Only the category is stored.
    """
    log.warning(
        "mirror %s: %s%s",
        slug,
        failure.value,
        f" Detail: {redact_urls_in_text(detail)}" if detail else "",
    )


def log_unexpected_error(
    log: logging.Logger,
    context: str,
    slug: str,
    upstream_url: Optional[str],
    exc: Exception,
) -> None:
    """Log an unplanned failure. An arbitrary exception can quote anything it
    was handling, so for a credential-bearing upstream only its type is logged.
    """
    sensitive = url_is_sensitive(upstream_url)
    log.error(
        "%s: unexpected error for %s: %s",
        context,
        slug,
        type(exc).__name__ if sensitive else exc,
        exc_info=None if sensitive else exc,
    )


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


EVENT_SYNC_FAILED = "mirror_sync_failed"
EVENT_SYNC_COMPLETED = "mirror_sync_completed"
EVENT_DISK_PRESSURE = "mirror_disk_pressure"
EVENT_UPSTREAM_INVALID = "mirror_upstream_signature_invalid"

# Title prefix and severity per mirror alert event.
_ALERTS = {
    EVENT_SYNC_FAILED: ("Mirror sync failed", "error"),
    EVENT_SYNC_COMPLETED: ("Mirror sync recovered", "info"),
    EVENT_DISK_PRESSURE: ("Mirror disk-pressure", "warning"),
    EVENT_UPSTREAM_INVALID: ("Mirror upstream signature invalid", "error"),
}

MIRROR_ALERT_EVENTS = frozenset(_ALERTS)

_RECOVERED = "sync succeeded after a prior failure"

# The only delivery error shown for a mirror alert.
MIRROR_DELIVERY_ERROR = "delivery failed; recorded detail is not available"


class AlertText(NamedTuple):
    """The wording and severity of one mirror alert."""

    title: str
    message: str
    severity: str


def alert_text(
    event_type: str,
    slug: Optional[str],
    failure: MirrorFailure = MirrorFailure.UNRECORDED,
) -> AlertText:
    """The wording of a mirror alert. ``failure`` is ignored for recovery."""
    prefix, severity = _ALERTS[event_type]
    detail = _RECOVERED if event_type == EVENT_SYNC_COMPLETED else failure.value
    return AlertText(
        title=f"{prefix}: {slug}" if slug else prefix,
        message=f"Mirror '{slug}': {detail}" if slug else f"Mirror: {detail}",
        severity=severity,
    )


def public_alert_text(db, event_type: str, stored: Optional[str]) -> AlertText:
    """The form of a stored mirror alert that may be shown or delivered.

    ``stored`` is the record's ``"<title>: <message>"``. A slug is repeated only
    if a mirror, live or removed, has it. A category is kept only if the whole
    record is exactly what ``alert_text`` produces for it.
    """
    stored = stored or ""
    prefix = _ALERTS[event_type][0]
    slug = None
    match = re.match(rf"\A{re.escape(prefix)}: ([a-z0-9_-]+): ", stored)
    if match and db.query(MirrorRepo.id).filter_by(slug=match.group(1)).first():
        slug = match.group(1)
    for failure in MirrorFailure:
        text = alert_text(event_type, slug, failure)
        if stored == f"{text.title}: {text.message}":
            return text
    return alert_text(event_type, slug)


def public_delivery_error(event_type: str, stored: Optional[str]) -> Optional[str]:
    """The form of a stored delivery error that may be shown. A mirror alert's
    may quote what an older record tried to send, so only its presence is told.
    """
    if event_type not in MIRROR_ALERT_EVENTS or not stored:
        return stored
    return MIRROR_DELIVERY_ERROR
