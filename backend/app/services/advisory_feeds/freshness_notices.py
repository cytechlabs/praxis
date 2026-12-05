"""Tell operators once when an enabled advisory feed goes stale or recovers.

Freshness is derived from the last successful refresh (see ``sync``), so a feed
whose scheduled refreshes silently stopped still goes stale. Each stretch during
which an enabled feed is stale is one ``AdvisoryFeedOutage`` row, and
:func:`reconcile` is the state machine over it. It is idempotent and runs on
every freshness check, not only on the edge that recorded the transition, so it
also covers a source that was already stale when this feature was deployed and
one that stayed stale while offline mode held it idle:

* Stale, no open outage: open one.
* Stale, open outage not yet announced, and not offline: announce it (stale
  notice) and mark the outage notified. Announcing is claimed and recorded in the
  same transaction as the notice, so a failure leaves it to be tried again, and a
  concurrent check cannot announce it twice.
* A success newer than the one the outage began with, open outage that was
  announced and not offline: close it and announce the recovery once. The same
  after an outage nobody was told about, or restored by file import while
  offline, closes silently.
* Reading as fresh again without such a success (the interval was lengthened, so
  the deadline moved): the outage stays open. That is a schedule change, not
  fresh data returning, so nothing ends and nothing is announced.
* Disabled: close silently. A disabled feed is intentional, not an outage, and
  raises no recovery.

Coverage is canonical: a host relies on a distribution feed when its reported
distribution is the feed's and its release is affirmatively matched by one of the
releases the feed is configured to import, by the same rule assessment uses. The
enrichment feeds (known exploited, CVE records) apply to every host. A notice
stores the covered hosts and is read through each operator's current fleet scope.
External channels get one generic alert per notice (source and last success only).
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Dict, List, Optional, Set

from sqlalchemy import update as sql_update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ...db.models import AdvisoryFeedOutage, HostFacts, PatchAdvisoryFeedSource, System
from .. import operator_notice_service as notices
from ..advisory_evidence import host_release_matches
from . import scope as feed_scope
from .common import is_offline_mode
from .freshness_state import derive_freshness

logger = logging.getLogger(__name__)

EVENT_FEED_STALE = "feed.stale"
EVENT_FEED_RECOVERED = "feed.recovered"

SOURCE_LABELS: Dict[str, str] = {
    "ubuntu_usn": "Ubuntu security notices",
    "debian_security": "Debian security tracker",
    "redhat_updateinfo": "Red Hat security data",
    "cisa_kev": "CISA Known Exploited Vulnerabilities catalog",
    "cve_list_v5": "CVE List records",
}

# The catalog distribution a feed's advisories are stored under; assessment
# matches a host's reported distribution to it exactly.
_FEED_DISTRO: Dict[str, str] = {
    "ubuntu_usn": "ubuntu",
    "debian_security": "debian",
    "redhat_updateinfo": "rhel",
}

NEXT_ACTION = (
    "Open Patch advisories, Feeds, check the last error and run Sync now, or "
    "verify this server can reach the publisher."
)

_CLOSED_RECOVERED = "recovered"


def _label(kind: str) -> str:
    return SOURCE_LABELS.get(kind, kind)


def _stamp(value: Optional[datetime]) -> str:
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else "never"


def covered_system_ids(db: Session, source: PatchAdvisoryFeedSource) -> Set[int]:
    """Every host whose findings rely on this source, by canonical matching."""
    query = (
        db.query(System.id, HostFacts.distro_id_facts, HostFacts.distro_release)
        .outerjoin(HostFacts, HostFacts.system_id == System.id)
        .filter(System.status != "Decommissioned")
    )
    distro = _FEED_DISTRO.get(source.source_kind)
    if distro is None:
        return {row[0] for row in query}
    releases = [
        str(r) for r in feed_scope.effective_scope(source).get("releases") or []
    ]
    return {
        system_id
        for system_id, host_distro, host_release in query
        if host_distro == distro
        and host_release
        and any(host_release_matches(distro, host_release, r) for r in releases)
    }


def _payload(source: PatchAdvisoryFeedSource, state: str) -> Dict[str, object]:
    label = _label(source.source_kind)
    last = _stamp(source.last_success_at)
    if state == "stale":
        alert = {
            "title": f"Advisory feed stale: {label}",
            "message": (
                f"Last successful refresh: {last}. Findings from it may be out of "
                f"date. {NEXT_ACTION}"
            ),
            "severity": "warning",
        }
    else:
        alert = {
            "title": f"Advisory feed recovered: {label}",
            "message": f"Fresh data returned at {last}.",
            "severity": "info",
        }
    return {
        "state": state,
        "source_kind": source.source_kind,
        "label": label,
        "last_success": last,
        "next_action": NEXT_ACTION if state == "stale" else "",
        "alert": alert,
    }


def _announce(
    db: Session,
    source: PatchAdvisoryFeedSource,
    outage: AdvisoryFeedOutage,
    state: str,
    now: datetime,
) -> None:
    """Store the notice and point each affected operator at it. Does not commit,
    so it shares a transaction with the outage claim that triggered it."""
    event = EVENT_FEED_STALE if state == "stale" else EVENT_FEED_RECOVERED
    payload = _payload(source, state)
    covered = covered_system_ids(db, source)
    notice_id = notices.create_notice(
        db,
        kind=notices.KIND_FEED,
        event_type=event,
        dedupe_key=f"feed:{state}:{source.source_kind}:{outage.id}",
        payload=payload,
        hosts=[("", system_id) for system_id in covered],
        source_kind=source.source_kind,
        now=now,
    )
    if notice_id is None:
        return
    alert = payload["alert"]
    notices.notify_operators(
        db,
        notice_id,
        event_type=event,
        title=str(alert["title"]),  # type: ignore[index]
        severity=str(alert["severity"]),  # type: ignore[index]
        systems=covered,
        tenant_wide_always=True,
        now=now,
    )


def _open_outage(db: Session, kind: str) -> Optional[AdvisoryFeedOutage]:
    return (
        db.query(AdvisoryFeedOutage)
        .filter(
            AdvisoryFeedOutage.source_kind == kind,
            AdvisoryFeedOutage.closed_at.is_(None),
        )
        .order_by(AdvisoryFeedOutage.id.desc())
        .first()
    )


def _has_newer_success(
    source: PatchAdvisoryFeedSource, outage: AdvisoryFeedOutage
) -> bool:
    """Whether the source has succeeded since the outage began. A longer interval
    moves the deadline and so makes an idle source read as fresh, which is not
    fresh data returning."""
    if source.last_success_at is None:
        return False
    return (
        outage.last_success_at is None
        or source.last_success_at > outage.last_success_at
    )


def _close(db: Session, outage: AdvisoryFeedOutage, how: str, now: datetime) -> bool:
    """Close an open outage; True for the one caller whose claim succeeded."""
    claimed = db.execute(
        sql_update(AdvisoryFeedOutage)
        .where(
            AdvisoryFeedOutage.id == outage.id, AdvisoryFeedOutage.closed_at.is_(None)
        )
        .values(closed_at=now, closed_by=how)
        .execution_options(synchronize_session=False)
    )
    return claimed.rowcount == 1


def lock_source(
    db: Session, source: PatchAdvisoryFeedSource
) -> PatchAdvisoryFeedSource:
    """Take the source row's lock for the rest of the transaction and return it
    reloaded, discarding what this session held of it. Pending changes are
    flushed first so they are not lost, and the lock is released by the commit or
    rollback that ends the caller's work. The caller judges the returned row, not
    the object it passed in, which may have been read long before."""
    db.flush()
    return (
        db.query(PatchAdvisoryFeedSource)
        .filter(PatchAdvisoryFeedSource.id == source.id)
        .populate_existing()
        .with_for_update()
        .one()
    )


def _record_outage(
    db: Session, source: PatchAdvisoryFeedSource, now: datetime
) -> Optional[AdvisoryFeedOutage]:
    kind = source.source_kind
    started = source.stale_since or now
    db.execute(
        pg_insert(AdvisoryFeedOutage)
        .values(
            source_kind=kind,
            started_at=started,
            last_success_at=source.last_success_at,
            created_at=now,
            updated_at=now,
        )
        .on_conflict_do_nothing(constraint="uq_advisory_feed_outages_start")
    )
    return _open_outage(db, kind)


def _reconcile_stale(
    db: Session,
    source: PatchAdvisoryFeedSource,
    outage: Optional[AdvisoryFeedOutage],
    offline: bool,
    now: datetime,
) -> None:
    """Keep the outage of a stale source and announce it at most once."""
    if outage is None:
        outage = _record_outage(db, source, now)
    # The outage itself is kept whatever happens while announcing it.
    db.commit()
    if outage is None or offline:
        return
    claimed = db.execute(
        sql_update(AdvisoryFeedOutage)
        .where(
            AdvisoryFeedOutage.id == outage.id,
            AdvisoryFeedOutage.notified_at.is_(None),
            AdvisoryFeedOutage.closed_at.is_(None),
        )
        .values(notified_at=now)
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount == 1:
        _announce(db, source, outage, "stale", now)
    db.commit()


def _reconcile_ended(
    db: Session,
    source: PatchAdvisoryFeedSource,
    outage: AdvisoryFeedOutage,
    derived: str,
    offline: bool,
    now: datetime,
) -> None:
    """Close an open outage of a source that no longer reads as stale, when
    something actually ended it."""
    if derived == "disabled":
        _close(db, outage, "disabled", now)
    elif _has_newer_success(source, outage):
        if not offline and outage.notified_at is not None:
            if _close(db, outage, _CLOSED_RECOVERED, now):
                _announce(db, source, outage, "recovered", now)
        else:
            _close(db, outage, "offline" if offline else "unannounced", now)
    # Otherwise the source only reads as fresh again because its
    # schedule was extended: no newer successful data has arrived, so the
    # outage stays open, and neither ends nor announces a recovery.


def reconcile(
    db: Session,
    source: PatchAdvisoryFeedSource,
    derived: Optional[str] = None,
    now: Optional[datetime] = None,
) -> None:
    """Bring the outage record and the announcements in line with the source's
    freshness.

    Reconciling is serialized per source, and the state is derived again under
    the lock: concurrent stale, fresh and disabled changes each see the result of
    the others, so an announcement or a closure is never based on a reading that
    was superseded while it waited. ``derived`` is the caller's reading, kept for
    callers that have one; the locked reading decides.

    Never raises: a failure is logged and rolled back, leaving the outage for the
    next check, and the freshness transition it follows stays recorded."""
    now = now or datetime.utcnow()
    kind = source.source_kind
    try:
        source = lock_source(db, source)
        derived = derive_freshness(source, now)
        outage = _open_outage(db, kind)
        offline = is_offline_mode()
        if derived == "stale":
            _reconcile_stale(db, source, outage, offline, now)
            return
        if outage is not None:
            _reconcile_ended(db, source, outage, derived, offline, now)
        db.commit()
    except Exception:  # pylint: disable=broad-except
        db.rollback()
        logger.exception("Advisory feed freshness notice failed")


def announce(
    db: Session, source: PatchAdvisoryFeedSource, derived: str, previous: str
) -> None:
    """Announce the freshness edge just recorded for ``source``. Kept for the
    transition path; the work is :func:`reconcile`, which is also run when no
    transition happened."""
    del previous, derived
    reconcile(db, source)


def open_outages(db: Session) -> List[AdvisoryFeedOutage]:
    """The stretches during which an enabled feed is currently stale."""
    return (
        db.query(AdvisoryFeedOutage)
        .filter(AdvisoryFeedOutage.closed_at.is_(None))
        .order_by(AdvisoryFeedOutage.id)
        .all()
    )
