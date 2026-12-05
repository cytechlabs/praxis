"""Announcements about fleet state, read through each operator's current scope.

An announcement is stored once as an ``OperatorNotice`` with the hosts it
concerns. Each operator's in-app ``Notification`` only points at it; the title,
message and counts are built when the notification is read, from the hosts the
reader may see *now*. A grant that was revoked or has expired therefore stops
showing a notice at the next read, and a stored row never names a host, a count
or a CVE that its reader was not entitled to.

External channels get one generic alert per notice. It carries no host, count or
CVE detail, because an alert's history is readable by operators whose fleet scope
differs from the one the notice was raised for. Delivery is recorded per channel
(``OperatorNoticeDelivery``): the channels a notice concerns are fixed once, a
worker owns a channel's delivery only while it holds an unexpired claim, and a
failure retries that channel alone, up to a bounded number of attempts. A
channel whose delivery was handed to the alert queue is never sent to again by
this path; the queue's own sweeper retries a failed send.
"""

from __future__ import annotations

import json
import logging
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import String, cast, func, or_, select, true
from sqlalchemy import update as sql_update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..db.models import (
    AlertConfig,
    AlertHistory,
    Notification,
    NotificationPreference,
    OperatorNotice,
    OperatorNoticeDelivery,
    OperatorNoticeHost,
    System,
    User,
)
from .access_authorization_service import scoped_system_ids
from .alert_service import attempt_delivery, matching_configs, queue_delivery

logger = logging.getLogger(__name__)

KIND_CVE = "cve"
KIND_FEED = "feed"

MAX_ALERT_ATTEMPTS = 6
ALERT_BATCH = 50
# A claim older than this is presumed abandoned by a worker that died.
CLAIM_LEASE = timedelta(minutes=5)
_HOST_CHUNK = 5000
LISTED_CVES = 5
OPEN_ACTIVITY = "Open the activity menu for the current state and host findings."


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


# -- creating -------------------------------------------------------------------


def create_notice(
    db: Session,
    *,
    kind: str,
    event_type: str,
    dedupe_key: str,
    payload: Dict[str, Any],
    hosts: Iterable[Tuple[str, int]],
    source_kind: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Optional[int]:
    """Store an announcement and the hosts it concerns, or return ``None`` when
    one with the same ``dedupe_key`` exists already. Does not commit."""
    now = now or datetime.utcnow()
    row = db.execute(
        pg_insert(OperatorNotice)
        .values(
            kind=kind,
            event_type=event_type,
            dedupe_key=dedupe_key,
            source_kind=source_kind,
            payload=payload,
            created_at=now,
            updated_at=now,
        )
        .on_conflict_do_nothing(constraint="uq_operator_notices_dedupe")
        .returning(OperatorNotice.id)
    ).first()
    if row is None:
        return None
    notice_id = int(row[0])
    unique = sorted(set(hosts))
    for start in range(0, len(unique), _HOST_CHUNK):
        db.execute(
            pg_insert(OperatorNoticeHost)
            .values(
                [
                    {
                        "notice_id": notice_id,
                        "finding_key": key,
                        "system_id": system_id,
                        "created_at": now,
                        "updated_at": now,
                    }
                    for key, system_id in unique[start : start + _HOST_CHUNK]
                ]
            )
            .on_conflict_do_nothing(constraint="uq_operator_notice_hosts")
        )
    return notice_id


def _disabled_types(db: Session) -> Dict[int, Set[str]]:
    out: Dict[int, Set[str]] = {}
    for prefs in db.query(NotificationPreference):
        try:
            out[prefs.user_id] = set(json.loads(prefs.disabled_types or "[]"))
        except (TypeError, ValueError):
            out[prefs.user_id] = set()
    return out


def notify_operators(
    db: Session,
    notice_id: int,
    *,
    event_type: str,
    title: str,
    severity: str,
    systems: Set[int],
    tenant_wide_always: bool,
    now: Optional[datetime] = None,
) -> int:
    """Point one notification at the notice for each active operator who may see
    at least one of its hosts and has not switched the event type off. A
    tenant-wide operator is included whenever ``tenant_wide_always`` is set.
    The stored text is generic; the reader's view is projected on read. Does not
    commit; returns the notifications added."""
    disabled = _disabled_types(db)
    written = 0
    for user in db.query(User).filter(User.is_active.is_(True)).all():
        if event_type in disabled.get(user.id, set()):
            continue
        scope = scoped_system_ids(db, user, now)
        if scope is None:
            if not tenant_wide_always and not systems:
                continue
        elif not (scope & systems):
            continue
        db.add(
            Notification(
                type=event_type,
                title=title[:200],
                message=OPEN_ACTIVITY,
                severity=severity,
                user_id=user.id,
                notice_id=notice_id,
            )
        )
        written += 1
    return written


# -- reading --------------------------------------------------------------------


def visible_clause(db: Session, user: User, now: Optional[datetime] = None) -> Any:
    """A filter on ``Notification`` that keeps what ``user`` may see now: every
    ordinary notification, and a notice-backed one only while at least one of its
    hosts is inside the user's current fleet scope."""
    scope = scoped_system_ids(db, user, now)
    if scope is None:
        return true()
    if not scope:
        return Notification.notice_id.is_(None)
    seen = (
        select(OperatorNoticeHost.notice_id)
        .join(System, System.id == OperatorNoticeHost.system_id)
        .where(
            OperatorNoticeHost.system_id.in_(scope),
            System.status != "Decommissioned",
        )
    )
    return or_(Notification.notice_id.is_(None), Notification.notice_id.in_(seen))


def _cve_text(heading: str, by_cve: Dict[str, int], hosts: int) -> Tuple[str, str]:
    """``hosts`` is the number of distinct hosts across the CVEs; a host that
    changed for several CVEs counts once."""
    ordered = sorted(by_cve.items(), key=lambda item: (-item[1], item[0]))
    if len(ordered) == 1:
        cve, count = ordered[0]
        return (
            f"{heading}: {cve}",
            f"{_plural(count, 'host')} in your fleets. {OPEN_ACTIVITY}",
        )
    listed = ", ".join(
        f"{cve} ({_plural(count, 'host')})" for cve, count in ordered[:LISTED_CVES]
    )
    more = len(ordered) - LISTED_CVES
    if more > 0:
        listed += f", and {more} more"
    return (
        f"{heading}: {_plural(len(ordered), 'CVE')}",
        f"{_plural(hosts, 'host')} in your fleets: {listed}. {OPEN_ACTIVITY}",
    )


def _feed_text(payload: Dict[str, Any], hosts: int, wide: bool) -> Tuple[str, str]:
    label = payload.get("label") or payload.get("source_kind") or "advisory feed"
    who = "in the fleet" if wide else "of yours"
    coverage = f"{_plural(hosts, 'host')} {who} rely on this source."
    last = payload.get("last_success") or "never"
    if payload.get("state") == "stale":
        return (
            f"Advisory feed stale: {label}",
            f"Last successful refresh: {last}. {coverage} Findings from it may be "
            f"out of date. {payload.get('next_action') or ''}".strip(),
        )
    return (
        f"Advisory feed recovered: {label}",
        f"Fresh data returned at {last}. {coverage}",
    )


def _visible_hosts(
    db: Session, notice_ids: List[int], scope: Optional[Set[int]]
) -> Tuple[Dict[int, Dict[str, Set[int]]], Dict[int, Set[int]]]:
    """The hosts of each notice that are in ``scope`` (``None`` is tenant-wide,
    which must not be passed empty): per finding key, and altogether."""
    query = (
        db.query(
            OperatorNoticeHost.notice_id,
            OperatorNoticeHost.finding_key,
            OperatorNoticeHost.system_id,
        )
        .join(System, System.id == OperatorNoticeHost.system_id)
        .filter(
            OperatorNoticeHost.notice_id.in_(notice_ids),
            System.status != "Decommissioned",
        )
    )
    if scope is not None:
        query = query.filter(OperatorNoticeHost.system_id.in_(scope))
    by_cve: Dict[int, Dict[str, Set[int]]] = defaultdict(lambda: defaultdict(set))
    systems: Dict[int, Set[int]] = defaultdict(set)
    for notice_id, key, system_id in query:
        by_cve[notice_id][key].add(system_id)
        systems[notice_id].add(system_id)
    return by_cve, systems


def _projected_text(
    notice: OperatorNotice,
    scoped: bool,
    cve_hosts: Dict[str, Set[int]],
    host_ids: Set[int],
) -> Optional[Tuple[str, str]]:
    """One notice's title and message over the viewer's visible hosts."""
    payload = notice.payload or {}
    if notice.kind == KIND_FEED:
        seen = len(host_ids)
        if scoped and not seen:
            return None
        return _feed_text(payload, seen, not scoped)
    counts = {k: len(v) for k, v in cve_hosts.items()}
    if not counts:
        return None
    return _cve_text(payload.get("heading") or "CVE change", counts, len(host_ids))


def project(
    db: Session,
    user: User,
    notifications: List[Notification],
    now: Optional[datetime] = None,
) -> Dict[int, Optional[Tuple[str, str]]]:
    """Title and message for each notice-backed notification as ``user`` may see
    it now, keyed by notification id; ``None`` when none of its hosts is in the
    user's scope any more. Notifications without a notice are left out."""
    backed = [n for n in notifications if n.notice_id is not None]
    if not backed:
        return {}
    scope = scoped_system_ids(db, user, now)
    notice_ids = sorted({n.notice_id for n in backed})
    notices = {
        n.id: n
        for n in db.query(OperatorNotice).filter(OperatorNotice.id.in_(notice_ids))
    }
    if scope is not None and not scope:
        return {n.id: None for n in backed}
    by_cve, systems = _visible_hosts(db, notice_ids, scope)
    out: Dict[int, Optional[Tuple[str, str]]] = {}
    for n in backed:
        notice = notices.get(n.notice_id)
        out[n.id] = (
            None
            if notice is None
            else _projected_text(
                notice,
                scope is not None,
                by_cve.get(notice.id, {}),
                systems.get(notice.id, set()),
            )
        )
    return out


# -- external delivery ----------------------------------------------------------


def _fan_out(db: Session, now: datetime) -> int:
    """Record, once per notice, the channels it concerns. Exclusive: a notice
    another worker is fanning out is skipped. Returns the notices handled."""
    pending = (
        select(OperatorNotice.id)
        .where(OperatorNotice.fanned_out_at.is_(None))
        .order_by(OperatorNotice.id)
        .limit(ALERT_BATCH)
        .with_for_update(skip_locked=True)
    )
    claimed = db.execute(
        sql_update(OperatorNotice)
        .where(OperatorNotice.id.in_(pending))
        .values(fanned_out_at=now)
        .returning(OperatorNotice.id, OperatorNotice.event_type, OperatorNotice.payload)
        .execution_options(synchronize_session=False)
    ).all()
    # RETURNING does not keep the order of the subquery: notices are handled, and
    # so their channels are sent to, in the order they were raised.
    claimed.sort(key=lambda row: row[0])
    for notice_id, event_type, payload in claimed:
        if not (payload or {}).get("alert"):
            continue
        for config in matching_configs(db, event_type):
            db.execute(
                pg_insert(OperatorNoticeDelivery)
                .values(
                    notice_id=notice_id,
                    alert_config_id=config.id,
                    state="pending",
                    created_at=now,
                    updated_at=now,
                )
                .on_conflict_do_nothing(constraint="uq_operator_notice_deliveries")
            )
    db.commit()
    return len(claimed)


def _claim_deliveries(db: Session, now: datetime) -> List[Tuple[int, int, int, str]]:
    """Take exclusive ownership of the deliveries that are due: pending ones, and
    in-flight ones whose claim expired. Every claim gets a new fencing token, and
    the claimant must present it to send or to record anything, so a worker whose
    claim was taken over can no longer act on the delivery.

    Returns ``(id, notice_id, config_id, token)``."""
    due = (
        select(OperatorNoticeDelivery.id)
        .where(
            OperatorNoticeDelivery.attempts < MAX_ALERT_ATTEMPTS,
            or_(
                OperatorNoticeDelivery.state == "pending",
                (OperatorNoticeDelivery.state == "in_flight")
                & (OperatorNoticeDelivery.claimed_at < now - CLAIM_LEASE),
            ),
        )
        .order_by(OperatorNoticeDelivery.id)
        .limit(ALERT_BATCH)
        .with_for_update(skip_locked=True)
    )
    rows = db.execute(
        sql_update(OperatorNoticeDelivery)
        .where(OperatorNoticeDelivery.id.in_(due))
        .values(
            state="in_flight",
            claimed_at=now,
            claim_token=cast(func.gen_random_uuid(), String),
            attempts=OperatorNoticeDelivery.attempts + 1,
        )
        .returning(
            OperatorNoticeDelivery.id,
            OperatorNoticeDelivery.notice_id,
            OperatorNoticeDelivery.alert_config_id,
            OperatorNoticeDelivery.claim_token,
        )
        .execution_options(synchronize_session=False)
    ).all()
    db.commit()
    # Oldest first, whatever order the database returned the claimed rows in.
    return sorted(((r[0], r[1], r[2], r[3]) for r in rows), key=lambda r: r[0])


def _claim_exhausted(db: Session, now: datetime) -> List[Tuple[int, str]]:
    """Take, under a new fencing token, the deliveries that used their last
    attempt and are no longer being worked: still pending, or in flight with an
    expired lease. They are never worked again, only settled, so a worker that
    died on the final attempt cannot leave one in flight for ever. Returns
    ``(id, token)``."""
    due = (
        select(OperatorNoticeDelivery.id)
        .where(
            OperatorNoticeDelivery.attempts >= MAX_ALERT_ATTEMPTS,
            or_(
                OperatorNoticeDelivery.state == "pending",
                (OperatorNoticeDelivery.state == "in_flight")
                & (OperatorNoticeDelivery.claimed_at < now - CLAIM_LEASE),
            ),
        )
        .order_by(OperatorNoticeDelivery.id)
        .limit(ALERT_BATCH)
        .with_for_update(skip_locked=True)
    )
    rows = db.execute(
        sql_update(OperatorNoticeDelivery)
        .where(OperatorNoticeDelivery.id.in_(due))
        .values(
            state="in_flight",
            claimed_at=now,
            claim_token=cast(func.gen_random_uuid(), String),
        )
        .returning(OperatorNoticeDelivery.id, OperatorNoticeDelivery.claim_token)
        .execution_options(synchronize_session=False)
    ).all()
    db.commit()
    return [(r[0], r[1]) for r in rows]


def _settle_exhausted(db: Session, delivery_id: int, token: str) -> str:
    """End a delivery that has no attempts left, from what its channel record
    says, and send nothing:

    * the channel record is sent, failed or dead-lettered: the channel owns it
      from here (its own retry policy), so the delivery is handed off;
    * the send began and its result was never recorded: the outcome is unknown,
      so the record goes to the channel's retry policy and the delivery is
      handed off;
    * the send never began (no record, or one that was never attempted): the
      delivery is abandoned, an explicit terminal state, and a record left
      behind is dead-lettered so an operator sees it and can retry it.

    Returns ``handed_off``, ``abandoned`` or ``lost``."""
    delivery = _fresh(db, OperatorNoticeDelivery, delivery_id)
    if (
        delivery is None
        or delivery.claim_token != token
        or delivery.state != "in_flight"
    ):
        return "lost"
    history = (
        _fresh(db, AlertHistory, delivery.alert_history_id)
        if delivery.alert_history_id
        else None
    )
    if history is not None and history.status != "pending":
        state, error = "handed_off", None
    elif history is not None and history.last_attempted_at is not None:
        db.execute(
            sql_update(AlertHistory)
            .where(AlertHistory.id == history.id, AlertHistory.status == "pending")
            .values(
                status="failed",
                next_retry_at=datetime.utcnow(),
                error_message="delivery outcome unknown",
            )
            .execution_options(synchronize_session=False)
        )
        state, error = "handed_off", None
    else:
        if history is not None:
            db.execute(
                sql_update(AlertHistory)
                .where(AlertHistory.id == history.id, AlertHistory.status == "pending")
                .values(
                    status="dead_letter",
                    next_retry_at=None,
                    error_message="delivery abandoned: attempts exhausted",
                )
                .execution_options(synchronize_session=False)
            )
        state, error = "abandoned", "attempts exhausted before the send began"
    done = _finish(db, delivery_id, token, state=state, last_error=error)
    return state if done else "lost"


def _owned(delivery_id: int, token: str) -> List[Any]:
    """The conditions under which ``token`` still owns the delivery."""
    return [
        OperatorNoticeDelivery.id == delivery_id,
        OperatorNoticeDelivery.state == "in_flight",
        OperatorNoticeDelivery.claim_token == token,
    ]


def _finish(db: Session, delivery_id: int, token: str, **values: Any) -> bool:
    """Record progress on a delivery, only while ``token`` still owns it. A worker
    whose claim was taken over changes nothing, and anything it had staged in the
    same transaction is discarded. Returns whether the update applied."""
    result = db.execute(
        sql_update(OperatorNoticeDelivery)
        .where(*_owned(delivery_id, token))
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        db.rollback()
        return False
    db.commit()
    return True


def _begin_send(db: Session, delivery_id: int, token: str, history_id: int) -> bool:
    """Take the lease afresh and record, in the same transaction, that the send
    is starting, only while ``token`` owns the delivery. Done immediately before
    the send: the lease then covers it, so a slow but live channel is not taken
    for a dead worker, and a worker that takes over later finds the attempt
    recorded and does not send it again."""
    now = datetime.utcnow()
    db.execute(
        sql_update(AlertHistory)
        .where(AlertHistory.id == history_id)
        .values(last_attempted_at=now)
        .execution_options(synchronize_session=False)
    )
    return _finish(db, delivery_id, token, claimed_at=now)


def _fresh(db: Session, model: Any, row_id: int) -> Any:
    """The row as it is stored now, not as this session last saw it."""
    return db.query(model).filter(model.id == row_id).populate_existing().one_or_none()


def _linked_history(
    db: Session,
    delivery: OperatorNoticeDelivery,
    config: AlertConfig,
    event_type: str,
    alert: Dict[str, Any],
    token: str,
) -> Tuple[bool, Optional[AlertHistory]]:
    """``(claim_held, record)``: the channel's record of this delivery, created
    and linked when missing. ``claim_held`` is false only when the claim was lost
    while linking it."""
    history = (
        _fresh(db, AlertHistory, delivery.alert_history_id)
        if delivery.alert_history_id
        else None
    )
    if history is not None:
        return True, history
    # The channel's record and its link from the delivery commit together,
    # so a crash can never leave a record the delivery does not know of, and
    # a worker that lost its claim leaves no record behind.
    history = queue_delivery(
        db,
        config,
        event_type,
        alert["title"],
        alert["message"],
        alert.get("severity", "info"),
        commit=False,
    )
    if not _finish(db, delivery.id, token, alert_history_id=history.id):
        return False, None
    return True, _fresh(db, AlertHistory, history.id)


def _attempt_once(
    db: Session,
    delivery_id: int,
    token: str,
    history: AlertHistory,
    config: AlertConfig,
) -> bool:
    """Make the channel record's single attempt if it is still owed; ``False``
    when the claim was lost before the send could be started."""
    # The channel's own record is attempted once, here; after that its sweeper
    # owns retries, so a crash after the attempt must not send again.
    if history.last_attempted_at is None and history.status == "pending":
        # The send happens only under a lease taken afresh now, and is recorded
        # as started before it is made.
        if not _begin_send(db, delivery_id, token, history.id):
            return False
        attempt_delivery(db, history, config)
    elif history.status == "pending":
        # A previous owner began this send and never recorded how it ended. Its
        # outcome is unknown, so it goes to the channel's own retry rather than
        # being assumed sent or forgotten; nothing is sent from here.
        db.execute(
            sql_update(AlertHistory)
            .where(AlertHistory.id == history.id, AlertHistory.status == "pending")
            .values(
                status="failed",
                next_retry_at=datetime.utcnow(),
                error_message="delivery outcome unknown",
            )
            .execution_options(synchronize_session=False)
        )
    return True


def _deliver_one(
    db: Session, delivery_id: int, notice_id: int, config_id: int, token: str
) -> str:
    """Carry one claimed delivery as far as it can go. Idempotent: it resumes
    after a crash at any point without sending twice, and it stops as soon as
    its claim has been taken over."""
    notice = db.get(OperatorNotice, notice_id)
    config = db.get(AlertConfig, config_id)
    alert = ((notice.payload if notice else None) or {}).get("alert")
    if notice is None or config is None or not config.enabled or not alert:
        done = _finish(
            db, delivery_id, token, state="abandoned", last_error="channel unavailable"
        )
        return "abandoned" if done else "lost"
    delivery = _fresh(db, OperatorNoticeDelivery, delivery_id)
    if (
        delivery is None
        or delivery.claim_token != token
        or delivery.state != "in_flight"
    ):
        return "lost"
    held, history = _linked_history(
        db, delivery, config, notice.event_type, alert, token
    )
    if not held or not _attempt_once(db, delivery_id, token, history, config):
        return "lost"
    done = _finish(db, delivery_id, token, state="handed_off", last_error=None)
    return "handed_off" if done else "lost"


def deliver_pending_alerts(db: Session) -> Dict[str, int]:
    """Send the generic alert of each notice to each external channel it
    concerns, once per channel.

    Channels are recorded once per notice; each delivery is claimed exclusively,
    under a fencing token, before it is worked, so concurrent passes never send
    the same one and a worker whose claim was taken over neither sends nor
    records anything. A failure to hand a delivery to the alert queue is recorded
    on that delivery and only that channel is tried again, until
    ``MAX_ALERT_ATTEMPTS``. A delivery left with no attempts, whose last worker
    died, is settled from its channel record instead of being left in flight."""
    now = datetime.utcnow()
    report = {
        "fanned_out": 0,
        "handed_off": 0,
        "failed": 0,
        "lost": 0,
        "settled": 0,
    }
    try:
        report["fanned_out"] = _fan_out(db, now)
    except Exception:  # pylint: disable=broad-except
        db.rollback()
        logger.exception("notice fan-out failed")
        return report
    try:
        for delivery_id, token in _claim_exhausted(db, now):
            if _settle_exhausted(db, delivery_id, token) != "lost":
                report["settled"] += 1
    except Exception:  # pylint: disable=broad-except
        db.rollback()
        logger.exception("settling spent notice deliveries failed")
    for delivery_id, notice_id, config_id, token in _claim_deliveries(db, now):
        try:
            outcome = _deliver_one(db, delivery_id, notice_id, config_id, token)
            if outcome == "handed_off":
                report["handed_off"] += 1
            elif outcome == "lost":
                report["lost"] += 1
        except Exception as exc:  # pylint: disable=broad-except
            db.rollback()
            report["failed"] += 1
            try:
                spent = _fresh(db, OperatorNoticeDelivery, delivery_id)
                if spent is not None and spent.attempts >= MAX_ALERT_ATTEMPTS:
                    # No attempt is left, so what happened is settled from the
                    # channel record rather than assumed.
                    _settle_exhausted(db, delivery_id, token)
                else:
                    _finish(
                        db,
                        delivery_id,
                        token,
                        state="pending",
                        last_error=type(exc).__name__,
                    )
            except Exception:  # pylint: disable=broad-except
                db.rollback()
                logger.exception("could not record a failed delivery")
    return report
