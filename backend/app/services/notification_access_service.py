"""Who may see a notification, and who has read it.

A notification about hosts (``host_scoped``) is shown only to a reader whose
current fleet scope covers its host, or every one of its hosts when it concerns
several: a tenant-wide administrator always, anyone else while they hold an
active grant on each. The check is made on every read, so
revoking or expiring a grant stops the notification showing at the next read,
and a host that was deleted leaves a row that tenant-wide readers alone see. A
notification that concerns fleet state (``notice_id``) is read through
``operator_notice_service``; the two conditions are applied together.

Read state is per reader. A notification addressed to one user keeps it in
``Notification.is_read``. A notification addressed to every user records each
reader's mark in ``NotificationRead``; an ``is_read`` already set on such a row
before that existed still counts as read for everyone.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Iterable, List, Optional, Set

from sqlalchemy import and_, case, exists, or_, true
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..db.models import (
    Job,
    Notification,
    NotificationHost,
    NotificationPreference,
    NotificationRead,
    System,
    User,
)
from . import operator_notice_service
from .access_authorization_service import scoped_system_ids


def addressed_to(user: User) -> Any:
    """The rows addressed to ``user`` or to every user."""
    return or_(Notification.user_id == user.id, Notification.user_id.is_(None))


def visible_clause(db: Session, user: User, now: Optional[datetime] = None) -> Any:
    """A filter on ``Notification`` that keeps what ``user`` may see now."""
    notice = operator_notice_service.visible_clause(db, user, now)
    scope = scoped_system_ids(db, user, now)
    if scope is None:
        return notice
    host = Notification.host_scoped.is_(False)
    if scope:
        # A notification with hosts is shown only while every one of them is in
        # scope, as for the job, operation or credential it reports; one with
        # no recorded host is for tenant-wide readers alone.
        listed = exists().where(NotificationHost.notification_id == Notification.id)
        outside = exists().where(
            NotificationHost.notification_id == Notification.id,
            NotificationHost.system_id.notin_(scope),
        )
        host = or_(
            host,
            Notification.system_id.in_(scope),
            and_(Notification.system_id.is_(None), listed, ~outside),
        )
    return and_(host, notice, _resource_clause(db, user, scope))


def _resource_clause(db: Session, user: User, scope: Optional[Set[int]]) -> Any:
    """The resource a notification reports on must also be visible to the reader
    now, as well as its hosts at the time: a job the reader can see (every
    resolved target in scope), and a credential whose linked systems are all in
    scope. ``scope`` is ``None`` for a tenant-wide reader."""
    if scope is None:
        return true()
    # Imported here: the job service raises notifications through this package.
    from .job_service import JobService  # pylint: disable=import-outside-toplevel

    jobs = JobService(db, scope=scope)
    job_ids = [
        row[0]
        for row in db.query(Notification.related_job_id)
        .filter(Notification.related_job_id.is_not(None), addressed_to(user))
        .distinct()
    ]
    visible = [
        job.id
        for job in db.query(Job).filter(Job.id.in_(job_ids))
        if jobs.is_job_visible(job)
    ]
    job_ok = Notification.related_job_id.is_(None)
    if visible:
        job_ok = or_(job_ok, Notification.related_job_id.in_(visible))
    linked = exists().where(System.credentials_id == Notification.credential_id)
    unlinked_scope = exists().where(
        System.credentials_id == Notification.credential_id,
        System.id.notin_(scope) if scope else true(),
    )
    # A notification that names a credential is read through it while it
    # exists; once it is gone (the reference cleared) it stays closed.
    credential_ok = or_(
        Notification.credential_scoped.is_(False),
        and_(Notification.credential_id.is_not(None), linked, ~unlinked_scope),
    )
    return and_(job_ok, credential_ok)


def _marked_by(user: User) -> Any:
    return exists().where(
        NotificationRead.notification_id == Notification.id,
        NotificationRead.user_id == user.id,
    )


def unread_clause(user: User) -> Any:
    """True where ``user`` has not read the notification."""
    return and_(
        Notification.is_read == False,  # noqa: E712
        or_(Notification.user_id.is_not(None), ~_marked_by(user)),
    )


def read_order(user: User) -> Any:
    """Sort key putting unread before read for ``user``."""
    return case((unread_clause(user), 0), else_=1)


def read_ids(
    db: Session, user: User, notifications: Iterable[Notification]
) -> Set[int]:
    """The ids among ``notifications`` that ``user`` has read."""
    rows = list(notifications)
    marked: Set[int] = set()
    broadcast = [n.id for n in rows if n.user_id is None]
    if broadcast:
        marked = {
            row[0]
            for row in db.query(NotificationRead.notification_id).filter(
                NotificationRead.user_id == user.id,
                NotificationRead.notification_id.in_(broadcast),
            )
        }
    return {n.id for n in rows if n.is_read or n.id in marked}


def mark_read(db: Session, user: User, notification: Notification) -> None:
    """Mark one visible notification read for ``user``. Does not commit. A
    repeat, or a concurrent mark by the same reader, changes nothing more."""
    if notification.user_id is None:
        _insert_marks(db, user, [notification.id])
    else:
        notification.is_read = True


def _insert_marks(db: Session, user: User, ids: Iterable[int]) -> int:
    values = [{"notification_id": i, "user_id": user.id} for i in ids]
    if not values:
        return 0
    result = db.execute(
        pg_insert(NotificationRead)
        .values(values)
        .on_conflict_do_nothing(constraint="uq_notification_reads")
        .returning(NotificationRead.id)
    )
    return len(result.fetchall())


def mark_all_read(db: Session, user: User, now: Optional[datetime] = None) -> int:
    """Mark every notification ``user`` may see and has not read as read; returns
    how many changed. Does not commit."""
    visible = visible_clause(db, user, now)
    own = (
        db.query(Notification)
        .filter(
            Notification.user_id == user.id,
            Notification.is_read == False,  # noqa: E712
            visible,
        )
        .update({"is_read": True}, synchronize_session="fetch")
    )
    broadcast_ids = [
        row[0]
        for row in db.query(Notification.id).filter(
            Notification.user_id.is_(None), unread_clause(user), visible
        )
    ]
    return own + _insert_marks(db, user, broadcast_ids)


def disabled_types(db: Session, user_id: int) -> List[str]:
    """The event types ``user_id`` has switched off."""
    prefs = (
        db.query(NotificationPreference)
        .filter(NotificationPreference.user_id == user_id)
        .first()
    )
    return json.loads(prefs.disabled_types) if prefs else []


def unread_query(db: Session, user: User, now: Optional[datetime] = None) -> Any:
    """The notifications ``user`` may see now, has not read, and has not
    switched off."""
    query = db.query(Notification).filter(
        addressed_to(user), unread_clause(user), visible_clause(db, user, now)
    )
    disabled = disabled_types(db, user.id)
    if disabled:
        query = query.filter(Notification.type.notin_(disabled))
    return query
