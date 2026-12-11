"""
Activity feed API routes (PRA-18).

Unified chronological feed from multiple data sources.
"""

import dataclasses
import json
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Query as OrmQuery
from sqlalchemy.orm import Session

from ...core.auth import get_current_user, get_user_roles
from ...core.timeutil import utc_iso
from ...db.models import (
    FleetOperation,
    Job,
    JobHistory,
    Notification,
    Package,
    PackageHistory,
    System,
    SystemAudit,
    User,
)
from ...db.session import get_db
from ...services import notification_access_service as access
from ...services import operator_notice_service
from ...services.access_authorization_service import (
    operation_parameters_for,
    scoped_system_ids,
    visible_fleet_operations,
)
from ...services.job_service import JobService, count_host_results, recorded_failures

router = APIRouter(redirect_slashes=False)

SOURCES = ["audit", "fleet_op", "job", "package", "notification"]

# PRA-180 AUDIT-05: the "audit" source surfaces SystemAudit old/new values,
# actor usernames, and fleet-wide system context. Only the audit-read roles may
# see it, matching the unified ``/audit/events`` posture.
AUDIT_READ_ROLES = {"admin", "auditor"}


def _safe_json(raw: Optional[str]) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return raw


@dataclasses.dataclass
class _FeedQuery:
    """The filters of one feed request, shared by every source collector."""

    db: Session
    system_id: Optional[int]
    user_id: Optional[int]
    from_date: Optional[datetime]
    to_date: Optional[datetime]
    fetch_limit: int
    allowed_system_ids: Optional[set]
    viewer_id: Optional[int]
    user_map: Dict[int, str] = dataclasses.field(default_factory=dict)

    def username(self, uid: Optional[int]) -> Optional[str]:
        if uid is None:
            return None
        if uid not in self.user_map:
            u = self.db.query(User).filter(User.id == uid).first()
            self.user_map[uid] = u.username if u else None
        return self.user_map.get(uid)

    def hostname(self, system_id: Optional[int]) -> Optional[str]:
        if not system_id:
            return None
        row = self.db.query(System).filter(System.id == system_id).first()
        return row.hostname if row else None

    def newest(self, query: OrmQuery, column: Any) -> List[Any]:
        """Apply the requested date window and return the newest rows."""
        if self.from_date:
            query = query.filter(column >= self.from_date)
        if self.to_date:
            query = query.filter(column <= self.to_date)
        return query.order_by(column.desc()).limit(self.fetch_limit).all()

    def newest_kept(
        self, query: OrmQuery, column: Any, keep: Callable[[List[Any]], List[Any]]
    ) -> List[Any]:
        """Like :meth:`newest`, keeping only the rows ``keep`` returns from each
        batch, until the page is full or the rows run out."""
        if self.from_date:
            query = query.filter(column >= self.from_date)
        if self.to_date:
            query = query.filter(column <= self.to_date)
        query = query.order_by(column.desc())
        shown: List[Any] = []
        offset = 0
        while len(shown) < self.fetch_limit:
            batch = query.offset(offset).limit(200).all()
            if not batch:
                break
            offset += len(batch)
            shown.extend(keep(batch))
        return shown[: self.fetch_limit]


def _item(
    item_id: str,
    source: str,
    *,
    event_type: Any,
    description: str,
    timestamp: Optional[datetime],
    details: Dict[str, Any],
    user_id: Optional[int] = None,
    username: Optional[str] = None,
    system_id: Optional[int] = None,
    system_hostname: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "id": item_id,
        "source": source,
        "event_type": event_type,
        "description": description,
        "user_id": user_id,
        "username": username,
        "system_id": system_id,
        "system_hostname": system_hostname,
        "timestamp": utc_iso(timestamp),
        "details": details,
    }


def _audit_items(feed: _FeedQuery) -> List[Dict[str, Any]]:
    # PRA-281 / PRA-221: the audit source is intentionally tenant-wide for the
    # audit-read roles (admin/auditor) -- it mirrors ``/audit/events``, the
    # canonical compliance audit trail. It is NOT fleet-scoped; the role gate
    # in the route is its access control. Only the ``package`` source below,
    # which has no tenant-wide-reader design, is restricted to fleet scope.
    q = feed.db.query(SystemAudit)
    if feed.system_id is not None:
        q = q.filter(SystemAudit.system_id == feed.system_id)
    if feed.user_id is not None:
        q = q.filter(SystemAudit.changed_by == feed.user_id)
    items = []
    for a in feed.newest(q, SystemAudit.changed_at):
        hostname = feed.hostname(a.system_id)
        items.append(
            _item(
                f"audit-{a.id}",
                "audit",
                event_type=a.audit_type,
                description=f"{a.operation}: {a.audit_type}",
                user_id=a.changed_by,
                username=feed.username(a.changed_by),
                system_id=a.system_id,
                system_hostname=hostname,
                timestamp=a.changed_at,
                details={"old_value": a.old_value, "new_value": a.new_value},
            )
        )
    return items


def _fleet_op_items(feed: _FeedQuery) -> List[Dict[str, Any]]:
    q = feed.db.query(FleetOperation)
    if feed.user_id is not None:
        q = q.filter(FleetOperation.user_id == feed.user_id)
    # fleet ops don't have a single system_id, skip filter if system_id set
    if feed.system_id is not None:
        q = q.filter(False)  # exclude fleet ops when filtering by system
    scope = feed.allowed_system_ids
    # The rule of the fleet-operation list and detail, and the parameters as a
    # scoped reader may see them there.
    rows = (
        feed.newest(q, FleetOperation.created_at)
        if scope is None
        else feed.newest_kept(
            q,
            FleetOperation.created_at,
            lambda batch: visible_fleet_operations(feed.db, batch, scope),
        )
    )
    return [
        _item(
            f"fleet_op-{o.id}",
            "fleet_op",
            event_type=o.operation_type,
            description=f"Fleet operation: {o.operation_type} ({o.target_count} targets, {o.status})",
            user_id=o.user_id,
            username=feed.username(o.user_id),
            timestamp=o.created_at,
            details={
                "status": o.status,
                "target_count": o.target_count,
                "success_count": o.success_count,
                "failure_count": o.failure_count,
                "parameters": (
                    _safe_json(o.parameters)
                    if scope is None
                    else operation_parameters_for(feed.db, o, scope)
                ),
            },
        )
        for o in rows
    ]


def _run_targets(run: JobHistory) -> set:
    """The systems a run acted on, from the per-host entries it recorded, when
    they account for every host it targeted: the target count is known and
    positive, and there is one entry per target, each naming a different
    system. A run that recorded none (still running, or older than the record),
    an entry without a system, a repeated system, or a count that does not match
    gives none: its coverage is not known."""
    targeted = run.systems_targeted
    if not isinstance(targeted, int) or isinstance(targeted, bool) or targeted < 1:
        return set()
    entries = _safe_json(run.result)
    if not isinstance(entries, list):
        return set()
    ids = [e.get("system_id") if isinstance(e, dict) else None for e in entries]
    if not all(isinstance(i, int) and not isinstance(i, bool) for i in ids):
        return set()
    if len(ids) != targeted or len(set(ids)) != targeted:
        return set()
    return set(ids)


def _visible_job_runs(feed: _FeedQuery, query: OrmQuery) -> List[Any]:
    """The newest job runs the viewer may see. A scoped viewer sees a run only
    when its recorded targets are complete and all in scope, and the job as it
    resolves now is visible to them (a job that no longer exists is seen by no
    one with a scope)."""
    scope = feed.allowed_system_ids
    if scope is None:
        return feed.newest(query, JobHistory.start_time)
    jobs = JobService(feed.db, scope=scope)

    def keep(batch: List[Any]) -> List[Any]:
        kept = []
        for run in batch:
            targets = _run_targets(run)
            if not targets or not targets.issubset(scope):
                continue
            job = feed.db.get(Job, run.job_id) if run.job_id is not None else None
            if job is not None and jobs.is_job_visible(job):
                kept.append(run)
        return kept

    return feed.newest_kept(query, JobHistory.start_time, keep)


def _job_items(feed: _FeedQuery) -> List[Dict[str, Any]]:
    q = feed.db.query(JobHistory)
    if feed.system_id is not None or feed.user_id is not None:
        q = q.filter(False)  # jobs don't have direct system/user FK
    items = []
    for j in _visible_job_runs(feed, q):
        # Stored history is read as-is; a legacy busy host is reported once, as
        # skipped, instead of also as a failure.
        entries = _safe_json(j.result)
        items.append(
            _item(
                f"job-{j.id}",
                "job",
                event_type=j.status,
                description=f"Job #{j.job_id} {j.status} ({j.systems_targeted} targeted, {j.systems_completed} completed)",
                timestamp=j.start_time,
                details={
                    "job_id": j.job_id,
                    "status": j.status,
                    "systems_targeted": j.systems_targeted,
                    "systems_completed": j.systems_completed,
                    "systems_failed": recorded_failures(j.systems_failed, entries),
                    "systems_skipped": count_host_results(entries, "skipped"),
                    "error_message": j.error_message,
                },
            )
        )
    return items


def _package_items(feed: _FeedQuery) -> List[Dict[str, Any]]:
    q = feed.db.query(PackageHistory)
    if feed.allowed_system_ids is not None:
        q = q.filter(PackageHistory.system_id.in_(feed.allowed_system_ids))
    if feed.system_id is not None:
        q = q.filter(PackageHistory.system_id == feed.system_id)
    if feed.user_id is not None:
        q = q.filter(PackageHistory.performed_by == feed.user_id)
    items = []
    for ph in feed.newest(q, PackageHistory.performed_at):
        pkg = feed.db.query(Package).filter(Package.id == ph.package_id).first()
        hostname = feed.hostname(ph.system_id)
        pkg_name = pkg.name if pkg else f"pkg#{ph.package_id}"
        items.append(
            _item(
                f"package-{ph.id}",
                "package",
                event_type=ph.operation,
                description=f"Package {ph.operation}: {pkg_name} ({ph.old_version or '?'} -> {ph.new_version or '?'})",
                user_id=ph.performed_by,
                username=feed.username(ph.performed_by),
                system_id=ph.system_id,
                system_hostname=hostname,
                timestamp=ph.performed_at,
                details={
                    "package_name": pkg_name,
                    "old_version": ph.old_version,
                    "new_version": ph.new_version,
                    "status": ph.status,
                },
            )
        )
    return items


def _notification_rows(
    feed: _FeedQuery,
) -> Tuple[List[Any], Dict[int, Any], set]:
    """The newest notifications the viewer may list, with the text projected
    for that viewer and the ids the viewer has read."""
    db = feed.db
    q = db.query(Notification)
    # A notification addressed to one operator can carry counts for that
    # operator's own fleet scope, so no one else's rows are listed.
    if feed.viewer_id is not None:
        q = q.filter(
            (Notification.user_id == feed.viewer_id) | (Notification.user_id.is_(None))
        )
    if feed.user_id is not None:
        q = q.filter(
            (Notification.user_id == feed.user_id) | (Notification.user_id.is_(None))
        )
    if feed.system_id is not None:
        q = q.filter(Notification.system_id == feed.system_id)
    viewer = db.get(User, feed.viewer_id) if feed.viewer_id is not None else None
    if viewer is not None:
        # A notification about a host is listed only while that host is in the
        # viewer's current fleet scope.
        q = q.filter(access.visible_clause(db, viewer))
    notifs = feed.newest(q, Notification.created_at)
    text = (
        operator_notice_service.project(db, viewer, notifs)
        if viewer is not None
        else {}
    )
    read = (
        access.read_ids(db, viewer, notifs)
        if viewer is not None
        else {n.id for n in notifs if n.is_read}
    )
    return notifs, text, read


def _notification_items(feed: _FeedQuery) -> List[Dict[str, Any]]:
    notifs, text, read = _notification_rows(feed)
    items = []
    for n in notifs:
        if text.get(n.id, True) is None:
            continue
        title, message = text.get(n.id) or (n.title, n.message)
        items.append(
            _item(
                f"notification-{n.id}",
                "notification",
                event_type=n.type,
                description=title,
                user_id=n.user_id,
                username=feed.username(n.user_id),
                system_id=n.system_id,
                system_hostname=feed.hostname(n.system_id),
                timestamp=n.created_at,
                details={
                    "message": message,
                    "severity": n.severity,
                    "is_read": n.id in read,
                },
            )
        )
    return items


def _build_feed_items(
    db: Session,
    source: Optional[str],
    system_id: Optional[int],
    user_id: Optional[int],
    from_date: Optional[datetime],
    to_date: Optional[datetime],
    fetch_limit: int,
    include_audit: bool,
    allowed_system_ids: Optional[set],
    viewer_id: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Query each source table and normalize into feed items.

    PRA-281: ``allowed_system_ids`` is the caller's fleet scope -- ``None`` for a
    tenant-wide admin (no restriction), otherwise the set of grantable system ids
    (possibly empty). The ``package`` source is host-attributed operational data
    (system_id + hostname + package/version detail) and is restricted to that
    set. The ``audit`` source is intentionally tenant-wide for audit-read roles
    (see ``_audit_items``). ``fleet_op`` and ``job`` items carry no
    ``system_id`` but are shown to a scoped caller only under the rule of the
    fleet-operation and job lists (every attributed system in scope), and a
    ``notification`` item carries a ``system_id`` only when the notification is
    about one host.
    """
    feed = _FeedQuery(
        db=db,
        system_id=system_id,
        user_id=user_id,
        from_date=from_date,
        to_date=to_date,
        fetch_limit=fetch_limit,
        allowed_system_ids=allowed_system_ids,
        viewer_id=viewer_id,
    )
    collectors = (
        # PRA-180 AUDIT-05: only emit audit rows for audit-read roles.
        # Lower-privilege callers still get the rest of the mixed feed, just
        # without audit detail.
        ("audit", _audit_items if include_audit else None),
        ("fleet_op", _fleet_op_items),
        ("job", _job_items),
        ("package", _package_items),
        ("notification", _notification_items),
    )
    items: List[Dict[str, Any]] = []
    for name, collect in collectors:
        if collect is not None and source in (None, name):
            items.extend(collect(feed))
    return items


@router.get("/feed")
async def activity_feed(
    source: Optional[str] = Query(None),
    system_id: Optional[int] = Query(None),
    user_id: Optional[int] = Query(None),
    from_date: Optional[datetime] = Query(None),
    to_date: Optional[datetime] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Unified chronological activity feed."""
    # PRA-180 AUDIT-05: the audit source is restricted to admin/auditor. An
    # explicit ``source=audit`` request from a lower-privilege role is denied;
    # the unfiltered ("all sources") feed still works for them but drops audit
    # rows instead of leaking fleet-wide audit detail.
    can_read_audit = bool(set(get_user_roles(current_user)) & AUDIT_READ_ROLES)
    if source == "audit" and not can_read_audit:
        raise HTTPException(
            status_code=403,
            detail="Audit activity requires the admin or auditor role",
        )

    # PRA-281: the host-attributed ``package`` source is restricted to the
    # caller's fleet scope (``None`` = tenant-wide admin, unchanged). A scoped
    # caller who filters by an out-of-scope ``system_id`` simply gets no package
    # rows — the scope filter intersects the explicit id, so nothing leaks — while
    # the tenant-wide ``audit`` source (audit-read roles only) is unaffected, per
    # the PRA-221 audit posture.
    allowed_system_ids = scoped_system_ids(db, current_user)

    fetch_limit = page_size * 3  # over-fetch from each source

    items = _build_feed_items(
        db,
        source,
        system_id,
        user_id,
        from_date,
        to_date,
        fetch_limit,
        include_audit=can_read_audit,
        allowed_system_ids=allowed_system_ids,
        viewer_id=current_user.id,
    )

    # Sort by timestamp descending
    items.sort(key=lambda x: x["timestamp"] or "", reverse=True)

    # Paginate
    total = len(items)
    start = (page - 1) * page_size
    end = start + page_size
    page_items = items[start:end]

    return {
        "items": page_items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size if total else 0,
    }


@router.get("/feed/sources")
async def feed_sources(
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Available source types for filter dropdown."""
    return {
        "sources": [
            {"value": "audit", "label": "System Changes"},
            {"value": "fleet_op", "label": "Bulk Operations"},
            {"value": "job", "label": "Jobs"},
            {"value": "package", "label": "Packages"},
            {"value": "notification", "label": "Notifications"},
        ]
    }
