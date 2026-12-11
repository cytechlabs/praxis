"""
API routes for in-app notifications (PRA-78, PRA-100).
"""

import json
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from sqlalchemy.orm import Session

from ...core.auth import get_current_user
from ...db.models import Notification, NotificationPreference, User
from ...db.session import get_db
from ...services import notification_access_service as access
from ...services import operator_notice_service

router = APIRouter(redirect_slashes=False)


def _utc_iso(dt):
    """Format a datetime as ISO string with Z suffix for UTC."""
    if dt is None:
        return None
    return dt.isoformat() + "Z"


def _notification_to_dict(
    n: Notification, text: Optional[tuple] = None, is_read: Optional[bool] = None
) -> Dict[str, Any]:
    """Convert a Notification model to a dictionary. ``text`` is the title and
    message of a fleet-state notice as its reader may see it now; ``is_read`` is the
    reader's own read state."""
    title, message = text if text is not None else (n.title, n.message)
    return {
        "id": n.id,
        "type": n.type,
        "title": title,
        "message": message,
        "severity": n.severity,
        "is_read": n.is_read if is_read is None else is_read,
        "user_id": n.user_id,
        "related_job_id": n.related_job_id,
        "created_at": _utc_iso(n.created_at),
    }


@router.get("", response_model=Dict[str, Any])
async def list_notifications(
    is_read: Optional[bool] = Query(None, description="Filter by read status"),
    limit: int = Query(50, ge=1, le=200, description="Results per page"),
    offset: int = Query(0, ge=0, description="Results offset"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List notifications for the current user (unread first, newest first)."""
    try:
        query = db.query(Notification).filter(access.addressed_to(current_user))

        # PRA-100: exclude event types the user has disabled
        disabled = access.disabled_types(db, current_user.id)
        if disabled:
            query = query.filter(Notification.type.notin_(disabled))

        # A notification about a host, or a fleet-state notice, is shown only
        # while that host is in the reader's current fleet scope.
        query = query.filter(access.visible_clause(db, current_user))

        if is_read is not None:
            unread = access.unread_clause(current_user)
            query = query.filter(~unread if is_read else unread)

        total = query.count()
        notifications = (
            query.order_by(
                access.read_order(current_user),
                Notification.created_at.desc(),
            )
            .offset(offset)
            .limit(limit)
            .all()
        )

        projected = operator_notice_service.project(db, current_user, notifications)
        read = access.read_ids(db, current_user, notifications)
        shown = [n for n in notifications if projected.get(n.id, True) is not None]
        return {
            "status": "success",
            "total": total - (len(notifications) - len(shown)),
            "limit": limit,
            "offset": offset,
            "notifications": [
                _notification_to_dict(n, projected.get(n.id), n.id in read)
                for n in shown
            ],
        }
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error listing notifications: {str(e)}",
        ) from e


@router.get("/unread-count", response_model=Dict[str, Any])
async def get_unread_count(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Get count of unread notifications for the current user."""
    try:
        query = access.unread_query(db, current_user)

        count = query.count()
        return {"status": "success", "unread_count": count}
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error getting unread count: {str(e)}",
        ) from e


@router.put("/read-all", response_model=Dict[str, Any])
async def mark_all_as_read(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Mark all notifications the current user can see as read.

    A fleet-state notice outside the reader's current fleet scope is not theirs
    to act on: it stays as it is, as it would on the list."""
    try:
        updated = access.mark_all_read(db, current_user)
        db.commit()

        return {
            "status": "success",
            "message": f"{updated} notifications marked as read",
            "updated_count": updated,
        }
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error marking all as read: {str(e)}",
        ) from e


@router.put("/{notification_id}/read", response_model=Dict[str, Any])
async def mark_as_read(
    notification_id: int = Path(..., description="The notification ID"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Mark a notification as read."""
    try:
        notification = (
            db.query(Notification)
            .filter(
                Notification.id == notification_id,
                access.addressed_to(current_user),
                access.visible_clause(db, current_user),
            )
            .first()
        )
        if not notification:
            raise HTTPException(status_code=404, detail="Notification not found")

        access.mark_read(db, current_user, notification)
        db.commit()
        db.refresh(notification)

        return {
            "status": "success",
            "notification": _notification_to_dict(
                notification,
                operator_notice_service.project(db, current_user, [notification]).get(
                    notification.id
                ),
                True,
            ),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error marking notification as read: {str(e)}",
        ) from e
