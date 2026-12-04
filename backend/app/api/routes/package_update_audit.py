"""Audit recording and access gates for direct package updates.

The direct update routes own refusals and requests that fail before an operation
is accepted. Once accepted, the operation records each host's ``package.update``
outcome when it is known, which may be long after the request returned.
``PackageService`` stays event-free so scheduled jobs and ordinary plan
executions never record one.
"""

from typing import Any, Dict, List, Optional

from fastapi import Depends, HTTPException, Path, Request
from sqlalchemy.orm import Session

from ...core.auth import get_current_user, get_user_roles
from ...db.models import System, User
from ...db.session import get_db
from ...services.access_authorization_service import user_can_access_system
from ...services.audit_event_service import safe_emit
from ...services.direct_update_service import classify_package_update

# Package names are validated at the request boundary, so the list is capped only
# to keep one event small.
_AUDIT_PACKAGE_NAMES_MAX = 50


def emit_package_update(
    db: Session,
    request: Request,
    user: User,
    result: Dict[str, Any],
    system_id: int,
    package_names: Optional[List[str]],
) -> None:
    """Persist the ``package.update`` audit event for one host.

    Used for requests that fail before an operation exists. Emission is best
    effort: an audit store fault is logged by ``safe_emit`` and never changes the
    response.
    """
    classified = classify_package_update(result)
    if classified is None:
        return
    outcome, fields = classified
    names = list(package_names) if package_names else None
    context: Dict[str, Any] = {
        "hostname": result.get("hostname"),
        "package_names": names[:_AUDIT_PACKAGE_NAMES_MAX] if names else None,
        "package_count": len(names) if names else 0,
        **fields,
    }
    safe_emit(
        db=db,
        action="package.update",
        outcome=outcome,
        actor_user_id=user.id,
        actor_username=user.username,
        actor_ip=request.client.host if request.client else None,
        target_system_id=system_id,
        target_kind="system",
        target_id=str(system_id),
        context=context,
    )


_UPDATE_ROLES = ("admin", "maintainer")
_AUDIT_DENIED_SYSTEMS_MAX = 50


def emit_package_update_denial(
    db: Session,
    request: Request,
    user: User,
    *,
    code: str,
    reason: str,
    system_id: Optional[int] = None,
    system_ids: Optional[List[int]] = None,
) -> None:
    """Persist a ``denied`` ``package.update`` event for an authenticated caller.

    The response the caller receives is decided before this runs and is not
    changed by it. Hosts are attributed only when they exist, so a probe of an
    unknown id leaves the requested id in ``target.id`` without a host link, and
    the context never carries a hostname the caller could not have learned.
    """
    requested = [system_id] if system_id is not None else list(system_ids or [])
    existing = {
        sid for (sid,) in db.query(System.id).filter(System.id.in_(requested)).all()
    }
    context: Dict[str, Any] = {"reason_code": code, "reason": reason}
    kwargs: Dict[str, Any] = {}
    if system_id is not None:
        kwargs["target_system_id"] = system_id if system_id in existing else None
        kwargs["target_kind"] = "system"
        kwargs["target_id"] = str(system_id)
    elif requested:
        context["system_ids"] = requested[:_AUDIT_DENIED_SYSTEMS_MAX]
        context["system_count"] = len(requested)
        kwargs["related_system_ids"] = sorted(existing)
    safe_emit(
        db=db,
        action="package.update",
        outcome="denied",
        actor_user_id=user.id,
        actor_username=user.username,
        actor_ip=request.client.host if request.client else None,
        context=context,
        **kwargs,
    )


def _has_update_role(user: User) -> bool:
    return any(role in _UPDATE_ROLES for role in get_user_roles(user))


def update_gate(
    request: Request,
    system_id: int = Path(..., description="The ID of the system"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Fleet scope then role gate for the single-host direct update routes.

    Same checks, order and responses as ``require_system_access()`` followed by
    ``require_role("admin", "maintainer")``: an out-of-scope caller gets the
    non-disclosing 404 before the role is considered, and an in-scope caller
    without the role gets 403. Each refusal is recorded before it is raised.
    """
    if not user_can_access_system(db, current_user, system_id):
        emit_package_update_denial(
            db,
            request,
            current_user,
            code="system_not_in_scope",
            reason="Caller has no fleet scope on the target system",
            system_id=system_id,
        )
        raise HTTPException(status_code=404, detail="System not found")
    if not _has_update_role(current_user):
        emit_package_update_denial(
            db,
            request,
            current_user,
            code="role_not_permitted",
            reason="Caller lacks the role required to apply package updates",
            system_id=system_id,
        )
        raise HTTPException(
            status_code=403, detail=f"Requires one of: {', '.join(_UPDATE_ROLES)}"
        )
    return current_user


def bulk_update_gate(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Role gate for ``POST /bulk/update``, as ``require_role`` with a record.

    The request names no single host at this point, so a role refusal is not
    attributed to one.
    """
    if not _has_update_role(current_user):
        emit_package_update_denial(
            db,
            request,
            current_user,
            code="role_not_permitted",
            reason="Caller lacks the role required to apply package updates",
        )
        raise HTTPException(
            status_code=403, detail=f"Requires one of: {', '.join(_UPDATE_ROLES)}"
        )
    return current_user


def record_bulk_scope_denial(
    db: Session, request: Request, user: User, system_ids: List[int]
) -> None:
    """Record one denial naming every requested host the caller has no scope on.

    Does nothing when the whole request is in scope. The caller still raises the
    non-disclosing refusal, so the response never says which ids were refused.
    """
    denied = [sid for sid in system_ids if not user_can_access_system(db, user, sid)]
    if denied:
        emit_package_update_denial(
            db,
            request,
            user,
            code="system_not_in_scope",
            reason="Caller has no fleet scope on one or more target systems",
            system_ids=denied,
        )
