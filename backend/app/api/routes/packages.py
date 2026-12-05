"""
API routes for package management (PRA-2).
"""

import logging
import re
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, Field, validator
from sqlalchemy.orm import Session

from ...core.api_errors import internal_error
from ...core.auth import get_current_user, require_role, require_system_access
from ...db.models import System, User
from ...db.session import get_db
from ...services import direct_update_service, fleet_operation_service
from ...services.access_authorization_service import (
    resolve_package_scope_ids,
    user_can_access_system,
)
from ...services.package_service import PackageService
from ...services.security_scan_status_service import (
    RESULT_FAILURE,
    RESULT_SKIPPED,
    SECURITY_SCAN_OPERATION_COHORT,
    SECURITY_SCAN_OPERATION_SINGLE,
    redact_result_message,
    result_status_for_scan,
)
from ...services.ssh_service import SSHConnectionError
from .package_update_audit import (
    bulk_update_gate,
    emit_package_update,
    record_bulk_scope_denial,
    update_gate,
)

logger = logging.getLogger(__name__)

router = APIRouter()


def _resolve_scope(
    db: Session,
    user: User,
    scope_type: Optional[str],
    scope_id: Optional[int],
):
    """Resolve optional ``scope_type``/``scope_id`` query params to the
    effective system-id set for a scoped package view, translating a bad selector
    to a 400. Returns ``None`` (tenant-wide admin, ``all``) or a set (possibly
    empty → zero rows, never a global fallback)."""
    try:
        return resolve_package_scope_ids(db, user, scope_type, scope_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


# Strict regex for package names: alphanumeric, dots, dashes, plus, colons (arch)
PACKAGE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.+\-:~]+$")


def _enforce_bulk_scope(db: Session, user: User, system_ids: List[int]) -> None:
    """PRA-281: every requested system must be in the caller's fleet scope.

    A single out-of-scope id fails the whole request with a NON-DISCLOSING 404 —
    the response never reveals which ids exist or are in scope. Admins (tenant-wide
    scope) pass here; per-id existence is validated separately after this gate.
    """
    for sid in system_ids:
        if not user_can_access_system(db, user, sid):
            raise HTTPException(status_code=404, detail="System not found")


def _validate_package_names(names: List[str]) -> List[str]:
    for name in names:
        if not PACKAGE_NAME_RE.match(name):
            raise ValueError(
                f"Invalid package name '{name}': "
                "only alphanumeric, dots, dashes, plus, colons, tildes allowed"
            )
        if len(name) > 256:
            raise ValueError(f"Package name too long: '{name[:50]}...'")
    return names


REQUEST_KEY_PATTERN = r"^[A-Za-z0-9._:-]{8,64}$"


class DirectUpdateOptions(BaseModel):
    """Optional controls shared by the direct update requests."""

    preview_digest: Optional[str] = Field(
        None,
        max_length=64,
        description="Digest of the preview being confirmed; a stale one is refused",
    )
    request_key: Optional[str] = Field(
        None,
        pattern=REQUEST_KEY_PATTERN,
        description="Caller-chosen key; repeating it returns the same operation",
    )


class UpdateRequest(DirectUpdateOptions):
    """Request body for applying package updates."""

    package_names: Optional[List[str]] = None
    security_only: bool = Field(
        False,
        description="Select only updates classified as security updates; the "
        "limit is checked again before dispatch",
    )

    @validator("package_names", pre=True)
    def validate_names(cls, v):  # pylint: disable=no-self-argument
        if v is not None:
            return _validate_package_names(v)
        return v


class HoldRequest(BaseModel):
    package_names: List[str]

    @validator("package_names")
    def validate_names(cls, v):  # pylint: disable=no-self-argument
        return _validate_package_names(v)


class BulkUpdateRequest(DirectUpdateOptions):
    """Request body for bulk package updates across systems."""

    system_ids: List[int]
    package_names: Optional[List[str]] = None
    security_only: bool = False
    max_parallel: Optional[int] = Field(
        None,
        ge=1,
        le=direct_update_service.MAX_PARALLEL,
        description="Hosts of this request updated or rebooted at once; default 1",
    )

    @validator("package_names", pre=True)
    def validate_names(cls, v):  # pylint: disable=no-self-argument
        if v is not None:
            return _validate_package_names(v)
        return v


class UpdatePreviewRequest(BaseModel):
    """Request body for previewing a direct update."""

    system_ids: List[int]
    package_names: Optional[List[str]] = None
    security_only: bool = False
    max_parallel: Optional[int] = Field(
        None, ge=1, le=direct_update_service.MAX_PARALLEL
    )

    @validator("package_names", pre=True)
    def validate_names(cls, v):  # pylint: disable=no-self-argument
        if v is not None:
            return _validate_package_names(v)
        return v


class UnresolvedHostRequest(BaseModel):
    """An administrator's decision about a host whose command result never
    arrived."""

    reason: str = Field(
        ..., min_length=direct_update_service.RESOLUTION_REASON_MIN, max_length=500
    )
    no_package_work_confirmed: bool = False
    # Also required when the command may still be queued for delivery.
    no_queued_delivery_confirmed: bool = False


class BulkHoldRequest(BaseModel):
    """Request body for bulk hold/unhold across systems."""

    system_ids: List[int]
    package_names: List[str]

    @validator("package_names")
    def validate_names(cls, v):  # pylint: disable=no-self-argument
        return _validate_package_names(v)


@router.get("/search", response_model=Dict[str, Any])
def search_fleet_packages(
    name: str = Query(..., min_length=1, description="Package name to search for"),
    version: Optional[str] = Query(None, description="Filter by version"),
    is_held: Optional[bool] = Query(None, description="Filter by held status"),
    has_update: Optional[bool] = Query(
        None, description="Filter by update availability"
    ),
    limit: int = Query(50, ge=1, le=500, description="Results per page"),
    offset: int = Query(0, ge=0, description="Results offset"),
    scope_type: Optional[str] = Query(
        None, description="Cohort scope: all|system|group|smart_group"
    ),
    scope_id: Optional[int] = Query(
        None, description="Scope target id for group/smart_group/system scopes"
    ),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Search packages across systems in the caller's fleet scope, optionally
    narrowed to a static group or smart group."""
    system_ids = _resolve_scope(db, current_user, scope_type, scope_id)
    try:
        service = PackageService(db)
        return service.search_fleet_packages(
            name=name,
            version=version,
            is_held=is_held,
            has_update=has_update,
            limit=limit,
            offset=offset,
            system_ids=system_ids,
        )
    except Exception as e:
        raise internal_error(e, context="searching packages", logger=logger) from e


def _direct_update_error(
    error: direct_update_service.DirectUpdateError,
) -> HTTPException:
    status = {
        "invalid": 400,
        "not_found": 404,
    }.get(error.code, 409)
    return HTTPException(
        status_code=status,
        detail={"code": error.code, "message": str(error), **error.details},
    )


@router.post("/updates/preview", response_model=Dict[str, Any])
def preview_updates(
    body: UpdatePreviewRequest,
    current_user: User = Depends(require_role("admin", "maintainer")),
    db: Session = Depends(get_db),
):
    """What a direct or bulk update would do: hosts, packages, approval, reboot
    policy and window, reboot evidence handling, and whether it runs now or
    waits. Changes nothing."""
    _enforce_bulk_scope(db, current_user, body.system_ids)
    try:
        return direct_update_service.preview(
            db,
            system_ids=body.system_ids,
            package_names=body.package_names,
            security_only=body.security_only,
            max_parallel=body.max_parallel,
        )
    except direct_update_service.DirectUpdateError as e:
        raise _direct_update_error(e) from e
    except Exception as e:
        raise internal_error(e, context="previewing updates", logger=logger) from e


@router.get("/operations", response_model=List[Dict[str, Any]])
def list_update_operations(
    system_id: Optional[int] = Query(None, description="Only operations on a host"),
    limit: int = Query(50, ge=1, le=200, description="Maximum operations returned"),
    request_key: Optional[str] = Query(
        None,
        min_length=1,
        max_length=64,
        description="Only the caller's own submission made with this key",
    ),
    current_user: User = Depends(require_role("admin", "maintainer")),
    db: Session = Depends(get_db),
):
    """Direct update operations whose every host is in the caller's fleet
    scope, newest first. ``request_key`` finds a submission whose response was
    lost, without submitting it again."""
    scope = resolve_package_scope_ids(db, current_user, None, None)
    try:
        return direct_update_service.list_operations(
            db,
            scope=scope,
            system_id=system_id,
            limit=limit,
            requested_by=current_user.id,
            request_key=request_key,
        )
    except Exception as e:
        raise internal_error(e, context="listing operations", logger=logger) from e


def _scoped_operation(db: Session, user: User, operation_id: int):
    """The operation, only when every one of its hosts is in the caller's fleet
    scope. Anything else is the same non-disclosing 404."""
    operation = direct_update_service.get_operation_row(db, operation_id)
    scope = resolve_package_scope_ids(db, user, None, None)
    if operation is None or (
        scope is not None
        and not direct_update_service.operation_system_ids(operation) <= scope
    ):
        raise HTTPException(status_code=404, detail="Operation not found")
    return operation


@router.get("/operations/{operation_id}", response_model=Dict[str, Any])
def get_update_operation(
    operation_id: int = Path(..., description="The ID of the operation"),
    current_user: User = Depends(require_role("admin", "maintainer")),
    db: Session = Depends(get_db),
):
    """One record of an update: package outcomes, approval, reboot decision,
    pending operator action and verification."""
    operation = _scoped_operation(db, current_user, operation_id)
    try:
        return direct_update_service.operation_record(db, operation)
    except Exception as e:
        raise internal_error(e, context="reading operation", logger=logger) from e


@router.post("/operations/{operation_id}/cancel", response_model=Dict[str, Any])
def cancel_update_operation(
    request: Request,
    operation_id: int = Path(..., description="The ID of the operation"),
    current_user: User = Depends(require_role("admin", "maintainer")),
    db: Session = Depends(get_db),
):
    """Withdraw work that has not been sent to a host."""
    operation = _scoped_operation(db, current_user, operation_id)
    try:
        direct_update_service.cancel_operation(
            db,
            operation,
            actor=current_user,
            actor_ip=request.client.host if request.client else None,
        )
        return direct_update_service.operation_record(db, operation)
    except direct_update_service.DirectUpdateError as e:
        raise _direct_update_error(e) from e
    except Exception as e:
        raise internal_error(e, context="canceling operation", logger=logger) from e


@router.post(
    "/operations/{operation_id}/hosts/{system_id}/resolve",
    response_model=Dict[str, Any],
)
def resolve_unresolved_host(
    request: Request,
    body: UnresolvedHostRequest,
    operation_id: int = Path(..., description="The ID of the operation"),
    system_id: int = Path(..., description="The ID of the unresolved host"),
    current_user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Check a host whose package command result never arrived and, unless
    package work is still running there, settle it from what it reports or
    close it as failed with its outcome unknown. A command that may still be
    queued for delivery must also be confirmed unable to arrive. Nothing is sent
    to change the host."""
    operation = _scoped_operation(db, current_user, operation_id)
    try:
        direct_update_service.resolve_unresolved_host(
            db,
            operation,
            system_id,
            actor=current_user,
            actor_ip=request.client.host if request.client else None,
            reason=body.reason,
            no_package_work_confirmed=body.no_package_work_confirmed,
            no_queued_delivery_confirmed=body.no_queued_delivery_confirmed,
        )
        return direct_update_service.operation_record(db, operation)
    except direct_update_service.DirectUpdateError as e:
        raise _direct_update_error(e) from e
    except Exception as e:
        raise internal_error(e, context="resolving a host", logger=logger) from e


def _bulk_result(db: Session, operation, replayed: bool) -> Dict[str, Any]:
    results = [
        direct_update_service.update_response(db, operation, system_id)
        for system_id in operation.request["system_ids"]
    ]
    errors = {"error", "blocked", "failed", "canceled", "rejected", "approval_expired"}
    return {
        "operation_id": operation.id,
        "replayed": replayed,
        "total_systems": len(results),
        "total_updated": sum(r.get("packages_updated") or 0 for r in results),
        "total_skipped": sum(r.get("packages_skipped") or 0 for r in results),
        "total_errors": sum(1 for r in results if r["status"] in errors),
        "total_pending": sum(1 for r in results if r["status"] in _WAITING_STATUSES),
        "results": results,
        "operation": direct_update_service.operation_record(db, operation),
    }


@router.post("/bulk/update", response_model=Dict[str, Any])
def bulk_update_packages(
    request: Request,
    response: Response,
    body: BulkUpdateRequest,
    current_user: User = Depends(bulk_update_gate),
    db: Session = Depends(get_db),
):
    """Update packages across systems as one governed operation. Each host
    follows its effective patch policy. Responds as soon as the operation is
    durable, with 202 while any host has not finished."""
    if not body.system_ids:
        raise HTTPException(
            status_code=400, detail="At least one system ID is required"
        )
    record_bulk_scope_denial(db, request, current_user, body.system_ids)
    _enforce_bulk_scope(db, current_user, body.system_ids)

    # Validate all system IDs exist
    systems = db.query(System).filter(System.id.in_(body.system_ids)).all()
    found_ids = {s.id for s in systems}
    missing = set(body.system_ids) - found_ids
    if missing:
        raise HTTPException(
            status_code=404,
            detail=f"Systems not found: {sorted(missing)}",
        )

    fleet_op_id = fleet_operation_service.start_operation(
        operation_type="bulk_package_update",
        user_id=current_user.id,
        target_count=len(found_ids),
        parameters={
            "system_ids": body.system_ids,
            "package_names": body.package_names,
        },
    )
    try:
        operation, replayed = direct_update_service.submit(
            db,
            actor=current_user,
            actor_ip=request.client.host if request.client else None,
            system_ids=body.system_ids,
            package_names=body.package_names,
            security_only=body.security_only,
            max_parallel=body.max_parallel,
            request_key=body.request_key,
            preview_digest=body.preview_digest,
            bulk=True,
        )
        result = _bulk_result(db, operation, replayed)
    except direct_update_service.DirectUpdateError as e:
        fleet_operation_service.complete_operation(
            fleet_op_id, 0, len(found_ids), status="failed"
        )
        raise _direct_update_error(e) from e
    except Exception as e:
        db.rollback()
        fleet_operation_service.complete_operation(
            fleet_op_id, 0, len(found_ids), status="failed"
        )
        raise internal_error(e, context="bulk updating packages", logger=logger) from e

    _record_fleet_results(fleet_op_id, result)
    if result["total_pending"]:
        response.status_code = 202
    result["fleet_operation_id"] = fleet_op_id
    return result


def _record_fleet_results(fleet_op_id: int, result: Dict[str, Any]) -> None:
    """The submission's per-host outcome. A host still waiting is recorded as
    skipped; its later outcome belongs to the update operation."""
    succeeded = failed = 0
    for host in result["results"]:
        if host["status"] == "success":
            status, succeeded = "success", succeeded + 1
            error = None
        elif host["status"] in ("error", "blocked", "failed"):
            status, failed = "failure", failed + 1
            error = redact_result_message(host.get("message"))
        else:
            status = "skipped"
            error = redact_result_message(host.get("message"))
        fleet_operation_service.record_result(
            fleet_op_id, host["system_id"], status, error_message=error
        )
    fleet_operation_service.complete_operation(fleet_op_id, succeeded, failed)


@router.post("/bulk/hold", response_model=Dict[str, Any])
def bulk_hold_packages(
    body: BulkHoldRequest,
    current_user: User = Depends(
        require_role("admin", "maintainer")
    ),  # pylint:disable=unused-argument
    db: Session = Depends(get_db),
):
    """Hold packages across multiple systems."""
    if not body.system_ids:
        raise HTTPException(
            status_code=400, detail="At least one system ID is required"
        )
    if not body.package_names:
        raise HTTPException(
            status_code=400, detail="At least one package name is required"
        )
    _enforce_bulk_scope(db, current_user, body.system_ids)

    systems = db.query(System).filter(System.id.in_(body.system_ids)).all()
    found_ids = {s.id for s in systems}
    missing = set(body.system_ids) - found_ids
    if missing:
        raise HTTPException(
            status_code=404,
            detail=f"Systems not found: {sorted(missing)}",
        )

    fleet_op_id = fleet_operation_service.start_operation(
        operation_type="bulk_package_hold",
        user_id=current_user.id,
        target_count=len(body.system_ids),
        parameters={
            "system_ids": body.system_ids,
            "package_names": body.package_names,
        },
    )
    try:
        service = PackageService(db)
        result = service.bulk_hold_packages(
            system_ids=body.system_ids,
            package_names=body.package_names,
        )
        for sid in body.system_ids:
            fleet_operation_service.record_result(fleet_op_id, sid, "success")
        fleet_operation_service.complete_operation(fleet_op_id, len(body.system_ids), 0)
        if isinstance(result, dict):
            result["fleet_operation_id"] = fleet_op_id
        return result
    except Exception as e:
        fleet_operation_service.complete_operation(
            fleet_op_id, 0, len(body.system_ids), status="failed"
        )
        raise internal_error(e, context="bulk holding packages", logger=logger) from e


@router.post("/bulk/unhold", response_model=Dict[str, Any])
def bulk_unhold_packages(
    body: BulkHoldRequest,
    current_user: User = Depends(
        require_role("admin", "maintainer")
    ),  # pylint:disable=unused-argument
    db: Session = Depends(get_db),
):
    """Unhold packages across multiple systems."""
    if not body.system_ids:
        raise HTTPException(
            status_code=400, detail="At least one system ID is required"
        )
    if not body.package_names:
        raise HTTPException(
            status_code=400, detail="At least one package name is required"
        )
    _enforce_bulk_scope(db, current_user, body.system_ids)

    systems = db.query(System).filter(System.id.in_(body.system_ids)).all()
    found_ids = {s.id for s in systems}
    missing = set(body.system_ids) - found_ids
    if missing:
        raise HTTPException(
            status_code=404,
            detail=f"Systems not found: {sorted(missing)}",
        )

    fleet_op_id = fleet_operation_service.start_operation(
        operation_type="bulk_package_unhold",
        user_id=current_user.id,
        target_count=len(body.system_ids),
        parameters={
            "system_ids": body.system_ids,
            "package_names": body.package_names,
        },
    )
    try:
        service = PackageService(db)
        result = service.bulk_unhold_packages(
            system_ids=body.system_ids,
            package_names=body.package_names,
        )
        for sid in body.system_ids:
            fleet_operation_service.record_result(fleet_op_id, sid, "success")
        fleet_operation_service.complete_operation(fleet_op_id, len(body.system_ids), 0)
        if isinstance(result, dict):
            result["fleet_operation_id"] = fleet_op_id
        return result
    except Exception as e:
        fleet_operation_service.complete_operation(
            fleet_op_id, 0, len(body.system_ids), status="failed"
        )
        raise internal_error(e, context="bulk unholding packages", logger=logger) from e


class CohortScanRequest(BaseModel):
    """Request body for a cohort package/security refresh scan."""

    scope_type: str
    scope_id: Optional[int] = None
    security: bool = False
    # APT hosts: refresh package metadata before scanning (privileged), or read
    # the host's cached lists only. Ignored for other package managers.
    refresh: bool = True


@router.post("/scope/scan", response_model=Dict[str, Any])
def scan_scope_packages(
    body: CohortScanRequest,
    current_user: User = Depends(require_role("admin", "maintainer")),
    db: Session = Depends(get_db),
):
    """Scan package (or security) inventory across a resolved cohort.

    Resolves the scope to its in-scope system ids (an incomplete cohort is a 400;
    an empty intersection scans nothing, never the whole fleet), snapshots the
    resolved targets on a FleetOperation, then runs the per-host scan. Partial
    failure is reported per host; no updates are applied.
    """
    scoped = _resolve_scope(db, current_user, body.scope_type, body.scope_id)
    # ``None`` = tenant-wide admin under an ``all`` scope: expand to concrete ids
    # so a scan always targets an explicit, snapshotted host list.
    if scoped is None:
        ids = [row[0] for row in db.query(System.id).all()]
    else:
        ids = sorted(scoped)

    base = {
        "scope_type": body.scope_type,
        "scope_id": body.scope_id,
        "security": body.security,
        "refresh": body.refresh,
    }
    if not ids:
        # Empty/disjoint cohort → operate on nothing, never a global fallback.
        return {
            **base,
            "total": 0,
            "success_count": 0,
            "failure_count": 0,
            "skipped_count": 0,
            "results": [],
            "fleet_operation_id": None,
        }

    systems = db.query(System).filter(System.id.in_(ids)).all()
    targets = [(s.id, s.hostname) for s in systems]

    fleet_op_id = fleet_operation_service.start_operation(
        operation_type=(
            SECURITY_SCAN_OPERATION_COHORT if body.security else "cohort_package_scan"
        ),
        user_id=current_user.id,
        target_count=len(targets),
        parameters={
            "scope_type": body.scope_type,
            "scope_id": body.scope_id,
            "security": body.security,
            "system_ids": [t[0] for t in targets],
            "hostnames": [t[1] for t in targets],
        },
    )
    try:
        service = PackageService(db)
        result = service.scan_scope(
            targets, security=body.security, refresh=body.refresh
        )
        for row in result["results"]:
            # A security scan that could not read or store part of its result is
            # recorded as partial, so the host is not counted as covered by a
            # trustworthy scan even though the host itself did not fail. Its
            # message can be a remote failure string, so it is redacted before
            # it is persisted.
            message = row.get("message")
            fleet_operation_service.record_result(
                fleet_op_id,
                row["system_id"],
                result_status_for_scan(row),
                error_message=(
                    redact_result_message(message) if body.security else message
                ),
            )
        # Skipped (single-flight already-running) hosts are not failures — the
        # operation's failure_count reflects real failures only.
        fleet_operation_service.complete_operation(
            fleet_op_id,
            result["success_count"],
            result["failure_count"],
        )
        result.update(base)
        result["fleet_operation_id"] = fleet_op_id
        return result
    except Exception as e:
        fleet_operation_service.complete_operation(
            fleet_op_id, 0, len(targets), status="failed"
        )
        raise internal_error(e, context="cohort package scan", logger=logger) from e


@router.get("/security/all", response_model=List[Dict[str, Any]])
def list_all_security_updates(
    scope_type: Optional[str] = Query(
        None, description="Cohort scope: all|system|group|smart_group"
    ),
    scope_id: Optional[int] = Query(
        None, description="Scope target id for group/smart_group/system scopes"
    ),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    system_ids = _resolve_scope(db, current_user, scope_type, scope_id)
    try:
        service = PackageService(db)
        return service.get_security_updates(system_ids=system_ids)
    except Exception as e:
        raise internal_error(
            e, context="listing security updates", logger=logger
        ) from e


@router.get(
    "/security/{system_id}",
    response_model=List[Dict[str, Any]],
    dependencies=[Depends(require_system_access())],
)
def list_system_security_updates(
    system_id: int = Path(..., description="The ID of the system"),
    current_user: User = Depends(get_current_user),  # pylint:disable=unused-argument
    db: Session = Depends(get_db),
):
    system = db.query(System).filter(System.id == system_id).first()
    if not system:
        raise HTTPException(status_code=404, detail="System not found")

    try:
        service = PackageService(db)
        return service.get_security_updates(system_id=system_id)
    except Exception as e:
        raise internal_error(
            e, context="listing security updates", logger=logger
        ) from e


def _record_single_host_scan_failure(
    fleet_op_id: int, system_id: int, message: str
) -> None:
    """Record a security scan that raised before returning a per-host result."""
    fleet_operation_service.record_result(
        fleet_op_id,
        system_id,
        RESULT_FAILURE,
        error_message=redact_result_message(message),
    )
    fleet_operation_service.complete_operation(fleet_op_id, 0, 1, status="failed")


@router.post(
    "/{system_id}/scan-security",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access())],
)
def scan_security_updates(
    system_id: int = Path(..., description="The ID of the system to scan"),
    refresh: bool = Query(
        True,
        description="Refresh APT metadata first; false reads cached lists only",
    ),
    current_user: User = Depends(require_role("admin", "maintainer")),
    db: Session = Depends(get_db),
):
    """Scan one host for security updates and record the scan itself.

    The outcome is recorded per host so fleet security state can tell a host
    that was scanned apart from one that was never asked the question. A scan
    that never produced a usable result is recorded as a failure rather than
    leaving the host looking clean.
    """
    system = db.query(System).filter(System.id == system_id).first()
    if not system:
        raise HTTPException(status_code=404, detail="System not found")

    fleet_op_id = fleet_operation_service.start_operation(
        operation_type=SECURITY_SCAN_OPERATION_SINGLE,
        user_id=current_user.id,
        target_count=1,
        parameters={
            "system_ids": [system.id],
            "hostnames": [system.hostname],
        },
    )
    try:
        service = PackageService(db)
        result = service.scan_security_updates(system_id, refresh=refresh)
    except (SSHConnectionError, ValueError) as e:
        _record_single_host_scan_failure(fleet_op_id, system_id, str(e))
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        _record_single_host_scan_failure(fleet_op_id, system_id, "Security scan failed")
        raise internal_error(
            e, context="scanning security updates", logger=logger
        ) from e

    outcome = result_status_for_scan(result)
    fleet_operation_service.record_result(
        fleet_op_id,
        system_id,
        outcome,
        error_message=redact_result_message(result.get("message")),
    )
    if outcome == RESULT_FAILURE:
        success_count, failure_count = 0, 1
    elif outcome == RESULT_SKIPPED:
        # Another package operation held the host, so no scan ran for it.
        success_count, failure_count = 0, 0
    else:
        success_count, failure_count = 1, 0
    fleet_operation_service.complete_operation(
        fleet_op_id, success_count, failure_count
    )
    result["fleet_operation_id"] = fleet_op_id
    return result


_WAITING_STATUSES = frozenset(
    {"pending_approval", "waiting_window", "queued", "pending", "paused", "running"}
)


def _submit_single(
    db: Session,
    request: Request,
    response: Response,
    user: User,
    system_id: int,
    *,
    package_names: Optional[List[str]],
    security_only: bool,
    options: Optional[DirectUpdateOptions],
) -> Dict[str, Any]:
    """Accept a single-host direct update and answer in the update response
    shape, with the operation record attached.

    The answer comes as soon as the operation is durable. Package work runs in
    the background, so accepted work answers 202 with the operation reference
    and its outcome is read from the operation record. A host no policy can plan
    answers 409 with the reason.
    """
    operation, replayed = direct_update_service.submit(
        db,
        actor=user,
        actor_ip=request.client.host if request.client else None,
        system_ids=[system_id],
        package_names=package_names,
        security_only=security_only,
        request_key=options.request_key if options else None,
        preview_digest=options.preview_digest if options else None,
    )
    result = direct_update_service.update_response(db, operation, system_id)
    result["replayed"] = replayed
    result["operation"] = direct_update_service.operation_record(db, operation)
    if result["status"] == "blocked":
        host = result["operation"]["hosts"][0]
        raise HTTPException(
            status_code=409,
            detail={
                "code": host["code"] or "blocked",
                "message": result["message"],
                "operation_id": operation.id,
            },
        )
    if result["status"] in _WAITING_STATUSES:
        response.status_code = 202
    return result


@router.post(
    "/{system_id}/update-security",
    response_model=Dict[str, Any],
)
def apply_security_updates(
    request: Request,
    response: Response,
    system_id: int = Path(..., description="The ID of the system"),
    body: Optional[DirectUpdateOptions] = None,
    current_user: User = Depends(update_gate),
    db: Session = Depends(get_db),
):
    """Apply pending security updates on a system as a governed operation."""
    if not db.query(System.id).filter(System.id == system_id).first():
        raise HTTPException(status_code=404, detail="System not found")
    try:
        return _submit_single(
            db,
            request,
            response,
            current_user,
            system_id,
            package_names=None,
            security_only=True,
            options=body,
        )
    except HTTPException:
        raise
    except direct_update_service.DirectUpdateError as e:
        raise _direct_update_error(e) from e
    except (SSHConnectionError, ValueError) as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        db.rollback()
        raise internal_error(
            e, context="applying security updates", logger=logger
        ) from e


@router.post(
    "/{system_id}/hold",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access())],
)
def hold_packages(
    body: HoldRequest,
    system_id: int = Path(..., description="The ID of the system"),
    current_user: User = Depends(
        require_role("admin", "maintainer")
    ),  # pylint:disable=unused-argument
    db: Session = Depends(get_db),
):
    system = db.query(System).filter(System.id == system_id).first()
    if not system:
        raise HTTPException(status_code=404, detail="System not found")

    try:
        service = PackageService(db)
        return service.hold_packages(system_id, body.package_names)
    except SSHConnectionError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise internal_error(e, context="holding packages", logger=logger) from e


@router.post(
    "/{system_id}/unhold",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access())],
)
def unhold_packages(
    body: HoldRequest,
    system_id: int = Path(..., description="The ID of the system"),
    current_user: User = Depends(
        require_role("admin", "maintainer")
    ),  # pylint:disable=unused-argument
    db: Session = Depends(get_db),
):
    system = db.query(System).filter(System.id == system_id).first()
    if not system:
        raise HTTPException(status_code=404, detail="System not found")

    try:
        service = PackageService(db)
        return service.unhold_packages(system_id, body.package_names)
    except SSHConnectionError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise internal_error(e, context="unholding packages", logger=logger) from e


@router.post(
    "/{system_id}/remove",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access())],
)
def remove_packages(
    body: HoldRequest,
    system_id: int = Path(..., description="The ID of the system"),
    current_user: User = Depends(require_role("admin", "maintainer")),
    db: Session = Depends(get_db),
):
    system = db.query(System).filter(System.id == system_id).first()
    if not system:
        raise HTTPException(status_code=404, detail="System not found")

    try:
        service = PackageService(db)
        return service.remove_packages(
            system_id, body.package_names, user_id=current_user.id
        )
    except SSHConnectionError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise internal_error(e, context="removing packages", logger=logger) from e


@router.get("/metadata-freshness", response_model=List[Dict[str, Any]])
def list_apt_metadata_freshness(
    scope_type: Optional[str] = Query(
        None, description="Cohort scope: all|system|group|smart_group"
    ),
    scope_id: Optional[int] = Query(
        None, description="Scope target id for group/smart_group/system scopes"
    ),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """APT metadata freshness per host in the caller's fleet scope.

    ``state`` is ``unknown`` until a check is recorded. ``refreshed_at`` is the
    last verified refresh and survives later failed or cached-only checks.
    """
    system_ids = _resolve_scope(db, current_user, scope_type, scope_id)
    try:
        return PackageService(db).list_apt_metadata(system_ids)
    except Exception as e:
        raise internal_error(
            e, context="listing metadata freshness", logger=logger
        ) from e


@router.get("/inventory", response_model=Dict[str, Any])
def list_scoped_packages(
    search: Optional[str] = Query(None, description="Search packages by name"),
    limit: int = Query(100, ge=1, le=500, description="Results per page"),
    offset: int = Query(0, ge=0, description="Results offset"),
    scope_type: Optional[str] = Query(
        None, description="Cohort scope: all|system|group|smart_group"
    ),
    scope_id: Optional[int] = Query(
        None, description="Scope target id for group/smart_group/system scopes"
    ),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Aggregate installed-package inventory across a cohort.

    Unlike ``GET /{system_id}`` this spans a scope — fleet, a static group, or a
    smart group — and every row carries its ``hostname`` so an operator can see
    which host each package is installed on. Empty/disjoint cohorts return zero
    rows, never a global fallback.
    """
    system_ids = _resolve_scope(db, current_user, scope_type, scope_id)
    try:
        service = PackageService(db)
        return service.get_packages_for_scope(
            system_ids=system_ids, search=search, limit=limit, offset=offset
        )
    except Exception as e:
        raise internal_error(e, context="listing scoped packages", logger=logger) from e


@router.get(
    "/{system_id}",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access())],
)
def list_packages(
    system_id: int = Path(..., description="The ID of the system"),
    search: Optional[str] = Query(None, description="Search packages by name"),
    limit: int = Query(100, ge=1, le=500, description="Results per page"),
    offset: int = Query(0, ge=0, description="Results offset"),
    current_user: User = Depends(get_current_user),  # pylint:disable=unused-argument
    db: Session = Depends(get_db),
):
    """List installed packages on a system."""
    system = db.query(System).filter(System.id == system_id).first()
    if not system:
        raise HTTPException(status_code=404, detail="System not found")

    try:
        service = PackageService(db)
        return service.get_packages(
            system_id, search=search, limit=limit, offset=offset
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise internal_error(e, context="listing packages", logger=logger) from e


@router.post(
    "/{system_id}/scan",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access())],
)
def scan_packages(
    system_id: int = Path(..., description="The ID of the system to scan"),
    refresh: bool = Query(
        True,
        description="Refresh APT metadata first; false reads cached lists only",
    ),
    current_user: User = Depends(
        require_role("admin", "maintainer")
    ),  # pylint:disable=unused-argument
    db: Session = Depends(get_db),
):
    """Trigger a package scan on a system via SSH.

    On APT hosts the scan first refreshes package metadata, which needs root or
    the credential's sudo method; ``refresh=false`` reads cached lists only. The
    response carries ``apt_metadata`` and a ``scan_state`` that is ``complete``
    only when the metadata was verified.
    """
    system = db.query(System).filter(System.id == system_id).first()
    if not system:
        raise HTTPException(status_code=404, detail="System not found")

    try:
        service = PackageService(db)
        return service.scan_packages(system_id, refresh=refresh)
    except SSHConnectionError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise internal_error(e, context="scanning packages", logger=logger) from e


@router.get("/updates/all", response_model=List[Dict[str, Any]])
def list_all_updates(
    scope_type: Optional[str] = Query(
        None, description="Cohort scope: all|system|group|smart_group"
    ),
    scope_id: Optional[int] = Query(
        None, description="Scope target id for group/smart_group/system scopes"
    ),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List available updates across the caller's fleet scope, optionally narrowed
    to a static group or smart group."""
    system_ids = _resolve_scope(db, current_user, scope_type, scope_id)
    try:
        service = PackageService(db)
        return service.get_updates(system_ids=system_ids)
    except Exception as e:
        raise internal_error(e, context="listing updates", logger=logger) from e


@router.get(
    "/updates/{system_id}",
    response_model=List[Dict[str, Any]],
    dependencies=[Depends(require_system_access())],
)
def list_system_updates(
    system_id: int = Path(..., description="The ID of the system"),
    current_user: User = Depends(get_current_user),  # pylint:disable=unused-argument
    db: Session = Depends(get_db),
):
    """List available updates for a specific system."""
    system = db.query(System).filter(System.id == system_id).first()
    if not system:
        raise HTTPException(status_code=404, detail="System not found")

    try:
        service = PackageService(db)
        return service.get_updates(system_id=system_id)
    except Exception as e:
        raise internal_error(e, context="listing updates", logger=logger) from e


@router.post(
    "/{system_id}/update",
    response_model=Dict[str, Any],
)
def apply_updates(
    request: Request,
    response: Response,
    system_id: int = Path(..., description="The ID of the system"),
    body: Optional[UpdateRequest] = None,
    current_user: User = Depends(update_gate),
    db: Session = Depends(get_db),
):
    """Apply package updates on a system as a governed operation."""
    system = db.query(System).filter(System.id == system_id).first()
    if not system:
        raise HTTPException(status_code=404, detail="System not found")

    package_names = body.package_names if body else None
    hostname = system.hostname

    def _record_failure(reason: str) -> None:
        emit_package_update(
            db,
            request,
            current_user,
            {"status": "error", "hostname": hostname, "message": reason},
            system_id,
            package_names,
        )

    try:
        return _submit_single(
            db,
            request,
            response,
            current_user,
            system_id,
            package_names=package_names,
            security_only=bool(body and body.security_only),
            options=body,
        )
    except HTTPException:
        raise
    except direct_update_service.DirectUpdateError as e:
        _record_failure(str(e))
        raise _direct_update_error(e) from e
    except (SSHConnectionError, ValueError) as e:
        db.rollback()
        _record_failure(str(e))
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        # Only the exception class is recorded: its text can carry host or
        # credential detail that the response also withholds.
        db.rollback()
        _record_failure(f"Update failed: {type(e).__name__}")
        raise internal_error(e, context="applying updates", logger=logger) from e


@router.get("/history/all", response_model=Dict[str, Any])
def list_all_history(
    limit: int = Query(50, ge=1, le=200, description="Results per page"),
    offset: int = Query(0, ge=0, description="Results offset"),
    scope_type: Optional[str] = Query(
        None, description="Cohort scope: all|system|group|smart_group"
    ),
    scope_id: Optional[int] = Query(
        None, description="Scope target id for group/smart_group/system scopes"
    ),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List package operation history across the caller's fleet scope, optionally
    narrowed to a static group or smart group."""
    system_ids = _resolve_scope(db, current_user, scope_type, scope_id)
    try:
        service = PackageService(db)
        return service.get_history(
            limit=limit,
            offset=offset,
            system_ids=system_ids,
        )
    except Exception as e:
        raise internal_error(e, context="listing history", logger=logger) from e


@router.get(
    "/history/{system_id}",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access())],
)
def list_system_history(
    system_id: int = Path(..., description="The ID of the system"),
    limit: int = Query(50, ge=1, le=200, description="Results per page"),
    offset: int = Query(0, ge=0, description="Results offset"),
    current_user: User = Depends(get_current_user),  # pylint:disable=unused-argument
    db: Session = Depends(get_db),
):
    """List package operation history for a specific system."""
    system = db.query(System).filter(System.id == system_id).first()
    if not system:
        raise HTTPException(status_code=404, detail="System not found")

    try:
        service = PackageService(db)
        return service.get_history(system_id=system_id, limit=limit, offset=offset)
    except Exception as e:
        raise internal_error(e, context="listing history", logger=logger) from e
