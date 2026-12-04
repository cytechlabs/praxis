"""Reboot worker health and operator controls for reboot queues.

Mounted at ``/patch/update-executions`` beside the execution routes.

Every control needs the ``admin`` or ``maintainer`` role and fleet scope over
every host of the execution; an execution outside the caller's scope is
reported as not found. The controls themselves, and what each accepts, are in
:mod:`patch_reboot_operator_service` and :mod:`patch_reboot_batch`.
"""

from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.routes.patch_executions import require_execution_scope
from app.api.schemas.patch_reboots import (
    PatchRebootActionResult,
    PatchRebootBatchResult,
    PatchRebootOptionalReasonRequest,
    PatchRebootReasonRequest,
    PatchRebootRescheduleRequest,
    PatchRebootWorkerHealth,
)
from app.core.auth import get_current_user, require_role
from app.db.session import get_db
from app.services import (
    patch_reboot_automation,
    patch_reboot_batch,
    patch_reboot_operator_service,
)
from app.services.access_authorization_service import scoped_system_ids
from app.services.patch_reboot_operator_service import ActionResult, Operator
from app.services.patch_reboot_service import PatchUpdateRebootError

router = APIRouter(redirect_slashes=False)

_OPERATOR_ROLES = ("admin", "maintainer")
_GATE = [Depends(require_execution_scope(*_OPERATOR_ROLES))]


def _operator(request: Request, user: Any) -> Operator:
    return Operator(
        user_id=user.id,
        username=getattr(user, "username", None),
        ip=request.client.host if request.client else None,
    )


def _http_error(exc: PatchUpdateRebootError) -> HTTPException:
    message = str(exc)
    code = (
        status.HTTP_404_NOT_FOUND
        if "not found" in message
        else status.HTTP_422_UNPROCESSABLE_ENTITY
    )
    return HTTPException(status_code=code, detail=message)


def _queue(db: Session, execution_id: int) -> dict:
    return patch_reboot_operator_service.queue_view(db, execution_id)


def _row_control(
    db: Session, execution_id: int, run: Callable[[], ActionResult]
) -> dict:
    try:
        result = run()
        return {
            "action": result.action,
            "reboot_id": result.reboot_id,
            "state": result.state,
            "hold": result.hold,
            "queue": _queue(db, execution_id),
        }
    except PatchUpdateRebootError as exc:
        raise _http_error(exc) from exc


def _batch_control(db: Session, execution_id: int, run: Callable[[], Any]) -> dict:
    try:
        control = run()
        return {
            "batch": patch_reboot_batch.view(control),
            "queue": _queue(db, execution_id),
        }
    except PatchUpdateRebootError as exc:
        raise _http_error(exc) from exc


@router.get("/reboots/automation", response_model=PatchRebootWorkerHealth)
def get_reboot_worker_health(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    """Whether the background reboot worker is sweeping, when it last did, its
    recent failures, and the work waiting among the hosts the caller can see."""
    return patch_reboot_automation.health(db, scoped_system_ids(db, current_user))


def _batch_route(name: str, change: Callable) -> None:
    def endpoint(
        execution_id: int,
        body: PatchRebootReasonRequest,
        request: Request,
        db: Session = Depends(get_db),
        current_user=Depends(require_role(*_OPERATOR_ROLES)),
    ) -> Any:
        operator = _operator(request, current_user)
        return _batch_control(
            db,
            execution_id,
            lambda: change(
                db,
                execution_id,
                reason=body.reason,
                actor_user_id=operator.user_id,
                actor_username=operator.username,
                actor_ip=operator.ip,
            ),
        )

    endpoint.__doc__ = change.__doc__
    router.add_api_route(
        "/{execution_id}/reboots/" + name,
        endpoint,
        methods=["POST"],
        name=f"{name}_patch_update_execution_reboots",
        response_model=PatchRebootBatchResult,
        dependencies=_GATE,
    )


def _row_route(name: str, control: Callable, body_model: type) -> None:
    def endpoint(
        execution_id: int,
        reboot_id: int,
        body: body_model,
        request: Request,
        db: Session = Depends(get_db),
        current_user=Depends(require_role(*_OPERATOR_ROLES)),
    ) -> Any:
        operator = _operator(request, current_user)
        return _row_control(
            db,
            execution_id,
            lambda: control(db, execution_id, reboot_id, operator, **body.dict()),
        )

    endpoint.__doc__ = control.__doc__
    router.add_api_route(
        "/{execution_id}/reboots/{reboot_id}/" + name,
        endpoint,
        methods=["POST"],
        name=f"{name}_patch_update_execution_reboot",
        response_model=PatchRebootActionResult,
        dependencies=_GATE,
    )


_batch_route("pause", patch_reboot_batch.pause)
_batch_route("resume", patch_reboot_batch.resume)
_batch_route("cancel", patch_reboot_batch.cancel)

_row_route(
    "dispatch", patch_reboot_operator_service.dispatch_now, PatchRebootReasonRequest
)
_row_route("skip", patch_reboot_operator_service.skip, PatchRebootReasonRequest)
_row_route(
    "reschedule",
    patch_reboot_operator_service.reschedule,
    PatchRebootRescheduleRequest,
)
_row_route(
    "verify",
    patch_reboot_operator_service.verify_now,
    PatchRebootOptionalReasonRequest,
)
_row_route(
    "retry-verification",
    patch_reboot_operator_service.retry_verification,
    PatchRebootReasonRequest,
)
_row_route("reset", patch_reboot_operator_service.reset, PatchRebootReasonRequest)
_row_route(
    "recheck-evidence",
    patch_reboot_operator_service.recheck_evidence,
    PatchRebootOptionalReasonRequest,
)
_row_route(
    "acknowledge",
    patch_reboot_operator_service.acknowledge,
    PatchRebootReasonRequest,
)
