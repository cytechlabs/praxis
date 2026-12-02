"""Per-host patch findings, inventory recheck and potential-match review.

* ``GET "/{system_id}/patch-findings"`` - the host's findings, ranked, with the
  explanation of each score, its next action, remediation progress and evidence.
* ``POST "/{system_id}/patch-findings/recheck"`` - ask for a fresh package
  inventory through the normal scan; applicability and the finding timeline are
  recomputed from it.
* ``POST "/{system_id}/patch-findings/reviews"`` - record a reasoned review of a
  potentially vulnerable finding, bound to the evidence digest and the review the
  operator was shown. A request against evidence that has since changed, or over
  a review recorded meanwhile, is rejected as stale (409). A review annotates; it
  never marks a package fixed and never authorizes remediation.

Mounted at ``/systems``. Reads need fleet scope on the host; the two actions
also need the admin or maintainer role.
"""

from __future__ import annotations

import logging
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.api.schemas.patch_findings import FindingReviewRequest
from app.core.api_errors import internal_error
from app.core.auth import get_current_user, require_role, require_system_access
from app.db.models import System
from app.db.session import get_db
from app.services import patch_finding_review_service as reviews
from app.services import patch_findings_service as findings
from app.services.access_authorization_service import scoped_system_ids
from app.services.package_service import PackageService
from app.services.ssh_service import SSHConnectionError

logger = logging.getLogger(__name__)

router = APIRouter(tags=["system-patch-findings"], redirect_slashes=False)


def _require_system(db: Session, system_id: int) -> System:
    system = db.query(System).filter(System.id == system_id).first()
    if system is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="System not found"
        )
    return system


def _actor_ip(request: Request) -> Any:
    return request.client.host if request.client else None


@router.get(
    "/{system_id}/patch-findings",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access())],
)
def get_host_findings(
    system_id: int,
    response: Response,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    _require_system(db, system_id)
    response.headers["Cache-Control"] = "private, no-store"
    return findings.host_view(
        db, system_id, viewer_scope=scoped_system_ids(db, current_user)
    )


@router.post(
    "/{system_id}/patch-findings/recheck",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access("admin", "maintainer"))],
)
def recheck_host_inventory(
    system_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Any:
    """Collect the host's packages again, then report its findings as they now
    stand. A scan that could not run leaves the previous evidence as it was and
    says so."""
    _require_system(db, system_id)
    try:
        scan = PackageService(db).scan_packages(system_id, refresh=True)
    except (SSHConnectionError, ValueError) as exc:
        reviews.record_recheck(
            db,
            system_id=system_id,
            scan_status="failed",
            actor_user_id=current_user.id,
            actor_username=getattr(current_user, "username", None),
            actor_ip=_actor_ip(request),
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    except Exception as exc:
        raise internal_error(
            exc, context="rechecking host inventory", logger=logger
        ) from exc
    scan_status = str(scan.get("status") or "unknown")
    reviews.record_recheck(
        db,
        system_id=system_id,
        scan_status=scan_status,
        actor_user_id=current_user.id,
        actor_username=getattr(current_user, "username", None),
        actor_ip=_actor_ip(request),
    )
    view = findings.host_view(
        db, system_id, viewer_scope=scoped_system_ids(db, current_user)
    )
    return {
        "scan": {
            "status": scan_status,
            "scanned_at": scan.get("scanned_at"),
            "scan_state": scan.get("scan_state"),
            "message": scan.get("message"),
        },
        "host": view["host"],
        "counts": view["counts"],
    }


@router.post(
    "/{system_id}/patch-findings/reviews",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access("admin", "maintainer"))],
)
def review_potential_match(
    system_id: int,
    body: FindingReviewRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Any:
    _require_system(db, system_id)
    try:
        return reviews.record_review(
            db,
            system_id=system_id,
            finding_key=body.finding_key,
            package_name=body.package_name,
            package_arch=body.package_arch or "",
            decision=body.decision,
            reason=body.reason,
            evidence_basis=body.evidence_basis,
            previous_event_id=body.previous_event_id,
            viewer_scope=scoped_system_ids(db, current_user),
            actor_user_id=current_user.id,
            actor_username=getattr(current_user, "username", None),
            actor_ip=_actor_ip(request),
        )
    except reviews.FindingReviewError as exc:
        code = {
            "not_found": status.HTTP_404_NOT_FOUND,
            "not_reviewable": status.HTTP_409_CONFLICT,
            "stale": status.HTTP_409_CONFLICT,
        }.get(exc.code, status.HTTP_422_UNPROCESSABLE_ENTITY)
        raise HTTPException(status_code=code, detail=str(exc)) from exc
