"""Third-party update discovery routes.

* ``GET /candidates`` and ``GET /systems/{id}/candidates``: update candidates
  with installed and offered revisions, repository and channel, observation
  time, holds and pins, metadata freshness and whether each may be selected.
* ``GET /origins/observed``: repositories the fleet's candidates come from, with
  their trust state.
* ``GET|POST /origins/trusted``, ``PATCH|DELETE /origins/trusted/{id}``: the
  operator's trusted repositories. Only an administrator changes them.
* ``GET /mappings``, ``GET /mappings/{id}``: application mappings and their
  four separately reported capabilities.
* ``GET /systems/{id}/applications``: mapped applications detected on a host.
* ``POST /systems/{id}/validate``: check one explicit candidate the way
  dispatch will, without changing anything.

Mounted at ``/third-party-updates``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from sqlalchemy.orm import Session

from app.api.schemas.third_party_updates import (
    CandidateValidationRequest,
    TrustedOriginCreate,
    TrustedOriginRead,
    TrustedOriginUpdate,
)
from app.core.auth import get_current_user, require_role, require_system_access
from app.db.models import Package, System, User
from app.db.session import get_db
from app.services import application_mapping_service as mappings
from app.services import third_party_update_service as discovery
from app.services import update_origin_service as origins
from app.services.access_authorization_service import resolve_package_scope_ids

router = APIRouter(tags=["third-party-updates"], redirect_slashes=False)


def _actor(user: User, request: Optional[Request]) -> Dict[str, Any]:
    ip = request.client.host if request is not None and request.client else None
    return {
        "user_id": user.id,
        "username": getattr(user, "username", None),
        "ip": ip,
    }


def _scope(db: Session, user: User, scope_type: Optional[str], scope_id: Optional[int]):
    try:
        return resolve_package_scope_ids(db, user, scope_type, scope_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _trust_error(exc: origins.OriginTrustError) -> HTTPException:
    code = {
        "not_found": status.HTTP_404_NOT_FOUND,
        "conflict": status.HTTP_409_CONFLICT,
    }.get(exc.code, status.HTTP_422_UNPROCESSABLE_ENTITY)
    return HTTPException(status_code=code, detail=str(exc))


@router.get("/candidates", response_model=Dict[str, Any])
def list_candidates(
    scope_type: Optional[str] = Query(
        None, description="Cohort scope: all|system|group|smart_group"
    ),
    scope_id: Optional[int] = Query(None),
    governed_only: bool = Query(
        False,
        description="Only candidates a trusted origin or an application mapping names",
    ),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Any:
    system_ids = _scope(db, current_user, scope_type, scope_id)
    return discovery.list_candidates(
        db,
        system_ids=system_ids,
        governed_only=governed_only,
        limit=limit,
        offset=offset,
    )


@router.get("/origins/observed", response_model=List[Dict[str, Any]])
def list_observed_origins(
    scope_type: Optional[str] = Query(None),
    scope_id: Optional[int] = Query(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Any:
    system_ids = _scope(db, current_user, scope_type, scope_id)
    return discovery.observed_origins(db, system_ids=system_ids)


@router.get("/origins/trusted", response_model=List[TrustedOriginRead])
def list_trusted_origins(
    current_user: User = Depends(get_current_user),  # pylint: disable=unused-argument
    db: Session = Depends(get_db),
) -> Any:
    return [origins.trust_to_read(row) for row in origins.list_trusts(db)]


@router.post(
    "/origins/trusted",
    response_model=TrustedOriginRead,
    status_code=status.HTTP_201_CREATED,
)
def create_trusted_origin(
    body: TrustedOriginCreate,
    request: Request,
    current_user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    try:
        row = origins.create_trust(
            db,
            label=body.label,
            package_manager=body.package_manager,
            origin=body.origin,
            channels=body.channels,
            enabled=body.enabled,
            allow_installed_origin_change=body.allow_installed_origin_change,
            notes=body.notes,
            actor=_actor(current_user, request),
        )
    except origins.OriginTrustError as exc:
        raise _trust_error(exc) from exc
    return origins.trust_to_read(row)


@router.patch("/origins/trusted/{trust_id}", response_model=TrustedOriginRead)
def update_trusted_origin(
    body: TrustedOriginUpdate,
    request: Request,
    trust_id: int = Path(..., ge=1),
    current_user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    try:
        row = origins.update_trust(
            db,
            trust_id,
            changes=body.model_dump(exclude_unset=True),
            actor=_actor(current_user, request),
        )
    except origins.OriginTrustError as exc:
        raise _trust_error(exc) from exc
    return origins.trust_to_read(row)


@router.delete("/origins/trusted/{trust_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_trusted_origin(
    request: Request,
    trust_id: int = Path(..., ge=1),
    current_user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> None:
    try:
        origins.delete_trust(db, trust_id, actor=_actor(current_user, request))
    except origins.OriginTrustError as exc:
        raise _trust_error(exc) from exc


@router.get("/mappings", response_model=List[Dict[str, Any]])
def list_application_mappings(
    current_user: User = Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    return [mappings.mapping_summary(doc) for doc in mappings.list_mappings()]


@router.get("/mappings/{mapping_id}", response_model=Dict[str, Any])
def get_application_mapping(
    mapping_id: str = Path(..., max_length=64),
    current_user: User = Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    doc = mappings.get_mapping(mapping_id)
    if doc is None:
        raise HTTPException(status_code=404, detail="Application mapping not found")
    return mappings.mapping_summary(doc)


def _require_system(db: Session, system_id: int) -> System:
    system = db.query(System).filter(System.id == system_id).first()
    if system is None:
        raise HTTPException(status_code=404, detail="System not found")
    return system


@router.get(
    "/systems/{system_id}/candidates",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access())],
)
def list_system_candidates(
    system_id: int = Path(...),
    governed_only: bool = Query(False),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(get_current_user),  # pylint: disable=unused-argument
    db: Session = Depends(get_db),
) -> Any:
    _require_system(db, system_id)
    return discovery.list_candidates(
        db,
        system_id=system_id,
        governed_only=governed_only,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/systems/{system_id}/applications",
    response_model=List[Dict[str, Any]],
    dependencies=[Depends(require_system_access())],
)
def list_system_applications(
    system_id: int = Path(...),
    current_user: User = Depends(get_current_user),  # pylint: disable=unused-argument
    db: Session = Depends(get_db),
) -> Any:
    _require_system(db, system_id)
    by_manager: Dict[str, List[tuple]] = {}
    for pkg in db.query(Package).filter(Package.system_id == system_id):
        manager = origins.package_manager_for_type(pkg.package_type)
        if manager is not None:
            by_manager.setdefault(manager, []).append((pkg.name, pkg.installed_version))
    found: List[Dict[str, Any]] = []
    for doc in mappings.list_mappings():
        for manager, packages in by_manager.items():
            for item in mappings.detect_installations(doc, manager, packages):
                item["capabilities"] = {
                    cap: doc["capabilities"][cap]["status"]
                    for cap in mappings.CAPABILITIES
                }
                found.append(item)
    return found


@router.post(
    "/systems/{system_id}/validate",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access())],
)
def validate_system_candidate(
    body: CandidateValidationRequest,
    system_id: int = Path(...),
    current_user: User = Depends(get_current_user),  # pylint: disable=unused-argument
    db: Session = Depends(get_db),
) -> Any:
    """Read-only check of one explicit candidate against the stored inventory,
    trust, holds and mapping. Dispatch repeats the check and also asks the host."""
    _require_system(db, system_id)
    return discovery.validate_candidate(
        db,
        system_id=system_id,
        name=body.package,
        version=body.version,
        architecture=body.architecture,
        epoch=body.epoch,
    )
