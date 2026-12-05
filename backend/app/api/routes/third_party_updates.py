"""Third-party update discovery routes.

* ``GET /candidates`` and ``GET /systems/{id}/candidates``: update candidates
  with installed and offered revisions, repository and channel, observation
  time, holds and pins, metadata freshness and whether each may be selected.
* ``GET /origins/observed``: repositories the fleet's candidates come from, with
  their trust state.
* ``GET|POST /origins/trusted``, ``PATCH|DELETE /origins/trusted/{id}``: the
  operator's trusted repositories. Only an administrator changes them.
* ``GET /applications/{mapping_id}/hosts``: per-host installed, offered and fixed
  versions for one application, excluded components and unobserved coverage.
* ``GET /mappings``, ``GET /mappings/{id}``: application mappings and their
  four separately reported capabilities.
* ``GET /systems/{id}/applications``: mapped applications detected on a host,
  with the product assessment, verification state and installation coverage
  where the mapping has an assessor. Components the mapping excludes are listed
  as such.
* ``POST /systems/{id}/applications/{mapping_id}/verify``: read-only check on the
  host that the updated application runs the installed version and is healthy.
* ``POST /systems/{id}/applications/{mapping_id}/host-check``: the read-only
  checks an offered application update depends on, including the comparison of
  the installed files with the vendor's authenticated artifact where the
  product makes it. The backend fetches that artifact while the request waits.
  A caller that names the request with ``operation_id`` can read its outcome
  from ``GET .../host-check/operation`` if the answer does not reach it.
* ``GET /release-notices``: the official vendor release notices held and how
  current they are.
* ``POST /release-notices/gitlab/import`` and ``POST /release-notices/gitlab/fetch``:
  load the vendor's patch release feed from a document or from the official
  URL. Administrators and maintainers only; every load is audited.
* ``POST /systems/{id}/validate``: check one explicit candidate the way
  dispatch will, without changing anything.

Mounted at ``/third-party-updates``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.api.schemas.third_party_updates import (
    CandidateValidationRequest,
    TrustedOriginCreate,
    TrustedOriginRead,
    TrustedOriginUpdate,
)
from app.core.auth import (
    get_current_user,
    get_user_roles,
    require_role,
    require_system_access,
)
from app.db.models import System, User
from app.db.session import get_db
from app.services import application_mapping_service as mappings
from app.services import patch_execution_dispatch_service as dispatch
from app.services import third_party_update_service as discovery
from app.services import tracked_operation_service as tracked
from app.services import update_origin_service as origins
from app.services import vendor_release_notice_service as release_notices
from app.services.access_authorization_service import resolve_package_scope_ids
from app.services.advisory_feeds.common import FeedError

router = APIRouter(tags=["third-party-updates"], redirect_slashes=False)


def _actor(user: User, request: Optional[Request]) -> Dict[str, Any]:
    ip = request.client.host if request is not None and request.client else None
    return {
        "user_id": user.id,
        "username": getattr(user, "username", None),
        "ip": ip,
    }


VERIFY_ROLES = ("admin", "maintainer")


def _host_check_key(system_id: int, mapping_id: str) -> Tuple[str, int, str]:
    return ("host_check", system_id, mapping_id)


def _mark_running_checks(system_id: int, items: List[Dict[str, Any]]) -> None:
    """Name a host check that is still running, so that a page opened meanwhile
    follows it instead of asking for another. Only to those who may run one."""
    for item in items:
        shown = (item.get("assessment") or {}).get("host_check")
        if shown is None or not item.get("can_verify"):
            continue
        running = tracked.running_id(_host_check_key(system_id, item["mapping_id"]))
        if running:
            shown["running_operation"] = running


def _mark_verifiable(items: List[Dict[str, Any]], user: User) -> None:
    """Say, per server installation, whether this caller may run the verify
    action and the host check. The hosts listed are already inside the caller's
    fleet scope, so the remaining gate is the global role both routes require."""
    allowed = any(role in VERIFY_ROLES for role in get_user_roles(user))
    for item in items:
        if item.get("role") != "excluded_component":
            item["can_verify"] = allowed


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


async def _bounded_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length", "")
    if not declared.isdigit():
        raise HTTPException(
            status_code=status.HTTP_411_LENGTH_REQUIRED,
            detail="the import must declare its size",
        )
    if int(declared) > limit:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="the import is larger than the allowed size",
        )
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > limit:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="the import is larger than the allowed size",
            )
    return bytes(body)


def _load_notices(db: Session, body: bytes, origin: str, actor: Dict[str, Any]):
    try:
        result = release_notices.import_feed(db, body, origin=origin, actor=actor)
        db.commit()
    except release_notices.NoticeError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    return result


@router.get("/release-notices", response_model=Dict[str, Any])
def release_notice_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    return release_notices.summary(db)


@router.post("/release-notices/gitlab/import", response_model=Dict[str, Any])
async def import_release_notices(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("admin", "maintainer")),
) -> Any:
    """Load the vendor's patch release feed (Atom) from the request body. Works
    with no network access."""
    body = await _bounded_body(request, release_notices.MAX_FEED_BYTES)
    actor = _actor(current_user, request)
    return await run_in_threadpool(
        _load_notices, db, body, release_notices.ORIGIN_IMPORT, actor
    )


@router.post("/release-notices/gitlab/fetch", response_model=Dict[str, Any])
async def fetch_release_notices(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("admin", "maintainer")),
) -> Any:
    """Retrieve the vendor's patch release feed from its official address through
    the guarded fetcher (validated address, no redirects, bounded size)."""
    try:
        body = await run_in_threadpool(release_notices.fetch_official_feed)
    except release_notices.OfflineMode as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=str(exc)
        ) from exc
    except (FeedError, release_notices.NoticeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="the vendor release feed could not be retrieved",
        ) from exc
    actor = _actor(current_user, request)
    return await run_in_threadpool(
        _load_notices, db, body, release_notices.ORIGIN_FETCH, actor
    )


@router.get("/mappings", response_model=List[Dict[str, Any]])
def list_application_mappings(
    current_user: User = Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    return [mappings.mapping_summary(doc) for doc in mappings.list_mappings()]


@router.get("/applications/{mapping_id}/hosts", response_model=Dict[str, Any])
def list_application_hosts(
    mapping_id: str = Path(..., max_length=64),
    scope_type: Optional[str] = Query(None),
    scope_id: Optional[int] = Query(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Any:
    """Hosts running the application in the caller's fleet scope, with installed,
    offered and fixed versions, hosts carrying only excluded components, and the
    installation types the inventory cannot see."""
    system_ids = _scope(db, current_user, scope_type, scope_id)
    report = discovery.fleet_applications(db, mapping_id, system_ids=system_ids)
    if not report:
        raise HTTPException(status_code=404, detail="Application mapping not found")
    for host in report["servers"]:
        _mark_verifiable(host["items"], current_user)
        _mark_running_checks(host["system_id"], host["items"])
    return report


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
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Any:
    system = _require_system(db, system_id)
    items = discovery.describe_applications(db, system)
    _mark_verifiable(items, current_user)
    _mark_running_checks(system_id, items)
    return items


@router.post(
    "/systems/{system_id}/applications/{mapping_id}/host-check",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access("admin", "maintainer"))],
)
def check_system_application_host(
    request: Request,
    system_id: int = Path(...),
    mapping_id: str = Path(..., max_length=64),
    operation_id: Optional[str] = Query(None, pattern=tracked.OPERATION_ID_PATTERN),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Any:
    """Read-only checks on the host of what the offered application update
    depends on. The result is recorded for this installation and pinned offer;
    without a passing one the update stays a guided upgrade."""
    system = _require_system(db, system_id)
    try:
        with tracked.operation(
            _host_check_key(system_id, mapping_id), operation_id
        ) as outcome:
            try:
                checked = discovery.check_application_host(
                    db,
                    system,
                    mapping_id,
                    run=lambda host, argv: dispatch.default_dispatch(db, host, argv),
                    actor=_actor(current_user, request),
                )
            except discovery.VerificationError as exc:
                code = 404 if exc.code == "unsupported" else 409
                raise HTTPException(status_code=code, detail=str(exc)) from exc
            outcome({"state": checked["state"]})
    except tracked.OperationRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return checked


@router.get(
    "/systems/{system_id}/applications/{mapping_id}/host-check/operation",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access("admin", "maintainer"))],
)
def get_system_application_host_check_operation(
    system_id: int = Path(...),
    mapping_id: str = Path(..., max_length=64),
    operation_id: Optional[str] = Query(None, pattern=tracked.OPERATION_ID_PATTERN),
) -> Any:
    """Whether a host check named by its caller is still running, and how it
    ended. Without an id, the check running now, if any."""
    return tracked.status(_host_check_key(system_id, mapping_id), operation_id)


@router.post(
    "/systems/{system_id}/applications/{mapping_id}/verify",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_system_access("admin", "maintainer"))],
)
def verify_system_application(
    request: Request,
    system_id: int = Path(...),
    mapping_id: str = Path(..., max_length=64),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Any:
    """Read-only check on the host that the updated application is running the
    installed version and is healthy. The result is recorded; an installed
    package alone leaves verification pending."""
    system = _require_system(db, system_id)
    try:
        return discovery.verify_application(
            db,
            system,
            mapping_id,
            run=lambda host, argv: dispatch.default_dispatch(db, host, argv),
            actor=_actor(current_user, request),
        )
    except discovery.VerificationError as exc:
        code = 404 if exc.code == "unsupported" else 409
        raise HTTPException(status_code=code, detail=str(exc)) from exc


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
