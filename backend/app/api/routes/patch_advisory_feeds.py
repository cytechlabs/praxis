"""Publisher advisory feed routes.

Operator surface over the scheduled advisory refresh:

* ``GET ""`` - every feed with freshness, schedule, counts and last result.
* ``GET "/runs"`` - recent refresh attempts, newest first.
* ``GET "/{source_kind}"`` - one feed.
* ``PUT "/{source_kind}"`` - enable, schedule and scope a feed (admin).
* ``POST "/{source_kind}/sync"`` - "Sync now" (admin or maintainer). The
  refresh runs in the background; a refresh already running is reported, not
  duplicated.
* ``POST "/{source_kind}/import"`` - load a CISA KEV catalog or CVE records from
  a file, with no network (admin or maintainer). It uses the refresh path, so
  provenance, bounds and audit are the same.

Mounted at ``/patch/advisories/feeds`` and included before the advisory router
so the literal segments are never read as an advisory id.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.api.schemas.patch_advisory_feeds import (
    FeedConfigUpdate,
    FeedImportResponse,
    FeedListRead,
    FeedRunRead,
    FeedSourceRead,
    FeedSyncResponse,
)
from app.core.auth import get_current_user, require_role
from app.db.session import get_db
from app.services.advisory_feeds import sync as feed_sync
from app.services.advisory_feeds.common import MIB, FeedParseError, is_offline_mode

router = APIRouter(tags=["patch-advisory-feeds"], redirect_slashes=False)

# The largest file an import accepts, by source. The body is bounded while it is
# read, before any of it is parsed.
IMPORT_LIMITS = {"cisa_kev": 32 * MIB, "cve_list_v5": 32 * MIB}

# Indirection so tests can observe a queued refresh without a real publisher.
start_background_sync = feed_sync.run_sync_in_background


def _actor_ip(request: Optional[Request]) -> Optional[str]:
    if request is None or request.client is None:
        return None
    return request.client.host


def _run_to_read(run, source_kind: Optional[str]) -> dict:
    return {
        "id": run.id,
        "source_id": run.source_id,
        "source_kind": source_kind,
        "trigger": run.trigger,
        "status": run.status,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "source_timestamp": run.source_timestamp,
        "revision": run.revision,
        "imported_count": run.imported_count,
        "refreshed_count": run.refreshed_count,
        "unchanged_count": run.unchanged_count,
        "withdrawn_count": run.withdrawn_count,
        "error_count": run.error_count,
        "bytes_fetched": run.bytes_fetched,
        "error": run.error,
        "details": run.details,
    }


def _require_kind(kind: str) -> str:
    if kind not in feed_sync.FEED_SOURCE_KINDS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"unknown feed {kind!r}",
        )
    return kind


@router.get("", response_model=FeedListRead)
def list_feeds(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    sources = [feed_sync.source_status(db, s) for s in feed_sync.ensure_sources(db)]
    return {"offline": is_offline_mode(), "sources": sources}


@router.get("/runs", response_model=list[FeedRunRead])
def list_feed_runs(
    source_kind: Optional[str] = None,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    if source_kind is not None:
        _require_kind(source_kind)
    if not 1 <= limit <= 200:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="limit must be 1..200",
        )
    kinds = {s.id: s.source_kind for s in feed_sync.ensure_sources(db)}
    return [
        _run_to_read(run, kinds.get(run.source_id))
        for run in feed_sync.list_runs(db, source_kind, limit)
    ]


@router.get("/{source_kind}", response_model=FeedSourceRead)
def get_feed(
    source_kind: str,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    _require_kind(source_kind)
    return feed_sync.source_status(db, feed_sync.get_source(db, source_kind))


@router.put("/{source_kind}", response_model=FeedSourceRead)
def configure_feed(
    source_kind: str,
    body: FeedConfigUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin")),
) -> Any:
    _require_kind(source_kind)
    try:
        source = feed_sync.configure_source(
            db,
            source_kind,
            enabled=body.enabled,
            interval_hours=body.interval_hours,
            scope=body.scope,
            actor_user_id=current_user.id,
            actor_username=getattr(current_user, "username", None),
            actor_ip=_actor_ip(request),
        )
    except feed_sync.FeedConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    return feed_sync.source_status(db, source)


@router.post(
    "/{source_kind}/sync",
    response_model=FeedSyncResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def sync_feed_now(
    source_kind: str,
    request: Request,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Any:
    _require_kind(source_kind)
    try:
        source = feed_sync.precheck_manual(db, source_kind)
    except feed_sync.FeedBlocked as exc:
        if exc.code == "offline":
            # Record the skipped attempt so the offline state is visible in the
            # run history and the audit trail.
            feed_sync.run_sync(
                db,
                source_kind,
                trigger="manual",
                actor_user_id=current_user.id,
                actor_username=getattr(current_user, "username", None),
                actor_ip=_actor_ip(request),
            )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=str(exc)
        ) from exc
    running = feed_sync.running_run(db, source)
    if running is not None:
        return {
            "accepted": False,
            "already_running": True,
            "source_kind": source_kind,
            "run_id": running.id,
        }
    background.add_task(
        start_background_sync,
        source_kind,
        trigger="manual",
        actor_user_id=current_user.id,
        actor_username=getattr(current_user, "username", None),
        actor_ip=_actor_ip(request),
    )
    return {
        "accepted": True,
        "already_running": False,
        "source_kind": source_kind,
        "run_id": None,
    }


async def _read_bounded_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length", "")
    if not declared.isdigit():
        raise HTTPException(
            status_code=status.HTTP_411_LENGTH_REQUIRED,
            detail="the import must declare its size",
        )
    if int(declared) > limit:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"the import is larger than {limit // MIB} MiB",
        )
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > limit:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"the import is larger than {limit // MIB} MiB",
            )
    return bytes(body)


def _import_document(db: Session, source_kind: str, body: bytes, actor: dict) -> dict:
    try:
        document = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="the import is not valid JSON",
        ) from exc
    try:
        result = feed_sync.run_import(db, source_kind, document, **actor)
    except (FeedParseError, feed_sync.FeedConfigError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    if result.already_running:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="a refresh or import of this source is already running",
        )
    if result.status == "failed":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=result.error or "the import failed",
        )
    return {
        "source_kind": source_kind,
        "status": result.status,
        "run_id": result.run_id,
        "imported": result.imported,
        "refreshed": result.refreshed,
        "unchanged": result.unchanged,
        "withdrawn": result.withdrawn,
        "errors": result.errors,
    }


@router.post("/{source_kind}/import", response_model=FeedImportResponse)
async def import_feed_document(
    source_kind: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Any:
    """Load a document with no network: the KEV catalog JSON for ``cisa_kev``,
    or CVE records (one record, a list, or ``{"records": [...]}``) for
    ``cve_list_v5``. Works with the feed disabled and in offline mode."""
    _require_kind(source_kind)
    if source_kind not in IMPORT_LIMITS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="this feed is imported through Import advisories",
        )
    body = await _read_bounded_body(request, IMPORT_LIMITS[source_kind])
    actor = {
        "actor_user_id": current_user.id,
        "actor_username": getattr(current_user, "username", None),
        "actor_ip": _actor_ip(request),
    }
    return await run_in_threadpool(_import_document, db, source_kind, body, actor)
