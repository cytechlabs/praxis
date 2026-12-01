"""Publisher advisory feed routes.

Operator surface over the scheduled advisory refresh:

* ``GET ""`` - every feed with freshness, schedule, counts and last result.
* ``GET "/runs"`` - recent refresh attempts, newest first.
* ``GET "/{source_kind}"`` - one feed.
* ``PUT "/{source_kind}"`` - enable, schedule and scope a feed (admin).
* ``POST "/{source_kind}/sync"`` - "Sync now" (admin or maintainer). The
  refresh runs in the background; a refresh already running is reported, not
  duplicated.

Mounted at ``/patch/advisories/feeds`` and included before the advisory router
so the literal segments are never read as an advisory id.
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.schemas.patch_advisory_feeds import (
    FeedConfigUpdate,
    FeedListRead,
    FeedRunRead,
    FeedSourceRead,
    FeedSyncResponse,
)
from app.core.auth import get_current_user, require_role
from app.db.session import get_db
from app.services.advisory_feeds import sync as feed_sync
from app.services.advisory_feeds.common import is_offline_mode
from app.services.patch_advisory_service import VALID_SOURCE_KINDS

router = APIRouter(tags=["patch-advisory-feeds"], redirect_slashes=False)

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
    if kind not in VALID_SOURCE_KINDS:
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
