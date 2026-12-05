"""Pydantic schemas for publisher advisory feeds.

Pydantic V1 syntax (``orm_mode``; ``@validator`` without ``@classmethod`` per
``feedback_pydantic_validators.md``).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, validator


class FeedFreshnessRead(BaseModel):
    """Freshness derived from the last successful refresh, not from run records."""

    state: str
    stale_after_hours: int
    deadline_at: Optional[datetime] = None
    overdue: bool = False
    stale_since: Optional[datetime] = None
    recovered_at: Optional[datetime] = None
    changed_at: Optional[datetime] = None


class FeedScheduleRead(BaseModel):
    expected_every_hours: int
    next_expected_at: Optional[datetime] = None
    last_attempt_at: Optional[datetime] = None


class FeedCountsRead(BaseModel):
    advisories: int
    withdrawn: int


class FeedSourceRead(BaseModel):
    source_kind: str
    label: str
    publisher: str
    format: str
    enabled: bool
    interval_hours: int
    scope: Dict[str, Any]
    offline: bool
    freshness: FeedFreshnessRead
    schedule: FeedScheduleRead
    last_success_at: Optional[datetime] = None
    last_source_timestamp: Optional[datetime] = None
    last_revision: Optional[str] = None
    last_status: Optional[str] = None
    last_error: Optional[str] = None
    counts: FeedCountsRead
    coverage: Optional[Dict[str, Any]] = None
    backlog: int = 0
    running_run_id: Optional[int] = None
    last_run_id: Optional[int] = None


class FeedConfigUpdate(BaseModel):
    """Operator configuration. Only supplied fields change."""

    enabled: Optional[bool] = None
    interval_hours: Optional[int] = None
    scope: Optional[Dict[str, Any]] = None

    @validator("interval_hours")
    def _interval_range(cls, v):  # noqa: N805
        if v is not None and not 1 <= v <= 168:
            raise ValueError("interval_hours must be from 1 to 168")
        return v


class FeedRunRead(BaseModel):
    id: int
    source_id: int
    source_kind: Optional[str] = None
    trigger: str
    status: str
    started_at: datetime
    finished_at: Optional[datetime] = None
    source_timestamp: Optional[datetime] = None
    revision: Optional[str] = None
    imported_count: int
    refreshed_count: int
    unchanged_count: int
    withdrawn_count: int
    error_count: int
    bytes_fetched: int
    error: Optional[str] = None
    details: Optional[Dict[str, Any]] = None

    class Config:
        orm_mode = True


class FeedSyncResponse(BaseModel):
    """Result of a manual refresh request. The refresh runs in the background."""

    accepted: bool
    already_running: bool
    source_kind: str
    run_id: Optional[int] = None


class FeedImportResponse(BaseModel):
    """Result of loading a document without the network."""

    source_kind: str
    status: str
    run_id: Optional[int] = None
    imported: int
    refreshed: int
    unchanged: int
    withdrawn: int
    errors: int


class FeedListRead(BaseModel):
    offline: bool
    sources: List[FeedSourceRead]
