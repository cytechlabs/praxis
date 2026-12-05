"""A feed source's freshness, derived from its configuration and last success.

A leaf module shared by the refresh orchestrator and every reader of feed state.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Optional

from ...db.models import PatchAdvisoryFeedSource

# A source is stale once this many intervals pass without a successful refresh.
FRESHNESS_GRACE_FACTOR = 2


def stale_after(source: PatchAdvisoryFeedSource) -> timedelta:
    return timedelta(hours=source.interval_hours * FRESHNESS_GRACE_FACTOR)


def freshness_deadline(source: PatchAdvisoryFeedSource) -> Optional[datetime]:
    """When the source becomes stale if no refresh succeeds first."""
    if not source.enabled:
        return None
    # A feed that has never succeeded is anchored at the moment it was enabled.
    # That anchor never moves (a state change must not restart the clock), so the
    # feed stays stale from its first missed deadline until a refresh succeeds.
    anchor = (
        source.last_success_at
        or source.enabled_at
        or source.freshness_changed_at
        or source.config_updated_at
        or source.created_at
    )
    return anchor + stale_after(source) if anchor else None


def derive_freshness(source: PatchAdvisoryFeedSource, now: datetime) -> str:
    """``disabled``, ``never``, ``fresh`` or ``stale``. Pure: depends only on
    configuration and ``last_success_at``, never on run records."""
    if not source.enabled:
        return "disabled"
    deadline = freshness_deadline(source)
    if deadline is not None and now > deadline:
        return "stale"
    return "fresh" if source.last_success_at else "never"
