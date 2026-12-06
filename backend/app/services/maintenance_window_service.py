"""
Maintenance window service for checking and managing maintenance windows (PRA-79).

A schedule's weekdays and start/end times are wall-clock values in its
``timezone`` (UTC when absent). A window is open exactly while the local clock
reads inside the configured times: a weekday names the local day the window
starts on, an end earlier than the start runs into the next day, and the end is
exclusive. Across a DST change, times the clock skips never occur and times it
repeats are open both times. A schedule that cannot be evaluated is never open.

The effective check, the next opening and the upcoming list are all derived from
``_occurrence`` so they cannot disagree. Instants are naive UTC.
"""

import json
import logging
from datetime import date, datetime, time, timedelta, timezone
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy.orm import Session

from ..db.models import Group, MaintenanceWindow, System

logger = logging.getLogger(__name__)

_UTC_NAMES = frozenset({"UTC", "Z", "ETC/UTC"})
_DAY_MINUTES = 24 * 60
# Offsets are sampled this far apart when looking for a transition inside a
# window; zone transitions are much further apart than this.
_OFFSET_PROBE = timedelta(hours=6)
# A weekly window recurs within 7 days; the extra week covers an occurrence that
# a DST change skips entirely.
_NEXT_WINDOW_HORIZON_DAYS = 14


# ---------------------------------------------------------------------------
# PRA-281: maintenance-window fleet-scope visibility.
#
# A window targets a single system, a group (its active member systems), or the
# whole fleet ("all"). Visibility is a subset relationship: a scoped caller may
# see/operate a window only when its resolvable target systems are non-empty AND
# entirely in scope. ``target_type='all'`` is tenant-wide and hidden from scoped
# callers; a group with any out-of-scope (or no active) member fails closed.
# ---------------------------------------------------------------------------


def window_target_system_ids(
    db: Session, window: MaintenanceWindow
) -> Optional[Set[int]]:
    """Resolve a window's target systems. ``None`` means tenant-wide ('all')."""
    if window.target_type == "all":
        return None
    if window.target_type == "system":
        return {window.target_id} if window.target_id else set()
    if window.target_type == "group" and window.target_id:
        return {
            row[0]
            for row in db.query(System.id)
            .filter(
                System.group_id == window.target_id,
                System.status == "Active",
            )
            .all()
        }
    return set()


def window_visible_to_scope(
    db: Session, window: MaintenanceWindow, scope: Optional[Set[int]]
) -> bool:
    """Whether a maintenance window is visible/operable in the caller's scope.

    Admin (``scope is None``) → always. ``target_type='all'`` → hidden for scoped
    callers (tenant-wide). Otherwise the resolved target systems must be non-empty
    and entirely in scope (fail closed for out-of-scope/mixed/empty groups)."""
    if scope is None:
        return True
    ids = window_target_system_ids(db, window)
    if ids is None:  # tenant-wide 'all'
        return False
    return bool(ids) and ids.issubset(scope)


def _parse_schedule(schedule_json: str) -> Optional[Dict[str, Any]]:
    """Parse the schedule JSON string."""
    try:
        return (
            json.loads(schedule_json)
            if isinstance(schedule_json, str)
            else schedule_json
        )
    except (json.JSONDecodeError, TypeError):
        return None


class _Calendar(NamedTuple):
    """An evaluable schedule. Minutes are counted from local midnight."""

    zone: Optional[ZoneInfo]  # None means UTC
    days: List[Any]
    start_minutes: int
    end_minutes: int
    start_time: str
    end_time: str


def _parse_minutes(value: Any) -> Optional[int]:
    """Minutes after midnight for ``HH:MM``; ``24:00`` is the end of the day."""
    try:
        hours, minutes = map(int, value.split(":"))
    except (ValueError, AttributeError):
        return None
    total = hours * 60 + minutes
    if hours < 0 or not 0 <= minutes <= 59 or total > _DAY_MINUTES:
        return None
    return total


def _calendar(window: MaintenanceWindow) -> Optional[_Calendar]:
    """Read a window's schedule, or ``None`` when it cannot be evaluated."""
    schedule = _parse_schedule(window.schedule)
    if not schedule or not isinstance(schedule, dict):
        return None

    days = schedule.get("day_of_week", [])
    # Both times are required: filling in a missing one would open the window
    # from or until midnight, which nobody configured.
    start_time_str = schedule.get("start_time")
    end_time_str = schedule.get("end_time")
    start_minutes = _parse_minutes(start_time_str)
    end_minutes = _parse_minutes(end_time_str)
    if (
        not isinstance(days, list)
        # JSON true/false compare equal to 1/0 but are not weekdays.
        or any(isinstance(day, bool) for day in days)
        or start_minutes is None
        or end_minutes is None
        or start_minutes == _DAY_MINUTES
        or start_minutes == end_minutes  # empty window
    ):
        return None

    # Records written before time zones were saved carry none: they are UTC.
    # Only an absent, null or empty value means that; 0, false, [] and {} do not.
    name = schedule.get("timezone")
    if name is None or name == "":
        name = "UTC"
    zone = None
    if not isinstance(name, str) or name.strip().upper() not in _UTC_NAMES:
        try:
            zone = ZoneInfo(name.strip())
        except (AttributeError, OSError, ValueError, ZoneInfoNotFoundError):
            # Never fall back to UTC: that would open the window at other times.
            logger.warning(
                "Maintenance window %s has an unknown time zone %r; treating it "
                "as closed",
                window.id,
                name,
            )
            return None

    return _Calendar(
        zone, days, start_minutes, end_minutes, start_time_str, end_time_str
    )


def _utc_offset(zone: Optional[ZoneInfo], instant: datetime) -> timedelta:
    """The zone's offset from UTC at a naive UTC instant."""
    if zone is None:
        return timedelta(0)
    return instant.replace(tzinfo=timezone.utc).astimezone(zone).utcoffset()


def _local_date(zone: Optional[ZoneInfo], instant: datetime) -> date:
    return (instant + _utc_offset(zone, instant)).date()


def _offset_spans(
    zone: Optional[ZoneInfo], first: datetime, last: datetime
) -> List[Tuple[datetime, datetime, timedelta]]:
    """Split ``[first, last)`` (naive UTC) into spans of constant offset."""
    spans = []
    span_start = probe = first
    offset = _utc_offset(zone, first)
    while probe < last:
        following = min(probe + _OFFSET_PROBE, last)
        if _utc_offset(zone, following) != offset:
            low, high = probe, following
            while high - low > timedelta(seconds=1):
                middle = low + timedelta(seconds=(high - low).total_seconds() // 2)
                if _utc_offset(zone, middle) == offset:
                    low = middle
                else:
                    high = middle
            spans.append((span_start, high, offset))
            span_start = following = high
            offset = _utc_offset(zone, high)
        probe = following
    spans.append((span_start, last, offset))
    return spans


def _occurrence(calendar: _Calendar, day: date) -> List[Tuple[datetime, datetime]]:
    """The naive UTC intervals of the window that starts on local ``day``.

    Empty when ``day`` is not a scheduled weekday or the clock skips the whole
    window. More than one interval when the clock repeats part of it."""
    if day.weekday() not in calendar.days:
        return []
    midnight = datetime.combine(day, time())
    wall_start = midnight + timedelta(minutes=calendar.start_minutes)
    wall_end = midnight + timedelta(minutes=calendar.end_minutes)
    if wall_end < wall_start:
        wall_end += timedelta(days=1)

    intervals: List[Tuple[datetime, datetime]] = []
    # A day of margin on each side exceeds any offset from UTC.
    for first, last, offset in _offset_spans(
        calendar.zone, wall_start - timedelta(days=1), wall_end + timedelta(days=1)
    ):
        start = max(first, wall_start - offset)
        end = min(last, wall_end - offset)
        if start >= end:
            continue
        if intervals and intervals[-1][1] == start:
            intervals[-1] = (intervals[-1][0], end)
        else:
            intervals.append((start, end))
    return intervals


def get_windows_for_system(db: Session, system_id: int) -> List[MaintenanceWindow]:
    """Return all applicable maintenance windows for a system."""
    system = db.query(System).filter(System.id == system_id).first()
    if not system:
        return []

    # Direct system match
    windows = (
        db.query(MaintenanceWindow)
        .filter(
            MaintenanceWindow.enabled.is_(True),
            MaintenanceWindow.target_type == "system",
            MaintenanceWindow.target_id == system_id,
        )
        .all()
    )

    # Group match
    if system.group_id:
        group_windows = (
            db.query(MaintenanceWindow)
            .filter(
                MaintenanceWindow.enabled.is_(True),
                MaintenanceWindow.target_type == "group",
                MaintenanceWindow.target_id == system.group_id,
            )
            .all()
        )
        windows.extend(group_windows)

    # "all" type match
    all_windows = (
        db.query(MaintenanceWindow)
        .filter(
            MaintenanceWindow.enabled.is_(True),
            MaintenanceWindow.target_type == "all",
        )
        .all()
    )
    windows.extend(all_windows)

    return windows


def is_in_maintenance_window(
    db: Session, system_id: int, check_time: Optional[datetime] = None
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Check if current time falls within any applicable window.

    Returns (is_in_window, window_details_or_None).
    """
    now = check_time or datetime.utcnow()
    if now.tzinfo is not None:
        now = now.astimezone(timezone.utc).replace(tzinfo=None)
    windows = get_windows_for_system(db, system_id)

    for window in windows:
        calendar = _calendar(window)
        if not calendar:
            continue

        today = _local_date(calendar.zone, now)
        # An overnight window that started yesterday may still be open.
        for day in (today - timedelta(days=1), today):
            if any(start <= now < end for start, end in _occurrence(calendar, day)):
                return True, {
                    "window_id": window.id,
                    "window_name": window.name,
                    "start_time": calendar.start_time,
                    "end_time": calendar.end_time,
                }

    return False, None


def get_next_window(db: Session, system_id: int) -> Optional[Dict[str, Any]]:
    """Return the next upcoming maintenance window start time for a system."""
    now = datetime.utcnow()
    windows = get_windows_for_system(db, system_id)

    next_start = None
    next_window_info = None

    for window in windows:
        calendar = _calendar(window)
        if not calendar:
            continue

        today = _local_date(calendar.zone, now)
        for day_offset in range(-1, _NEXT_WINDOW_HORIZON_DAYS + 1):
            day = today + timedelta(days=day_offset)
            starts = [start for start, _ in _occurrence(calendar, day) if start > now]
            if not starts:
                continue

            if next_start is None or starts[0] < next_start:
                next_start = starts[0]
                next_window_info = {
                    "window_id": window.id,
                    "window_name": window.name,
                    "next_start": next_start.isoformat() + "Z",
                }
            break  # Found the next occurrence for this window

    return next_window_info


def get_upcoming_windows(
    db: Session, days: int = 7, scope_system_ids: Optional[Set[int]] = None
) -> List[Dict[str, Any]]:
    """Return open and upcoming maintenance windows for the next N days.

    ``days`` counts local start dates after today in each window's time zone; a
    window still open from the previous local day is included.

    PRA-281: ``scope_system_ids`` (``None`` = tenant-wide admin) restricts the
    result to windows visible in the caller's fleet scope, and non-visible windows
    are skipped BEFORE their target hostname/group name is resolved."""
    now = datetime.utcnow()
    windows = (
        db.query(MaintenanceWindow).filter(MaintenanceWindow.enabled.is_(True)).all()
    )

    upcoming = []
    for window in windows:
        if scope_system_ids is not None and not window_visible_to_scope(
            db, window, scope_system_ids
        ):
            continue
        calendar = _calendar(window)
        if not calendar:
            continue

        # Resolve target name
        target_name = "All Systems"
        if window.target_type == "system" and window.target_id:
            system = db.query(System).filter(System.id == window.target_id).first()
            target_name = system.hostname if system else f"System #{window.target_id}"
        elif window.target_type == "group" and window.target_id:
            group = db.query(Group).filter(Group.id == window.target_id).first()
            target_name = group.name if group else f"Group #{window.target_id}"

        today = _local_date(calendar.zone, now)
        for day_offset in range(-1, days + 1):
            for start, end in _occurrence(calendar, today + timedelta(days=day_offset)):
                if end <= now:
                    continue

                upcoming.append(
                    {
                        "window_id": window.id,
                        "window_name": window.name,
                        "target_type": window.target_type,
                        "target_name": target_name,
                        "start": start.isoformat() + "Z",
                        "end": end.isoformat() + "Z",
                    }
                )

    upcoming.sort(key=lambda x: x["start"])
    return upcoming
