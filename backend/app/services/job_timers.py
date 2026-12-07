"""Rules for a job's cron timer, and the hand-off to the scheduler.

Job mutation code and the scheduler both build on this module, so that the
mutation code does not import the scheduler.
"""

import logging
import re
from typing import Callable, Dict, Optional

from apscheduler.triggers.cron import CronTrigger
from croniter import croniter

from ..db.models import Job

logger = logging.getLogger(__name__)

# Job statuses under which a recurring job keeps a cron timer. ``running`` is
# included because a run is transient: the job needs its timer when it ends.
TIMER_STATUSES = ("scheduled", "completed", "running")

_hooks: Dict[str, Callable[..., None]] = {}


# A weekday list item: ``*``, a day or a range of days, with an optional step.
_DAY = r"(?:\d+|sun|mon|tue|wed|thu|fri|sat)"
_WEEKDAY_ITEM = re.compile(rf"(?:\*|{_DAY}(?:-{_DAY})?)(?:/\d+)?", re.IGNORECASE)
# A month item naming a month and carrying a step, such as ``jan-mar/2``.
_STEPPED_MONTH_NAME = re.compile(r"[a-z][^,]*/", re.IGNORECASE)
# Indexed by crontab day number.
_DAY_NAMES = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")


def _scheduler_weekdays(field: str) -> str:
    """Restate a crontab weekday field as day names.

    APScheduler numbers weekdays from Monday, while crontab and the stored next
    run number them from Sunday (0 or 7). Each item is expanded with the next
    run's parser and handed over by name.

    A field with any other syntax is returned whole. APScheduler reads ``sun#2``
    as every Sunday, so restating only the items beside it could make a schedule
    it used to refuse start firing.
    """
    items = field.split(",")
    if not all(_WEEKDAY_ITEM.fullmatch(item) for item in items):
        return field
    names = []
    for item in items:
        days = croniter.expand(f"* * * * {item}")[0][4]
        names.extend("*" if day == "*" else _DAY_NAMES[day] for day in days)
    return ",".join(names)


def cron_trigger(expression: str) -> CronTrigger:
    """The trigger a job schedule is registered with, reading weekdays as
    crontab does. Raises ``ValueError`` for an expression the scheduler cannot
    run."""
    fields = expression.split()
    if len(fields) == 5:
        if _STEPPED_MONTH_NAME.search(fields[3]):
            # APScheduler drops this step. A schedule it already refused as
            # written must stay refused, or it would fire in skipped months.
            CronTrigger.from_crontab(expression, timezone="UTC")
        fields[4] = _scheduler_weekdays(fields[4])
    return CronTrigger.from_crontab(" ".join(fields), timezone="UTC")


def timer_inputs(job: Job) -> tuple:
    """What a job's registration depends on. A saved change to any of these ends
    the current registration, even if a later change restores the values."""
    return (bool(job.is_recurring), job.schedule, job.status in TIMER_STATUSES)


def wants_timer(job: Optional[Job]) -> bool:
    """Whether the saved state of ``job`` calls for a cron timer."""
    return bool(
        job is not None
        and job.is_recurring
        and job.schedule
        and job.status in TIMER_STATUSES
    )


def register_reconciler(reconciler: Callable[..., None]) -> None:
    """Set the function that applies a committed job change to the timers. The
    scheduler registers it when it is imported."""
    _hooks["reconcile"] = reconciler


def reconcile_timer(job_id: int, *, replace: bool = False) -> None:
    """Apply a committed job change to the scheduler."""
    reconciler = _hooks.get("reconcile")
    if reconciler is None:
        # No scheduler was loaded, so this process holds no timer to correct.
        # Its startup loads timers from the saved jobs.
        logger.warning("Job %d: no scheduler loaded; timer not updated", job_id)
        return
    reconciler(job_id, replace=replace)
