"""Rules for a job's cron timer, and the hand-off to the scheduler.

Job mutation code and the scheduler both build on this module, so that the
mutation code does not import the scheduler.
"""

import logging
from typing import Callable, Dict, Optional

from apscheduler.triggers.cron import CronTrigger

from ..db.models import Job

logger = logging.getLogger(__name__)

# Job statuses under which a recurring job keeps a cron timer. ``running`` is
# included because a run is transient: the job needs its timer when it ends.
TIMER_STATUSES = ("scheduled", "completed", "running")

_hooks: Dict[str, Callable[..., None]] = {}


def cron_trigger(expression: str) -> CronTrigger:
    """The trigger a job schedule is registered with. Raises ``ValueError``
    for an expression the scheduler cannot run."""
    return CronTrigger.from_crontab(expression, timezone="UTC")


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
