"""PRA-475: a recurring job fires on the weekdays its saved expression names.

Weekdays follow crontab numbering (0 and 7 are Sunday), which is what the
schedule builder writes and what the stored next run is computed with. Fire
times are read from the trigger the scheduler actually registered, both when a
job is saved and when saved jobs are loaded at startup.
"""

# pylint: disable=redefined-outer-name,protected-access,unused-argument

from datetime import datetime, timedelta, timezone

import pytest
from apscheduler.triggers.cron import CronTrigger
from croniter import croniter

from app.db.models import Job
from app.services.job_service import JobService
from app.services.job_timers import cron_trigger
from app.services.scheduler_service import SchedulerService
from tests.services.test_pra469_job_skip_outcomes import (  # noqa: F401; pylint: disable=unused-import
    host_ops,
    world,
)
from tests.services.test_pra474_scheduler_reconcile import (  # noqa: F401; pylint: disable=unused-import
    _create,
    _saved,
    _timer,
    _update,
    scheduler,
)

# A Sunday just before the run time, a midweek day, and the ends of a year and
# of a leap February.
REFERENCES = [
    datetime(2026, 3, 1, 0, 0, tzinfo=timezone.utc),
    datetime(2026, 7, 15, 12, 30, tzinfo=timezone.utc),
    datetime(2026, 12, 31, 23, 59, tzinfo=timezone.utc),
    datetime(2028, 2, 28, 5, 0, tzinfo=timezone.utc),
]

SUN, MON, TUE, WED, THU, FRI, SAT = range(7)
EVERY_DAY = {SUN, MON, TUE, WED, THU, FRI, SAT}

# Weekday field -> the days it means, stated independently of either parser.
WEEKDAY_FIELDS = {
    "0": {SUN},
    "1": {MON},
    "2": {TUE},
    "3": {WED},
    "4": {THU},
    "5": {FRI},
    "6": {SAT},
    "7": {SUN},
    "sun": {SUN},
    "mon": {MON},
    "SAT": {SAT},
    "*": EVERY_DAY,
    "1-5": {MON, TUE, WED, THU, FRI},
    "mon-fri": {MON, TUE, WED, THU, FRI},
    "0-2": {SUN, MON, TUE},
    "5-7": {FRI, SAT, SUN},
    "0-7": EVERY_DAY,
    "sun-thu": {SUN, MON, TUE, WED, THU},
    "fri-sun": {FRI, SAT, SUN},
    "0,6": {SUN, SAT},
    "6,7": {SAT, SUN},
    "mon,wed,fri": {MON, WED, FRI},
    "1-3,sat": {MON, TUE, WED, SAT},
    "*/2": {SUN, TUE, THU, SAT},
    "*/3": {SUN, WED, SAT},
    "*/7": {SUN},
    # An open-ended or Sunday-ending step runs up to day 7, which is Sunday.
    "1/2": {MON, WED, FRI, SUN},
    "1-7/2": {MON, WED, FRI, SUN},
    "1-5/2": {MON, WED, FRI},
    "mon-fri/2": {MON, WED, FRI},
    "mon/2": {MON, WED, FRI, SUN},
}


def _cron_day(moment: datetime) -> int:
    return moment.isoweekday() % 7


def _fires(trigger, start: datetime, count: int = 10) -> list:
    fires, previous, now = [], None, start
    for _ in range(count):
        previous = trigger.get_next_fire_time(previous, now)
        fires.append(previous)
        now = previous + timedelta(seconds=1)
    return fires


def _expected(start: datetime, matches, count: int = 10) -> list:
    """02:30 UTC on each matching date from ``start``, by walking the calendar."""
    day = start.replace(hour=2, minute=30)
    if day < start:
        day += timedelta(days=1)
    found = []
    while len(found) < count:
        if matches(day):
            found.append(day)
        day += timedelta(days=1)
    return found


def _preview(expression: str, start: datetime, count: int = 10) -> list:
    """The next runs as the stored ``next_run`` is computed."""
    cron = croniter(expression, start - timedelta(seconds=1))
    return [cron.get_next(datetime) for _ in range(count)]


def _assert_fires_on(trigger, expression: str, days: set) -> None:
    for start in REFERENCES:
        expected = _expected(start, lambda d: _cron_day(d) in days)
        assert _fires(trigger, start) == expected, (expression, start)
        assert _preview(expression, start) == expected, (expression, start)


@pytest.mark.parametrize("field", WEEKDAY_FIELDS)
def test_trigger_fires_on_the_named_weekdays(field):
    expression = f"30 2 * * {field}"

    _assert_fires_on(cron_trigger(expression), expression, WEEKDAY_FIELDS[field])


@pytest.mark.parametrize("field", ["0", "7", "1-5", "mon", "5-7", "*/2", "*"])
def test_saved_and_reloaded_jobs_fire_on_the_named_weekdays(world, scheduler, field):
    expression = f"30 2 * * {field}"
    job = _create(world, schedule=expression)

    _assert_fires_on(_timer(scheduler, job).trigger, expression, WEEKDAY_FIELDS[field])

    restarted = SchedulerService()
    restarted.start()
    try:
        _assert_fires_on(
            _timer(restarted, job).trigger, expression, WEEKDAY_FIELDS[field]
        )
    finally:
        restarted.scheduler.shutdown(wait=True)

    assert _saved(world, job).schedule == expression


def test_job_stored_before_the_correction_loads_without_a_rewrite(world, scheduler):
    """A row written directly, as an earlier release left it."""
    expression = "30 2 * * 1"
    job = _create(world, is_recurring=False)
    stored = world.db.get(Job, job.id)
    stored.schedule, stored.is_recurring = expression, True
    world.db.commit()
    before = (stored.schedule, stored.next_run, stored.updated_at)

    scheduler.start()

    _assert_fires_on(_timer(scheduler, job).trigger, expression, {MON})
    saved = _saved(world, job)
    assert (saved.schedule, saved.next_run, saved.updated_at) == before


def test_rescheduling_applies_the_new_weekday(world, scheduler):
    job = _create(world, schedule="30 2 * * 1")

    _update(job.id, schedule="30 2 * * 0")

    _assert_fires_on(_timer(scheduler, job).trigger, "30 2 * * 0", {SUN})


@pytest.mark.parametrize("field", ["0", "1", "7", "1-5", "sun", "*/2"])
def test_stored_next_run_matches_the_registered_timer(world, scheduler, field):
    job = _create(world, schedule=f"30 2 * * {field}")
    next_run = _saved(world, job).next_run.replace(tzinfo=timezone.utc)

    fire = _timer(scheduler, job).trigger.get_next_fire_time(
        None, next_run - timedelta(minutes=1)
    )

    assert fire == next_run


@pytest.mark.parametrize(
    "day, matches",
    [
        ("1", lambda d: d.day == 1),
        ("15", lambda d: d.day == 15),
        ("*/10", lambda d: d.day in (1, 11, 21, 31)),
    ],
)
def test_day_of_month_alone_is_unchanged(day, matches):
    trigger = cron_trigger(f"30 2 {day} * *")

    for start in REFERENCES:
        assert _fires(trigger, start) == _expected(start, matches), start


def test_day_of_month_with_a_weekday_still_requires_both():
    """The scheduler intersects the two fields. The stored next run unites them,
    a difference this correction does not change."""
    trigger = cron_trigger("30 2 1-7 * 1")

    for start in REFERENCES:
        assert _fires(trigger, start) == _expected(
            start, lambda d: d.day <= 7 and _cron_day(d) == MON
        ), start


@pytest.mark.parametrize(
    "field", ["8", "1-8", "*/0", "monday", "1,,2", "r", "h", "1#2"]
)
def test_unsupported_weekday_fields_stay_rejected(world, field):
    with pytest.raises(ValueError, match="Invalid cron expression"):
        JobService(world.db)._validate_cron(f"30 2 * * {field}")


# Schedules the next-run parser accepts but that could not be registered as
# written. APScheduler would drop the ``#`` position or the month step, so
# restating their weekdays would start them on dates they do not name.
DORMANT = [
    "30 2 * * 7,sun#2",
    "30 2 * * sun#2,7",
    "30 2 * * */7,sun#2",
    "30 2 * * 1-7,mon#2",
    "30 2 * * 0-7,sun#1",
    "30 2 * * sun-thu,fri-sun#1",
    "30 2 * jan-mar/2 7",
    "30 2 * jan-dec/3 sun-thu",
]

# Named ``#`` schedules that were already registered. APScheduler ignores the
# position, and their timers are left exactly as they were.
LEGACY_NAMED_POSITION = [
    "30 2 * * mon#2",
    "30 2 * * sun#2",
    "30 2 * * 0,sun#2",
    "30 2 * * 1,mon#2",
    "30 2 * * mon-wed#2",
]


def _store(world, expression: str) -> Job:
    """A recurring row written directly, as an earlier release left it."""
    job = _create(world, is_recurring=False)
    stored = world.db.get(Job, job.id)
    stored.schedule, stored.is_recurring = expression, True
    world.db.commit()
    return stored


@pytest.mark.parametrize("expression", DORMANT)
def test_dormant_schedule_cannot_be_saved(world, scheduler, expression):
    assert croniter.is_valid(expression)

    with pytest.raises(ValueError, match="Invalid cron expression"):
        _create(world, schedule=expression)


@pytest.mark.parametrize("expression", DORMANT)
def test_dormant_stored_job_gets_no_timer_on_reload(world, scheduler, expression):
    job = _store(world, expression)

    scheduler.start()

    assert _timer(scheduler, job) is None
    assert _saved(world, job).schedule == expression


@pytest.mark.parametrize("expression", LEGACY_NAMED_POSITION)
def test_registered_named_position_schedule_is_unchanged(world, scheduler, expression):
    before = CronTrigger.from_crontab(expression, timezone="UTC")
    job = _create(world, schedule=expression)
    saved = _timer(scheduler, job).trigger

    restarted = SchedulerService()
    restarted.start()
    try:
        reloaded = _timer(restarted, job).trigger
    finally:
        restarted.scheduler.shutdown(wait=True)

    for start in REFERENCES:
        assert _fires(saved, start) == _fires(before, start), start
        assert _fires(reloaded, start) == _fires(before, start), start


def test_registered_stepped_month_schedule_still_gets_the_right_weekday():
    """The ignored month step is left as it was: January to March, not January
    and March."""
    trigger = cron_trigger("30 2 * jan-mar/2 1")

    for start in REFERENCES:
        assert _fires(trigger, start) == _expected(
            start, lambda d: d.month <= 3 and _cron_day(d) == MON
        ), start
