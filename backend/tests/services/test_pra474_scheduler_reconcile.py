"""PRA-474: recurring job timers follow the saved job.

Create, update, pause/resume and delete must leave the in-process APScheduler
timer matching committed state, and a delivery from a timer the saved job no
longer asks for must run nothing. Data is committed through ``SessionLocal``
because reconciliation reads it from its own session.
"""

# pylint: disable=redefined-outer-name,protected-access,unused-argument

import threading
import time
from datetime import datetime, timezone

import pytest
from sqlalchemy import text

from app.db.models import Job
from app.db.session import SessionLocal
from app.services import scheduler_service as scheduler_module
from app.services.job_service import JobService
from app.services.scheduler_service import SchedulerService
from tests.services.test_pra469_job_skip_outcomes import (  # noqa: F401; pylint: disable=unused-import
    host_ops,
    world,
)

NIGHTLY = "0 1 * * *"
NOON = "0 12 * * *"


@pytest.fixture
def scheduler(world, monkeypatch):
    """A private, unstarted scheduler in place of the process singleton."""
    service = SchedulerService()
    monkeypatch.setattr(scheduler_module, "scheduler_service", service)
    try:
        yield service
    finally:
        if service.scheduler.running:
            service.scheduler.shutdown(wait=True)
        for job in world.jobs:
            world.db.execute(
                text("DELETE FROM scheduler_job_locks WHERE job_id = :id"),
                {"id": f"user:{job.id}"},
            )
        world.db.commit()


def _create(world, **fields):
    data = {
        "name": f"{world.tag}-api{len(world.jobs)}",
        "job_type": "package_scan",
        "target_type": "system",
        "target_ids": [world.system().id],
        "schedule": NIGHTLY,
        "is_recurring": True,
        **fields,
    }
    created = JobService(world.db).create_job(data, world.user.id)
    job = world.db.get(Job, created["job"]["id"])
    world.jobs.append(job)
    return job


def _registered(world, scheduler, **fields):
    """A saved job whose timer is loaded, as it is after a restart."""
    job = _create(world, **fields)
    scheduler.schedule_job(job)
    return job


def _update(job_id, **data):
    """Update through a separate session, as a request would."""
    db = SessionLocal()
    try:
        JobService(db).update_job(job_id, data, None)
    finally:
        db.close()


def _saved(world, job):
    world.db.expire_all()
    return world.db.get(Job, job.id)


def _timer(scheduler, job):
    return scheduler.scheduler.get_job(f"job_{job.id}")


def _hour(timer):
    start = datetime(2030, 1, 1, tzinfo=timezone.utc)
    return timer.trigger.get_next_fire_time(None, start).hour


def _deliver(timer):
    """Fire a timer captured earlier, as APScheduler would."""
    timer.func(*timer.args)


# ------------------------------------------------------------- reconciliation


def test_create_registers_only_recurring_jobs(world, scheduler):
    recurring = _create(world)
    one_time = _create(world, is_recurring=False)

    assert _hour(_timer(scheduler, recurring)) == 1
    assert _timer(scheduler, one_time) is None


def test_recurrence_off_and_on(world, scheduler):
    job = _registered(world, scheduler)

    _update(job.id, is_recurring=False)
    assert _timer(scheduler, job) is None

    _update(job.id, is_recurring=True)
    assert _hour(_timer(scheduler, job)) == 1


def test_reschedule_replaces_the_timer(world, scheduler):
    job = _registered(world, scheduler)

    _update(job.id, schedule=NOON)

    assert _hour(_timer(scheduler, job)) == 12
    assert len(scheduler.scheduler.get_jobs()) == 1


def test_unrelated_edit_keeps_the_same_timer(world, scheduler):
    job = _registered(world, scheduler)
    before = _timer(scheduler, job)

    _update(job.id, description="edited", schedule=NIGHTLY)

    assert _timer(scheduler, job).trigger is before.trigger


def test_pause_and_resume(world, scheduler):
    job = _registered(world, scheduler)

    _update(job.id, status="paused")
    assert _timer(scheduler, job) is None
    _update(job.id, schedule=NOON)
    assert _timer(scheduler, job) is None

    _update(job.id, status="scheduled")
    assert _hour(_timer(scheduler, job)) == 12


def test_delete_removes_the_timer(world, scheduler):
    job = _registered(world, scheduler)

    JobService(world.db).delete_job(job.id)

    assert _timer(scheduler, job) is None


# ----------------------------------------------------- rollback and bad input


def test_rejected_update_leaves_the_timer_alone(world, scheduler):
    job = _registered(world, scheduler)
    before = _timer(scheduler, job)

    with pytest.raises(ValueError):
        JobService(world.db).update_job(job.id, {"schedule": None}, None)
    world.db.rollback()

    assert _saved(world, job).schedule == NIGHTLY
    assert _timer(scheduler, job).trigger is before.trigger


@pytest.mark.parametrize("mutation", ["update", "delete"])
def test_failed_commit_leaves_the_timer_alone(world, scheduler, monkeypatch, mutation):
    job = _registered(world, scheduler)
    before = _timer(scheduler, job)

    def fail():
        raise RuntimeError("commit failed")

    monkeypatch.setattr(world.db, "commit", fail)
    service = JobService(world.db)
    with pytest.raises(RuntimeError):
        if mutation == "update":
            service.update_job(job.id, {"schedule": NOON}, None)
        else:
            service.delete_job(job.id)
    monkeypatch.undo()
    world.db.rollback()

    assert _saved(world, job).schedule == NIGHTLY
    assert _timer(scheduler, job).args == before.args


# Accepted by the cron validator but not registrable by the scheduler.
@pytest.mark.parametrize("expression", ["@daily", "0 0 1 * * 0", "0 0 * * 1#2"])
def test_unregistrable_schedule_is_rejected(world, scheduler, expression):
    with pytest.raises(ValueError, match="Invalid cron expression"):
        _create(world, schedule=expression)
    job = _registered(world, scheduler)

    with pytest.raises(ValueError, match="Invalid cron expression"):
        _update(job.id, schedule=expression)

    assert _saved(world, job).schedule == NIGHTLY
    assert _hour(_timer(scheduler, job)) == 1


def test_reconcile_failure_does_not_fail_the_saved_change(
    world, scheduler, monkeypatch
):
    job = _registered(world, scheduler)

    def unavailable():
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(scheduler_module, "SessionLocal", unavailable)
    _update(job.id, is_recurring=False)

    assert _saved(world, job).is_recurring is False
    assert _timer(scheduler, job) is None


# ---------------------------------------------------------- obsolete delivery


@pytest.mark.parametrize(
    "change",
    [
        {"is_recurring": False},
        {"schedule": NOON},
        {"status": "paused"},
        None,  # deleted
    ],
    ids=["nonrecurring", "rescheduled", "paused", "deleted"],
)
def test_obsolete_delivery_runs_nothing(world, scheduler, host_ops, change):
    job = _registered(world, scheduler)
    obsolete = _timer(scheduler, job)
    if change is None:
        JobService(world.db).delete_job(job.id)
    else:
        _update(job.id, **change)

    _deliver(obsolete)

    assert host_ops == []
    if change is not None:
        assert world.histories(job) == []


def _claimed(world, job):
    """Whether the durable cooldown for ``job`` has been taken."""
    world.db.rollback()
    return bool(
        world.db.execute(
            text("SELECT count(*) FROM scheduler_job_locks WHERE job_id = :id"),
            {"id": f"user:{job.id}"},
        ).scalar()
    )


def _assert_only_the_replacement_runs(world, scheduler, job, host_ops, obsolete):
    _deliver(obsolete)

    assert host_ops == []
    assert world.histories(job) == []
    assert not _claimed(world, job)

    _deliver(_timer(scheduler, job))

    assert [h.status for h in world.histories(job)] == ["completed"]
    assert len(host_ops) == 1


@pytest.mark.parametrize(
    "changes",
    [
        [{"schedule": NOON}],
        [{"status": "paused"}, {"status": "scheduled"}],
        [{"is_recurring": False}, {"is_recurring": True}],
        [{"schedule": NOON}, {"schedule": NIGHTLY}],
    ],
    ids=["rescheduled", "pause-resume", "disable-enable", "a-b-a"],
)
def test_delivery_from_an_earlier_registration_is_void(
    world, scheduler, host_ops, changes
):
    job = _registered(world, scheduler)
    obsolete = _timer(scheduler, job)
    for change in changes:
        _update(job.id, **change)

    _assert_only_the_replacement_runs(world, scheduler, job, host_ops, obsolete)


@pytest.mark.parametrize(
    "change",
    [{"schedule": NOON}, {"status": "paused"}],
    ids=["rescheduled", "paused"],
)
def test_delivery_during_an_uncommitted_change_takes_no_claim(
    world, scheduler, host_ops, change
):
    job = _registered(world, scheduler)
    obsolete = _timer(scheduler, job)
    written, release = threading.Event(), threading.Event()

    def save():
        db = SessionLocal()
        commit = db.commit

        def held_commit():
            db.flush()  # the change now holds the row, still uncommitted
            written.set()
            release.wait(10)
            commit()

        db.commit = held_commit
        try:
            JobService(db).update_job(job.id, change, None)
        finally:
            db.close()

    writer = threading.Thread(target=save)
    writer.start()
    assert written.wait(10)
    delivery = threading.Thread(target=_deliver, args=(obsolete,))
    delivery.start()
    delivery.join(0.5)
    waited = delivery.is_alive()
    release.set()
    writer.join(10)
    delivery.join(10)

    assert waited
    assert host_ops == []
    assert world.histories(job) == []
    assert not _claimed(world, job)


@pytest.mark.parametrize(
    "change",
    [{"schedule": NOON}, {"status": "paused"}],
    ids=["rescheduled", "paused"],
)
def test_change_cannot_commit_between_the_check_and_the_claim(
    world, scheduler, host_ops, monkeypatch, change
):
    job = _registered(world, scheduler)
    claim = scheduler_module.claim_user_job_tick
    writer = threading.Thread(target=_update, args=(job.id,), kwargs=change)
    blocked = []

    def claim_after_a_change_arrives(job_id):
        writer.start()
        writer.join(0.5)
        blocked.append(writer.is_alive())
        return claim(job_id)

    monkeypatch.setattr(
        scheduler_module, "claim_user_job_tick", claim_after_a_change_arrives
    )
    _deliver(_timer(scheduler, job))
    writer.join(10)

    # The delivery was current when it claimed; the change is ordered after it.
    assert blocked == [True]
    assert [h.status for h in world.histories(job)] == ["completed"]


def test_unrelated_edit_does_not_void_a_queued_delivery(world, scheduler, host_ops):
    job = _registered(world, scheduler)
    queued = _timer(scheduler, job)
    _update(job.id, name=f"{world.tag}-renamed", status="scheduled")

    _deliver(queued)

    assert [h.status for h in world.histories(job)] == ["completed"]


def test_pause_cannot_slip_between_the_check_and_the_start(
    world, scheduler, host_ops, monkeypatch
):
    job = _registered(world, scheduler)
    original = JobService.open_run
    pause = threading.Thread(
        target=_update, args=(job.id,), kwargs={"status": "paused"}
    )
    blocked = []

    def open_run(service, *args, **kwargs):
        pause.start()
        pause.join(0.5)
        blocked.append(pause.is_alive())
        return original(service, *args, **kwargs)

    monkeypatch.setattr(JobService, "open_run", open_run)
    _deliver(_timer(scheduler, job))
    pause.join(10)

    assert blocked == [True]
    assert _saved(world, job).status == "paused"
    assert _timer(scheduler, job) is None


# ----------------------------------------------------- edits during a running job


@pytest.mark.parametrize(
    "change,status,hour",
    [
        ({"status": "paused"}, "paused", None),
        ({"is_recurring": False}, "completed", None),
        ({"schedule": NOON}, "scheduled", 12),
    ],
    ids=["paused", "nonrecurring", "rescheduled"],
)
def test_edit_during_a_run_survives_its_completion(
    world, scheduler, host_ops, change, status, hour
):
    job = _registered(world, scheduler)
    host = world.systems[-1]

    def edit():
        _update(job.id, **change)
        return "success"

    world.outcomes[host.hostname] = edit
    _deliver(_timer(scheduler, job))

    saved = _saved(world, job)
    assert saved.status == status
    if hour is None:
        assert _timer(scheduler, job) is None
    else:
        assert _hour(_timer(scheduler, job)) == hour
        assert saved.next_run.hour == hour


def test_run_of_a_cancelled_status_recurring_job_restores_its_timer(
    world, scheduler, host_ops
):
    job = _registered(world, scheduler)
    _update(job.id, status="cancelled")
    assert _timer(scheduler, job) is None

    world.run(_saved(world, job), manual=True)

    assert _saved(world, job).status == "scheduled"
    assert _timer(scheduler, job) is not None


# ------------------------------------------------------- chaining and restart


def test_current_delivery_still_chains_dependents(world, scheduler, host_ops):
    parent = _registered(world, scheduler)
    child = _create(
        world, is_recurring=False, schedule=None, depends_on_job_id=parent.id
    )

    _deliver(_timer(scheduler, parent))

    assert [h.status for h in world.histories(parent)] == ["completed"]
    assert [h.status for h in world.histories(child)] == ["completed"]


def test_restart_registers_exactly_the_eligible_jobs(world, scheduler, monkeypatch):
    kept = _create(world)
    running = _create(world)
    paused = _create(world)
    one_time = _create(world, is_recurring=False)
    _update(running.id, status="running")
    _update(paused.id, status="paused")

    restarted = SchedulerService()
    monkeypatch.setattr(restarted.scheduler, "start", lambda: None)
    restarted.start()

    assert _timer(restarted, kept) is not None
    assert _timer(restarted, running) is not None
    assert _timer(restarted, paused) is None
    assert _timer(restarted, one_time) is None


def test_live_scheduler_fires_the_rescheduled_timer(world, scheduler, host_ops):
    scheduler.scheduler.start()
    job = _registered(world, scheduler)
    _update(job.id, schedule=NOON)

    _timer(scheduler, job).modify(next_run_time=datetime.now(timezone.utc))
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if [h.status for h in world.histories(job)] == ["completed"]:
            break
        time.sleep(0.1)

    assert [h.status for h in world.histories(job)] == ["completed"]
    assert _timer(scheduler, job).args[:2] == (job.id, NOON)
