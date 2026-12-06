"""PRA-469: skipped job runs are reported as skipped and gate dependents.

Runs go through the real job flow: ``start_job``/``run_job`` or the scheduler's
job body, with worker threads, their own sessions, real per-host locks and a
real maintenance window. Workers open separate database sessions, so the data
here is committed and removed again at teardown. Only the host operation itself
(``PackageService``) and external alert delivery are replaced.
"""

import json
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app.core.auth import create_access_token
from app.db.models import (
    Credential,
    Distro,
    Group,
    Job,
    JobHistory,
    MaintenanceWindow,
    Notification,
    Role,
    System,
    User,
)
from app.db.session import SessionLocal
from app.services import job_service, notification_service, package_service
from app.services.job_service import JobService
from app.services.package_service import PackageService
from app.services.scheduler_service import SchedulerService
from tests.conftest import unique_test_ip


class World:
    """Committed fixtures for one test, plus the scripted host outcomes."""

    def __init__(self, db):
        self.db = db
        self.tag = f"pra469-{uuid.uuid4().hex[:8]}"
        self.outcomes = {}  # hostname -> result status, or a callable
        self.executed = []  # hostnames a host operation was attempted on
        self.alerts = []  # (event_type, title, message, severity)
        self.systems = []
        self.jobs = []
        self.windows = []

        role = db.query(Role).filter_by(name="admin").first()
        self.created_role = role is None
        if role is None:
            role = Role(name="admin", description="admin role")
        self.role = role
        self.user = User(
            username=self.tag,
            email=f"{self.tag}@praxis.example.com",
            hashed_password="unused",
            is_active=True,
        )
        self.user.roles.append(role)
        today = datetime.utcnow().date()
        self.distro = Distro(
            name=self.tag,
            version="1",
            release_date=today,
            end_of_life_date=today + timedelta(days=365),
        )
        self.group = Group(name=self.tag, description="pra469")
        self.cred = Credential(name=self.tag, auth_method="ssh_key", username="root")
        db.add_all([self.user, self.distro, self.group, self.cred])
        db.commit()

    def system(self, outcome="success"):
        system = System(
            hostname=f"{self.tag}-h{len(self.systems)}",
            ip_address=unique_test_ip(),
            distro_id=self.distro.id,
            os_version="1",
            status="Active",
            group_id=self.group.id,
            credentials_id=self.cred.id,
        )
        self.db.add(system)
        self.db.commit()
        self.systems.append(system)
        self.outcomes[system.hostname] = outcome
        return system

    def job(self, systems, **fields):
        values = {
            "name": f"{self.tag}-j{len(self.jobs)}",
            "job_type": "package_scan",
            "status": "scheduled",
            "target_type": "system",
            "target_ids": json.dumps([s.id for s in systems]),
            "created_by": self.user.id,
        }
        values.update(fields)
        job = Job(**values)
        self.db.add(job)
        self.db.commit()
        self.jobs.append(job)
        return job

    def dependent(self, parent, condition):
        return self.job(
            [self.system()], depends_on_job_id=parent.id, chain_condition=condition
        )

    def close_window(self, system):
        """Give ``system`` a maintenance window that is never open."""
        self._window(system, days=[])

    def open_window(self, system):
        """Give ``system`` a maintenance window that is always open."""
        self._window(system, days=list(range(7)))

    def _window(self, system, days):
        window = MaintenanceWindow(
            name=f"{self.tag}-w{len(self.windows)}",
            target_type="system",
            target_id=system.id,
            schedule=json.dumps(
                {"day_of_week": days, "start_time": "00:00", "end_time": "24:00"}
            ),
            enabled=True,
            created_by=self.user.id,
        )
        self.db.add(window)
        self.db.commit()
        self.windows.append(window)

    def run(self, job, *, manual=False):
        service = JobService(self.db)
        if manual:
            service.start_job(job.id)
        return service.run_job(job.id, self.user.id, ignore_maintenance_window=manual)

    def histories(self, job):
        self.db.expire_all()
        return (
            self.db.query(JobHistory)
            .filter(JobHistory.job_id == job.id)
            .order_by(JobHistory.id)
            .all()
        )

    def notifications(self, job):
        self.db.expire_all()
        return (
            self.db.query(Notification)
            .filter(Notification.related_job_id == job.id)
            .order_by(Notification.id)
            .all()
        )

    def cleanup(self):
        db = self.db
        db.rollback()
        job_ids = [j.id for j in self.jobs]
        db.query(Notification).filter(Notification.related_job_id.in_(job_ids)).delete(
            synchronize_session=False
        )
        db.query(JobHistory).filter(JobHistory.job_id.in_(job_ids)).delete(
            synchronize_session=False
        )
        db.query(Job).filter(Job.id.in_(job_ids)).update(
            {Job.depends_on_job_id: None}, synchronize_session=False
        )
        db.query(Job).filter(Job.id.in_(job_ids)).delete(synchronize_session=False)
        for rows in (self.windows, self.systems):
            for row in rows:
                db.delete(row)
            db.commit()
        db.delete(self.group)
        db.delete(self.cred)
        db.delete(self.distro)
        self.user.roles.clear()
        db.delete(self.user)
        if self.created_role:
            db.delete(self.role)
        db.commit()


@pytest.fixture
def world(test_engine, mock_vault, monkeypatch):
    db = SessionLocal()
    w = World(db)
    monkeypatch.setattr(
        notification_service,
        "send_alert",
        lambda _db, **kw: w.alerts.append(
            (kw["event_type"], kw["title"], kw["message"], kw["severity"])
        ),
    )
    try:
        yield w
    finally:
        w.cleanup()
        db.close()


@pytest.fixture
def host_ops(world, monkeypatch):
    """Replace the host operations with each system's scripted outcome."""

    def operate(service, system_id, *_args, **_kwargs):
        system = service.db.query(System).filter(System.id == system_id).first()
        world.executed.append(system.hostname)
        outcome = world.outcomes[system.hostname]
        if callable(outcome):
            outcome = outcome()
        return {"status": outcome, "message": f"scripted {outcome}"}

    for name in ("scan_packages", "apply_updates", "apply_security_updates"):
        monkeypatch.setattr(PackageService, name, operate)
    return world.executed


@contextmanager
def held_elsewhere(lock):
    """Hold ``lock`` from another thread, as a concurrent operation would."""
    taken, release = threading.Event(), threading.Event()

    def hold():
        with lock:
            taken.set()
            release.wait(30)

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    assert taken.wait(5)
    try:
        yield
    finally:
        release.set()
        thread.join(5)


def _chain(world, parent):
    return {
        c: world.dependent(parent, c)
        for c in ("on_success", "on_complete", "on_failure")
    }


def _ran(world, chain):
    return {c for c, job in chain.items() if world.histories(job)}


# ------------------------------------------------------------------ all skipped


@pytest.mark.parametrize("job_type", ["update", "security_update"])
def test_all_hosts_outside_window_records_a_skipped_run(world, host_ops, job_type):
    hosts = [world.system(), world.system()]
    for host in hosts:
        world.close_window(host)
    job = world.job(hosts, job_type=job_type)
    chain = _chain(world, job)

    res = world.run(job)

    (history,) = world.histories(job)
    assert history.status == "skipped"
    assert (history.systems_targeted, history.systems_completed) == (2, 0)
    assert history.systems_failed == 0
    assert history.error_message == "2 systems skipped (outside maintenance window)"
    assert history.end_time is not None
    assert res["history"]["systems_skipped"] == 2
    assert res["history"]["systems_cancelled"] == 0
    assert res["message"].startswith(f"Job '{job.name}' skipped: 0 succeeded")

    (note,) = world.notifications(job)
    assert (note.type, note.severity) == ("job_completed", "warning")
    assert note.title == f"Job '{job.name}' skipped"
    assert note.message == (
        "No systems were run; 2 systems skipped (outside maintenance window)"
    )
    assert "successfully" not in note.message
    assert ("job_completed", note.title, note.message, "warning") in world.alerts

    assert _ran(world, chain) == {"on_complete"}
    # Only the on_complete dependent's own host was touched.
    assert len(host_ops) == 1


def test_busy_only_job_lock_is_a_skip(world, host_ops):
    host = world.system()
    job = world.job([host])
    chain = _chain(world, job)

    with held_elsewhere(job_service._get_system_lock(host.id)):
        world.run(job, manual=True)

    (history,) = world.histories(job)
    assert history.status == "skipped"
    assert (history.systems_completed, history.systems_failed) == (0, 0)
    assert history.error_message == "1 systems skipped (busy)"
    assert host.hostname not in host_ops
    assert _ran(world, chain) == {"on_complete"}


@pytest.mark.parametrize("job_type", ["package_scan", "update"])
def test_busy_package_operation_is_a_skip_not_a_failure(world, job_type):
    host = world.system()
    job = world.job([host], job_type=job_type)

    # The real PackageService single-flight answers ``already_running``.
    with held_elsewhere(package_service._host_worklock(host.id)):
        res = world.run(job, manual=True)

    (history,) = world.histories(job)
    assert history.status == "skipped"
    assert history.systems_failed == 0
    assert history.error_message == "1 systems skipped (busy)"
    entry = res["history"]["result"][0]["result"]
    assert entry["status"] == "skipped"
    assert "already running" in entry["message"]
    assert res["history"]["systems_skipped"] == 1
    assert world.notifications(job)[0].title.endswith("skipped")


def test_zero_target_scheduled_run_is_skipped(world, host_ops):
    host = world.system()
    job = world.job([host])
    chain = _chain(world, job)
    host.status = "Inactive"
    world.db.commit()

    res = world.run(job)

    (history,) = world.histories(job)
    assert history.status == "skipped"
    assert history.systems_targeted == 0
    assert history.error_message == "No active systems matched the job target"
    assert res["history"]["systems_skipped"] == 0
    (note,) = world.notifications(job)
    assert (
        note.message == "No systems were run; No active systems matched the job target"
    )
    assert note.severity == "warning"
    assert _ran(world, chain) == {"on_complete"}


def test_zero_target_manual_start_is_still_refused(world):
    job = world.job([], target_ids=None)

    with pytest.raises(ValueError, match="No active systems"):
        JobService(world.db).start_job(job.id)

    assert world.histories(job) == []


# ---------------------------------------------------------- success and failure


def test_success_is_unchanged(world, host_ops):
    job = world.job([world.system(), world.system()])
    chain = _chain(world, job)

    res = world.run(job, manual=True)

    (history,) = world.histories(job)
    assert history.status == "completed"
    assert history.error_message is None
    assert res["history"]["systems_skipped"] == 0
    (note,) = world.notifications(job)
    assert (note.type, note.severity) == ("job_completed", "info")
    assert note.message == "All 2 systems completed successfully"
    assert _ran(world, chain) == {"on_success", "on_complete"}


def test_mixed_success_and_skip_counts_each_separately(world, host_ops):
    done, closed, busy = world.system(), world.system(), world.system()
    world.close_window(closed)
    world.open_window(done)
    world.open_window(busy)
    job = world.job([done, closed, busy], job_type="update")
    chain = _chain(world, job)

    with held_elsewhere(job_service._get_system_lock(busy.id)):
        res = world.run(job)

    (history,) = world.histories(job)
    assert history.status == "completed"
    assert (history.systems_targeted, history.systems_completed) == (3, 1)
    assert history.systems_failed == 0
    assert res["history"]["systems_skipped"] == 2
    assert history.error_message == (
        "1 systems skipped (busy); 1 systems skipped (outside maintenance window)"
    )
    (note,) = world.notifications(job)
    assert note.message == (
        "1 of 3 systems completed successfully; 1 systems skipped (busy); "
        "1 systems skipped (outside maintenance window)"
    )
    assert _ran(world, chain) == {"on_success", "on_complete"}


@pytest.mark.parametrize(
    "outcomes,skip_one,error",
    [
        (["error", "error"], False, "All 2 systems failed"),
        (["success", "error"], False, "1 of 2 systems failed"),
        (
            ["error", "success"],
            True,
            "1 of 2 systems failed; 1 systems skipped (outside maintenance window)",
        ),
    ],
)
def test_any_failure_fails_the_run(world, host_ops, outcomes, skip_one, error):
    hosts = [world.system(outcome) for outcome in outcomes]
    for index, host in enumerate(hosts):
        if skip_one and index == 1:
            world.close_window(host)
        else:
            world.open_window(host)
    job = world.job(hosts, job_type="update")
    chain = _chain(world, job)

    world.run(job)

    (history,) = world.histories(job)
    assert history.status == "failed"
    assert history.error_message == error
    (note,) = world.notifications(job)
    assert (note.type, note.severity) == ("job_failed", "error")
    if skip_one:
        assert note.message == (
            "0 systems completed, 1 failed; "
            "1 systems skipped (outside maintenance window)"
        )
    assert _ran(world, chain) == {"on_failure", "on_complete"}


def test_failed_run_can_be_retried(world, host_ops):
    host = world.system("error")
    job = world.job([host])

    world.run(job, manual=True)
    world.outcomes[host.hostname] = "success"
    world.run(job, manual=True)

    assert [h.status for h in world.histories(job)] == ["failed", "completed"]


# ----------------------------------------------------------------- cancellation


def test_cancellation_is_distinct_from_skips(world, host_ops):
    first, second = world.system(), world.system()
    job = world.job([first, second])
    chain = _chain(world, job)

    def cancel():
        other = SessionLocal()
        try:
            JobService(other).cancel_job_run(job.id)
        finally:
            other.close()
        return "success"

    world.outcomes[first.hostname] = cancel

    res = world.run(job, manual=True)

    (history,) = world.histories(job)
    assert history.status == "cancelled"
    assert (history.systems_completed, history.systems_failed) == (1, 0)
    assert history.error_message == ("Cancelled by user; 1 systems not run (cancelled)")
    assert res["history"]["systems_cancelled"] == 1
    assert res["history"]["systems_skipped"] == 0
    assert res["message"].endswith("1 not run (cancelled)")
    assert host_ops == [first.hostname]
    assert {n.type for n in world.notifications(job)} == {"job_cancelled"}
    assert _ran(world, chain) == set()
    assert world.db.get(Job, job.id).status == "cancelled"


# -------------------------------------------------- recurrence and the schedule


@pytest.mark.parametrize(
    "recurring,job_status", [(True, "scheduled"), (False, "completed")]
)
def test_window_skip_keeps_the_job_lifecycle(world, host_ops, recurring, job_status):
    host = world.system()
    world.close_window(host)
    stale = datetime.utcnow() - timedelta(days=1)
    job = world.job(
        [host],
        job_type="update",
        is_recurring=recurring,
        schedule="0 3 * * *" if recurring else None,
        next_run=stale if recurring else None,
    )

    world.run(job)

    world.db.expire_all()
    saved = world.db.get(Job, job.id)
    assert saved.status == job_status
    assert saved.last_run is not None
    if recurring:
        assert saved.next_run > datetime.utcnow()
    else:
        assert saved.next_run is None


def test_manual_run_of_a_window_skipped_job_still_runs(world, host_ops):
    host = world.system()
    world.close_window(host)
    job = world.job([host], job_type="update")

    world.run(job)
    world.run(job, manual=True)

    assert [h.status for h in world.histories(job)] == ["skipped", "completed"]


@pytest.mark.parametrize(
    "condition,runs",
    [("on_success", False), ("on_failure", False), ("on_complete", True)],
)
def test_scheduler_gates_dependents_on_a_skipped_upstream(
    world, host_ops, condition, runs
):
    host = world.system()
    world.close_window(host)
    parent = world.job([host], job_type="update")
    world.run(parent)
    # Added after the parent ran, so only the scheduled firing can start it.
    child = world.dependent(parent, condition)

    SchedulerService()._execute_job_body(child.id)

    assert bool(world.histories(child)) is runs


def test_skip_propagates_down_a_success_chain(world, host_ops):
    host = world.system()
    world.close_window(host)
    root = world.job([host], job_type="update")
    middle_host = world.system()
    world.close_window(middle_host)
    middle = world.job(
        [middle_host],
        job_type="update",
        depends_on_job_id=root.id,
        chain_condition="on_complete",
    )
    leaf = world.dependent(middle, "on_success")

    world.run(root)

    assert [h.status for h in world.histories(middle)] == ["skipped"]
    assert world.histories(leaf) == []


# ---------------------------------------------------------------- API consumers


def test_history_api_and_export_report_the_skip(world, host_ops):
    from app.api.main import app

    host = world.system()
    world.close_window(host)
    job = world.job([host], job_type="update")
    world.run(job)
    token = create_access_token({"sub": world.user.username})

    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        client.headers.update({"Authorization": f"Bearer {token}"})
        listed = client.get(f"/jobs/{job.id}/history")
        failed = client.get("/jobs/failed", params={"limit": 200})
        exported = client.get("/export/jobs", params={"format": "json"})

    assert listed.status_code == 200, listed.text
    (row,) = listed.json()["history"]
    assert row["status"] == "skipped"
    assert (row["systems_targeted"], row["systems_completed"]) == (1, 0)
    assert (row["systems_failed"], row["systems_skipped"]) == (0, 1)
    assert row["result"][0]["result"]["status"] == "maintenance_skipped"
    assert failed.status_code == 200, failed.text
    assert job.id not in {h["job_id"] for h in failed.json()["history"]}
    assert exported.status_code == 200, exported.text
    assert '"skipped"' in exported.text


def test_unrecorded_results_leave_skip_counts_unknown(world):
    job = world.job([world.system()])

    JobService(world.db).start_job(job.id)

    (row,) = JobService(world.db).get_job_history(job.id)["history"]
    assert row["systems_skipped"] is None
    assert row["systems_cancelled"] is None


# ------------------------------------------------- history from before the fix


def _legacy_history(world, job, *, completed, failed=0, status="completed"):
    """A finished run as the previous release recorded it."""
    history = JobHistory(
        job_id=job.id,
        start_time=datetime.utcnow(),
        end_time=datetime.utcnow(),
        status=status,
        systems_targeted=2,
        systems_completed=completed,
        systems_failed=failed,
    )
    world.db.add(history)
    world.db.commit()
    if completed is None:
        # An explicit None would be replaced by the column default on insert.
        history.systems_completed = None
        world.db.commit()


@pytest.mark.parametrize(
    "recorded,on_success",
    [
        # Known zero successes: previously all-skipped runs, recorded "completed".
        (0, False),
        # Ordinary success and absent counts keep their documented behavior.
        (1, True),
        (None, True),
    ],
)
def test_scheduler_judges_legacy_completed_history_by_its_counts(
    world, host_ops, recorded, on_success
):
    parent = world.job([world.system()])
    _legacy_history(world, parent, completed=recorded)
    children = {
        c: world.dependent(parent, c)
        for c in ("on_success", "on_complete", "on_failure")
    }

    for child in children.values():
        SchedulerService()._execute_job_body(child.id)

    assert bool(world.histories(children["on_success"])) is on_success
    assert world.histories(children["on_complete"])
    assert world.histories(children["on_failure"]) == []


def test_scheduler_still_runs_on_failure_after_a_legacy_failed_run(world, host_ops):
    parent = world.job([world.system()])
    _legacy_history(world, parent, completed=0, failed=2, status="failed")
    child = world.dependent(parent, "on_failure")

    SchedulerService()._execute_job_body(child.id)

    assert [h.status for h in world.histories(child)] == ["completed"]


def test_legacy_results_separate_busy_skips_from_cancellations(world):
    job = world.job([world.system()])
    entries = [
        ("success", "ok"),
        ("skipped", "System busy - another job is running"),
        ("skipped", "Cancelled before execution"),
        ("maintenance_skipped", "Skipped - outside maintenance window."),
        ("cancelled", "Cancelled before execution"),
    ]
    world.db.add(
        JobHistory(
            job_id=job.id,
            start_time=datetime.utcnow(),
            status="cancelled",
            systems_targeted=5,
            systems_completed=1,
            systems_failed=0,
            result=json.dumps(
                [
                    {
                        "system_id": i,
                        "hostname": f"h{i}",
                        "result": {"status": s, "message": m},
                    }
                    for i, (s, m) in enumerate(entries)
                ]
            ),
        )
    )
    world.db.commit()

    (row,) = JobService(world.db).get_job_history(job.id)["history"]

    assert row["systems_skipped"] == 2
    assert row["systems_cancelled"] == 2


def test_legacy_busy_host_is_counted_once_as_skipped(world):
    job = world.job([world.system()])
    entries = [
        ("success", "ok"),
        ("error", "Update failed"),
        ("already_running", "A package operation is already running for this host"),
    ]
    world.db.add(
        JobHistory(
            job_id=job.id,
            start_time=datetime.utcnow(),
            status="failed",
            systems_targeted=3,
            systems_completed=1,
            # The previous release counted the busy host as a failure too.
            systems_failed=2,
            result=json.dumps(
                [
                    {
                        "system_id": i,
                        "hostname": f"h{i}",
                        "result": {"status": s, "message": m},
                    }
                    for i, (s, m) in enumerate(entries)
                ]
            ),
        )
    )
    world.db.commit()

    (row,) = JobService(world.db).get_job_history(job.id)["history"]

    assert (
        row["systems_completed"],
        row["systems_failed"],
        row["systems_skipped"],
    ) == (
        1,
        1,
        1,
    )
    assert row["status"] == "failed"
    assert (
        row["systems_completed"] + row["systems_failed"] + row["systems_skipped"] == 3
    )


def test_dashboard_recent_jobs_include_skipped_runs(world, host_ops):
    from app.api.main import app

    host = world.system()
    world.close_window(host)
    skipped = world.job([host], job_type="update")
    done = world.job([world.system()])
    world.run(skipped)
    world.run(done, manual=True)
    token = create_access_token({"sub": world.user.username})

    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        client.headers.update({"Authorization": f"Bearer {token}"})
        res = client.get("/fleet/dashboard")

    assert res.status_code == 200, res.text
    recent = {j["job_name"]: j for j in res.json()["recent_jobs"]}
    assert recent[skipped.name]["status"] == "skipped"
    assert recent[skipped.name]["systems_skipped"] == 1
    assert (
        recent[skipped.name]["systems_completed"],
        recent[skipped.name]["systems_failed"],
    ) == (0, 0)
    assert recent[done.name]["status"] == "completed"
    assert recent[done.name]["systems_skipped"] == 0


# ------------------------------------------- exports and activity feed readers


def _legacy_busy_history(world):
    """A pre-upgrade failed run: one success, one error, one busy host that the
    previous release also counted as failed."""
    job = world.job([world.system()], job_type="update")
    entries = [
        ("success", "ok"),
        ("error", "Update failed"),
        ("already_running", "A package operation is already running for this host"),
    ]
    history = JobHistory(
        job_id=job.id,
        start_time=datetime.utcnow(),
        end_time=datetime.utcnow(),
        status="failed",
        systems_targeted=3,
        systems_completed=1,
        systems_failed=2,
        error_message="2 of 3 systems failed",
        result=json.dumps(
            [
                {
                    "system_id": i,
                    "hostname": f"h{i}",
                    "result": {"status": s, "message": m},
                }
                for i, (s, m) in enumerate(entries)
            ]
        ),
    )
    world.db.add(history)
    world.db.commit()
    return job, history


def _get(world, path, **params):
    from app.api.main import app

    token = create_access_token({"sub": world.user.username})
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        client.headers.update({"Authorization": f"Bearer {token}"})
        return client.get(path, params=params)


def test_job_export_reports_a_legacy_busy_host_once(world):
    import csv
    import io

    _job, history = _legacy_busy_history(world)
    _job2, plain = _legacy_busy_history(world)
    plain.result = None  # no recorded results: counts stay as stored
    world.db.commit()

    as_json = _get(world, "/export/jobs", format="json")
    as_csv = _get(world, "/export/jobs", format="csv")

    assert as_json.status_code == 200, as_json.text
    rows = {r["id"]: r for r in as_json.json()}
    row = rows[history.id]
    assert (
        row["systems_completed"],
        row["systems_failed"],
        row["systems_skipped"],
    ) == (
        1,
        1,
        1,
    )
    assert (row["status"], row["error_message"]) == ("failed", "2 of 3 systems failed")
    assert (rows[plain.id]["systems_failed"], rows[plain.id]["systems_skipped"]) == (
        2,
        "",
    )
    parsed = {r["id"]: r for r in csv.DictReader(io.StringIO(as_csv.text))}
    assert parsed[str(history.id)]["systems_failed"] == "1"
    assert parsed[str(history.id)]["systems_skipped"] == "1"
    assert list(parsed[str(history.id)])[:9] == [
        "id",
        "job_id",
        "start_time",
        "end_time",
        "status",
        "systems_targeted",
        "systems_completed",
        "systems_failed",
        "error_message",
    ]
    # Reading never rewrites what was stored.
    world.db.expire_all()
    assert world.db.get(JobHistory, history.id).systems_failed == 2


def test_activity_feed_reports_a_legacy_busy_host_once_and_keeps_other_events(
    world, host_ops
):
    _job, history = _legacy_busy_history(world)
    ran = world.job([world.system()])
    world.run(ran, manual=True)  # also leaves a job_completed notification

    res = _get(world, "/activity/feed", page_size=100)

    assert res.status_code == 200, res.text
    items = {i["id"]: i for i in res.json()["items"]}
    details = items[f"job-{history.id}"]["details"]
    assert (details["systems_completed"], details["systems_failed"]) == (1, 1)
    assert details["systems_skipped"] == 1
    assert items[f"job-{history.id}"]["event_type"] == "failed"
    done = [
        i
        for i in items.values()
        if i["source"] == "job" and i["details"]["job_id"] == ran.id
    ]
    assert done[0]["details"]["systems_skipped"] == 0
    assert done[0]["event_type"] == "completed"
    assert any(
        i["source"] == "notification" and i["event_type"] == "job_completed"
        for i in items.values()
    )
