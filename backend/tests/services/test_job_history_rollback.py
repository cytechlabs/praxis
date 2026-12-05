"""PRA-447: JobService.rollback_job_history behavior contract.

Most tests replace PackageService.install_specific_versions with a recorder, so
no host is contacted. They characterize the supported job types, every refusal,
fleet-scope handling, per-host result accounting (including results that cannot
be counted), and the persisted outcome: the rollback notification is the only
row written, and job history and package update history are left untouched.

One test runs the real installer with only the remote command and the
post-install inventory scan stubbed. It verifies the persisted rollback package
history rows (completed, version unchanged, and failed install) alongside the
unchanged source rows.
"""

import json
from datetime import datetime

import pytest

from app.db.access_models import AccessGrant, FleetRole
from app.db.models import (
    Credential,
    Group,
    Job,
    JobHistory,
    Notification,
    Package,
    PackageHistory,
    System,
)
from app.services.access_authorization_service import scoped_system_ids
from app.services.job_service import JobNotFound, JobService
from app.services.package_service import PackageService

# --------------------------------------------------------------- fixtures


@pytest.fixture
def lab(db, seed_distro):
    """Group and credential shared by the systems built in a test."""
    group = Group(name="pra447-grp", description="rollback lab")
    cred = Credential(name="pra447-cred", auth_method="ssh_key", username="root")
    db.add_all([group, cred])
    db.flush()
    return group, cred


def _system(db, seed_distro, lab, hostname, ip):
    group, cred = lab
    system = System(
        hostname=hostname,
        ip_address=ip,
        distro_id=seed_distro.id,
        os_version="22.04",
        status="Active",
        group_id=group.id,
        credentials_id=cred.id,
    )
    db.add(system)
    db.flush()
    return system


@pytest.fixture
def system_a(db, seed_distro, lab):
    return _system(db, seed_distro, lab, "pra447-a", "10.44.7.1")


@pytest.fixture
def system_b(db, seed_distro, lab):
    return _system(db, seed_distro, lab, "pra447-b", "10.44.7.2")


def _job(db, user, system_ids, job_type="update", name="pra447-job"):
    job = Job(
        name=name,
        job_type=job_type,
        status="completed",
        target_type="system",
        target_ids=json.dumps(list(system_ids)),
        created_by=user.id,
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def _history(db, job):
    row = JobHistory(
        job_id=job.id,
        start_time=datetime.utcnow(),
        status="completed",
        systems_targeted=1,
        systems_completed=1,
        systems_failed=0,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _op(
    db,
    history,
    system,
    name,
    old_version="1.0",
    new_version="2.0",
    operation="update",
    status="completed",
):
    """One package operation attributed to ``history``."""
    pkg = Package(system_id=system.id, name=name, installed_version=new_version)
    db.add(pkg)
    db.flush()
    row = PackageHistory(
        package_id=pkg.id,
        system_id=system.id,
        operation=operation,
        old_version=old_version,
        new_version=new_version,
        status=status,
        performed_at=datetime.utcnow(),
        job_history_id=history.id if history is not None else None,
    )
    db.add(row)
    db.commit()
    return row


class _Installer:
    """Stands in for ``PackageService.install_specific_versions``."""

    def __init__(self):
        self.calls = []
        self.outcomes = {}

    def install(self, system_id, package_versions, user_id=None):
        self.calls.append((system_id, sorted(package_versions), user_id))
        outcome = self.outcomes.get(
            system_id, {"status": "success", "packages_rolled_back": 1}
        )
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


@pytest.fixture
def installer(monkeypatch):
    recorder = _Installer()

    def fake(_service, system_id, package_versions, user_id=None):
        return recorder.install(system_id, package_versions, user_id)

    monkeypatch.setattr(PackageService, "install_specific_versions", fake)
    return recorder


def _notifications(db, job):
    db.expire_all()
    return (
        db.query(Notification)
        .filter(Notification.type == "job_rollback")
        .filter(Notification.related_job_id == job.id)
        .all()
    )


def _snapshot(db):
    """Job and package history as persisted, for before/after comparison."""
    db.expire_all()
    jobs = [
        (j.id, j.job_type, j.status, j.target_ids)
        for j in db.query(Job).order_by(Job.id)
    ]
    histories = [
        (h.id, h.status, h.systems_targeted, h.systems_completed, h.systems_failed)
        for h in db.query(JobHistory).order_by(JobHistory.id)
    ]
    ops = [
        (p.id, p.operation, p.old_version, p.new_version, p.status, p.job_history_id)
        for p in db.query(PackageHistory).order_by(PackageHistory.id)
    ]
    return jobs, histories, ops


def _grant(db, user, system, role_name):
    role = FleetRole(
        name=role_name,
        login_mode="per_user",
        allowed_actions_json="[]",
        os_groups_json="[]",
    )
    db.add(role)
    db.flush()
    db.add(
        AccessGrant(
            user_id=user.id,
            system_id=system.id,
            fleet_role_id=role.id,
            login=user.username,
        )
    )
    db.commit()


# --------------------------------------------------------------- supported types


@pytest.mark.parametrize("job_type", ["update", "security_update"])
def test_rolls_back_each_supported_job_type(
    db, admin_user, system_a, installer, job_type
):
    job = _job(db, admin_user, [system_a.id], job_type=job_type)
    hist = _history(db, job)
    _op(db, hist, system_a, "openssl", old_version="3.0.1", new_version="3.0.2")

    result = JobService(db).rollback_job_history(hist.id, admin_user.id)

    assert result == {
        "status": "success",
        "history_id": hist.id,
        "job_id": job.id,
        "total_systems": 1,
        "total_rolled_back": 1,
        "total_failed": 0,
        "results": [
            {
                "system_id": system_a.id,
                "hostname": "pra447-a",
                "result": {"status": "success", "packages_rolled_back": 1},
            }
        ],
    }
    assert installer.calls == [(system_a.id, [("openssl", "3.0.1")], admin_user.id)]


def test_groups_operations_per_system_and_sums_rolled_back(
    db, admin_user, system_a, system_b, installer
):
    job = _job(db, admin_user, [system_a.id, system_b.id])
    hist = _history(db, job)
    _op(db, hist, system_a, "curl", old_version="7.1")
    _op(db, hist, system_a, "bash", old_version="5.0")
    _op(db, hist, system_b, "curl", old_version="7.2")
    installer.outcomes = {
        system_a.id: {"status": "success", "packages_rolled_back": 2},
        system_b.id: {"status": "success", "packages_rolled_back": 1},
    }

    result = JobService(db).rollback_job_history(hist.id, admin_user.id)

    assert result["total_systems"] == 2
    assert result["total_rolled_back"] == 3
    assert result["total_failed"] == 0
    assert sorted(installer.calls) == [
        (system_a.id, [("bash", "5.0"), ("curl", "7.1")], admin_user.id),
        (system_b.id, [("curl", "7.2")], admin_user.id),
    ]
    by_host = {r["system_id"]: r for r in result["results"]}
    assert by_host[system_a.id]["hostname"] == "pra447-a"
    assert by_host[system_b.id]["hostname"] == "pra447-b"
    assert len(result["results"]) == 2


def test_only_eligible_operations_of_this_execution_are_rolled_back(
    db, admin_user, system_a, installer
):
    job = _job(db, admin_user, [system_a.id])
    hist = _history(db, job)
    other = _history(db, job)
    _op(db, hist, system_a, "eligible", old_version="1.1")
    _op(db, hist, system_a, "failed-op", old_version="1.2", status="failed")
    _op(db, hist, system_a, "fresh-install", old_version="1.3", operation="install")
    _op(db, hist, system_a, "no-old-version", old_version=None)
    _op(db, other, system_a, "other-execution", old_version="1.4")
    _op(db, None, system_a, "unattributed", old_version="1.5")

    JobService(db).rollback_job_history(hist.id, admin_user.id)

    assert installer.calls == [(system_a.id, [("eligible", "1.1")], admin_user.id)]


# --------------------------------------------------------------- result accounting


def test_non_success_result_counts_as_failed_without_rolled_back(
    db, admin_user, system_a, system_b, installer
):
    job = _job(db, admin_user, [system_a.id, system_b.id])
    hist = _history(db, job)
    _op(db, hist, system_a, "pkg-a")
    _op(db, hist, system_b, "pkg-b")
    installer.outcomes = {
        system_a.id: {"status": "success", "packages_rolled_back": 4},
        system_b.id: {
            "status": "error",
            "message": "held",
            "packages_rolled_back": 9,
        },
    }

    result = JobService(db).rollback_job_history(hist.id, admin_user.id)

    assert result["status"] == "success"
    assert result["total_rolled_back"] == 4
    assert result["total_failed"] == 1
    by_host = {r["system_id"]: r["result"] for r in result["results"]}
    assert by_host[system_b.id] == {
        "status": "error",
        "message": "held",
        "packages_rolled_back": 9,
    }
    (note,) = _notifications(db, job)
    assert note.severity == "error"


def test_success_without_count_adds_nothing(db, admin_user, system_a, installer):
    job = _job(db, admin_user, [system_a.id])
    hist = _history(db, job)
    _op(db, hist, system_a, "pkg")
    installer.outcomes = {system_a.id: {"status": "success"}}

    result = JobService(db).rollback_job_history(hist.id, admin_user.id)

    assert result["total_rolled_back"] == 0
    assert result["total_failed"] == 0


def test_host_exception_is_recorded_and_other_hosts_continue(
    db, admin_user, system_a, system_b, installer
):
    job = _job(db, admin_user, [system_a.id, system_b.id])
    hist = _history(db, job)
    _op(db, hist, system_a, "pkg-a")
    _op(db, hist, system_b, "pkg-b")
    installer.outcomes = {
        system_a.id: RuntimeError("ssh unreachable"),
        system_b.id: {"status": "success", "packages_rolled_back": 1},
    }

    result = JobService(db).rollback_job_history(hist.id, admin_user.id)

    assert {c[0] for c in installer.calls} == {system_a.id, system_b.id}
    assert result["status"] == "success"
    assert result["total_systems"] == 2
    assert result["total_rolled_back"] == 1
    assert result["total_failed"] == 1
    by_host = {r["system_id"]: r for r in result["results"]}
    assert by_host[system_a.id] == {
        "system_id": system_a.id,
        "hostname": "pra447-a",
        "result": {"status": "error", "message": "ssh unreachable"},
    }
    (note,) = _notifications(db, job)
    assert note.severity == "error"


# --------------------------------------------------------------- persistence


def test_persists_one_notification_and_leaves_history_untouched(
    db, admin_user, system_a, system_b, installer
):
    job = _job(db, admin_user, [system_a.id, system_b.id], name="Nightly patch")
    hist = _history(db, job)
    _op(db, hist, system_a, "pkg-a")
    _op(db, hist, system_b, "pkg-b")
    installer.outcomes = {
        system_a.id: {"status": "success", "packages_rolled_back": 2},
        system_b.id: {"status": "success", "packages_rolled_back": 3},
    }
    before = _snapshot(db)

    JobService(db).rollback_job_history(hist.id, admin_user.id)

    (note,) = _notifications(db, job)
    assert note.title == "Job 'Nightly patch' rolled back"
    assert note.message == "Rolled back 5 packages across 2 system(s)"
    assert note.severity == "warning"
    assert note.user_id == admin_user.id
    assert _snapshot(db) == before


@pytest.mark.parametrize("scenario", ["unknown", "wrong_type", "nothing_eligible"])
def test_refusals_write_nothing(db, admin_user, system_a, installer, scenario):
    job = _job(
        db,
        admin_user,
        [system_a.id],
        job_type="package_scan" if scenario == "wrong_type" else "update",
    )
    hist = _history(db, job)
    if scenario != "nothing_eligible":
        _op(db, hist, system_a, "pkg")
    before = _snapshot(db)
    target = 987654 if scenario == "unknown" else hist.id

    with pytest.raises(ValueError):
        JobService(db).rollback_job_history(target, admin_user.id)

    assert installer.calls == []
    assert _notifications(db, job) == []
    assert _snapshot(db) == before


# --------------------------------------------------------------- refusals


def test_unknown_history_is_plain_value_error(db, admin_user, installer):
    with pytest.raises(ValueError, match="Job history 987654 not found") as exc:
        JobService(db).rollback_job_history(987654, admin_user.id)
    assert not isinstance(exc.value, JobNotFound)


@pytest.mark.parametrize("job_type", ["package_scan", "audit"])
def test_unsupported_job_types_are_refused(
    db, admin_user, system_a, installer, job_type
):
    job = _job(db, admin_user, [system_a.id], job_type=job_type)
    hist = _history(db, job)
    _op(db, hist, system_a, "pkg")

    with pytest.raises(
        ValueError, match="Rollback only supported for update/security_update jobs"
    ) as exc:
        JobService(db).rollback_job_history(hist.id, admin_user.id)

    assert not isinstance(exc.value, JobNotFound)
    assert installer.calls == []


def test_history_without_eligible_operations_is_refused(
    db, admin_user, system_a, installer
):
    job = _job(db, admin_user, [system_a.id])
    hist = _history(db, job)
    _op(db, hist, system_a, "pkg", status="failed")

    with pytest.raises(
        ValueError, match="No rollback-eligible package operations found for this job"
    ) as exc:
        JobService(db).rollback_job_history(hist.id, admin_user.id)

    assert not isinstance(exc.value, JobNotFound)
    assert installer.calls == []


# --------------------------------------------------------------- fleet scope


def test_scoped_caller_rolls_back_in_scope_history(
    db, maintainer_user, system_a, installer
):
    job = _job(db, maintainer_user, [system_a.id])
    hist = _history(db, job)
    _op(db, hist, system_a, "pkg")
    _grant(db, maintainer_user, system_a, "pra447-r-ok")
    scope = scoped_system_ids(db, maintainer_user)

    result = JobService(db, scope=scope).rollback_job_history(
        hist.id, maintainer_user.id
    )

    assert result["total_systems"] == 1
    assert installer.calls == [(system_a.id, [("pkg", "1.0")], maintainer_user.id)]


def test_scoped_caller_cannot_roll_back_out_of_scope_job(
    db, maintainer_user, system_a, system_b, installer
):
    job = _job(db, maintainer_user, [system_b.id])
    hist = _history(db, job)
    _op(db, hist, system_b, "pkg")
    _grant(db, maintainer_user, system_a, "pra447-r-out")
    before = _snapshot(db)

    with pytest.raises(JobNotFound, match=f"Job history {hist.id} not found"):
        JobService(db, scope={system_a.id}).rollback_job_history(
            hist.id, maintainer_user.id
        )

    assert installer.calls == []
    assert _notifications(db, job) == []
    assert _snapshot(db) == before


def test_scope_is_checked_before_job_type(
    db, maintainer_user, system_a, system_b, installer
):
    """An out-of-scope scan job must read as not found, never as 'unsupported'."""
    job = _job(db, maintainer_user, [system_b.id], job_type="package_scan")
    hist = _history(db, job)

    with pytest.raises(JobNotFound):
        JobService(db, scope={system_a.id}).rollback_job_history(
            hist.id, maintainer_user.id
        )


def test_scoped_unsupported_job_type_in_scope_is_refused_as_value_error(
    db, maintainer_user, system_a, installer
):
    job = _job(db, maintainer_user, [system_a.id], job_type="audit")
    hist = _history(db, job)

    with pytest.raises(ValueError, match="Rollback only supported") as exc:
        JobService(db, scope={system_a.id}).rollback_job_history(
            hist.id, maintainer_user.id
        )

    assert not isinstance(exc.value, JobNotFound)


def test_scoped_caller_fails_closed_when_an_operation_left_scope(
    db, maintainer_user, system_a, system_b, installer
):
    """The job is still visible but its history touched a host that is now out of
    scope: nothing is rolled back on any host."""
    job = _job(db, maintainer_user, [system_a.id])
    hist = _history(db, job)
    _op(db, hist, system_a, "pkg-a")
    _op(db, hist, system_b, "pkg-b")
    before = _snapshot(db)

    with pytest.raises(JobNotFound, match=f"Job history {hist.id} not found"):
        JobService(db, scope={system_a.id}).rollback_job_history(
            hist.id, maintainer_user.id
        )

    assert installer.calls == []
    assert _notifications(db, job) == []
    assert _snapshot(db) == before


def test_tenant_wide_scope_is_not_filtered(
    db, admin_user, system_a, system_b, installer
):
    job = _job(db, admin_user, [system_a.id, system_b.id])
    hist = _history(db, job)
    _op(db, hist, system_a, "pkg-a")
    _op(db, hist, system_b, "pkg-b")

    result = JobService(db, scope=None).rollback_job_history(hist.id, admin_user.id)

    assert result["total_systems"] == 2
    assert {c[0] for c in installer.calls} == {system_a.id, system_b.id}


@pytest.mark.parametrize(
    "malformed",
    [None, {"status": "success", "packages_rolled_back": None}],
    ids=["not-a-mapping", "uncountable-success"],
)
def test_unaccountable_host_result_keeps_entry_adds_error_and_continues(
    db, admin_user, system_a, system_b, installer, malformed
):
    job = _job(db, admin_user, [system_a.id, system_b.id])
    hist = _history(db, job)
    _op(db, hist, system_a, "pkg-a")
    _op(db, hist, system_b, "pkg-b")
    installer.outcomes = {
        system_a.id: malformed,
        system_b.id: {"status": "success", "packages_rolled_back": 2},
    }

    result = JobService(db).rollback_job_history(hist.id, admin_user.id)

    assert {c[0] for c in installer.calls} == {system_a.id, system_b.id}
    a_entries = [r for r in result["results"] if r["system_id"] == system_a.id]
    b_entries = [r for r in result["results"] if r["system_id"] == system_b.id]
    assert len(a_entries) == 2
    assert a_entries[0]["result"] == malformed
    assert a_entries[1]["hostname"] == "pra447-a"
    assert a_entries[1]["result"]["status"] == "error"
    assert a_entries[1]["result"]["message"]
    assert [r["result"] for r in b_entries] == [
        {"status": "success", "packages_rolled_back": 2}
    ]
    assert result["total_systems"] == 2
    assert result["total_rolled_back"] == 2
    assert result["total_failed"] == 1
    (note,) = _notifications(db, job)
    assert note.message == "Rolled back 2 packages across 2 system(s)"
    assert note.severity == "error"


def test_real_installer_persists_rollback_history_and_keeps_source_rows(
    db, admin_user, system_a, system_b, monkeypatch
):
    """Runs the real installer with only host I/O stubbed: the remote command
    and the post-install inventory scan."""
    from app.services.ssh_service import SSHService

    job = _job(db, admin_user, [system_a.id, system_b.id])
    hist = _history(db, job)
    _op(db, hist, system_a, "fixed", old_version="1.0", new_version="2.0")
    _op(db, hist, system_a, "sticky", old_version="1.0", new_version="2.0")
    _op(db, hist, system_b, "held", old_version="1.0", new_version="2.0")
    commands = []

    def run_privileged(_ssh, system_id, command, timeout=None):
        commands.append((system_id, command))
        if system_id == system_b.id:
            return {"status": "failed", "stderr": "package is held"}
        return {"status": "success"}

    def rescan(_service, system_id, refresh=True):
        # The host honoured the downgrade of "fixed" only.
        pkg = (
            db.query(Package)
            .filter(Package.system_id == system_id, Package.name == "fixed")
            .first()
        )
        if pkg:
            pkg.installed_version = "1.0"
        return {"status": "success"}

    monkeypatch.setattr(SSHService, "execute_privileged_command", run_privileged)
    monkeypatch.setattr(PackageService, "scan_packages", rescan)
    before = _snapshot(db)

    result = JobService(db).rollback_job_history(hist.id, admin_user.id)

    assert result["total_systems"] == 2
    assert result["total_rolled_back"] == 1
    assert result["total_failed"] == 1
    by_host = {r["system_id"]: r["result"] for r in result["results"]}
    assert by_host[system_a.id]["status"] == "success"
    assert by_host[system_a.id]["packages_rolled_back"] == 1
    assert by_host[system_b.id]["status"] == "error"
    assert by_host[system_b.id]["message"] == "Rollback failed: package is held"
    sent = dict(commands)
    assert "fixed=1.0" in sent[system_a.id] and "sticky=1.0" in sent[system_a.id]
    assert "held=1.0" in sent[system_b.id]

    db.expire_all()
    names = {p.id: p.name for p in db.query(Package)}
    rows = {
        (p.system_id, names[p.package_id]): p
        for p in db.query(PackageHistory).filter(PackageHistory.operation == "rollback")
    }
    assert set(rows) == {
        (system_a.id, "fixed"),
        (system_a.id, "sticky"),
        (system_b.id, "held"),
    }
    fixed = rows[(system_a.id, "fixed")]
    assert (fixed.status, fixed.old_version, fixed.new_version) == (
        "completed",
        "2.0",
        "1.0",
    )
    assert fixed.performed_by == admin_user.id
    assert fixed.job_history_id is None
    sticky = rows[(system_a.id, "sticky")]
    assert sticky.status == "failed"
    assert sticky.error_message == "Package version unchanged after rollback"
    held = rows[(system_b.id, "held")]
    assert held.status == "failed"
    assert held.error_message == "Rollback failed: package is held"

    # The executions being rolled back are untouched: same job, same history,
    # same completed update rows, still attributed to the original execution.
    jobs_before, histories_before, ops_before = before
    jobs_after, histories_after, ops_after = _snapshot(db)
    assert jobs_after == jobs_before
    assert histories_after == histories_before
    assert [o for o in ops_after if o[1] == "update"] == ops_before
    (note,) = _notifications(db, job)
    assert note.message == "Rolled back 1 packages across 2 system(s)"
    assert note.severity == "error"
