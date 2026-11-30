"""Integration tests for the jobs routes."""

import json
from datetime import datetime

import pytest

from app.db.models import (
    Credential,
    Group,
    Job,
    JobHistory,
    Notification,
    Package,
    PackageHistory,
    PackageUpdate,
    System,
)
from app.services.job_service import JobService
from app.services.package_service import PackageService
from app.services.ssh_service import SSHService


def _create_job(authed_client, **overrides):
    body = {
        "name": "nightly-scan",
        "description": "scan all systems",
        "job_type": "package_scan",
        "target_type": "all",
    }
    body.update(overrides)
    return authed_client.post("/jobs", json=body)


def test_create_job(authed_client):
    res = _create_job(authed_client)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "success"
    assert body["job"]["name"] == "nightly-scan"
    assert body["job"]["job_type"] == "package_scan"


def test_list_jobs(authed_client):
    _create_job(authed_client, name="list-job-a")
    _create_job(authed_client, name="list-job-b")

    res = authed_client.get("/jobs")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "success"
    assert body["total"] >= 2
    names = [j["name"] for j in body["jobs"]]
    assert "list-job-a" in names
    assert "list-job-b" in names


def test_get_job_detail(authed_client):
    created = _create_job(authed_client, name="detail-job").json()
    job_id = created["job"]["id"]

    res = authed_client.get(f"/jobs/{job_id}")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "success"
    assert body["job"]["id"] == job_id
    assert body["job"]["name"] == "detail-job"


def test_get_job_404(authed_client):
    res = authed_client.get("/jobs/999999")
    assert res.status_code == 404


def test_list_failed_jobs_shape(authed_client):
    res = authed_client.get("/jobs/failed")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "success"
    assert "total" in body
    assert "limit" in body
    assert "offset" in body
    assert isinstance(body["history"], list)


def test_list_all_history_shape(authed_client):
    res = authed_client.get("/jobs/history")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "success"
    assert isinstance(body["history"], list)
    assert "total" in body


def test_delete_job(authed_client):
    created = _create_job(authed_client, name="delete-me").json()
    job_id = created["job"]["id"]

    res = authed_client.delete(f"/jobs/{job_id}")
    assert res.status_code == 200
    assert res.json()["status"] == "success"

    # Confirm gone
    res = authed_client.get(f"/jobs/{job_id}")
    assert res.status_code == 404


def test_create_job_invalid_type_rejected(authed_client):
    res = _create_job(authed_client, job_type="not-a-real-type")
    assert res.status_code == 400


# --- history rollback route ---


def _rollback_fixture(db, seed_distro, user, job_type="update", with_op=True):
    """A completed job execution with one rollback-eligible package update."""
    group = Group(name="rb-route-grp", description="rollback route")
    cred = Credential(name="rb-route-cred", auth_method="ssh_key", username="root")
    db.add_all([group, cred])
    db.flush()
    system = System(
        hostname="rb-route-host",
        ip_address="10.44.8.1",
        distro_id=seed_distro.id,
        os_version="22.04",
        status="Active",
        group_id=group.id,
        credentials_id=cred.id,
    )
    db.add(system)
    db.flush()
    job = Job(
        name="rb-route-job",
        job_type=job_type,
        status="completed",
        target_type="system",
        target_ids=json.dumps([system.id]),
        created_by=user.id,
    )
    db.add(job)
    db.flush()
    hist = JobHistory(
        job_id=job.id,
        start_time=datetime.utcnow(),
        status="completed",
        systems_targeted=1,
        systems_completed=1,
        systems_failed=0,
    )
    db.add(hist)
    db.flush()
    if with_op:
        pkg = Package(system_id=system.id, name="rb-pkg", installed_version="2.0")
        db.add(pkg)
        db.flush()
        db.add(
            PackageHistory(
                package_id=pkg.id,
                system_id=system.id,
                operation="update",
                old_version="1.0",
                new_version="2.0",
                status="completed",
                performed_at=datetime.utcnow(),
                job_history_id=hist.id,
            )
        )
    db.commit()
    return system, job, hist


@pytest.fixture
def rollback_installer(monkeypatch):
    calls = []

    def fake(_service, system_id, package_versions, user_id=None):
        calls.append((system_id, list(package_versions), user_id))
        return {"status": "success", "packages_rolled_back": len(package_versions)}

    monkeypatch.setattr(PackageService, "install_specific_versions", fake)
    return calls


def test_rollback_history_success(
    authed_client, db, seed_distro, admin_user, rollback_installer
):
    system, job, hist = _rollback_fixture(db, seed_distro, admin_user)

    res = authed_client.post(f"/jobs/history/{hist.id}/rollback")

    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "success"
    assert body["history_id"] == hist.id
    assert body["job_id"] == job.id
    assert body["total_systems"] == 1
    assert body["total_rolled_back"] == 1
    assert body["total_failed"] == 0
    assert body["results"][0]["hostname"] == "rb-route-host"
    assert rollback_installer == [(system.id, [("rb-pkg", "1.0")], admin_user.id)]
    note = db.query(Notification).filter(Notification.type == "job_rollback").one()
    assert note.related_job_id == job.id


def test_rollback_history_unknown_is_400(authed_client, rollback_installer):
    res = authed_client.post("/jobs/history/987654/rollback")
    assert res.status_code == 400
    assert "not found" in res.json()["detail"]
    assert rollback_installer == []


def test_rollback_history_unsupported_job_type_is_400(
    authed_client, db, seed_distro, admin_user, rollback_installer
):
    _, _, hist = _rollback_fixture(db, seed_distro, admin_user, job_type="audit")
    res = authed_client.post(f"/jobs/history/{hist.id}/rollback")
    assert res.status_code == 400
    assert "Rollback only supported" in res.json()["detail"]
    assert rollback_installer == []


def test_rollback_history_without_eligible_ops_is_400(
    authed_client, db, seed_distro, admin_user, rollback_installer
):
    _, _, hist = _rollback_fixture(db, seed_distro, admin_user, with_op=False)
    res = authed_client.post(f"/jobs/history/{hist.id}/rollback")
    assert res.status_code == 400
    assert "No rollback-eligible" in res.json()["detail"]
    assert rollback_installer == []


def test_rollback_history_unexpected_error_is_500(
    authed_client, db, seed_distro, admin_user, rollback_installer, monkeypatch
):
    _, _, hist = _rollback_fixture(db, seed_distro, admin_user)

    def boom(*_args, **_kwargs):
        raise RuntimeError("notify down")

    monkeypatch.setattr("app.services.job_service.create_notification", boom)

    res = authed_client.post(f"/jobs/history/{hist.id}/rollback")

    assert res.status_code == 500
    assert "Error rolling back job: notify down" in res.json()["detail"]


def test_rollback_history_requires_admin_or_maintainer(
    client, db, seed_distro, auditor_user, rollback_installer
):
    _, _, hist = _rollback_fixture(db, seed_distro, auditor_user)
    login = client.post(
        "/auth/login",
        data={"username": auditor_user.username, "password": "testpass123"},
    )
    assert login.status_code == 200, login.text
    client.headers.update({"Authorization": f"Bearer {login.json()['access_token']}"})

    res = client.post(f"/jobs/history/{hist.id}/rollback")

    assert res.status_code == 403
    assert rollback_installer == []


# --- dry-run route ---


@pytest.fixture
def no_host_io(monkeypatch):
    """Record, and refuse, every way a dry run could reach or change a host."""
    calls = []

    def trap(name):
        def refuse(*_args, **_kwargs):
            calls.append(name)
            raise AssertionError(f"dry run reached a host through {name}")

        return refuse

    for owner, names in (
        (SSHService, ("execute_command", "execute_privileged_command")),
        (
            PackageService,
            ("scan_packages", "apply_updates", "apply_security_updates"),
        ),
        (JobService, ("_execute_on_system", "start_job", "run_job")),
    ):
        for name in names:
            monkeypatch.setattr(owner, name, trap(f"{owner.__name__}.{name}"))
    return calls


def _dry_run_fixture(db, seed_distro, user, job_type):
    """A job on one host with a normal and a security update available."""
    group = Group(name="dr-route-grp", description="dry-run route")
    cred = Credential(name="dr-route-cred", auth_method="ssh_key", username="root")
    db.add_all([group, cred])
    db.flush()
    system = System(
        hostname="dr-route-host",
        ip_address="10.44.9.1",
        distro_id=seed_distro.id,
        os_version="22.04",
        status="Active",
        group_id=group.id,
        credentials_id=cred.id,
    )
    db.add(system)
    db.flush()
    for name, kind in (("dr-curl", "normal"), ("dr-openssl", "security")):
        pkg = Package(system_id=system.id, name=name, installed_version="1.0")
        db.add(pkg)
        db.flush()
        db.add(
            PackageUpdate(
                package_id=pkg.id,
                system_id=system.id,
                available_version="2.0",
                update_type=kind,
                discovered_on=datetime.utcnow(),
            )
        )
    job = Job(
        name="dr-route-job",
        job_type=job_type,
        status="scheduled",
        target_type="system",
        target_ids=json.dumps([system.id]),
        created_by=user.id,
    )
    db.add(job)
    db.commit()
    return system, job


@pytest.mark.parametrize(
    "job_type,action,affected",
    [
        ("package_scan", "Would scan packages", []),
        ("audit", "Would scan packages", []),
        ("update", "Would update packages", ["dr-curl", "dr-openssl"]),
        ("security_update", "Would apply security updates", ["dr-openssl"]),
    ],
)
def test_dry_run_previews_each_job_type_without_touching_hosts(
    authed_client, db, seed_distro, admin_user, no_host_io, job_type, action, affected
):
    system, job = _dry_run_fixture(db, seed_distro, admin_user, job_type)
    before = {
        "jobs": db.query(Job).count(),
        "packages": db.query(Package).count(),
        "updates": db.query(PackageUpdate).count(),
        "history": db.query(PackageHistory).count(),
        "job_history": db.query(JobHistory).count(),
        "notifications": db.query(Notification).count(),
    }

    res = authed_client.post(f"/jobs/{job.id}/dry-run")

    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "success"
    assert body["dry_run"] is True
    assert body["job_id"] == job.id
    assert body["job_type"] == job_type
    assert body["systems_targeted"] == 1
    assert body["total_packages_affected"] == len(affected)
    entry = body["preview"][0]
    assert entry["system_id"] == system.id
    assert entry["hostname"] == "dr-route-host"
    assert entry["action"] == action
    assert sorted(p["name"] for p in entry["packages_affected"]) == affected
    assert no_host_io == []
    db.expire_all()
    assert before == {
        "jobs": db.query(Job).count(),
        "packages": db.query(Package).count(),
        "updates": db.query(PackageUpdate).count(),
        "history": db.query(PackageHistory).count(),
        "job_history": db.query(JobHistory).count(),
        "notifications": db.query(Notification).count(),
    }


def test_dry_run_unknown_job_is_404(authed_client, no_host_io):
    res = authed_client.post("/jobs/987654/dry-run")
    assert res.status_code == 404
    assert "not found" in res.json()["detail"]
    assert no_host_io == []


def test_dry_run_unexpected_error_is_500(
    authed_client, db, seed_distro, admin_user, no_host_io, monkeypatch
):
    _, job = _dry_run_fixture(db, seed_distro, admin_user, "update")

    def boom(*_args, **_kwargs):
        raise RuntimeError("inventory down")

    monkeypatch.setattr(PackageService, "get_updates", boom)

    res = authed_client.post(f"/jobs/{job.id}/dry-run")

    assert res.status_code == 500
    assert "Error running dry-run: inventory down" in res.json()["detail"]
    assert no_host_io == []


def test_dry_run_requires_admin_or_maintainer(
    client, db, seed_distro, auditor_user, no_host_io
):
    _, job = _dry_run_fixture(db, seed_distro, auditor_user, "update")
    login = client.post(
        "/auth/login",
        data={"username": auditor_user.username, "password": "testpass123"},
    )
    assert login.status_code == 200, login.text
    client.headers.update({"Authorization": f"Bearer {login.json()['access_token']}"})

    res = client.post(f"/jobs/{job.id}/dry-run")

    assert res.status_code == 403
    assert no_host_io == []
