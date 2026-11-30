"""PRA-448: JobService.dry_run_job behavior contract.

A dry run previews what a job would do on each target host without executing
it. These tests characterize the preview for every supported job type
(package_scan, audit, update, security_update) and for an unrecognized type,
the response envelope, held-package and package-filter handling, target
resolution and fleet scope.

Every test runs with all host-facing entry points replaced by a recorder, and
the zero-mutation tests compare a full snapshot of every table before and
after the call, so a preview that touched a host or wrote a row fails.
"""

import json
from datetime import datetime, timedelta

import pytest

from app.db.access_models import AccessGrant, FleetRole
from app.db.base import Base
from app.db.models import (
    Credential,
    Group,
    Job,
    Package,
    PackageUpdate,
    System,
)
from app.services.access_authorization_service import scoped_system_ids
from app.services.job_service import JobNotFound, JobService
from app.services.package_service import PackageService
from app.services.ssh_service import SSHService

_T0 = datetime(2026, 1, 1, 12, 0, 0)

# --------------------------------------------------------------- fixtures


@pytest.fixture(autouse=True)
def host_io(monkeypatch):
    """Record, and refuse, every way a service reaches or changes a host."""
    calls = []

    def trap(name):
        def refuse(*_args, **_kwargs):
            calls.append(name)
            raise AssertionError(f"dry run reached a host through {name}")

        return refuse

    for owner, names in (
        (
            SSHService,
            (
                "connect_with_certificate",
                "execute_command",
                "execute_privileged_command",
            ),
        ),
        (
            PackageService,
            (
                "scan_packages",
                "apply_updates",
                "apply_security_updates",
                "install_specific_versions",
            ),
        ),
        (JobService, ("_execute_on_system", "start_job", "run_job")),
    ):
        for name in names:
            monkeypatch.setattr(owner, name, trap(f"{owner.__name__}.{name}"))
    return calls


@pytest.fixture
def lab(db, seed_distro):
    """Group and credential shared by the systems built in a test."""
    group = Group(name="pra448-grp", description="dry-run lab")
    cred = Credential(name="pra448-cred", auth_method="ssh_key", username="root")
    db.add_all([group, cred])
    db.flush()
    return group, cred


def _system(db, seed_distro, lab, hostname, ip, status="Active"):
    group, cred = lab
    system = System(
        hostname=hostname,
        ip_address=ip,
        distro_id=seed_distro.id,
        os_version="22.04",
        status=status,
        group_id=group.id,
        credentials_id=cred.id,
    )
    db.add(system)
    db.flush()
    return system


@pytest.fixture
def system_a(db, seed_distro, lab):
    return _system(db, seed_distro, lab, "pra448-a", "10.44.8.1")


@pytest.fixture
def system_b(db, seed_distro, lab):
    return _system(db, seed_distro, lab, "pra448-b", "10.44.8.2")


def _job(
    db,
    user,
    job_type,
    system_ids=(),
    target_type="system",
    package_filter=None,
    name="pra448-job",
):
    job = Job(
        name=name,
        job_type=job_type,
        status="scheduled",
        target_type=target_type,
        target_ids=json.dumps(list(system_ids)),
        package_filter=package_filter,
        created_by=user.id,
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def _pkg(db, system, name, installed="1.0", held=False):
    pkg = Package(
        system_id=system.id,
        name=name,
        installed_version=installed,
        is_held=held,
    )
    db.add(pkg)
    db.flush()
    return pkg


def _update(db, pkg, available, update_type="normal", age_minutes=0):
    """An available update for ``pkg``; a larger age is discovered earlier."""
    row = PackageUpdate(
        package_id=pkg.id,
        system_id=pkg.system_id,
        available_version=available,
        update_type=update_type,
        discovered_on=_T0 - timedelta(minutes=age_minutes),
    )
    db.add(row)
    db.commit()
    return row


def _tables_snapshot(db):
    """Every row of every table, for an exact before/after comparison."""
    db.flush()
    db.expire_all()
    snapshot = {}
    for table in Base.metadata.sorted_tables:
        rows = db.execute(table.select()).fetchall()
        snapshot[table.name] = sorted(tuple(map(repr, row)) for row in rows)
    return snapshot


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


def _by_host(result):
    return {entry["hostname"]: entry for entry in result["preview"]}


# --------------------------------------------------------------- envelope


def test_envelope_describes_job_and_totals(db, admin_user, system_a, system_b):
    pkg = _pkg(db, system_a, "curl")
    _update(db, pkg, "2.0")
    job = _job(db, admin_user, "update", [system_a.id, system_b.id], name="envelope")

    result = JobService(db).dry_run_job(job.id)

    assert set(result) == {
        "status",
        "dry_run",
        "job_id",
        "job_name",
        "job_type",
        "systems_targeted",
        "total_packages_affected",
        "preview",
    }
    assert result["status"] == "success"
    assert result["dry_run"] is True
    assert result["job_id"] == job.id
    assert result["job_name"] == "envelope"
    assert result["job_type"] == "update"
    assert result["systems_targeted"] == 2
    assert result["total_packages_affected"] == 1
    assert len(result["preview"]) == 2


def test_each_preview_entry_identifies_its_system(db, admin_user, system_a):
    job = _job(db, admin_user, "package_scan", [system_a.id])

    entry = JobService(db).dry_run_job(job.id)["preview"][0]

    assert entry["system_id"] == system_a.id
    assert entry["hostname"] == "pra448-a"


def test_unknown_job_is_not_found(db):
    with pytest.raises(JobNotFound, match="Job with ID 987654 not found"):
        JobService(db).dry_run_job(987654)


# --------------------------------------------------------------- scan / audit


@pytest.mark.parametrize("job_type", ["package_scan", "audit"])
def test_scan_and_audit_preview_inventory_size_only(
    db, admin_user, system_a, system_b, job_type
):
    for name in ("curl", "bash", "git"):
        _pkg(db, system_a, name)
    _pkg(db, system_b, "vim")
    pkg = _pkg(db, system_b, "sed")
    _update(db, pkg, "9.9")  # pending updates are not part of a scan preview
    job = _job(db, admin_user, job_type, [system_a.id, system_b.id])

    result = JobService(db).dry_run_job(job.id)

    assert result["job_type"] == job_type
    assert result["total_packages_affected"] == 0
    hosts = _by_host(result)
    assert hosts["pra448-a"] == {
        "system_id": system_a.id,
        "hostname": "pra448-a",
        "action": "Would scan packages",
        "installed_packages": 3,
        "packages_affected": [],
    }
    assert hosts["pra448-b"]["installed_packages"] == 2
    assert hosts["pra448-b"]["packages_affected"] == []


@pytest.mark.parametrize("job_type", ["package_scan", "audit"])
def test_scan_and_audit_count_zero_packages(db, admin_user, system_a, job_type):
    job = _job(db, admin_user, job_type, [system_a.id])

    entry = JobService(db).dry_run_job(job.id)["preview"][0]

    assert entry["installed_packages"] == 0


# --------------------------------------------------------------- update


def test_update_lists_pending_updates_per_system(db, admin_user, system_a, system_b):
    _update(db, _pkg(db, system_a, "curl", "7.0"), "7.1", "normal")
    _update(db, _pkg(db, system_a, "openssl", "3.0"), "3.1", "security")
    _update(db, _pkg(db, system_b, "bash", "5.0"), "5.1", "normal")
    job = _job(db, admin_user, "update", [system_a.id, system_b.id])

    result = JobService(db).dry_run_job(job.id)

    hosts = _by_host(result)
    assert hosts["pra448-a"]["action"] == "Would update packages"
    assert "installed_packages" not in hosts["pra448-a"]
    assert sorted(hosts["pra448-a"]["packages_affected"], key=lambda p: p["name"]) == [
        {
            "name": "curl",
            "from_version": "7.0",
            "to_version": "7.1",
            "type": "normal",
        },
        {
            "name": "openssl",
            "from_version": "3.0",
            "to_version": "3.1",
            "type": "security",
        },
    ]
    assert hosts["pra448-b"]["packages_affected"] == [
        {"name": "bash", "from_version": "5.0", "to_version": "5.1", "type": "normal"}
    ]
    assert result["total_packages_affected"] == 3


def test_update_preview_keeps_newest_discovered_first(db, admin_user, system_a):
    _update(db, _pkg(db, system_a, "older"), "2.0", age_minutes=30)
    _update(db, _pkg(db, system_a, "newest"), "2.0", age_minutes=0)
    _update(db, _pkg(db, system_a, "middle"), "2.0", age_minutes=10)
    job = _job(db, admin_user, "update", [system_a.id])

    names = [
        p["name"]
        for p in JobService(db).dry_run_job(job.id)["preview"][0]["packages_affected"]
    ]

    assert names == ["newest", "middle", "older"]


def test_update_without_pending_updates_previews_nothing(db, admin_user, system_a):
    _pkg(db, system_a, "curl")
    job = _job(db, admin_user, "update", [system_a.id])

    result = JobService(db).dry_run_job(job.id)

    assert result["preview"][0]["action"] == "Would update packages"
    assert result["preview"][0]["packages_affected"] == []
    assert result["total_packages_affected"] == 0


def test_update_skips_held_packages(db, admin_user, system_a):
    _update(db, _pkg(db, system_a, "kernel", held=True), "6.0")
    _update(db, _pkg(db, system_a, "curl"), "7.1")
    job = _job(db, admin_user, "update", [system_a.id])

    result = JobService(db).dry_run_job(job.id)

    assert [p["name"] for p in result["preview"][0]["packages_affected"]] == ["curl"]
    assert result["total_packages_affected"] == 1


def test_hold_on_one_host_does_not_hide_the_package_on_another(
    db, admin_user, system_a, system_b
):
    _update(db, _pkg(db, system_a, "openssl", held=True), "3.1")
    _update(db, _pkg(db, system_b, "openssl"), "3.1")
    job = _job(db, admin_user, "update", [system_a.id, system_b.id])

    hosts = _by_host(JobService(db).dry_run_job(job.id))

    assert hosts["pra448-a"]["packages_affected"] == []
    assert [p["name"] for p in hosts["pra448-b"]["packages_affected"]] == ["openssl"]


def test_update_package_filter_limits_to_named_packages(db, admin_user, system_a):
    for name in ("curl", "bash", "git"):
        _update(db, _pkg(db, system_a, name), "2.0")
    job = _job(
        db,
        admin_user,
        "update",
        [system_a.id],
        package_filter=json.dumps({"names": ["curl", "git", "absent"]}),
    )

    result = JobService(db).dry_run_job(job.id)

    names = sorted(p["name"] for p in result["preview"][0]["packages_affected"])
    assert names == ["curl", "git"]
    assert result["total_packages_affected"] == 2


def test_update_package_filter_still_skips_held_packages(db, admin_user, system_a):
    _update(db, _pkg(db, system_a, "curl", held=True), "2.0")
    _update(db, _pkg(db, system_a, "git"), "2.0")
    job = _job(
        db,
        admin_user,
        "update",
        [system_a.id],
        package_filter=json.dumps({"names": ["curl", "git"]}),
    )

    result = JobService(db).dry_run_job(job.id)

    assert [p["name"] for p in result["preview"][0]["packages_affected"]] == ["git"]


@pytest.mark.parametrize(
    "package_filter",
    [None, "", "not json", json.dumps({}), json.dumps({"names": []})],
    ids=["none", "empty", "invalid-json", "no-names", "empty-names"],
)
def test_update_without_usable_filter_previews_every_update(
    db, admin_user, system_a, package_filter
):
    for name in ("curl", "bash"):
        _update(db, _pkg(db, system_a, name), "2.0")
    job = _job(db, admin_user, "update", [system_a.id], package_filter=package_filter)

    result = JobService(db).dry_run_job(job.id)

    assert result["total_packages_affected"] == 2


# --------------------------------------------------------------- security_update


def test_security_update_previews_only_security_updates(db, admin_user, system_a):
    _update(db, _pkg(db, system_a, "openssl", "3.0"), "3.1", "security")
    _update(db, _pkg(db, system_a, "curl", "7.0"), "7.1", "normal")
    job = _job(db, admin_user, "security_update", [system_a.id])

    result = JobService(db).dry_run_job(job.id)

    entry = result["preview"][0]
    assert entry["action"] == "Would apply security updates"
    assert "installed_packages" not in entry
    assert entry["packages_affected"] == [
        {
            "name": "openssl",
            "from_version": "3.0",
            "to_version": "3.1",
            "type": "security",
        }
    ]
    assert result["total_packages_affected"] == 1


def test_security_update_skips_held_packages(db, admin_user, system_a):
    _update(db, _pkg(db, system_a, "openssl", held=True), "3.1", "security")
    _update(db, _pkg(db, system_a, "gnutls"), "3.8", "security")
    job = _job(db, admin_user, "security_update", [system_a.id])

    result = JobService(db).dry_run_job(job.id)

    assert [p["name"] for p in result["preview"][0]["packages_affected"]] == ["gnutls"]
    assert result["total_packages_affected"] == 1


def test_security_update_ignores_the_package_filter(db, admin_user, system_a):
    _update(db, _pkg(db, system_a, "openssl"), "3.1", "security")
    _update(db, _pkg(db, system_a, "gnutls"), "3.8", "security")
    job = _job(
        db,
        admin_user,
        "security_update",
        [system_a.id],
        package_filter=json.dumps({"names": ["openssl"]}),
    )

    result = JobService(db).dry_run_job(job.id)

    assert result["total_packages_affected"] == 2


# --------------------------------------------------------------- unknown type


def test_unrecognized_job_type_previews_as_unknown(db, admin_user, system_a, system_b):
    _update(db, _pkg(db, system_a, "curl"), "2.0")
    job = _job(db, admin_user, "update", [system_a.id, system_b.id])
    job.job_type = "mystery"
    db.commit()

    result = JobService(db).dry_run_job(job.id)

    assert result["job_type"] == "mystery"
    assert result["systems_targeted"] == 2
    assert result["total_packages_affected"] == 0
    for entry in result["preview"]:
        assert entry["action"] == "Unknown job type: mystery"
        assert entry["packages_affected"] == []
        assert "installed_packages" not in entry


# --------------------------------------------------------------- targets


def test_all_target_previews_only_active_systems(
    db, admin_user, system_a, lab, seed_distro
):
    inactive = _system(db, seed_distro, lab, "pra448-off", "10.44.8.9", "Inactive")
    _pkg(db, inactive, "curl")
    job = _job(db, admin_user, "package_scan", target_type="all")

    result = JobService(db).dry_run_job(job.id)

    hostnames = {entry["hostname"] for entry in result["preview"]}
    assert "pra448-a" in hostnames
    assert "pra448-off" not in hostnames
    assert result["systems_targeted"] == len(result["preview"])


def test_group_target_previews_group_members(db, admin_user, system_a, system_b, lab):
    group, _ = lab
    job = _job(db, admin_user, "package_scan", [group.id], target_type="group")

    result = JobService(db).dry_run_job(job.id)

    assert {entry["hostname"] for entry in result["preview"]} == {
        "pra448-a",
        "pra448-b",
    }


def test_job_without_resolvable_targets_previews_nothing(db, admin_user):
    job = _job(db, admin_user, "update", [])

    result = JobService(db).dry_run_job(job.id)

    assert result["systems_targeted"] == 0
    assert result["total_packages_affected"] == 0
    assert result["preview"] == []


def test_inactive_target_is_left_out(db, admin_user, system_a, lab, seed_distro):
    inactive = _system(db, seed_distro, lab, "pra448-off", "10.44.8.9", "Inactive")
    job = _job(db, admin_user, "package_scan", [system_a.id, inactive.id])

    result = JobService(db).dry_run_job(job.id)

    assert [entry["hostname"] for entry in result["preview"]] == ["pra448-a"]


# --------------------------------------------------------------- fleet scope


def test_scoped_caller_previews_an_in_scope_job(
    db, admin_user, maintainer_user, system_a
):
    _update(db, _pkg(db, system_a, "curl"), "2.0")
    job = _job(db, admin_user, "update", [system_a.id])
    _grant(db, maintainer_user, system_a, "pra448-r-ok")
    scope = scoped_system_ids(db, maintainer_user)

    result = JobService(db, scope=scope).dry_run_job(job.id)

    assert result["total_packages_affected"] == 1
    assert result["preview"][0]["hostname"] == "pra448-a"


def test_scoped_caller_cannot_preview_out_of_scope_job(
    db, admin_user, maintainer_user, system_a, system_b
):
    _update(db, _pkg(db, system_b, "secret-pkg"), "2.0")
    job = _job(db, admin_user, "update", [system_b.id])
    _grant(db, maintainer_user, system_a, "pra448-r-out")
    scope = scoped_system_ids(db, maintainer_user)

    with pytest.raises(JobNotFound) as raised:
        JobService(db, scope=scope).dry_run_job(job.id)

    assert "pra448-b" not in str(raised.value)
    assert "secret-pkg" not in str(raised.value)


def test_scoped_caller_cannot_preview_mixed_scope_job(
    db, admin_user, maintainer_user, system_a, system_b
):
    job = _job(db, admin_user, "package_scan", [system_a.id, system_b.id])
    _grant(db, maintainer_user, system_a, "pra448-r-mixed")
    scope = scoped_system_ids(db, maintainer_user)

    with pytest.raises(JobNotFound):
        JobService(db, scope=scope).dry_run_job(job.id)


# --------------------------------------------------------------- no mutation


@pytest.mark.parametrize(
    "job_type", ["package_scan", "audit", "update", "security_update", "mystery"]
)
def test_dry_run_changes_no_rows_and_reaches_no_host(
    db, admin_user, system_a, system_b, host_io, job_type
):
    _update(db, _pkg(db, system_a, "curl", "7.0"), "7.1", "normal")
    _update(db, _pkg(db, system_a, "openssl", "3.0"), "3.1", "security")
    _update(db, _pkg(db, system_b, "kernel", held=True), "6.0", "security")
    job = _job(
        db,
        admin_user,
        "update",
        [system_a.id, system_b.id],
        package_filter=json.dumps({"names": ["curl", "kernel"]}),
    )
    job.job_type = job_type
    db.commit()
    before = _tables_snapshot(db)

    result = JobService(db).dry_run_job(job.id)

    assert result["dry_run"] is True
    assert result["systems_targeted"] == 2
    assert not db.new and not db.dirty and not db.deleted
    assert _tables_snapshot(db) == before
    assert host_io == []


def test_repeated_dry_runs_give_the_same_preview(db, admin_user, system_a):
    _update(db, _pkg(db, system_a, "curl"), "2.0")
    job = _job(db, admin_user, "update", [system_a.id])
    service = JobService(db)

    assert service.dry_run_job(job.id) == service.dry_run_job(job.id)
