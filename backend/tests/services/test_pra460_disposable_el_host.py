"""PRA-460 - ordinary DNF packages on a real Enterprise Linux host.

Skipped unless ``PRA460_DISPOSABLE_EL_HOST`` names a disposable EL9 host that
accepts the key in ``PRA460_DISPOSABLE_KEY``, runs sshd and passwordless sudo for
its login user, has ``praxis-demo`` 1.0-1 installed and a local repository that
is its only source offering 1.0-2. Nothing in this module reaches a production
host. Inventory, listings, the live dnf queries, the dry-run resolution and the
install run for real over SSH; only the vendor advisory is a fixture row.
"""

from __future__ import annotations

import base64
import os
import socket
from datetime import date

import paramiko
import pytest

from app.db.models import (
    Distro,
    Package,
    PackageUpdate,
    PatchUpdateExecutionHost,
    SystemMetadata,
)
from app.services import patch_advisory_service as svc
from app.services import patch_execution_dispatch_service as dispatch
from app.services import patch_execution_service as executions
from app.services import patch_remediation_reconcile_service as recon
from app.services import patch_remediation_service as rem
from app.services import patch_update_plan_service as plans
from app.services.advisory_feeds import sync as feed_sync
from app.services.package_service import PackageService
from app.services.ssh_service import SSHService
from tests.helpers.enrichment_lab import Lab
from tests.services.test_pra207_patch_findings import advisory, compute
from tests.services.test_pra460_remediation_review import make_policy

HOST = os.environ.get("PRA460_DISPOSABLE_EL_HOST")
KEY = os.environ.get("PRA460_DISPOSABLE_KEY")
PACKAGE = "praxis-demo"
OLD = "1.0-1.el9"
NEW = "1.0-2.el9"
CVE = "CVE-2099-4602"

pytestmark = pytest.mark.skipif(
    not (HOST and KEY),
    reason="PRA460_DISPOSABLE_EL_HOST / PRA460_DISPOSABLE_KEY not set",
)


def connect() -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        HOST,
        username="praxis",
        pkey=paramiko.Ed25519Key.from_private_key_file(KEY),
        timeout=30,
        allow_agent=False,
        look_for_keys=False,
    )
    return client


def on_host(command: str) -> str:
    client = connect()
    try:
        _in, out, _err = client.exec_command(command, timeout=300)
        return out.read().decode().strip()
    finally:
        client.close()


def as_root(script: str) -> str:
    blob = base64.b64encode(script.encode()).decode()
    return on_host(f"echo {blob} | base64 -d | sudo -n sh")


@pytest.fixture(autouse=True)
def real_ssh_only(monkeypatch):
    monkeypatch.setattr(
        SSHService, "get_connection", lambda self, system_id, *a, **k: (connect(), True)
    )
    for module in (feed_sync, svc, rem, recon, plans, dispatch, executions):
        monkeypatch.setattr(module, "safe_emit", lambda **kw: None)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, *a, **k: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (socket.gethostbyname(host), 22),
            )
        ],
    )


def installed() -> str:
    return on_host(f"rpm -q --qf '%{{VERSION}}-%{{RELEASE}}' {PACKAGE}")


NEWER = r"""
set -e
cat > /root/rpmbuild/SPECS/praxis-demo-3.spec <<SPEC
Name: praxis-demo
Version: 1.0
Release: 3.el9
Summary: fixture package
License: Fixture
BuildArch: x86_64
%description
fixture package
%files
SPEC
rpmbuild -bb --define "_rpmdir /tmp/rpmout" /root/rpmbuild/SPECS/praxis-demo-3.spec >/dev/null 2>&1
cp /tmp/rpmout/x86_64/praxis-demo-1.0-3.el9.x86_64.rpm /srv/praxis-rpms/
createrepo_c -q --update /srv/praxis-rpms
dnf clean all >/dev/null 2>&1
dnf -q makecache >/dev/null 2>&1
"""

RESET = r"""
set -e
rm -f /srv/praxis-rpms/praxis-demo-1.0-3.el9.x86_64.rpm
rpm -Uvh --force --nodeps --oldpackage /srv/praxis-rpms/praxis-demo-1.0-1.el9.x86_64.rpm >/dev/null
createrepo_c -q --update /srv/praxis-rpms
dnf clean all >/dev/null 2>&1
dnf -q makecache >/dev/null 2>&1
"""


@pytest.fixture
def fresh_host():
    as_root(RESET)
    yield
    as_root(RESET)


def approved_run(db, seed_distro, admin_user):
    assert installed() == OLD, "the disposable host must start at the old revision"
    distro = Distro(
        name="AlmaLinux",
        version="9",
        release_date=date(2021, 5, 26),
        end_of_life_date=date(2032, 5, 31),
    )
    db.add(distro)
    db.flush()
    lab = Lab(db, distro)
    lab.cred.sudo_method = "nopasswd"
    host = lab.host("fixture-el", "rhel", "9.4")
    host.transport_preference = "ssh"
    host.ip_address = socket.gethostbyname(HOST)
    db.add(SystemMetadata(system_id=host.id, connection_status="connected"))
    make_policy(db, admin_user)
    db.flush()
    first = PackageService(db).scan_packages(host.id, refresh=True)
    assert first.get("status") != "failed", first
    package = db.query(Package).filter_by(system_id=host.id, name=PACKAGE).one()
    update = db.query(PackageUpdate).filter_by(package_id=package.id).one()
    assert package.installed_version == OLD and package.epoch == 0
    assert update.available_version == NEW and update.listing_state == "fresh"
    db.refresh(host)
    advisory(
        db,
        CVE,
        "RHSA-4602",
        PACKAGE,
        f"0:{NEW}",
        release="9.4",
        distro="rhel",
        arch="x86_64",
    )
    compute(db, host)
    change = next(
        p for p in rem.build_proposals(db, {host.id}) if p["package_name"] == PACKAGE
    )
    assert change["state"] == "proposable", change["blocking"]
    result = rem.stage_proposals(db, [change], origin="manual", actor=admin_user)
    plan, item = result["plans"][0], result["items"][0]
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    db.commit()
    return host, package, item, execution


def test_dnf_resolves_installs_and_verifies_an_ordinary_package_on_a_real_host(
    db, seed_distro, admin_user, fresh_host
):
    host, package, item, execution = approved_run(db, seed_distro, admin_user)
    dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    run = db.query(PatchUpdateExecutionHost).one()
    assert run.state == "succeeded", run.error_details
    argv = run.error_details["effective_argv"]
    assert argv[:2] == ["sudo", "-n"] and argv[2] == "dnf"
    assert f"{PACKAGE}-0:{NEW}.x86_64" in argv
    assert installed() == NEW
    again = PackageService(db).scan_packages(host.id, refresh=True)
    assert again.get("status") != "failed", again
    db.refresh(host)
    db.refresh(package)
    compute(db, host)
    rem.refresh_item(db, item)
    assert item.status == "verified_fixed", (item.status, item.verification)
    assert item.verification["identities"]["state"] == "met"


def test_dnf_refuses_when_a_newer_revision_appears_beside_the_approved_one(
    db, seed_distro, admin_user, fresh_host
):
    """After approval the repository also offers 1.0-3. Both the approved and the
    newer revision are listed; the approved one still resolves, and the install
    is refused anyway because the candidate moved."""
    host, _package, item, execution = approved_run(db, seed_distro, admin_user)
    as_root(NEWER)
    listing = on_host(
        "sudo -n dnf -q repoquery --upgrades --qf '%{epoch}:%{version}-%{release}' praxis-demo"
    )
    assert "0:1.0-2.el9" in listing and "0:1.0-3.el9" in listing
    dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    run = db.query(PatchUpdateExecutionHost).one()
    assert run.state == "failed", (run.state, run.error_details)
    assert run.mutation_intent is None, "dnf must not have been started"
    assert installed() == OLD
    rem.refresh_item(db, item)
    assert item.status == "failed"
