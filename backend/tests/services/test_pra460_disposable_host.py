"""PRA-460 - the normal remediation path against a real host and package manager.

Skipped unless ``PRA460_DISPOSABLE_HOST`` names a disposable Debian host that
accepts the key in ``PRA460_DISPOSABLE_KEY``, runs sshd and passwordless sudo for
its login user, and has a package installed at an older revision than the local
apt repository offers (see the ``PRA460_DISPOSABLE_PACKAGE`` variables). Nothing
in this module reaches a production host.

Everything runs for real except the pooled SSH connection the services borrow:
the real inventory scan, the real findings, the real plan, approval, start
gate, dispatch revalidation and the real ``sudo apt-get install`` over SSH on
the host, then a real second scan and verification from the package manager's
own evidence. Only the vendor advisory is a fixture row.
"""

from __future__ import annotations

import base64
import os
import socket
from datetime import datetime

import paramiko
import pytest

from app.db.models import (
    Package,
    PackageUpdate,
    PatchRemediationItem,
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

HOST = os.environ.get("PRA460_DISPOSABLE_HOST")
KEY = os.environ.get("PRA460_DISPOSABLE_KEY")
PACKAGE = os.environ.get("PRA460_DISPOSABLE_PACKAGE", "praxis-demo")
OLD = os.environ.get("PRA460_DISPOSABLE_OLD", "1.0-1")
NEW = os.environ.get("PRA460_DISPOSABLE_NEW", "1.0-2")
CVE = "CVE-2099-4601"

pytestmark = pytest.mark.skipif(
    not (HOST and KEY), reason="PRA460_DISPOSABLE_HOST / PRA460_DISPOSABLE_KEY not set"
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
        _in, out, _err = client.exec_command(command, timeout=120)
        return out.read().decode().strip()
    finally:
        client.close()


@pytest.fixture(autouse=True)
def real_ssh_only(monkeypatch):
    """Keep the real SSH execution and swap only the pooled connection lookup,
    which would otherwise need the credential vault and a pinned host key."""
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
    return on_host(f"dpkg-query -W -f='${{Version}}' {PACKAGE}")


INDEX = r"""
set -e
cd /srv/praxis-repo
for f in *.deb; do
  dpkg-deb -f "$f"
  echo "Filename: ./$f"
  echo "Size: $(stat -c%s "$f")"
  echo "SHA256: $(sha256sum "$f" | cut -d' ' -f1)"
  echo
done > Packages
{
  echo "Origin: PraxisFixture"; echo "Label: PraxisFixture"; echo "Suite: stable"
  echo "Codename: fixture"; echo "Date: $(date -Ru)"
  echo "Architectures: $(dpkg --print-architecture)"; echo "Components: main"; echo "SHA256:"
  echo " $(sha256sum Packages | cut -d' ' -f1) $(stat -c%s Packages) Packages"
} > Release
apt-get update >/dev/null 2>&1
"""


def as_root(script: str) -> str:
    """Run a script as root on the disposable host. The text travels base64
    encoded, so no quoting survives to be mangled."""
    blob = base64.b64encode(script.encode()).decode()
    return on_host(f"echo {blob} | base64 -d | sudo -n sh")


def reset_host() -> None:
    """The host as the fixture first leaves it: old revision, no hold, no pin,
    only the one newer revision offered."""
    as_root(
        "apt-mark unhold praxis-demo >/dev/null 2>&1 || true\n"
        "rm -f /etc/apt/preferences.d/praxis-demo-pin "
        "/srv/praxis-repo/praxis-demo_1.0-3.deb\n"
        "dpkg -i --force-downgrade /tmp/build/praxis-demo_1.0-1.deb >/dev/null\n"
        + INDEX
    )


@pytest.fixture
def fresh_host():
    reset_host()
    yield
    reset_host()


NEWER = r"""
set -e
d=/tmp/build/praxis-demo_1.0-3
mkdir -p $d/DEBIAN
printf 'Package: praxis-demo\nVersion: 1.0-3\nArchitecture: %s\nMaintainer: Fixture <fixture@example.invalid>\nDescription: fixture\n' "$(dpkg --print-architecture)" > $d/DEBIAN/control
dpkg-deb --build $d /srv/praxis-repo/praxis-demo_1.0-3.deb >/dev/null
"""


def publish_newer_revision() -> None:
    """Out of band: the repository starts offering 1.0-3 as well."""
    as_root(NEWER + INDEX)


def approved_run(db, seed_distro, admin_user):
    """A host scanned for real, a plan approved for its approved candidate, and
    an execution started, with nothing dispatched yet."""
    assert installed() == OLD, "the disposable host must start at the old revision"
    lab = Lab(db, seed_distro)
    lab.cred.sudo_method = "nopasswd"
    host = lab.host("fixture", "debian", "12")
    host.transport_preference = "ssh"
    host.ip_address = socket.gethostbyname(HOST)
    db.add(SystemMetadata(system_id=host.id, connection_status="connected"))
    make_policy(db, admin_user)
    db.flush()

    # Real inventory and update listing, read from dpkg and apt on the host.
    first = PackageService(db).scan_packages(host.id, refresh=True)
    assert first.get("status") != "failed", first
    package = db.query(Package).filter_by(system_id=host.id, name=PACKAGE).one()
    update = db.query(PackageUpdate).filter_by(package_id=package.id).one()
    assert package.installed_version == OLD
    assert update.available_version == NEW and update.listing_state == "fresh"

    db.refresh(host)
    assert host.update_listing_state == "fresh", (
        host.update_listing_state,
        first,
    )
    advisory(db, CVE, "DSA-4601", PACKAGE, NEW)
    compute(db, host)
    change = next(
        p for p in rem.build_proposals(db, {host.id}) if p["package_name"] == PACKAGE
    )
    assert change["state"] == "proposable", change["blocking"]
    assert change["candidate_version"] == NEW

    result = rem.stage_proposals(db, [change], origin="manual", actor=admin_user)
    plan = result["plans"][0]
    item = result["items"][0]
    plans.approve_directly(db, plan.id, actor_user_id=admin_user.id)
    execution = executions.start_execution(
        db, plan_id=plan.id, actor_user_id=admin_user.id
    )
    db.commit()
    return host, package, plan, item, execution


def test_a_cve_fix_is_installed_by_apt_on_a_real_host_and_verified_from_dpkg(
    db, seed_distro, admin_user, fresh_host
):
    host, package, _plan, item, execution = approved_run(db, seed_distro, admin_user)

    # The real dispatch: credential, sudo wrapping, SSH transport, apt-get.
    summary = dispatch.dispatch_next_batch(
        db, execution.id, actor_user_id=admin_user.id
    )
    run = db.query(PatchUpdateExecutionHost).one()
    assert run.state == "succeeded", run.error_details
    argv = run.error_details["effective_argv"]
    assert argv[:2] == ["sudo", "-n"] and argv[2] == "apt-get"
    assert f"{PACKAGE}:amd64={NEW}" in argv
    assert run.mutation_intent["argv"][-1] == f"{PACKAGE}:amd64={NEW}"
    assert summary.finalized_state in (None, "succeeded")

    # Upgrade verification: the package manager itself says it moved.
    assert installed() == NEW
    # The item is not called fixed from the exit code alone.
    rem.refresh_item(db, item)
    assert item.status == "verifying"
    assert item.cves[0]["outcome"] == "pending_verification"

    # A real second scan, collected after the run, is the evidence.
    again = PackageService(db).scan_packages(host.id, refresh=True)
    assert again.get("status") != "failed", again
    db.refresh(host)
    db.refresh(package)
    assert package.installed_version == NEW
    assert package.last_audited > run.completed_at
    compute(db, host)
    rem.refresh_item(db, item)
    assert item.status == "verified_fixed", (item.status, item.verification)
    assert item.cves[0]["outcome"] == "verified_fixed"
    identities = item.verification["identities"]
    assert identities["state"] == "met"
    assert identities["architectures"][0]["installed"]["version"] == NEW
    assert db.query(PatchRemediationItem).count() == 1
    assert datetime.utcnow() >= run.completed_at


def out_of_band_hold():
    as_root("apt-mark hold praxis-demo")


def out_of_band_pin():
    as_root(
        "printf 'Package: praxis-demo\\nPin: version 1.0-1\\nPin-Priority: 1001\\n' "
        "> /etc/apt/preferences.d/praxis-demo-pin"
    )


@pytest.mark.parametrize(
    "change, why",
    [
        (out_of_band_hold, "held"),
        (out_of_band_pin, "pin"),
        (publish_newer_revision, "candidate"),
    ],
)
def test_a_change_made_on_the_host_after_approval_is_refused_before_apt_runs(
    db, seed_distro, admin_user, fresh_host, change, why
):
    """The hold, the pin and the moved candidate are made over SSH after the plan
    was approved. The inventory knows nothing of them; the dispatcher asks apt
    on the host immediately before the install and must refuse."""
    host, _package, _plan, item, execution = approved_run(db, seed_distro, admin_user)
    change()
    dispatch.dispatch_next_batch(db, execution.id, actor_user_id=admin_user.id)
    run = db.query(PatchUpdateExecutionHost).one()
    assert run.state == "failed", (why, run.state, run.error_details)
    assert run.mutation_intent is None, "apt must not have been started"
    assert installed() == OLD, f"the package moved despite the {why} change"
    rem.refresh_item(db, item)
    assert item.status == "failed"
