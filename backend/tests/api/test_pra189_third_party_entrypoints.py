"""PRA-189 - the discovery path through its normal entry points.

A scan route fed with output captured from a real APT host (a flat third-party
repository with a multiarch library), the trusted-origin and candidate routes,
plan creation and approval, execution start and dispatch. Only the transport is
replaced: package-manager answers are the recorded real output, so the parsers,
the policy checks and the install identity are exercised end to end.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from app.db.models import Credential, Group, HostFacts, PackageUpdate, System
from app.services import patch_execution_dispatch_service as dispatch
from app.services import patch_policy_service
from app.services.ssh_service import SSHService
from tests.helpers.probe_session import (  # noqa: F401; pylint: disable=unused-import
    probes_on_the_fixture_connection,
)

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "third_party"
REPO = "http://127.0.0.1:8001"


def _fx(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


@pytest.fixture
def host(db, seed_distro):
    group = Group(name="pra189-ep-group", description="t")
    cred = Credential(
        name="pra189-ep-cred", auth_method="password", username="root", vault_path="x"
    )
    db.add_all([group, cred])
    db.commit()
    system = System(
        hostname="pra189-ep.example.com",
        ip_address="10.89.7.1",
        distro_id=seed_distro.id,
        os_version="22.04",
        status="Active",
        group_id=group.id,
        credentials_id=cred.id,
    )
    db.add(system)
    db.commit()
    db.add(
        HostFacts(
            system_id=system.id,
            schema_version=1,
            collected_at=datetime.utcnow(),
            source_transport="ssh",
            package_manager="apt",
            distro_id_facts="debian",
        )
    )
    db.commit()
    return system


class FakeHost:
    """Answers the package-manager commands with recorded real output."""

    def __init__(self):
        self.listing_ok = True
        self.policy = _fx("apt_policy_multiarch.txt")
        self.upgradable = _fx("apt_list_upgradable.txt")
        self.policy_status = ("success", 0)
        self.commands = []

    def run(self, system_id, command, timeout=None, user_id=None):
        self.commands.append(command)
        ok = {"status": "success", "stderr": "", "exit_code": 0}
        if "apt-get update" in command:
            return {
                **ok,
                "stdout": "Hit:1 http://127.0.0.1:8001 ./ InRelease\nReading package lists... Done\n",
            }
        if "dpkg-query" in command:
            return {
                **ok,
                "stdout": _fx("apt_list_installed.txt")
                + "libpam0g\t1.5.2-6+deb12u2\tinstall ok installed\tamd64\t\n",
            }
        if "apt-cache policy" in command:
            status, code = self.policy_status
            return {**ok, "status": status, "exit_code": code, "stdout": self.policy}
        if "apt list --upgradable" in command:
            if not self.listing_ok:
                return {
                    "status": "error",
                    "stdout": "",
                    "stderr": "E: failed",
                    "exit_code": 100,
                }
            return {**ok, "stdout": self.upgradable}
        return {**ok, "stdout": ""}


@pytest.fixture
def fake_host(monkeypatch):
    fake = FakeHost()

    def bound(_service, system_id, command, timeout=None, user_id=None):
        return fake.run(system_id, command, timeout, user_id)

    monkeypatch.setattr(SSHService, "execute_command", bound)
    monkeypatch.setattr(SSHService, "execute_privileged_command", bound)
    return fake


@pytest.fixture
def transport(monkeypatch, fake_host):
    """The dispatch adapter: probes answer from recorded output, installs succeed."""
    calls = []

    def fake(db, system, cmd):  # pylint: disable=unused-argument
        calls.append(list(cmd))
        if "PRAXIS_REBOOT_PROBE" in " ".join(cmd):
            return dispatch.DispatchResult(
                exit_code=0, stdout="PRAXIS_REBOOT_PROBE=false", transport_name="fake"
            )
        out = fake_host.policy if cmd[0] == "apt-cache" else "ok"
        return dispatch.DispatchResult(exit_code=0, stdout=out, transport_name="fake")

    monkeypatch.setattr(dispatch, "default_dispatch", fake)
    return calls


def _scan(client, host):
    res = client.post(f"/packages/{host.id}/scan")
    assert res.status_code == 200, res.text
    return res.json()


def _plan_and_start(client, db, admin_user, host, slug):
    policy = patch_policy_service.create_policy(
        db,
        actor_user_id=admin_user.id,
        slug=slug,
        name=slug,
        scope_kind="full",
        rollout_cadence="immediate",
        requires_approval=False,
    )
    patch_policy_service.bind_host(
        db, policy_id=policy.id, system_id=host.id, actor_user_id=admin_user.id
    )
    res = client.post(
        "/patch/update-plans/dry-run", json={"policy_id": policy.id, "name": slug}
    )
    assert res.status_code == 201, res.text
    plan = res.json()
    res = client.post(f"/patch/update-plans/{plan['id']}/approval/approve", json={})
    assert res.status_code == 200, res.text
    res = client.post("/patch/update-executions/start", json={"plan_id": plan["id"]})
    assert res.status_code == 201, res.text
    return res.json()


def _trust(client):
    res = client.post(
        "/third-party-updates/origins/trusted",
        json={
            "label": "Vendor flat repo",
            "package_manager": "apt",
            "origin": REPO,
            # APT keeps no record of where a package was installed from.
            "allow_installed_origin_change": True,
        },
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_scan_records_origin_and_discovery_shows_the_candidate(
    authed_client, db, host, fake_host
):
    scan = _scan(authed_client, host)
    assert scan["status"] == "success"
    rows = {
        (u.package.name, u.available_arch): u
        for u in db.query(PackageUpdate).filter_by(system_id=host.id)
    }
    app = rows[("vendorapp", "amd64")]
    assert (app.origin_repo, app.origin_channel, app.origin_priority) == (
        REPO,
        "./",
        500,
    )
    # Each multiarch row gets its own evidence.
    assert rows[("vendorlib", "i386")].origin_repo == REPO
    assert any("vendorlib:i386" in c for c in fake_host.commands if "apt-cache" in c)

    before = authed_client.get("/third-party-updates/candidates").json()
    assert {i["name"] for i in before["items"]} >= {
        "vendorapp",
        "vendorlib",
        "libpam0g",
    }
    # Nothing is governed yet, so every update is ordinary and unaffected; what
    # the repository policy would say is shown for the operator to review.
    assert all(i["path"] == "ordinary" and i["eligible"] for i in before["items"])
    assert all(
        "untrusted_origin" in {b["code"] for b in i["strict_blockers"]}
        for i in before["items"]
        if i["origin"]["repository"]
    )
    assert (
        authed_client.get("/third-party-updates/candidates?governed_only=true").json()[
            "total"
        ]
        == 0
    )

    _trust(authed_client)
    after = authed_client.get("/third-party-updates/candidates").json()
    by_key = {(i["name"], i["architecture"]): i for i in after["items"]}
    item = by_key[("vendorapp", "amd64")]
    assert item["path"] == "repository"
    assert item["eligible"] is True and item["origin"]["trust"] == "trusted"
    assert by_key[("libpam0g", "amd64")]["path"] == "ordinary"
    assert (
        item["installed_version"] == "1.0.0-1" and item["offered_version"] == "1.0.4-1"
    )
    assert item["origin"]["channel"] == "./" and item["metadata"]["state"] == "fresh"


def test_plan_start_and_dispatch_install_the_verified_identity(
    authed_client, db, admin_user, host, fake_host, transport
):
    _scan(authed_client, host)
    _trust(authed_client)
    execution = _plan_and_start(authed_client, db, admin_user, host, "ep-ok")
    res = authed_client.post(
        f"/patch/update-executions/{execution['id']}/dispatch-next"
    )
    assert res.status_code == 200, res.text
    assert res.json()["succeeded_count"] == 1
    probes = sorted(c[-1] for c in transport if c[0] == "apt-cache")
    installs = [c for c in transport if c[:2] == ["apt-get", "install"]]
    # Each repository package and each architecture is checked with its own
    # probe; the ordinary distribution package is not.
    assert probes == ["vendorapp:amd64", "vendorlib:amd64", "vendorlib:i386"]
    assert len(installs) == 1
    assert installs[0][4:] == [
        "libpam0g=1.5.2-6+deb12u3",
        "vendorapp:amd64=1.0.4-1",
        "vendorlib:amd64=1.0.4-1",
        "vendorlib:i386=1.0.4-1",
    ]


def test_a_failed_rescan_blocks_dispatch_even_though_rows_are_retained(
    authed_client, db, admin_user, host, fake_host, transport
):
    _scan(authed_client, host)
    _trust(authed_client)
    execution = _plan_and_start(authed_client, db, admin_user, host, "ep-failed")
    fake_host.listing_ok = False
    scan = _scan(authed_client, host)
    db.expire_all()  # one shared test session; each real request has its own
    assert db.get(System, host.id).update_listing_state != "fresh"
    assert db.query(PackageUpdate).filter_by(system_id=host.id).count() >= 1
    candidates = authed_client.get("/third-party-updates/candidates").json()["items"]
    assert {i["metadata"]["state"] for i in candidates} == {"unverified"}
    by_name = {i["name"]: i for i in candidates}
    assert by_name["vendorapp"]["eligible"] is False
    # An ordinary distribution update is not made ineligible by it.
    assert by_name["libpam0g"]["path"] == "ordinary" and by_name["libpam0g"]["eligible"]
    res = authed_client.post(
        f"/patch/update-executions/{execution['id']}/dispatch-next"
    )
    assert res.status_code == 200, res.text
    assert res.json()["failed_count"] == 1 and res.json()["succeeded_count"] == 0
    assert not [c for c in transport if c[:2] == ["apt-get", "install"]]
    assert scan["status"] in ("success", "error")


def test_revoking_trust_after_approval_stops_the_install(
    authed_client, db, admin_user, host, fake_host, transport
):
    _scan(authed_client, host)
    entry = _trust(authed_client)
    execution = _plan_and_start(authed_client, db, admin_user, host, "ep-revoke")
    res = authed_client.patch(
        f"/third-party-updates/origins/trusted/{entry['id']}", json={"enabled": False}
    )
    assert res.status_code == 200
    res = authed_client.post(
        f"/patch/update-executions/{execution['id']}/dispatch-next"
    )
    assert res.json()["failed_count"] == 1
    assert transport == [] or all(c[0] != "apt-get" for c in transport)


def test_an_ordinary_distribution_update_flows_through_untouched(
    authed_client, db, admin_user, host, fake_host, transport
):
    """No repository is trusted and no mapping names these packages: plan,
    approve, rescan (even a failed one) and dispatch behave exactly as before,
    with no probe and no identity qualifier."""
    _scan(authed_client, host)
    execution = _plan_and_start(authed_client, db, admin_user, host, "ep-ordinary")
    fake_host.listing_ok = False
    _scan(authed_client, host)
    res = authed_client.post(
        f"/patch/update-executions/{execution['id']}/dispatch-next"
    )
    assert res.status_code == 200, res.text
    assert res.json()["succeeded_count"] == 1
    assert not [c for c in transport if c[0] == "apt-cache"]
    assert [c for c in transport if c[:2] == ["apt-get", "install"]] == [
        [
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            "libpam0g=1.5.2-6+deb12u3",
            "vendorapp=1.0.4-1",
            "vendorlib=1.0.4-1",
        ]
    ]


def _selected_rows(db):
    from app.db.models import PatchUpdatePlanSelectedPackage

    return {r.package_name: r for r in db.query(PatchUpdatePlanSelectedPackage)}


def _dry_run(client, db, admin_user, host, slug):
    policy = patch_policy_service.create_policy(
        db,
        actor_user_id=admin_user.id,
        slug=slug,
        name=slug,
        scope_kind="full",
        rollout_cadence="immediate",
        requires_approval=False,
    )
    patch_policy_service.bind_host(
        db, policy_id=policy.id, system_id=host.id, actor_user_id=admin_user.id
    )
    res = client.post(
        "/patch/update-plans/dry-run", json={"policy_id": policy.id, "name": slug}
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_architectures_offered_different_revisions_are_refused_before_approval(
    authed_client, db, admin_user, host, fake_host, transport
):
    """Through the normal flow: the i386 build is offered a newer revision than
    the amd64 build, so the multiarch library cannot be approved as one row. It
    is refused at selection with both revisions named; the rest of the plan goes
    ahead and the library is never installed."""
    fake_host.upgradable = fake_host.upgradable.replace(
        "vendorlib/unknown 1.0.4-1 i386", "vendorlib/unknown 1.0.5-1 i386"
    )
    fake_host.policy = fake_host.policy.replace(
        "     1.0.4-1 500\n        500 http://127.0.0.1:8001 ./ Packages\n *** 1.0.0-1 500\n"
        "        500 http://127.0.0.1:8001 ./ Packages\n        100 /var/lib/dpkg/status\nvendorlib:i386:\n"
        "  Installed: 1.0.0-1\n  Candidate: 1.0.4-1\n  Version table:\n",
        "     1.0.4-1 500\n        500 http://127.0.0.1:8001 ./ Packages\n *** 1.0.0-1 500\n"
        "        500 http://127.0.0.1:8001 ./ Packages\n        100 /var/lib/dpkg/status\nvendorlib:i386:\n"
        "  Installed: 1.0.0-1\n  Candidate: 1.0.5-1\n  Version table:\n     1.0.5-1 500\n"
        "        500 http://127.0.0.1:8001 ./ Packages\n",
    )
    _scan(authed_client, host)
    _trust(authed_client)
    plan = _dry_run(authed_client, db, admin_user, host, "ep-differ")
    rows = _selected_rows(db)
    lib = rows["vendorlib"]
    assert lib.state == "unresolvable"
    blockers = {b["code"]: b["message"] for b in lib.details["blockers"]}
    assert "amd64: 1.0.4-1" in blockers["architecture_versions_differ"]
    assert "i386: 1.0.5-1" in blockers["architecture_versions_differ"]
    assert rows["vendorapp"].state == "selected"
    approved = authed_client.post(
        f"/patch/update-plans/{plan['id']}/approval/approve", json={}
    )
    assert approved.status_code == 200, approved.text
    started = authed_client.post(
        "/patch/update-executions/start", json={"plan_id": plan["id"]}
    )
    res = authed_client.post(
        f"/patch/update-executions/{started.json()['id']}/dispatch-next"
    )
    assert res.json()["succeeded_count"] == 1
    install = [c for c in transport if c[:2] == ["apt-get", "install"]][0]
    assert "vendorlib" not in " ".join(install)
    assert "vendorapp:amd64=1.0.4-1" in install


@pytest.mark.parametrize(
    "distro_priority,vendor_priority", [(600, 500), (400, 500), (500, 500)]
)
def test_a_trusted_instance_listed_either_way_still_governs_and_blocks_selection(
    authed_client, db, admin_user, host, fake_host, distro_priority, vendor_priority
):
    """The vendor repository is trusted and a distribution archive offers the
    same version. Whichever instance APT lists first and whatever the
    priorities, the plan holds it back as ambiguous, while an unrelated
    distribution update is untouched."""
    top = max(distro_priority, vendor_priority)
    fake_host.policy = (
        "vendorapp:\n  Installed: 1.0.0-1\n  Candidate: 1.0.4-1\n  Version table:\n"
        f"     1.0.4-1 {top}\n"
        f"        {distro_priority} http://archive.example.com/debian ./ Packages\n"
        f"        {vendor_priority} http://127.0.0.1:8001 ./ Packages\n"
        " *** 1.0.0-1 500\n        500 http://127.0.0.1:8001 ./ Packages\n"
        "        100 /var/lib/dpkg/status\n"
    )
    _scan(authed_client, host)
    _trust(authed_client)
    _dry_run(authed_client, db, admin_user, host, "ep-instances")
    rows = _selected_rows(db)
    assert rows["vendorapp"].state == "unresolvable"
    assert rows["vendorapp"].details["policy_path"] == "repository"
    assert "ambiguous_origin" in {
        b["code"] for b in rows["vendorapp"].details["blockers"]
    }
    assert rows["libpam0g"].state == "selected"
    assert rows["libpam0g"].details["policy_path"] == "ordinary"


@pytest.mark.parametrize("trust_before_scan", [True, False])
def test_twenty_one_sources_with_the_trusted_one_last_hold_the_package_back(
    authed_client, db, admin_user, host, fake_host, trust_before_scan
):
    """Through scan, trust, dry-run: the candidate is offered by 21 distinct
    sources and the trusted vendor repository is the last, below the cap. It must
    not become an ordinary update whichever order trust and scan happen in."""
    lines = [
        f"        500 https://m{i:02d}.example.com/d ./ Packages\n" for i in range(20)
    ] + ["        100 http://127.0.0.1:8001 ./ Packages\n"]
    fake_host.policy = (
        "vendorapp:\n  Installed: 1.0.0-1\n  Candidate: 1.0.4-1\n  Version table:\n"
        "     1.0.4-1 500\n"
        + "".join(lines)
        + " *** 1.0.0-1 500\n        500 http://127.0.0.1:8001 ./ Packages\n"
        "        100 /var/lib/dpkg/status\n"
    )
    if trust_before_scan:
        _trust(authed_client)
    _scan(authed_client, host)
    if not trust_before_scan:
        _trust(authed_client)
    upd = (
        db.query(PackageUpdate)
        .filter_by(system_id=host.id)
        .join(PackageUpdate.package)
        .filter_by(name="vendorapp")
        .one()
    )
    assert upd.origin_sources_complete is False and len(upd.origin_sources) == 20
    item = [
        i
        for i in authed_client.get("/third-party-updates/candidates").json()["items"]
        if i["name"] == "vendorapp"
    ][0]
    assert item["path"] == "repository" and item["eligible"] is False
    assert "incomplete_origin_evidence" in {b["code"] for b in item["blockers"]}
    _dry_run(authed_client, db, admin_user, host, f"ep-21-{trust_before_scan}")
    rows = _selected_rows(db)
    assert rows["vendorapp"].state == "unresolvable"
    assert rows["libpam0g"].state == "selected"


VENDORAPP_HEAD = (
    "vendorapp:\n  Installed: 1.0.0-1\n  Candidate: 1.0.4-1\n  Version table:\n"
)
VENDORAPP_TAIL = " *** 1.0.0-1 500\n        500 http://127.0.0.1:8001 ./ Packages\n        100 /var/lib/dpkg/status\n"


@pytest.mark.parametrize(
    "policy,status",
    [
        # a matching version with zero normalized sources
        (VENDORAPP_HEAD + "     1.0.4-1 500\n" + VENDORAPP_TAIL, ("success", 0)),
        # an unreadable source line and nothing else
        (
            VENDORAPP_HEAD
            + "     1.0.4-1 500\n        500 gopher://odd.example.com/x ./ Packages\n"
            + VENDORAPP_TAIL,
            ("success", 0),
        ),
        # a well-formed answer from a command that exited nonzero (warning status)
        (
            VENDORAPP_HEAD
            + "     1.0.4-1 500\n        500 http://127.0.0.1:8001 ./ Packages\n"
            + VENDORAPP_TAIL,
            ("warning", 100),
        ),
    ],
    ids=["zero-sources", "unreadable-source", "nonzero-exit-with-output"],
)
@pytest.mark.parametrize("trust_first", [True, False])
def test_invalid_or_partial_policy_answers_never_become_ordinary(
    authed_client, db, admin_user, host, fake_host, policy, status, trust_first
):
    """Scan route, trust, candidate listing and dry-run: the candidate is held
    back as incomplete evidence whichever order trust and scan happen in, and an
    unrelated ordinary distribution update is selected as always."""
    fake_host.policy = policy
    fake_host.policy_status = status
    if trust_first:
        _trust(authed_client)
    _scan(authed_client, host)
    if not trust_first:
        _trust(authed_client)
    item = [
        i
        for i in authed_client.get("/third-party-updates/candidates").json()["items"]
        if i["name"] == "vendorapp"
    ][0]
    assert item["path"] == "repository" and item["eligible"] is False
    assert "incomplete_origin_evidence" in {b["code"] for b in item["blockers"]}
    _dry_run(authed_client, db, admin_user, host, f"ep-invalid-{trust_first}")
    rows = _selected_rows(db)
    assert rows["vendorapp"].state == "unresolvable"
    assert "incomplete_origin_evidence" in {
        b["code"] for b in rows["vendorapp"].details["blockers"]
    }
    # A partial answer to a batch says nothing reliable about any package in it,
    # so those are held back until a clean rescan; a bad answer for one package
    # leaves the rest of the host's ordinary updates alone.
    expected = "unresolvable" if status[1] else "selected"
    assert rows["libpam0g"].state == expected
