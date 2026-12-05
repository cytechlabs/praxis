"""PRA-189 - discovery against real APT and DNF output.

Driven by ``run.sh``, which records what real package managers print in
disposable containers and later runs the install command the product built.
Skipped unless ``PRAXIS_REAL_PM_DIR`` names the recorded output directory.
"""

from __future__ import annotations

import os
import shlex
from pathlib import Path

import pytest

from app.db.models import UpdateOriginTrust
from app.services import third_party_update_service as discovery
from app.services import update_origin_service as origins
from app.services.package_service import PackageService
from app.services.patch_execution_dispatch_service import (
    build_apt_command,
    build_dnf_command,
)

_DIR = os.environ.get("PRAXIS_REAL_PM_DIR")
pytestmark = pytest.mark.skipif(not _DIR, reason="PRAXIS_REAL_PM_DIR not set")

APT_REPO = "http://127.0.0.1:8001"


def _sections(name: str) -> dict:
    text = (Path(_DIR) / name).read_text(encoding="utf-8")
    parts, current = {}, None
    for line in text.splitlines():
        if line.startswith("== "):
            current = line[3:].strip()
            parts[current] = []
        elif current is not None:
            parts[current].append(line)
    return {k: "\n".join(v) + "\n" for k, v in parts.items()}


def _entry(manager, origin, **kw):
    return UpdateOriginTrust(
        id=1,
        label="t",
        package_manager=manager,
        origin=origin,
        channels=None,
        enabled=True,
        **kw,
    )


def _service() -> PackageService:
    return PackageService.__new__(PackageService)  # the parsers touch no state


def test_phase1_apt_real_output_is_understood_and_the_install_identity_built():
    out = _sections("apt.out")
    svc = _service()
    updates = {
        (u["name"], u["arch"]): u
        for u in svc._parse_available_updates_detailed(
            out["apt list --upgradable"], "apt"
        )
        if u["name"].startswith("vendor")
    }
    assert set(updates) == {
        ("vendorapp", "amd64"),
        ("vendorlib", "amd64"),
        ("vendorlib", "i386"),
    }
    policy = origins.parse_apt_policy(
        out["apt-cache policy vendorapp vendorlib vendorlib:i386"]
    )
    for (name, arch), upd in updates.items():
        row = origins.apt_origin_for(policy, name, arch, upd["available_version"])
        assert row is not None and row.sources[0].repo == APT_REPO
    entries = [_entry("apt", APT_REPO)]
    snap = {
        "package_manager": "apt",
        "package_architecture": "i386",
        "installed_version": "1.0.0-1",
        "origin_repo": APT_REPO,
        "origin_channel": "./",
        "origin_priority": 500,
    }

    first = "apt-cache policy vendorapp vendorlib vendorlib:i386"
    assert (
        discovery.evaluate_probe(
            entries,
            manager="apt",
            name="vendorlib",
            version="1.0.4-1",
            snapshot=snap,
            outputs=[out[first]],
        )
        == []
    )
    app_snap = {**snap, "package_architecture": "amd64"}
    two = discovery.evaluate_probe(
        entries,
        manager="apt",
        name="vendorapp",
        version="1.0.4-1",
        snapshot=app_snap,
        outputs=[out["policy with two repos"]],
    )
    assert {b["code"] for b in two} >= {"ambiguous_origin", "untrusted_origin"}
    unequal = discovery.evaluate_probe(
        entries,
        manager="apt",
        name="vendorapp",
        version="1.0.4-1",
        snapshot=app_snap,
        outputs=[out["policy with unequal priorities"]],
    )
    # One instance is preferred (600 against 500), which does not make the
    # source of the install unambiguous.
    assert {b["code"] for b in unequal} >= {"ambiguous_origin", "untrusted_origin"}
    pinned = discovery.evaluate_probe(
        entries,
        manager="apt",
        name="vendorapp",
        version="1.0.4-1",
        snapshot=app_snap,
        outputs=[out["policy with pin"]],
    )
    assert "pin_changed" in {b["code"] for b in pinned}
    # The install command for the multiarch sibling, from the verified identity.
    spec = discovery.install_spec("apt", "vendorlib", "1.0.4-1", snap)
    argv = build_apt_command([spec])
    (Path(_DIR) / "apt.install").write_text(shlex.join(argv))


def test_phase2_apt_installs_exactly_the_named_architecture():
    out = _sections("apt.final.out")
    installed = out["installed after"].split("\n")
    assert "vendorlib:i386 1.0.4-1" in installed
    assert "vendorapp:amd64 1.0.0-1" in installed  # untouched


def test_phase1_rpm_real_output_is_understood_and_the_install_identity_built():
    out = _sections("rpm.out")
    svc = _service()
    updates = {
        u["name"]: u
        for u in svc._parse_available_updates_detailed(out["dnf check-update"], "dnf")
        if u["name"].startswith("vendor")
    }
    assert updates["vendorapp"]["origin_repo"] == "vendor"
    # dnf prints an epoch only when it is not zero.
    assert updates["vendorepoch"]["epoch"] == 2 and updates["vendorapp"]["epoch"] == 0
    assert updates["vendorepoch"]["available_version"] == "1.0.0-1"
    entries = [_entry("rpm", "vendor")]
    snap = {
        "package_manager": "rpm",
        "package_architecture": "x86_64",
        "offered_architecture": "x86_64",
        "installed_version": "2.0.0-1",
        "installed_epoch": 1,
        "installed_origin_repo": "vendor",
        "offered_epoch": 2,
        "origin_repo": "vendor",
    }
    # DNF's own record of where each installed package came from.
    origin_out = out["installed origin"]
    assert "vendorepoch\tx86_64\t1:2.0.0-1\tvendor" in origin_out
    # An installed package DNF has no record for reports no repository.
    bash = [l for l in origin_out.splitlines() if l.startswith("bash\t")][0]
    assert bash.split("\t")[3:] in ([], [""])
    installed_epoch = discovery.evaluate_probe(
        entries,
        manager="rpm",
        name="vendorepoch",
        version="1.0.0-1",
        snapshot=snap,
        outputs=[
            _rpm_installed_line(out, "vendorepoch"),
            origin_out,
            out["repoquery --upgrades"],
        ],
    )
    assert installed_epoch == []
    wrong_epoch = discovery.evaluate_probe(
        entries,
        manager="rpm",
        name="vendorepoch",
        version="1.0.0-1",
        snapshot={**snap, "offered_epoch": 0},
        outputs=[
            _rpm_installed_line(out, "vendorepoch"),
            origin_out,
            out["repoquery --upgrades"],
        ],
    )
    assert "candidate_not_offered" in {b["code"] for b in wrong_epoch}
    two = discovery.evaluate_probe(
        entries,
        manager="rpm",
        name="vendorapp",
        version="1.0.4-1",
        snapshot={
            **snap,
            "installed_version": "1.0.0-1",
            "installed_epoch": 0,
            "offered_epoch": 0,
        },
        outputs=[
            _rpm_installed_line(out, "vendorapp"),
            origin_out,
            out["repoquery two repos"],
        ],
    )
    assert {b["code"] for b in two} >= {"ambiguous_origin", "untrusted_origin"}
    spec = discovery.install_spec("rpm", "vendorepoch", "1.0.0-1", snap)
    (Path(_DIR) / "rpm.install").write_text(shlex.join(build_dnf_command([spec])))


def _rpm_installed_line(out, name):
    for line in out["rpm -qa"].splitlines():
        parts = line.split("\t")
        if parts[0] == name:
            epoch = "(none)" if parts[3] == "(none)" else parts[3]
            return f"{parts[0]}\t{parts[4]}\t{epoch}\t{parts[1]}\n"
    raise AssertionError(name)


def test_phase2_rpm_installs_the_epoch_qualified_identity():
    out = _sections("rpm.final.out")
    assert "vendorepoch-2:1.0.0-1.x86_64" in out["installed after"].split("\n")
