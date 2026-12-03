"""PRA-462 - the GitLab checks against a real disposable installation.

Driven by ``gitlab_installation.sh``, which installs the official ``gitlab-ce``
package in a throwaway container, runs the commands the product builds, gates the
upgrade on the product's own prerequisite evaluation, upgrades with the pinned
command the product builds and records what the host printed. Skipped unless
``PRAXIS_GITLAB_SMOKE_DIR`` names that output directory.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from app.services import application_mapping_service as mappings
from app.services import gitlab_update_service as gitlab
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    cred,
    group,
    make_host,
)

_DIR = os.environ.get("PRAXIS_GITLAB_SMOKE_DIR")
pytestmark = pytest.mark.skipif(not _DIR, reason="PRAXIS_GITLAB_SMOKE_DIR not set")

DOC = mappings.get_mapping("gitlab")
CFG = gitlab.config(DOC)


def read(name: str) -> str:
    return (Path(_DIR) / name).read_text(encoding="utf-8")


def upstream(version: str) -> str:
    return mappings.upstream_version(DOC, version.strip())


def outputs(prefix: str, count: int):
    return [read(f"{prefix}.{i}.out") for i in range(count)]


def pre_install(prefix: str, installed: str):
    return gitlab.evaluate_pre_install(
        CFG,
        outputs(prefix, 5),
        installed_version=installed,
        manager="apt",
        name="gitlab-ce",
    )


def test_the_real_service_supervisor_output_has_every_local_role_running():
    services = gitlab.parse_services(read("status.old.raw"))
    needed = CFG["topology"]["local_services"]
    assert [n for n in needed if n not in services] == []
    assert [n for n in needed if services[n]["state"] != "run"] == []
    assert all(services[n]["uptime"] is not None for n in needed)


def test_the_upgrade_ran_only_after_every_prerequisite_check_passed():
    installed = read("installed.old").strip()
    assert installed == "17.5.1-ce.0"
    assert json.loads(read("pre.blockers.json")) == []
    assert not list(Path(_DIR).glob("pre.*.exit")), "a check exited non-zero"
    # Re-judged here from the recorded host output, not taken from the driver.
    assert pre_install("pre", installed) == []
    # Completed migrations: the vendor query answered and returned no rows.
    assert read("pre.2.out").strip() == "PRAXIS_QUERY_OK"


def test_the_real_backups_are_nonempty_regular_and_compatible():
    data = [
        ln for ln in read("pre.1.out").splitlines() if ln.endswith("_gitlab_backup.tar")
    ]
    assert data, read("pre.1.out")
    mtime, size, name = data[-1].split(None, 2)
    assert (
        int(size) > 0
        and f"_{upstream(read('installed.old'))}_gitlab_backup.tar" in name
    )
    config = [ln for ln in read("pre.1.out").splitlines() if "gitlab_config_" in ln]
    assert config and int(config[-1].split()[1]) > 0


def test_the_real_disk_and_readiness_answers_are_what_the_product_reads():
    sec = gitlab._sections(read("pre.3.out"))  # pylint: disable=protected-access
    for path in CFG["prerequisites"]["free_space_paths"]:
        fields = sec[f"PRAXIS_DF {path}"][-1].split()
        assert fields[3].isdigit() and len(fields) >= 6
    _, answered = gitlab._readiness_codes(
        read("pre.4.out")
    )  # pylint: disable=protected-access
    assert "200" in answered


def test_a_backup_for_another_release_is_refused_with_the_real_listing():
    blockers = pre_install("pre", "17.4.0-ce.0")
    assert any("installed version" in b["message"] for b in blockers), blockers


def test_a_real_host_with_a_stopped_service_and_no_readiness_is_refused():
    blockers = pre_install("pre_down", "17.5.4-ce.0")
    messages = " ".join(b["message"] for b in blockers)
    assert "not running before the update: puma" in messages
    assert "readiness answered" in messages


def test_the_real_upgrade_leaves_the_new_version_installed_and_in_the_code():
    new = read("installed.new").strip()
    assert upstream(new) == read("version.new").strip().split("-")[0]
    assert upstream(read("version.old")) != upstream(new)


def installed_new() -> str:
    return read("installed.new").strip()


def verdict(outputs, expected=None, audited=None, upstream_version=None):
    return gitlab.evaluate_verification(
        CFG,
        upstream_version or upstream(installed_new()),
        outputs,
        expected_revision=expected or installed_new(),
        audited=audited,
    )


def test_the_package_manager_command_the_product_builds_reports_the_installed_revision():
    argvs = gitlab.verification_argvs(CFG, manager="apt", name="gitlab-ce")
    assert len(argvs) == 5
    assert read("verify.4.sh") == argvs[4][2]
    listed = gitlab.installed_revisions(read("verify.4.out"))
    assert len(listed) == 1
    assert listed[0]["state"] == "installed"
    assert listed[0]["revision"] == gitlab.revision_key(installed_new())
    assert listed[0]["arch"] == "amd64"


def test_the_running_process_reports_the_installed_identity():
    argvs = gitlab.verification_argvs(CFG)
    assert len(argvs) == 4
    found = gitlab.runtime_identity(read("verify.3.out"))
    assert len(found) == 1 and found[0]["version"] == upstream(read("installed.new"))
    revision = read("verify.1.out").split("PRAXIS_REVISION", 1)[1].split()[0]
    assert found[0]["revision"].startswith(revision) or revision.startswith(
        found[0]["revision"]
    )


def test_a_restarted_healthy_installation_is_verified_by_its_runtime_identity():
    result = verdict(outputs("verify", 5))
    checks = {c["id"]: c["status"] for c in result["checks"]}
    assert result["state"] == "verified", checks
    assert checks["running_identity"] == "pass"
    assert checks["package_revision"] == "pass"
    assert result["running_version"] == upstream(read("installed.new"))


def test_the_file_version_alone_does_not_verify_the_real_host():
    quiet = outputs("verify", 5)
    quiet[3] = "PRAXIS_RUNTIME\n"
    result = verdict(quiet)
    checks = {c["id"]: c["status"] for c in result["checks"]}
    assert checks["installed_code_version"] == "pass"
    assert result["state"] == "pending" and checks["running_identity"] == "unknown"


def test_the_installed_release_that_is_not_running_fails_on_the_real_host():
    result = verdict(
        outputs("verify", 5),
        expected=read("installed.old").strip(),
        upstream_version="17.5.1",
    )
    checks = {c["id"]: c["status"] for c in result["checks"]}
    assert result["state"] == "failed" and checks["running_identity"] == "fail"
    assert checks["package_revision"] == "fail"


def test_a_stopped_service_fails_verification_on_the_real_host():
    result = verdict(outputs("verify_down", 5))
    checks = {c["id"]: c["status"] for c in result["checks"]}
    assert result["state"] == "failed" and checks["services_running"] == "fail"


def test_a_deployed_packaging_revision_the_host_does_not_have_is_not_verified():
    # The real host runs and reports 17.5.4 at the installed revision; a
    # deployment of a later packaging revision of the same release is not it.
    asked = installed_new().replace("-ce.0", "-ce.1")
    assert asked != installed_new()
    result = verdict(outputs("verify", 5), expected=asked)
    checks = {c["id"]: c for c in result["checks"]}
    assert result["state"] == "failed"
    assert checks["package_revision"]["status"] == "fail"
    assert installed_new() in checks["package_revision"]["detail"]
    assert checks["running_identity"]["status"] == "pass"
    assert checks["readiness"]["status"] == "pass"


def test_without_the_package_manager_answer_or_a_fresh_audit_the_real_host_is_pending():
    silent = outputs("verify", 5)
    silent[4] = ""
    result = verdict(silent)
    checks = {c["id"]: c["status"] for c in result["checks"]}
    assert result["state"] == "pending" and checks["package_revision"] == "unknown"
    stale = {"status": "unknown", "detail": "the inventory was audited long ago"}
    assert verdict(silent, audited=stale)["state"] == "pending"


def test_a_fresh_exact_audit_covers_an_unanswered_package_query_on_the_real_host():
    silent = outputs("verify", 5)
    silent[4] = ""
    fresh = {"status": "pass", "detail": "the inventory audited at X lists Y"}
    result = verdict(silent, audited=fresh)
    assert result["state"] == "verified"
    # It never stands in for the runtime evidence.
    silent[3] = "PRAXIS_RUNTIME\n"
    assert verdict(silent, audited=fresh)["state"] == "pending"


def test_a_nonzero_epoch_is_not_the_epoch_zero_package_the_real_host_reports():
    # dpkg prints no epoch for this package, which is epoch zero.
    assert gitlab.revision_key(installed_new()).startswith("0:")
    result = verdict(outputs("verify", 5), expected=f"1:{installed_new()}")
    checks = {c["id"]: c for c in result["checks"]}
    assert result["state"] == "failed"
    assert checks["package_revision"]["status"] == "fail"
    assert checks["running_identity"]["status"] == "pass"
    zero = verdict(outputs("verify", 5), expected=f"0:{installed_new()}")
    assert zero["state"] == "verified"


def test_a_real_package_listing_with_another_dpkg_state_is_never_verified():
    real = read("verify.4.out")
    for state in ("config-files", "half-installed", "unpacked", "not-installed"):
        edited = outputs("verify", 5)
        edited[4] = real.replace("installed\t", f"{state}\t", 1)
        assert edited[4] != real
        result = verdict(edited)
        checks = {c["id"]: c["status"] for c in result["checks"]}
        assert result["state"] == "failed", state
        assert checks["package_revision"] == "fail"


def test_the_real_host_architecture_is_checked_against_the_expected_one():
    ok = gitlab.evaluate_verification(
        CFG,
        upstream(installed_new()),
        outputs("verify", 5),
        expected_revision=installed_new(),
        expected_architecture="amd64",
    )
    assert ok["state"] == "verified"
    wrong = gitlab.evaluate_verification(
        CFG,
        upstream(installed_new()),
        outputs("verify", 5),
        expected_revision=installed_new(),
        expected_architecture="arm64",
    )
    assert wrong["state"] == "failed"


# -- what APT's own listing does and does not establish ---------------------------


def listing():
    from app.services import (
        update_origin_service as origins,  # pylint: disable=import-outside-toplevel
    )

    return origins.parse_apt_policy(read("aptpolicy.out"))


def test_the_real_apt_listing_says_the_official_repository_offers_the_installed_revision():
    from app.services import (
        update_origin_service as origins,  # pylint: disable=import-outside-toplevel
    )

    row = origins.apt_origin_for(listing(), "gitlab-ce", "amd64", installed_new())
    assert row is not None
    repos = {source.repo for source in row.sources}
    assert repos == {"https://packages.gitlab.com/gitlab/gitlab-ce/debian"}


def test_that_listing_is_an_availability_hint_and_never_confirms_the_installed_package():
    from types import SimpleNamespace  # pylint: disable=import-outside-toplevel

    # A package rebuilt locally under this version string produces the same
    # listing, so the product records no installed origin for an APT package and
    # judges the installed side unknown.
    editions = CFG["editions"]["ce"]
    pkg = SimpleNamespace(
        install_origin_repo=None,
        install_origin_evidence=None,
        install_origin_identity=None,
        package_type="deb",
        epoch=None,
        installed_version=installed_new(),
        architecture="amd64",
    )
    got = gitlab.installed_provenance(
        pkg,
        manager="apt",
        marker=editions["release_marker"],
        bases=editions["repositories"]["apt"],
    )
    assert got["status"] == "unknown"


# -- the governed APT installation and a local package, on real host output ----------
#
# The host outputs below are what the real containers printed for the commands the
# product builds: the scan's inventory command, APT's listing, the dispatch's own
# pre-install host checks and the verification checks. The dispatcher, scan,
# verification and assessment are the product's own code; only the transport that
# would carry the commands is replaced by these recorded answers.

REAL_REPO = "https://packages.gitlab.com/gitlab/gitlab-ce/debian"


def installed_old() -> str:
    return read("installed.old").strip()


class RealHost:
    """A dispatch transport that answers with what the real host printed."""

    def __init__(self):
        from tests.services.test_pra189_third_party_dispatch import (  # pylint: disable=import-outside-toplevel
            Recorder,
        )

        self.inner = Recorder(policy=read("aptpolicy.pre.out"))
        self.calls = self.inner.calls

    @property
    def installs(self):
        return self.inner.installs

    def __call__(self, system, cmd):
        from app.services import (
            patch_execution_dispatch_service as dispatch,  # pylint: disable=import-outside-toplevel
        )

        if cmd[0] == "sh" and len(cmd) >= 3:
            for i in range(5):
                if cmd[2] == read(f"pre.{i}.sh"):
                    self.calls.append(list(cmd))
                    return dispatch.DispatchResult(
                        exit_code=0, stdout=read(f"pre.{i}.out"), transport_name="real"
                    )
        return self.inner(system, cmd)


def scan_real(db, host, inventory, policy, listing=""):
    from tests.services.test_pra189_third_party_discovery import (  # pylint: disable=import-outside-toplevel
        _scan_service,
    )

    svc, _seen = _scan_service(db, read(inventory), listing, read(policy))
    assert svc.scan_packages(host.id)["status"] == "success"


def real_package(db, host):
    from app.db.models import Package  # pylint: disable=import-outside-toplevel

    return db.query(Package).filter_by(system_id=host.id, name="gitlab-ce").one()


def offer_real(db, pkg, version="17.5.5-ce.0"):
    """The repository's next patch release, offered from the real repository and
    channel the host's listing names."""
    from datetime import datetime  # pylint: disable=import-outside-toplevel

    from app.db.models import PackageUpdate  # pylint: disable=import-outside-toplevel

    for old in db_of(pkg).query(PackageUpdate).filter_by(package_id=pkg.id):
        db_of(pkg).delete(old)
    channel = "bookworm/main"
    db_of(pkg).add(
        PackageUpdate(
            package_id=pkg.id,
            system_id=pkg.system_id,
            available_version=version,
            available_arch="amd64",
            update_type="normal",
            discovered_on=datetime.utcnow(),
            observed_at=datetime.utcnow(),
            listing_state="fresh",
            source="listing",
            origin_repo=REAL_REPO,
            origin_channel=channel,
            origin_priority=500,
            origin_sources=[{"repo": REAL_REPO, "channel": channel}],
            origin_sources_complete=True,
            origin_instances=1,
        )
    )
    db_of(pkg).flush()


def db_of(obj):
    from sqlalchemy.orm import object_session  # pylint: disable=import-outside-toplevel

    return object_session(obj)


def verify_real(db, host):
    from app.services import (
        third_party_update_service as discovery,  # pylint: disable=import-outside-toplevel
    )

    answers = iter(outputs("verify", 5))

    class Out:
        error = None
        exit_code = 0

        def __init__(self, stdout):
            self.stdout = stdout

    return discovery.verify_application(
        db, host, "gitlab", run=lambda _s, _a: Out(next(answers)), actor={}
    )


def vendor_of(db, host):
    from app.services import (
        third_party_update_service as discovery,  # pylint: disable=import-outside-toplevel
    )

    items = [
        i for i in discovery.describe_applications(db, host) if i["role"] == "server"
    ]
    return items[0]["assessment"]["vendor"]


def upgrade_listing() -> str:
    return (
        "Listing...\n"
        f"gitlab-ce/bookworm {installed_new()} amd64 [upgradable from: {installed_old()}]\n"
    )


def test_the_real_listing_just_before_the_upgrade_passes_the_dispatchs_own_validation(
    db,
):
    from app.services import (
        third_party_update_service as discovery,  # pylint: disable=import-outside-toplevel
    )
    from app.services import (
        update_origin_service as origins,  # pylint: disable=import-outside-toplevel
    )
    from tests.helpers.third_party import (  # pylint: disable=import-outside-toplevel
        trust,
    )

    trust(db, origin=REAL_REPO)
    entry = origins.apt_policy_entry(
        origins.parse_apt_policy(read("aptpolicy.pre.out")), "gitlab-ce", "amd64"
    )
    assert entry.installed == installed_old() and entry.candidate == installed_new()
    source = entry.versions[installed_new()].sources
    assert {(s.repo, s.channel) for s in source} == {(REAL_REPO, "bookworm/main")}
    snapshot = {
        "policy": "repository",
        "package_architecture": "amd64",
        "installed_version": installed_old(),
        "origin_repo": REAL_REPO,
        "origin_channel": "bookworm/main",
        "origin_priority": entry.versions[installed_new()].priority,
    }
    blockers = discovery._evaluate_apt(  # pylint: disable=protected-access
        origins.list_trusts(db),
        "gitlab-ce",
        installed_new(),
        snapshot,
        read("aptpolicy.pre.out"),
    )
    assert blockers == []


def test_a_governed_upgrade_of_the_real_package_confirms_the_installed_origin_and_supports_a_claim(
    db, admin_user, make_host
):
    from app.services import (
        gitlab_update_service as assessor,  # pylint: disable=import-outside-toplevel
    )
    from tests.helpers.third_party import (  # pylint: disable=import-outside-toplevel
        trust,
    )
    from tests.services.test_pra189_third_party_dispatch import (  # pylint: disable=import-outside-toplevel
        execute,
    )
    from tests.services.test_pra462_gitlab_pilot import (  # pylint: disable=import-outside-toplevel
        import_records,
    )

    import_records(db, "CVE-2099-10011")
    host = make_host()
    trust(db, origin=REAL_REPO)
    scan_real(db, host, "inventory.old.out", "aptpolicy.pre.out", upgrade_listing())
    pkg = real_package(db, host)
    assert pkg.installed_version == installed_old()
    # Before any governed run the installed origin is unknown, as on any APT host.
    assert pkg.install_origin_evidence is None

    recorder = RealHost()
    summary, _row = execute(db, admin_user, host, "real-governed", recorder)
    assert summary.succeeded_count == 1, summary
    assert any(
        f"gitlab-ce:amd64={installed_new()}" in " ".join(c) for c in recorder.installs
    )

    # The next scan lists the new revision on the real host, then the operator
    # runs the verification, whose live answers are the real host's.
    scan_real(db, host, "inventory.new.out", "aptpolicy.out")
    db.refresh(pkg)
    assert pkg.installed_version == installed_new()
    verdict = verify_real(db, host)
    assert verdict["state"] == "verified" and verdict["revision_source"] == "live"
    assert verdict["acquisition"] == {"state": "recorded", "repository": REAL_REPO}
    assert pkg.install_origin_evidence == assessor.ACQUISITION_EVIDENCE

    offer_real(db, pkg)
    result = vendor_of(db, host)
    assert result["identity"]["installed"]["status"] == "official"
    assert result["identity"]["installed"]["evidence"] == assessor.ACQUISITION_EVIDENCE
    assert result["claimed"] is True and result["state"] == assessor.FIX_OFFERED


def test_a_package_built_locally_under_the_same_version_string_stays_unknown(
    db, make_host
):
    from app.services import (
        gitlab_update_service as assessor,  # pylint: disable=import-outside-toplevel
    )
    from tests.helpers.third_party import (  # pylint: disable=import-outside-toplevel
        trust,
    )
    from tests.services.test_pra462_gitlab_pilot import (  # pylint: disable=import-outside-toplevel
        import_records,
    )

    # Both real hosts' listings show the official repository offering the
    # installed revision. (APT lists the locally built copy as a separate row
    # because its content differs; the product does not rely on that, which
    # depends on APT's own state, and records no origin from any listing.)
    offered = (
        f"{installed_new()} 500\n        500 {REAL_REPO} bookworm/main amd64 Packages"
    )
    for name in ("local.aptpolicy.out", "aptpolicy.out"):
        assert offered in read(name), name

    import_records(db, "CVE-2099-10011")
    host = make_host()
    trust(db, origin=REAL_REPO)
    scan_real(db, host, "local.inventory.out", "local.aptpolicy.out")
    pkg = real_package(db, host)
    assert pkg.installed_version == installed_new()
    offer_real(db, pkg)
    # Even a fully healthy live verification records nothing: no governed run
    # of Praxis put this revision here.
    verdict = verify_real(db, host)
    assert verdict["acquisition"]["state"] == "not_recorded"
    assert "no governed installation" in verdict["acquisition"]["reason"]
    assert pkg.install_origin_evidence is None
    result = vendor_of(db, host)
    assert result["identity"]["installed"]["status"] == "unknown"
    assert result["claimed"] is False and result["state"] == assessor.INSUFFICIENT


# -- the scan's own inventory command on the real host -------------------------------


def listing_result(name: str) -> dict:
    """The recorded output of the scan's listing command as the SSH layer would
    return it: its stdout and the exit status the host reported for it."""
    code = int(read(name.replace(".out", ".rc")).strip())
    return {
        "status": "success" if code == 0 else "warning",
        "stdout": read(name),
        "stderr": "",
        "exit_code": code,
    }


@pytest.mark.parametrize(
    "name", ["inventory.old.out", "inventory.new.out", "local.inventory.out"]
)
def test_the_real_listing_command_exits_zero_and_closes_its_listing(name):
    from app.services.package_service import (  # pylint: disable=import-outside-toplevel
        PackageService,
    )

    got = listing_result(name)
    assert got["exit_code"] == 0
    assert got["stdout"].splitlines()[-1] == "PRAXIS_DPKG_LISTING_END"
    assert (
        PackageService._apt_listing_noise(  # pylint: disable=protected-access
            got["stdout"]
        )
        == []
    )
    assert PackageService._apt_inventory_complete(  # pylint: disable=protected-access
        got
    )
    assert (
        PackageService._package_listing_error(  # pylint: disable=protected-access
            1, "host", got, "apt"
        )
        is None
    )
    # The parser reads no state; build the service without a database session.
    rows = PackageService.__new__(
        PackageService
    )._parse_installed_packages(  # pylint: disable=protected-access
        got["stdout"], "apt"
    )
    assert [r["name"] for r in rows].count("gitlab-ce") == 1
    assert all(r["architecture"] for r in rows)


def test_a_real_dpkg_query_failure_is_the_listing_commands_failure():
    from app.services.package_service import (  # pylint: disable=import-outside-toplevel
        PackageService,
    )

    got = listing_result("inventory.broken.out")
    # The real dpkg-query could not parse its database. With a filter after it,
    # the pipeline would have reported success; the command reports the failure.
    assert got["exit_code"] == 2
    assert "PRAXIS_DPKG_LISTING_END" not in got["stdout"]
    assert (
        "must be followed by colon" in got["stdout"] or "end of file" in got["stdout"]
    )
    assert (
        not PackageService._apt_inventory_complete(  # pylint: disable=protected-access
            got
        )
    )
    error = PackageService._package_listing_error(  # pylint: disable=protected-access
        1, "host", got, "apt"
    )
    assert error is not None and error["status"] == "error"
    assert error["evidence_incomplete"] is True
    # Even if the exit status were lost, the diagnostics and the missing end
    # marker keep the listing from being read as complete.
    quiet = {**got, "exit_code": 0, "status": "success"}
    assert (
        not PackageService._apt_inventory_complete(  # pylint: disable=protected-access
            quiet
        )
    )


def test_real_dpkg_query_warnings_with_a_zero_exit_are_not_a_complete_listing():
    from app.services.package_service import (  # pylint: disable=import-outside-toplevel
        PackageService,
    )

    got = listing_result("inventory.warning.out")
    assert got["exit_code"] == 0
    assert got["stdout"].splitlines()[-1] == "PRAXIS_DPKG_LISTING_END"
    assert "warning: parsing file" in got["stdout"]
    assert PackageService._apt_listing_noise(  # pylint: disable=protected-access
        got["stdout"]
    )
    assert (
        not PackageService._apt_inventory_complete(  # pylint: disable=protected-access
            got
        )
    )
    error = PackageService._package_listing_error(  # pylint: disable=protected-access
        1, "host", got, "apt"
    )
    assert error is not None and error["status"] == "error"


def test_a_real_empty_listing_is_not_evidence_that_anything_was_removed():
    from app.services.package_service import (  # pylint: disable=import-outside-toplevel
        PackageService,
    )

    # dpkg-query exits zero and prints nothing for a database directory it
    # cannot find. The marker is there, but no package was listed at all.
    got = listing_result("inventory.empty.out")
    assert got["exit_code"] == 0
    assert got["stdout"].strip() == "PRAXIS_DPKG_LISTING_END"
    assert (
        not PackageService._apt_inventory_complete(  # pylint: disable=protected-access
            got
        )
    )
    error = PackageService._package_listing_error(  # pylint: disable=protected-access
        1, "host", got, "apt"
    )
    assert error is not None and error["status"] == "error"
    assert error["evidence_incomplete"] is True and "no packages" in error["message"]


def test_a_real_held_package_is_listed_installed_and_recorded_as_held():
    from app.services.package_service import (  # pylint: disable=import-outside-toplevel
        PackageService,
    )

    got = listing_result("inventory.held.out")
    assert got["exit_code"] == 0
    # What the host printed for the held package, not a fixture of it.
    line = [x for x in got["stdout"].splitlines() if x.startswith("zlib1g\t")]
    assert len(line) == 1 and "\thold ok installed\t" in line[0], line
    assert PackageService._apt_inventory_complete(  # pylint: disable=protected-access
        got
    )
    parse = PackageService.__new__(
        PackageService
    )._parse_installed_packages  # pylint: disable=protected-access
    rows = parse(got["stdout"], "apt")
    held = [r for r in rows if r.get("held")]
    assert [r["name"] for r in held] == ["zlib1g"]
    # Every other installed package is still listed, and none is marked held.
    plain = parse(listing_result("inventory.new.out")["stdout"], "apt")
    assert {r["name"] for r in rows} == {r["name"] for r in plain}
