"""PRA-463 - the Grafana checks against a real disposable installation.

Driven by ``grafana_installation.sh``, which installs a Grafana server package
from the vendor's stable APT or RPM repository in a throwaway systemd container,
lists its files for the artifact comparison, runs the commands the product
builds, gates the upgrade on the product's own evaluation, upgrades with the
pinned command the product builds, stops the service and records what the host
printed. The scan, artifact authentication (fetched from the vendor's
repository), comparison, dispatcher, verification and assessment used here are
the product's own; only the transport that would carry the commands is replaced
by those recordings. Skipped unless ``PRAXIS_GRAFANA_SMOKE_DIR`` names that
output directory.
"""

from __future__ import annotations

import json
import os
import shlex
from pathlib import Path

import pytest

from app.db.models import Package, PackageUpdate
from app.services import governed_application_service as governed
from app.services import grafana_update_service as grafana
from app.services import patch_execution_dispatch_service as dispatch
from app.services import third_party_update_service as discovery
from app.services import update_origin_service as origins
from tests.helpers.grafana import (  # noqa: F401; pylint: disable=unused-import
    CFG,
    STABLE,
    declare_instances,
    import_records,
    refusals_in_test_transaction,
)
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    GRAFANA_REPO,
    cred,
    group,
    make_host,
    trust,
)

_DIR = os.environ.get("PRAXIS_GRAFANA_SMOKE_DIR")
pytestmark = pytest.mark.skipif(not _DIR, reason="PRAXIS_GRAFANA_SMOKE_DIR not set")
_FAMILY_FILE = Path(_DIR or ".") / "installed.family"
FAMILY = _FAMILY_FILE.read_text().strip() if _DIR else "apt"
APT = FAMILY == "apt"
ARCH = "amd64" if APT else "x86_64"
PRE = 6 if APT else 7


def read(name: str) -> str:
    return (Path(_DIR) / name).read_text(encoding="utf-8")


def installed(which: str) -> str:
    return read(f"installed.{which}").strip()


def release(which: str) -> str:
    return read(f"version.{which}").strip()


def package() -> str:
    return read("installed.package").strip()


def outputs(prefix: str, count: int):
    return [read(f"{prefix}.{i}.out") for i in range(count)]


def gate(prefix: str):
    return grafana.evaluate_pre_install(
        CFG,
        outputs(prefix, PRE),
        installed_version=installed("old"),
        manager=FAMILY,
        name=package(),
        offered_version=installed("new"),
    )


def checks(result):
    return {c["id"]: c["status"] for c in result["checks"]}


def judge(prefix: str, expected: str):
    return grafana.evaluate_verification(
        CFG,
        None,
        outputs(prefix, 4),
        expected_revision=expected,
        expected_epoch=None if APT else 0,
        expected_architecture=ARCH,
        manager=FAMILY,
    )


# -- the checks before the install -------------------------------------------------


def test_the_healthy_host_with_documented_backups_passed_every_check():
    # Re-judged here from the recorded host output, not taken from the driver.
    assert gate("pre") == []
    assert json.loads(read("pre.blockers.json")) == []
    assert not list(Path(_DIR).glob("pre.*.exit")), "a check exited non-zero"


def test_the_real_stock_plugins_declare_support_for_the_offered_release():
    listed = grafana.installed_plugins(read("pre.2.out"))
    assert listed, "a stock installation installs plugins of its own"
    assert all(d and d["dependencies"]["grafanaDependency"] for _n, d in listed)


@pytest.mark.parametrize(
    "prefix,needle",
    [
        ("pre_nobackup", "no nonempty regular database backup"),
        ("pre_plugin", "example-old-panel"),
        ("pre_extdb", "embedded SQLite"),
        ("pre_down", "service is inactive"),
    ],
)
def test_each_real_unmet_prerequisite_refuses_the_update(prefix, needle):
    messages = " ".join(b["message"] for b in gate(prefix))
    assert needle in messages, messages


@pytest.mark.parametrize(
    "prefix,path",
    [
        ("pre_inipath", "/var/lib/grafana/live.db"),
        ("pre_envpath", "/srv/gfdb/live.db"),
    ],
)
def test_a_real_server_on_another_database_file_is_refused_despite_fresh_backups(
    prefix, path
):
    blockers = gate(prefix)
    messages = " ".join(b["message"] for b in blockers)
    assert f"configured database file is {path}" in messages, messages
    assert f"holds {path} open" in messages, messages
    # The healthy server and the fresh backup of the packaged file pass on their
    # own: only the database the process really uses refuses.
    assert all("database file" in b["message"] for b in blockers), messages
    assert f"open same {path}" not in read(f"{prefix}.1.out")


def test_the_healthy_real_server_held_only_the_packaged_database_open():
    held = [x for x in read("pre.1.out").splitlines() if x.startswith("open ")]
    assert held == ["open same /var/lib/grafana/grafana.db"]


@pytest.mark.skipif(APT, reason="RPM hosts only")
def test_the_real_repository_resolves_both_exact_revisions_to_the_vendor():
    assert read("pre.6.out").splitlines() == [
        "PRAXIS_LOCATIONS installed 1 0 0",
        "PRAXIS_LOCATIONS offered 1 0 0",
    ]


def test_the_configuration_check_printed_no_secret():
    assert "PRAXIS-SMOKE-SECRET" not in "".join(outputs("pre_extdb", PRE))
    assert "ini database.type mysql" in read("pre_extdb.1.out")


@pytest.mark.skipif(APT, reason="RPM hosts only")
def test_a_repository_id_that_points_elsewhere_refuses_the_update():
    messages = " ".join(b["message"] for b in gate("pre_mirror"))
    assert "outside the vendor's stable download location" in messages, messages


@pytest.mark.skipif(APT, reason="RPM hosts only")
def test_dnf_offers_the_newest_series_until_the_repository_is_restricted():
    def offered(name):
        return [
            line.split()[1]
            for line in read(name).splitlines()
            if line.startswith(f"{package()}.x86_64 ")
        ]

    assert offered("updates.unpinned.out") != [installed("new")]
    assert offered("updates.old.out") == [installed("new")]


@pytest.mark.skipif(APT, reason="RPM hosts only")
def test_the_upgrade_alone_left_the_new_release_running_or_says_it_did_not():
    result = judge("verify_as_installed", installed("new"))
    assert result["state"] == "verified", result["checks"]


@pytest.mark.skipif(not APT, reason="APT hosts only")
def test_apt_offers_the_newest_series_until_the_series_is_pinned():
    def candidate(name):
        listing = origins.parse_apt_policy(read(name))
        return origins.apt_policy_entry(listing, package(), "amd64").candidate

    assert candidate("aptpolicy.unpinned.out") != installed("new")
    assert candidate("aptpolicy.old.out") == installed("new")


# -- the running server ------------------------------------------------------------


def test_the_upgraded_server_reports_the_security_build_and_is_verified():
    assert release("new") != release("old")
    result = judge("verify", installed("new"))
    assert result["state"] == "verified", result["checks"]
    assert result["running_version"] == release("new")


def test_the_installed_package_with_a_stopped_service_fails():
    for prefix, expected in (
        ("verify_down", installed("new")),
        ("verify_stopped", installed("old")),
    ):
        result = judge(prefix, expected)
        seen = checks(result)
        assert result["state"] == "failed", prefix
        assert seen["package_revision"] == "pass", prefix
        assert seen["installed_code_version"] == "pass", prefix
        assert seen["service_running"] == "fail", prefix


def test_the_real_host_that_does_not_hold_the_expected_revision_fails():
    result = judge("verify", installed("old"))
    seen = checks(result)
    assert result["state"] == "failed"
    assert seen["package_revision"] == "fail" and seen["running_version"] == "fail"


# -- scan, governed dispatch and installation record on the recordings -------------


class RealHost:
    """A dispatch transport that answers with what the real host printed, the
    host requirements as they stood at ``prefix``."""

    def __init__(self, prefix="pre", listing="artifact.old"):
        from tests.services.test_pra189_third_party_dispatch import (  # pylint: disable=import-outside-toplevel
            Recorder,
        )

        self.inner = Recorder(policy=read("aptpolicy.old.out") if APT else "")
        self.calls = self.inner.calls
        self.answers = {
            read(f"pre.{i}.sh"): read(f"{prefix}.{i}.out") for i in range(PRE)
        }
        self.answers[read("artifact.old.sh")] = read(f"{listing}.out")
        if not APT:
            for i in range(3):
                self.answers[read(f"probe.{i}.sh")] = read(f"probe.{i}.old.out")

    @property
    def installs(self):
        return self.inner.installs

    def __call__(self, system, cmd):
        script = cmd[2] if cmd[0] == "sh" else shlex.join(cmd)
        if script in self.answers:
            self.calls.append(list(cmd))
            return dispatch.DispatchResult(
                exit_code=0, stdout=self.answers[script], transport_name="real"
            )
        return self.inner(system, cmd)


def scan(db, host, which):
    """The product's own scan of what the real host listed."""
    from tests.services.test_pra189_third_party_discovery import (  # pylint: disable=import-outside-toplevel
        _scan_service,
    )

    if APT:
        upgradable = read("upgradable.old") if which == "old" else "Listing...\n"
        svc, seen = _scan_service(
            db,
            read(f"inventory.{which}.out"),
            upgradable,
            read(f"aptpolicy.{which}.out"),
        )
    else:
        svc, seen = _scan_service(
            db,
            read(f"inventory.{which}.out"),
            read(f"updates.{which}.out"),
            manager="dnf",
            origin=read(f"origin.{which}.out"),
        )
    assert svc.scan_packages(host.id)["status"] == "success"
    if not APT:
        # The recorded installed-origin query is the one the scan issues.
        assert read("origin.sh") in seen
    return db.query(Package).filter_by(system_id=host.id, name=package()).one()


class _Answer:
    error = None
    exit_code = 0

    def __init__(self, stdout):
        self.stdout = stdout


def host_check(db, host, prefix="pre", listing="artifact.old"):
    """The product's host check answered with what the real host printed."""
    return discovery.check_application_host(
        db, host, "grafana", run=RealHost(prefix, listing), actor={}
    )


def assessment_of(db, host):
    return discovery.describe_applications(db, host)[0]["assessment"]


def verify(db, host, prefix="verify"):
    answers = outputs(prefix, 4)
    ran = []

    def run(_system, argv):
        ran.append(argv)
        return _Answer(answers.pop(0))

    result = discovery.verify_application(db, host, "grafana", run=run, actor={})
    # The verifier treats a runner error as an unanswered command, so the calls
    # are counted here.
    assert len(ran) == 4 and not answers
    return result


def enterprise():
    return package() == "grafana-enterprise"


def ready_host(db, admin_user, make_host, records=("CVE-2099-20001", "CVE-2026-33380")):
    """A declared single instance, with one record naming both editions and one
    naming only the open source edition."""
    import_records(db, *records)
    host = make_host("apt" if APT else "dnf")
    declare_instances(db, host, admin_user)
    if APT:
        trust(db, origin=GRAFANA_REPO)
    else:
        trust(db, origin="grafana", manager="rpm")
    return host


def test_the_real_installed_files_are_the_official_artifacts():
    cfg = CFG
    for which, expected in (("old", "pass"), ("modified", "fail"), ("new", "pass")):
        comparison = grafana.ArtifactCheck(
            cfg,
            manager=FAMILY,
            name=package(),
            version=installed("new" if which == "new" else "old"),
            epoch=None if APT else 0,
            architecture=ARCH,
        )
        assert comparison.argv is not None, comparison.problem
        # The product builds the very command the host ran.
        built = "new" if which == "new" else "old"
        assert comparison.argv[2] == read(f"artifact.{built}.sh").rstrip("\n")
        check, facts = comparison.judge(read(f"artifact.{which}.out"))
        assert check["status"] == expected, check
        assert facts["files_compared"] > 5000
        if which == "modified":
            assert facts["differences"] == [
                "/usr/share/grafana/conf/defaults.ini differs"
            ]


def test_a_scan_of_the_real_host_is_qualified_claimed_and_planable(
    db, admin_user, make_host
):
    host = ready_host(db, admin_user, make_host)
    pkg = scan(db, host, "old")
    assert pkg.installed_version == installed("old")
    offered = db.query(PackageUpdate).filter_by(package_id=pkg.id).all()
    assert [u.available_version for u in offered] == [installed("new")]
    before = assessment_of(db, host)
    assert before["route"] == grafana.ROUTE_GUIDED
    assert before["vendor"]["claimed"] is False
    assert before["vendor"]["identity"]["installed"]["status"] == "unknown"
    checked = host_check(db, host)
    assert checked["state"] == "passed", checked["checks"]
    assessment = assessment_of(db, host)
    vendor = assessment["vendor"]
    applied = {"CVE-2099-20001"} | (set() if enterprise() else {"CVE-2026-33380"})
    assert {f["cve_id"] for f in vendor["findings"]} == applied
    found = vendor["identity"]["installed"]
    assert found["status"] == "official" and found["basis"] == "artifact_identity"
    assert vendor["identity"]["acquisition"]["state"] == (
        "not_recorded" if APT else "repository_id_recorded"
    )
    assert assessment["route"] == grafana.ROUTE_PACKAGE, assessment["blockers"]
    assert vendor["state"] == grafana.FIX_OFFERED
    assert assessment["fix_claim"]["fixed_version"] == release("new")
    assert discovery.validate_candidate(
        db, system_id=host.id, name=package(), version=installed("new")
    )["valid"]


def test_a_modified_real_installation_is_a_guided_upgrade(db, admin_user, make_host):
    host = ready_host(db, admin_user, make_host)
    scan(db, host, "old")
    checked = host_check(db, host, listing="artifact.modified")
    assert checked["state"] == "failed"
    assert checks(checked)["artifact_identity"] == "fail", checked["checks"]
    got = assessment_of(db, host)
    assert got["route"] == grafana.ROUTE_GUIDED and got["fix_claim"] is None
    assert (
        discovery.validate_candidate(
            db, system_id=host.id, name=package(), version=installed("new")
        )["valid"]
        is False
    )


@pytest.mark.parametrize(
    "prefix,listing,claim_kept",
    [
        ("pre_nobackup", "artifact.old", True),
        ("pre", "artifact.modified", False),
        pytest.param(
            "pre_mirror",
            "artifact.old",
            False,
            marks=pytest.mark.skipif(APT, reason="RPM hosts only"),
        ),
    ],
)
def test_what_the_real_host_refused_at_dispatch_stands_until_a_fresh_check(
    db, admin_user, make_host, prefix, listing, claim_kept
):
    from tests.services.test_pra189_third_party_dispatch import (  # pylint: disable=import-outside-toplevel
        run,
        start,
    )

    host = ready_host(db, admin_user, make_host)
    scan(db, host, "old")
    assert host_check(db, host)["state"] == "passed"
    execution = start(db, admin_user, host, f"real-refused-{prefix}")
    transport = RealHost(prefix, listing)
    _, row = run(db, admin_user, execution, transport)
    assert row.state == "failed", row.error_details
    ran = shlex.split(read("install.sh"))
    assert not any(ran[-1] in c for c in transport.installs)
    got = assessment_of(db, host)
    assert got["host_check"]["state"] == "failed", got["host_check"]
    assert got["route"] != grafana.ROUTE_PACKAGE
    assert bool(got["fix_claim"]) is claim_kept, got["vendor"]["reason"]
    assert host_check(db, host)["state"] == "passed"
    assert assessment_of(db, host)["route"] == grafana.ROUTE_PACKAGE


@pytest.mark.parametrize("prefix", ["pre_inipath", "pre_envpath"])
def test_the_host_check_of_a_real_alternate_database_leaves_a_guided_upgrade(
    db, admin_user, make_host, prefix
):
    host = ready_host(db, admin_user, make_host)
    scan(db, host, "old")
    checked = host_check(db, host, prefix)
    seen = checks(checked)
    assert checked["state"] == "failed" and seen["database"] == "fail", seen
    assert seen["recovery_readiness"] == "pass", seen
    got = assessment_of(db, host)
    assert got["route"] == grafana.ROUTE_GUIDED
    assert "host_check_database" in [
        r["code"] for r in got["guided_upgrade"]["reasons"]
    ]
    assert got["guided_upgrade"]["steps"]
    # Another database changes the route and says nothing about the packages.
    assert seen["artifact_identity"] == "pass", seen
    assert got["fix_claim"]["claimed"] is True
    assert (
        discovery.validate_candidate(
            db, system_id=host.id, name=package(), version=installed("new")
        )["valid"]
        is False
    )


@pytest.mark.skipif(APT, reason="RPM hosts only")
def test_the_host_check_of_a_real_mirrored_repository_blocks(db, admin_user, make_host):
    host = ready_host(db, admin_user, make_host)
    scan(db, host, "old")
    checked = host_check(db, host, "pre_mirror")
    assert checks(checked)["offered_location"] == "fail", checked["checks"]
    got = assessment_of(db, host)
    assert got["route"] == grafana.ROUTE_BLOCKED and got["fix_claim"] is None


def test_the_restricted_repository_lags_a_fix_for_only_the_enterprise_edition(
    db, admin_user, make_host
):
    host = ready_host(db, admin_user, make_host, ("CVE-2099-20002",))
    scan(db, host, "old")
    vendor = assessment_of(db, host)["vendor"]
    assert vendor["claimed"] is False
    if enterprise():
        assert [f["cve_id"] for f in vendor["findings"]] == ["CVE-2099-20002"]
        assert vendor["required_fixed_version"] == "11.6.15+security-01"
        # Nothing is established before the host check, so the lag is explained,
        # not claimed as a state.
        assert vendor["state"] == grafana.INSUFFICIENT
        assert "still affected by CVE-2099-20002" in vendor["reason"]
    else:
        assert vendor["findings"] == [] and vendor["unresolved"] == []


def test_a_governed_upgrade_of_the_real_package_is_verified(db, admin_user, make_host):
    from tests.services.test_pra189_third_party_dispatch import (  # pylint: disable=import-outside-toplevel
        execute,
    )

    host = ready_host(db, admin_user, make_host)
    scan(db, host, "old")
    assert host_check(db, host)["state"] == "passed"
    host_transport = RealHost()
    summary, row = execute(db, admin_user, host, "real-grafana", host_transport)
    assert summary.succeeded_count == 1, row.error_details
    # The host's other pending updates are in the same plan; the server's part is
    # exactly the command the real host ran.
    ran = shlex.split(read("install.sh"))
    server = [c for c in host_transport.installs if ran[-1] in c]
    assert len(server) == 1, host_transport.installs
    assert not any(
        part.startswith(f"{package()}-4.")
        for c in host_transport.installs
        for part in c
    )

    pkg = scan(db, host, "new")
    assert pkg.installed_version == installed("new")
    stopped = verify(db, host, "verify_down")
    assert stopped["state"] == "failed"
    result = verify(db, host)
    assert result["state"] == "verified", result["checks"]
    assert result["running_version"] == release("new")
    if APT:
        assert result["acquisition"]["state"] == "recorded", result["acquisition"]
        db.refresh(pkg)
        assert pkg.install_origin_repo == GRAFANA_REPO
        assert pkg.install_origin_evidence == governed.ACQUISITION_EVIDENCE
    else:
        assert result["acquisition"]["state"] == "not_applicable"
        assert pkg.install_origin_repo == "grafana"
    after = assessment_of(db, host)["vendor"]
    assert after["findings"] == [] and after["claimed"] is False


@pytest.mark.skipif(not APT, reason="APT hosts only")
def test_a_guided_upgrade_of_the_real_apt_package_is_verified_without_a_claim(
    db, admin_user, make_host
):
    host = ready_host(db, admin_user, make_host)
    scan(db, host, "old")
    # The operator upgrades by hand, then the host is scanned and checked.
    pkg = scan(db, host, "new")
    assert pkg.installed_version == installed("new")
    stopped = verify(db, host, "verify_down")
    assert stopped["state"] == "failed"
    result = verify(db, host)
    assert result["state"] == "verified", result["checks"]
    assert result["running_version"] == release("new")
    assert result["acquisition"]["state"] == "not_recorded"
    assert pkg.install_origin_evidence is None
    item = discovery.describe_applications(db, host)[0]
    assert item["verification"]["state"] == "verified"
    assert item["assessment"]["vendor"]["identity"]["installed"]["status"] == "unknown"
    source = origins.apt_origin_for(
        origins.parse_apt_policy(read("aptpolicy.new.out")),
        package(),
        "amd64",
        installed("new"),
    )
    assert {(s.repo, s.channel) for s in source.sources} == {(GRAFANA_REPO, STABLE)}
