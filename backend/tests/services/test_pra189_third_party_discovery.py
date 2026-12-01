"""PRA-189 - repository update discovery, the repository policy and selection.

Every repository candidate is judged the same way and fails closed. Only a
finding the operator imported by hand keeps its older rule.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from unittest.mock import MagicMock

import pytest

from app.db.models import (
    Package,
    PackageUpdate,
    PatchUpdatePlanHost,
    PatchUpdatePlanSelectedPackage,
)
from app.services import patch_policy_service, patch_update_plan_service
from app.services import third_party_update_service as discovery
from app.services import update_origin_service as origins
from app.services.package_service import PackageService
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    GITLAB_REPO,
    add_candidate,
    cred,
    group,
    make_host,
    policy_text,
    trust,
)

# -- scan collects origin evidence -------------------------------------------


def _scan_service(db, installed, listing, policy=None, manager="apt", origin=None):
    svc = PackageService(db)
    svc._get_pkg_manager = lambda system: manager
    seen = []

    def fake(system_id, command, timeout=None, user_id=None):
        seen.append(command)
        base = {"status": "success", "stderr": "", "exit_code": 0}
        if "dpkg-query" in command or "rpm -qa" in command:
            return {**base, "stdout": installed}
        if "apt-cache policy" in command:
            if policy is None:
                raise RuntimeError("policy unavailable")
            return {**base, "stdout": policy}
        if "--installed" in command:
            if origin is None:
                return {"status": "error", "stdout": "", "stderr": "x", "exit_code": 1}
            return {**base, "stdout": origin}
        return {**base, "stdout": listing}

    svc.ssh_service.execute_command = MagicMock(side_effect=fake)
    svc.ssh_service.execute_privileged_command = MagicMock(
        return_value={
            "status": "success",
            "stdout": "Hit:1 https://x InRelease\nReading package lists... Done\n",
            "stderr": "",
            "exit_code": 0,
        }
    )
    return svc, seen


def test_apt_scan_records_repository_channel_and_effective_priority(db, make_host):
    host = make_host()
    installed = (
        "gitlab-ce\t17.5.1-ce.0\tinstall ok installed\tamd64\t\n"
        "curl\t7.81.0-1\tinstall ok installed\tamd64\t\n"
    )
    listing = (
        "Listing...\n"
        "gitlab-ce/jammy 17.5.4-ce.0 amd64 [upgradable from: 17.5.1-ce.0]\n"
        "curl/jammy-updates,jammy-security 7.81.0-2 amd64 [upgradable from: 7.81.0-1]\n"
    )
    policy = policy_text(
        "gitlab-ce", "17.5.4-ce.0", GITLAB_REPO, "jammy/main", priority=1001
    )
    svc, seen = _scan_service(db, installed, listing, policy)
    assert svc.scan_packages(host.id)["status"] == "success"
    rows = {
        u.package.name: u for u in db.query(PackageUpdate).filter_by(system_id=host.id)
    }
    assert rows["gitlab-ce"].origin_repo == GITLAB_REPO
    assert rows["gitlab-ce"].origin_channel == "jammy/main"
    # The effective priority after pins, not the source's own.
    assert rows["gitlab-ce"].origin_priority == 1001
    assert (
        rows["curl"].origin_repo is None
        and rows["curl"].origin_channel == "jammy-updates"
    )
    assert any("apt-cache policy -- " in c and "gitlab-ce:amd64" in c for c in seen)
    # APT keeps no record of the installation source, so none is invented, even
    # though the installed version also appears in a repository.
    pkg = db.query(Package).filter_by(system_id=host.id, name="gitlab-ce").one()
    assert pkg.install_origin_repo is None and pkg.install_origin_evidence is None


def test_apt_scan_survives_a_failed_origin_lookup(db, make_host):
    host = make_host()
    installed = "gitlab-ce\t17.5.1-ce.0\tinstall ok installed\tamd64\t\n"
    listing = "gitlab-ce/jammy 17.5.4-ce.0 amd64 [upgradable from: 17.5.1-ce.0]\n"
    svc, _ = _scan_service(db, installed, listing, policy=None)
    result = svc.scan_packages(host.id)
    assert result["status"] == "success" and result["updates_available"] == 1
    upd = db.query(PackageUpdate).filter_by(system_id=host.id).one()
    assert upd.origin_repo is None and upd.available_version == "17.5.4-ce.0"


def _origin_line(name, arch, evr, repo=None):
    return f"{name}\t{arch}\t{evr}" + (f"\t{repo}" if repo else "") + "\n"


def test_rpm_scan_records_offered_and_installed_origin_separately(db, make_host):
    host = make_host("dnf")
    installed = (
        "grafana\t10.4.2-1\t-\t(none)\tx86_64\tgrafana-10.4.2-1.src.rpm\n"
        "bash\t5.1-1\t-\t(none)\tx86_64\tbash-5.1-1.src.rpm\n"
    )
    listing = "grafana.x86_64      10.4.9-1      grafana\n"
    origin = _origin_line("grafana", "x86_64", "0:10.4.2-1", "grafana") + _origin_line(
        "bash", "x86_64", "0:5.1-1"
    )
    svc, seen = _scan_service(db, installed, listing, manager="dnf", origin=origin)
    svc.scan_packages(host.id)
    upd = db.query(PackageUpdate).filter_by(system_id=host.id).one()
    assert upd.origin_repo == "grafana" and upd.origin_channel is None
    pkgs = {p.name: p for p in db.query(Package).filter_by(system_id=host.id)}
    assert pkgs["grafana"].install_origin_repo == "grafana"
    assert pkgs["grafana"].install_origin_evidence == "dnf_from_repo"
    assert pkgs["grafana"].install_origin_identity == "0:10.4.2-1.x86_64"
    # A package DNF has no record for is unknown, not "from the offered repo".
    assert pkgs["bash"].install_origin_repo is None
    assert pkgs["bash"].install_origin_evidence is None
    assert not any("apt-cache" in c for c in seen)


GRAFANA_INSTALLED = "grafana\t{v}\t-\t(none)\tx86_64\tgrafana-{v}.src.rpm\n"
GRAFANA_LISTING = "grafana.x86_64      10.4.9-1      grafana\n"


def _rpm_scan(db, host, version, origin):
    svc, _ = _scan_service(
        db,
        GRAFANA_INSTALLED.format(v=version),
        GRAFANA_LISTING,
        manager="dnf",
        origin=origin,
    )
    svc.scan_packages(host.id)
    return db.query(Package).filter_by(system_id=host.id, name="grafana").one()


def test_installed_origin_is_invalidated_when_the_installed_identity_changes(
    db, make_host
):
    host = make_host("dnf")
    pkg = _rpm_scan(
        db, host, "10.4.2-1", _origin_line("grafana", "x86_64", "0:10.4.2-1", "grafana")
    )
    assert pkg.install_origin_repo == "grafana"
    # The package is upgraded between scans and the lookup is not asked again
    # for the new identity: the old record must not survive.
    pkg = _rpm_scan(db, host, "10.4.9-1", None)
    assert pkg.installed_version == "10.4.9-1"
    assert (
        pkg.install_origin_repo,
        pkg.install_origin_evidence,
        pkg.install_origin_identity,
    ) == (None, None, None)


def test_dnf_evidence_is_bound_to_the_exact_identity(db, make_host):
    host = make_host("dnf")
    # DNF answers for a different revision than the one installed: unknown.
    pkg = _rpm_scan(
        db, host, "10.4.9-1", _origin_line("grafana", "x86_64", "0:10.4.2-1", "grafana")
    )
    assert pkg.install_origin_repo is None
    # An answer for a different epoch is a different identity too.
    pkg = _rpm_scan(
        db, host, "10.4.9-1", _origin_line("grafana", "x86_64", "1:10.4.9-1", "grafana")
    )
    assert pkg.install_origin_repo is None
    pkg = _rpm_scan(
        db, host, "10.4.9-1", _origin_line("grafana", "x86_64", "0:10.4.9-1", "grafana")
    )
    assert pkg.install_origin_repo == "grafana"
    assert pkg.install_origin_identity == "0:10.4.9-1.x86_64"


def test_a_failed_or_omitting_lookup_yields_unknown_never_the_last_answer(
    db, make_host
):
    host = make_host("dnf")
    pkg = _rpm_scan(
        db, host, "10.4.2-1", _origin_line("grafana", "x86_64", "0:10.4.2-1", "grafana")
    )
    assert pkg.install_origin_repo == "grafana"
    pkg = _rpm_scan(db, host, "10.4.2-1", None)  # the query fails
    assert pkg.install_origin_repo is None and pkg.install_origin_identity is None
    pkg = _rpm_scan(
        db, host, "10.4.2-1", _origin_line("grafana", "x86_64", "0:10.4.2-1", "grafana")
    )
    assert pkg.install_origin_repo == "grafana"
    pkg = _rpm_scan(
        db, host, "10.4.2-1", _origin_line("bash", "x86_64", "0:5.1-1", "baseos")
    )
    assert pkg.install_origin_repo is None  # the answer omits this package


def test_an_unbound_record_is_not_used_even_if_a_row_still_holds_one(db, make_host):
    host = make_host("dnf")
    trust(db, "vendor", manager="rpm", allow_installed_origin_change=False)
    pkg, upd = add_candidate(
        db,
        host,
        name="tool",
        installed="1.0-1",
        offered="1.1-1",
        repo="vendor",
        channel=None,
        priority=None,
        ptype="rpm",
        arch="x86_64",
        install_origin="vendor",
    )
    pkg.install_origin_identity = "0:0.9-1.x86_64"  # recorded for an older revision
    db.flush()
    view = _view(db, pkg, upd)
    assert view["installed_origin"]["state"] == "unknown"
    assert _codes(view) == ["installed_origin_unknown"]


def test_apt_scan_records_how_many_instances_offer_the_exact_version(db, make_host):
    host = make_host()
    installed = "gitlab-ce\t17.5.1-ce.0\tinstall ok installed\tamd64\t\n"
    listing = "gitlab-ce/jammy 17.5.4-ce.0 amd64 [upgradable from: 17.5.1-ce.0]\n"
    one = policy_text("gitlab-ce", "17.5.4-ce.0", GITLAB_REPO, "jammy/main")
    svc, _ = _scan_service(db, installed, listing, one)
    svc.scan_packages(host.id)
    assert (
        db.query(PackageUpdate).filter_by(system_id=host.id).one().origin_instances == 1
    )
    for extra, priority in (
        ([("https://other.example.com/x", "jammy/main", 500)], 500),
        ([("https://other.example.com/x", "jammy/main", 400)], 500),
        ([(GITLAB_REPO, "jammy/universe", 300)], 700),
    ):
        two = policy_text(
            "gitlab-ce",
            "17.5.4-ce.0",
            GITLAB_REPO,
            "jammy/main",
            extra_sources=extra,
            source_priority=priority,
            priority=priority,
        )
        svc, _ = _scan_service(db, installed, listing, two)
        svc.scan_packages(host.id)
        upd = db.query(PackageUpdate).filter_by(system_id=host.id).one()
        assert upd.origin_instances == 2, extra


# -- the repository policy -----------------------------------------------------


def _view(db, pkg, upd, host=None):
    return discovery.assess_candidate(origins.list_trusts(db), pkg, upd, system=host)


def _codes(view):
    return [b["code"] for b in view["blockers"]]


def test_a_mapped_candidate_needs_a_trusted_origin(db, make_host):
    host = make_host()
    pkg, upd = add_candidate(db, host)
    view = _view(db, pkg, upd)
    assert view["governed"] and not view["eligible"]
    assert _codes(view) == ["untrusted_origin"]
    assert view["application"]["mapping_id"] == "gitlab"
    assert view["fix_claim"] == {"claimed": False, "basis": "update_availability_only"}
    trust(db)
    view = _view(db, pkg, upd)
    assert view["eligible"] and view["origin"]["trust"] == "trusted"
    assert view["offered_version"] == "17.5.4-ce.0"


@pytest.mark.parametrize(
    "kwargs,code",
    [
        (dict(held=True), "held"),
        (dict(age=timedelta(hours=100)), "stale_metadata"),
        (dict(listing_state="partial"), "unverified_metadata"),
        (dict(listing_state=None), "missing_metadata"),
        (dict(repo=None, channel="jammy"), "unknown_origin"),
        (dict(offered="17.8.1-ce.0", installed="17.4.0-ce.0"), "not_qualified"),
    ],
)
def test_each_condition_blocks_a_mapped_candidate(db, make_host, kwargs, code):
    host = make_host()
    trust(db)
    pkg, upd = add_candidate(db, host, **kwargs)
    view = _view(db, pkg, upd)
    assert code in _codes(view) and view["eligible"] is False


GENERIC_REPO = "http://repo.example.com/x"


@pytest.mark.parametrize(
    "kwargs,code",
    [
        (dict(held=True), "held"),
        (dict(listing_state="failed"), "unverified_metadata"),
        (dict(listing_state="partial"), "unverified_metadata"),
        (dict(listing_state=None), "missing_metadata"),
        (dict(age=timedelta(hours=100)), "stale_metadata"),
        (dict(instances=2), "ambiguous_origin"),
        (dict(entry_enabled=False), "untrusted_origin"),
        (dict(entry_channels=["other"]), "untrusted_origin"),
    ],
)
def test_an_identifiable_generic_third_party_candidate_fails_closed(
    db, make_host, kwargs, code
):
    """No mapping lists the package, but a trusted-origin entry names its
    repository, so it is on the repository path: held, failed, stale, ambiguous
    and no-longer-trusted candidates are refused."""
    host = make_host()
    trust(
        db,
        GENERIC_REPO,
        enabled=kwargs.pop("entry_enabled", True),
        channels=kwargs.pop("entry_channels", None),
    )
    instances = kwargs.pop("instances", 1)
    pkg, upd = add_candidate(
        db,
        host,
        name="vendor-tool",
        installed="1.0",
        offered="1.1",
        repo=GENERIC_REPO,
        channel="stable/main",
        **kwargs,
    )
    upd.origin_instances = instances
    db.flush()
    view = _view(db, pkg, upd)
    assert view["governed"] is True and view["path"] == "repository"
    assert code in _codes(view) and view["eligible"] is False


DISTRO_REPO = "http://archive.example.com/ubuntu"


def _scan_vendor_tool(db, host, primary, extras, *, listed_first):
    """Scan ``vendor-tool`` offered by two instances; ``listed_first`` decides
    which of the two APT prints first when their priorities are equal."""
    installed = "vendor-tool\t1.0\tinstall ok installed\tamd64\t\n"
    listing = "vendor-tool/stable 1.1 amd64 [upgradable from: 1.0]\n"
    first, second = (
        (primary, extras[0]) if listed_first == "primary" else (extras[0], primary)
    )
    text = policy_text(
        "vendor-tool",
        "1.1",
        first[0],
        first[1],
        installed="1.0",
        extra_sources=[(second[0], second[1], first[2] if len(first) > 2 else 500)],
        source_priority=first[2] if len(first) > 2 else 500,
        priority=first[2] if len(first) > 2 else 500,
    )
    svc, _ = _scan_service(db, installed, listing, text)
    svc.scan_packages(host.id)
    pkg = db.query(Package).filter_by(system_id=host.id, name="vendor-tool").one()
    upd = db.query(PackageUpdate).filter_by(package_id=pkg.id).one()
    return pkg, upd


VENDOR_INSTALLED = "vendor-tool\t1.0\tinstall ok installed\tamd64\t\n"
VENDOR_LISTING = "vendor-tool/stable 1.1 amd64 [upgradable from: 1.0]\n"


def many_sources(distinct, *, trusted_last=True, duplicates=1):
    """``distinct`` instances, the trusted vendor repository the lowest priority
    and listed last, each line repeated ``duplicates`` times."""
    rows = [
        (f"https://m{i:02d}.example.com/d", "s/main", 500) for i in range(distinct - 1)
    ]
    rows.append(
        (GENERIC_REPO, "stable/main", 100)
        if trusted_last
        else (GENERIC_REPO, "stable/main", 500)
    )
    return [r for r in rows for _ in range(duplicates)]


def scan_sources(db, host, sources):
    text = policy_text(
        "vendor-tool",
        "1.1",
        sources[0][0],
        sources[0][1],
        installed="1.0",
        priority=sources[0][2],
        source_priority=sources[0][2],
        extra_sources=sources[1:],
    )
    svc, _ = _scan_service(db, VENDOR_INSTALLED, VENDOR_LISTING, text)
    svc.scan_packages(host.id)
    pkg = db.query(Package).filter_by(system_id=host.id, name="vendor-tool").one()
    return pkg, db.query(PackageUpdate).filter_by(package_id=pkg.id).one()


@pytest.mark.parametrize("trust_before_scan", [True, False])
def test_twenty_one_distinct_sources_with_the_last_trusted_are_never_ordinary(
    db, admin_user, make_host, trust_before_scan
):
    """The cap keeps 20 instances, so the trusted one is not among them. The
    candidate must be recorded as incomplete and held back, whether trust was
    configured before the scan or only after it."""
    host = make_host()
    if trust_before_scan:
        trust(db, GENERIC_REPO)
    pkg, upd = scan_sources(db, host, many_sources(21))
    if not trust_before_scan:
        trust(db, GENERIC_REPO)
    assert upd.origin_sources_complete is False
    assert (
        len(upd.origin_sources) == origins.MAX_ORIGIN_SOURCES
        and upd.origin_instances == 21
    )
    assert GENERIC_REPO not in {x["repo"] for x in upd.origin_sources}
    view = _view(db, pkg, upd)
    assert view["governed"] is True and view["path"] == "repository"
    assert {"incomplete_origin_evidence", "ambiguous_origin"} <= set(_codes(view))
    assert view["eligible"] is False
    row = selected(db, plan(db, admin_user, host, f"sel-21-{trust_before_scan}"))[
        "vendor-tool"
    ]
    assert row.state == "unresolvable" and row.details["policy_path"] == "repository"
    assert "incomplete_origin_evidence" in {b["code"] for b in row.details["blockers"]}


def test_twenty_one_distinct_untrusted_sources_are_still_not_ordinary(
    db, admin_user, make_host
):
    host = make_host()
    pkg, upd = scan_sources(db, host, many_sources(21))
    view = _view(db, pkg, upd)
    assert view["path"] == "repository" and view["blockers"] and not view["eligible"]
    row = selected(db, plan(db, admin_user, host, "sel-21-untrusted"))["vendor-tool"]
    assert row.state == "unresolvable"


def test_exactly_twenty_distinct_sources_are_complete_and_stay_ordinary(
    db, admin_user, make_host
):
    host = make_host()
    pkg, upd = scan_sources(db, host, many_sources(20))
    assert upd.origin_sources_complete is True and upd.origin_instances == 20
    assert len(upd.origin_sources) == 20
    assert _view(db, pkg, upd)["path"] == "ordinary"
    row = selected(db, plan(db, admin_user, host, "sel-20"))["vendor-tool"]
    assert row.state == "selected" and row.details["policy_path"] == "ordinary"


def test_twenty_distinct_sources_with_duplicates_keep_the_trusted_last_one(
    db, make_host
):
    """Forty lines, twenty identities: nothing is dropped, so the trusted
    instance in last position is seen and governs."""
    host = make_host()
    trust(db, GENERIC_REPO)
    pkg, upd = scan_sources(db, host, many_sources(20, duplicates=2))
    assert upd.origin_sources_complete is True and upd.origin_instances == 20
    assert GENERIC_REPO in {x["repo"] for x in upd.origin_sources}
    view = _view(db, pkg, upd)
    assert view["governed"] is True and "incomplete_origin_evidence" not in _codes(view)
    assert "ambiguous_origin" in _codes(view)


def test_a_duplicated_single_instance_is_one_instance(db, admin_user, make_host):
    host = make_host()
    trust(db, GENERIC_REPO)
    sources = [(GENERIC_REPO, "stable/main", 500)] * 5
    pkg, upd = scan_sources(db, host, sources)
    assert upd.origin_instances == 1 and upd.origin_sources_complete is True
    assert len(upd.origin_sources) == 1
    assert _view(db, pkg, upd)["eligible"] is True
    row = selected(db, plan(db, admin_user, host, "sel-dup"))["vendor-tool"]
    assert row.state == "selected" and row.details["policy_path"] == "repository"


def test_a_source_line_the_scan_cannot_read_is_incomplete_evidence(db, make_host):
    host = make_host()
    text = policy_text(
        "vendor-tool", "1.1", DISTRO_REPO, "s/main", installed="1.0"
    ).replace(
        " *** 1.0 100",
        "        500 gopher://odd.example.com/x s/main amd64 Packages\n *** 1.0 100",
    )
    svc, _ = _scan_service(db, VENDOR_INSTALLED, VENDOR_LISTING, text)
    svc.scan_packages(host.id)
    pkg = db.query(Package).filter_by(system_id=host.id).one()
    upd = db.query(PackageUpdate).filter_by(package_id=pkg.id).one()
    assert upd.origin_sources_complete is False
    assert _view(db, pkg, upd)["path"] == "repository"


def test_the_policy_caps_and_clipped_output_never_leave_a_candidate_ordinary(
    db, make_host, monkeypatch
):
    monkeypatch.setattr(origins, "POLICY_BATCH_SIZE", 1)
    monkeypatch.setattr(origins, "MAX_POLICY_CALLS", 2)
    host = make_host()
    names = ["aa-tool", "bb-tool", "cc-tool", "dd-tool"]
    installed = "".join(f"{n}\t1.0\tinstall ok installed\tamd64\t\n" for n in names)
    listing = "".join(f"{n}/stable 1.1 amd64 [upgradable from: 1.0]\n" for n in names)
    svc, _ = _scan_service(
        db,
        installed,
        listing,
        policy_text("aa-tool", "1.1", DISTRO_REPO, "s/main", installed="1.0"),
    )
    original = svc.ssh_service.execute_command.side_effect

    def answers(system_id, command, timeout=None, user_id=None):
        if "apt-cache policy" in command and "bb-tool" in command:
            out = policy_text("bb-tool", "1.1", DISTRO_REPO, "s/main", installed="1.0")
            return {
                "status": "success",
                "stdout": out,
                "stderr": "",
                "exit_code": 0,
                "truncated": True,
            }
        return original(system_id, command, timeout, user_id)

    svc.ssh_service.execute_command.side_effect = answers
    svc.scan_packages(host.id)
    states = {
        u.package.name: u.origin_sources_complete
        for u in db.query(PackageUpdate).filter_by(system_id=host.id)
    }
    # Answered in full; clipped; beyond the call cap, twice.
    assert states == {
        "aa-tool": True,
        "bb-tool": False,
        "cc-tool": False,
        "dd-tool": False,
    }
    pkgs = {p.name: p for p in db.query(Package).filter_by(system_id=host.id)}
    for name in ("bb-tool", "cc-tool", "dd-tool"):
        upd = db.query(PackageUpdate).filter_by(package_id=pkgs[name].id).one()
        assert _view(db, pkgs[name], upd)["path"] == "repository"


VENDOR_OK = policy_text(
    "vendor-tool", "1.1", GENERIC_REPO, "stable/main", installed="1.0"
)
VENDOR_NO_SOURCES = (
    "vendor-tool:\n  Installed: 1.0\n  Candidate: 1.1\n  Version table:\n"
    "     1.1 500\n *** 1.0 100\n        100 /var/lib/dpkg/status\n"
)
VENDOR_UNREADABLE = VENDOR_NO_SOURCES.replace(
    "     1.1 500\n",
    "     1.1 500\n        500 gopher://odd.example.com/x s/main amd64 Packages\n",
)
VENDOR_PARTLY_UNREADABLE = VENDOR_UNREADABLE.replace(
    "     1.1 500\n",
    f"     1.1 500\n        500 {GENERIC_REPO} stable/main amd64 Packages\n",
)
VENDOR_OTHER_VERSION = VENDOR_OK.replace("     1.1 500", "     1.0.9 500")
OTHER_PACKAGE = policy_text(
    "some-other", "2", GENERIC_REPO, "stable/main", installed="1"
)


def _response(stdout, status="success", exit_code=0, stderr="", **extra):
    return {
        "status": status,
        "stdout": stdout,
        "stderr": stderr,
        "exit_code": exit_code,
        **extra,
    }


def scan_with_response(db, host, response):
    """Scan ``vendor-tool`` where ``apt-cache policy`` answers with ``response``
    (a result dict, or an exception to raise)."""
    svc, _ = _scan_service(db, VENDOR_INSTALLED, VENDOR_LISTING, VENDOR_OK)
    original = svc.ssh_service.execute_command.side_effect

    def answer(system_id, command, timeout=None, user_id=None):
        if "apt-cache policy" in command:
            if isinstance(response, Exception):
                raise response
            return response
        return original(system_id, command, timeout, user_id)

    svc.ssh_service.execute_command.side_effect = answer
    svc.scan_packages(host.id)
    pkg = db.query(Package).filter_by(system_id=host.id, name="vendor-tool").one()
    return pkg, db.query(PackageUpdate).filter_by(package_id=pkg.id).one()


# (response, stored completeness, origin repository kept)
OBSERVATIONS = {
    "complete": (_response(VENDOR_OK), True, GENERIC_REPO),
    "partial-warning-status": (
        _response(VENDOR_OK, status="warning", exit_code=100),
        False,
        None,
    ),
    "partial-nonzero-success-status": (_response(VENDOR_OK, exit_code=1), False, None),
    "partial-with-warning-text": (
        _response(
            VENDOR_OK,
            status="warning",
            exit_code=100,
            stderr="W: some lists could not be read",
        ),
        False,
        None,
    ),
    "clipped": (_response(VENDOR_OK, truncated=True), False, None),
    "cut-before-final-newline": (_response(VENDOR_OK.rstrip("\n")), False, None),
    "empty-version-no-sources": (_response(VENDOR_NO_SOURCES), False, None),
    "unreadable-only": (_response(VENDOR_UNREADABLE), False, None),
    "partly-unreadable": (_response(VENDOR_PARTLY_UNREADABLE), False, GENERIC_REPO),
    "candidate-version-absent": (_response(VENDOR_OTHER_VERSION), False, None),
    # Not established, and not an invalid observation: nothing was asserted.
    "missing-entry": (_response(OTHER_PACKAGE), None, None),
    "empty-clean-answer": (_response(""), None, None),
    "failed-exception": (RuntimeError("down"), None, None),
    "failed-status": (
        _response("", status="error", exit_code=255, stderr="boom"),
        None,
        None,
    ),
    "failed-nonzero-no-output": (
        _response("", status="warning", exit_code=100),
        None,
        None,
    ),
}


@pytest.mark.parametrize("case", sorted(OBSERVATIONS))
def test_every_kind_of_policy_response_is_classified_through_collection(
    db, make_host, case
):
    response, complete, origin = OBSERVATIONS[case]
    host = make_host()
    pkg, upd = scan_with_response(db, host, response)
    assert upd.origin_sources_complete is complete
    assert upd.origin_repo == origin
    view = _view(db, pkg, upd)
    if complete is False:
        # An invalid or partial observation never reaches the ordinary path or
        # eligibility, trusted repository or not.
        assert view["path"] == "repository" and view["eligible"] is False
        assert "incomplete_origin_evidence" in _codes(view)
        trust(db, GENERIC_REPO)
        again = _view(db, pkg, upd)
        assert again["eligible"] is False
        assert "incomplete_origin_evidence" in _codes(again)
    elif complete is None:
        # A genuine ordinary path never asserts completeness.
        assert view["path"] == "ordinary" and view["eligible"] is True
    else:
        assert view["path"] == "ordinary" and view["eligible"] is True
        trust(db, GENERIC_REPO)
        trusted = _view(db, pkg, upd)
        assert trusted["path"] == "repository" and trusted["eligible"] is True


def test_a_version_with_no_normalized_sources_keeps_no_primary(db, make_host):
    host = make_host()
    _pkg, upd = scan_with_response(db, host, _response(VENDOR_UNREADABLE))
    assert (upd.origin_repo, upd.origin_channel) == (None, None)
    assert upd.origin_instances == 0 and upd.origin_sources == []
    assert upd.origin_sources_complete is False


def test_a_lookup_that_fails_outright_is_not_collected_and_stays_ordinary(
    db, make_host
):
    host = make_host()
    svc, _ = _scan_service(db, VENDOR_INSTALLED, VENDOR_LISTING, policy=None)
    svc.scan_packages(host.id)
    pkg = db.query(Package).filter_by(system_id=host.id).one()
    upd = db.query(PackageUpdate).filter_by(package_id=pkg.id).one()
    assert upd.origin_sources_complete is None
    assert _view(db, pkg, upd)["path"] == "ordinary"


def test_an_rpm_repository_id_that_cannot_be_read_is_incomplete_evidence(db, make_host):
    host = make_host("dnf")
    installed = "tool\t1.0-1\t-\t(none)\tx86_64\ttool-1.0-1.src.rpm\n"
    svc, _ = _scan_service(
        db,
        installed,
        "tool.x86_64      1.1-1      bad;repo\n",
        manager="dnf",
        origin="tool\tx86_64\t0:1.0-1\n",
    )
    svc.scan_packages(host.id)
    pkg = db.query(Package).filter_by(system_id=host.id).one()
    upd = db.query(PackageUpdate).filter_by(package_id=pkg.id).one()
    assert upd.origin_repo is None and upd.origin_sources_complete is False
    assert _view(db, pkg, upd)["path"] == "repository"


@pytest.mark.parametrize("listed_first", ["primary", "other"])
@pytest.mark.parametrize("trusted_priority", [500, 400, 600])
def test_scan_keeps_every_instance_and_either_order_is_governed_and_ambiguous(
    db, make_host, trusted_priority, listed_first
):
    """A distribution archive and a trusted vendor repository offer the same
    version. Which APT lists first, by priority or by position, changes nothing:
    every instance is kept, the candidate is on the repository path, and it is
    ambiguous."""
    host = make_host()
    trust(db, GENERIC_REPO)
    distro = (DISTRO_REPO, "jammy-updates/main", 500)
    vendor = (GENERIC_REPO, "stable/main", trusted_priority)
    pkg, upd = _scan_vendor_tool(db, host, distro, [vendor], listed_first=listed_first)
    sources = {(x["repo"], x["channel"]) for x in upd.origin_sources}
    assert sources == {
        (DISTRO_REPO, "jammy-updates/main"),
        (GENERIC_REPO, "stable/main"),
    }
    assert upd.origin_instances == 2
    view = _view(db, pkg, upd)
    assert view["governed"] is True and view["path"] == "repository"
    assert {"ambiguous_origin"} <= set(_codes(view)) and view["eligible"] is False
    assert {s["repo"] for s in view["origin"]["sources"]} == {DISTRO_REPO, GENERIC_REPO}


@pytest.mark.parametrize("listed_first", ["primary", "other"])
def test_two_distribution_instances_alone_stay_ordinary(db, make_host, listed_first):
    host = make_host()
    distro = (DISTRO_REPO, "jammy-updates/main", 500)
    pocket = ("http://security.example.com/ubuntu", "jammy-security/main", 500)
    pkg, upd = _scan_vendor_tool(db, host, distro, [pocket], listed_first=listed_first)
    assert upd.origin_instances == 2 and len(upd.origin_sources) == 2
    view = _view(db, pkg, upd)
    assert view["governed"] is False and view["path"] == "ordinary"
    assert view["blockers"] == [] and view["eligible"] is True
    assert "ambiguous_origin" in {b["code"] for b in view["strict_blockers"]}


@pytest.mark.parametrize("trusted_first", [True, False])
def test_selection_blocks_an_ambiguous_governed_candidate_in_either_order(
    db, admin_user, make_host, trusted_first
):
    host = make_host()
    trust(db, GENERIC_REPO)
    distro = {"repo": DISTRO_REPO, "channel": "jammy-updates/main", "priority": 500}
    vendor = {"repo": GENERIC_REPO, "channel": "stable/main", "priority": 500}
    ordered = [vendor, distro] if trusted_first else [distro, vendor]
    add_candidate(
        db,
        host,
        name="vendor-tool",
        installed="1.0",
        offered="1.1",
        repo=ordered[0]["repo"],
        channel=ordered[0]["channel"],
        sources=ordered,
    )
    row = selected(db, plan(db, admin_user, host, f"sel-order-{trusted_first}"))[
        "vendor-tool"
    ]
    assert row.state == "unresolvable" and row.details["policy_path"] == "repository"
    assert "ambiguous_origin" in {b["code"] for b in row.details["blockers"]}


def test_observed_repositories_count_every_offering_instance(db, make_host):
    host = make_host()
    add_candidate(
        db,
        host,
        name="vendor-tool",
        installed="1.0",
        offered="1.1",
        repo=DISTRO_REPO,
        channel="jammy-updates/main",
        sources=[
            {"repo": DISTRO_REPO, "channel": "jammy-updates/main", "priority": 500},
            {"repo": GENERIC_REPO, "channel": "stable/main", "priority": 400},
        ],
    )
    repos = {r["repository"] for r in discovery.observed_origins(db, system_ids=None)}
    assert repos == {DISTRO_REPO, GENERIC_REPO}


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(repo="http://archive.example.com/x"),
        dict(repo=None, channel="stable"),
        dict(held=True),
        dict(listing_state="failed"),
        dict(listing_state=None),
        dict(age=timedelta(hours=100)),
        dict(installed="2.0", offered="1.0"),
    ],
)
def test_an_ordinary_update_keeps_its_established_behaviour(db, make_host, kwargs):
    """Nothing names this repository or package, so the new requirements do not
    apply: the update is selectable as it always was. The repository policy's
    view of it is information, never a blocker."""
    host = make_host()
    kwargs = {"repo": "http://other.example.com/x", "channel": "stable/main", **kwargs}
    pkg, upd = add_candidate(
        db, host, name="libfoo", **{"installed": "1.0", "offered": "1.1", **kwargs}
    )
    view = _view(db, pkg, upd)
    assert view["governed"] is False and view["path"] == "ordinary"
    assert view["blockers"] == [] and view["eligible"] is True
    assert view["strict_blockers"]


def test_explicit_validation_applies_the_repository_policy_to_any_candidate(
    db, make_host
):
    host = make_host()
    add_candidate(
        db,
        host,
        name="libfoo",
        installed="1.0",
        offered="1.1",
        repo="http://other.example.com/x",
        channel="stable/main",
        held=True,
    )
    result = discovery.validate_candidate(
        db, system_id=host.id, name="libfoo", version="1.1"
    )
    assert result["valid"] is False
    assert {"held", "untrusted_origin"} <= {b["code"] for b in result["blockers"]}


def test_an_identifiable_candidate_passes_only_with_every_condition_met(db, make_host):
    host = make_host()
    trust(db, GENERIC_REPO)
    pkg, upd = add_candidate(
        db,
        host,
        name="vendor-tool",
        installed="1.0",
        offered="1.1",
        repo=GENERIC_REPO,
        channel="stable/main",
    )
    assert _view(db, pkg, upd)["eligible"] is True


@pytest.mark.parametrize(
    "installed,offered,code",
    [
        ("2.0", "1.0", "downgrade"),
        ("1.0", "1.0", "same_version"),
        ("1:1.0", "2.0", "downgrade"),
        ("1.0~rc1", "1.0~rc1", "same_version"),
        ("1.0", "not a version!", "version_unreadable"),
    ],
)
def test_native_ordering_applies_to_an_unmapped_generic_package(
    db, make_host, installed, offered, code
):
    host = make_host()
    trust(db, "http://repo.example.com/x")
    pkg, upd = add_candidate(
        db,
        host,
        name="vendor-tool",
        installed=installed,
        offered=offered,
        repo="http://repo.example.com/x",
        channel="stable/main",
    )
    assert code in _codes(_view(db, pkg, upd))


def test_native_ordering_accepts_packaging_revisions_and_epoch_bumps_up(db, make_host):
    host = make_host()
    trust(db, "http://repo.example.com/x")
    for name, installed, offered in (
        ("a", "1.0-1", "1.0-2"),
        ("b", "1.0", "1:0.5"),
        ("c", "1.0~rc1", "1.0"),
    ):
        pkg, upd = add_candidate(
            db,
            host,
            name=name,
            installed=installed,
            offered=offered,
            repo="http://repo.example.com/x",
            channel="stable/main",
        )
        assert _view(db, pkg, upd)["eligible"] is True, name


def test_rpm_native_ordering_needs_recorded_epochs(db, make_host):
    host = make_host("dnf")
    trust(db, "vendor", manager="rpm")
    pkg, upd = add_candidate(
        db,
        host,
        name="tool",
        installed="2.0-1",
        offered="1.0-1",
        repo="vendor",
        channel=None,
        priority=None,
        ptype="rpm",
        arch="x86_64",
    )
    assert "downgrade" in _codes(_view(db, pkg, upd))
    pkg.epoch = None
    db.flush()
    assert "epoch_unknown" in _codes(_view(db, pkg, upd))
    pkg.epoch, upd.available_epoch = 0, 3
    upd.available_version = "1.0-1"
    db.flush()
    # A higher offered epoch outranks the lower version natively.
    assert "downgrade" not in _codes(_view(db, pkg, upd))


def test_pin_priority_is_shown_not_blocked(db, make_host):
    host = make_host()
    trust(db)
    pkg, upd = add_candidate(db, host, priority=1001)
    view = _view(db, pkg, upd)
    assert view["pinned"] is True and view["eligible"] is True


# -- installed origin ----------------------------------------------------------


def test_an_unknown_installed_origin_needs_the_administrators_review(db, make_host):
    host = make_host()
    trust(db, allow_installed_origin_change=False)
    pkg, upd = add_candidate(db, host)
    view = _view(db, pkg, upd)
    assert view["installed_origin"] == {
        "repository": None,
        "evidence": None,
        "state": "unknown",
    }
    assert _codes(view) == ["installed_origin_unknown"]
    origins.update_trust(
        db,
        origins.list_trusts(db)[0].id,
        changes={"allow_installed_origin_change": True},
        actor={},
    )
    assert _view(db, pkg, upd)["eligible"] is True
    assert _view(db, pkg, upd)["origin"]["accepts_installed_origin_change"] is True


def test_the_installed_origin_is_not_inferred_from_a_matching_repository(db, make_host):
    """The installed version also appears in the trusted repository, which says
    nothing about how it was installed."""
    host = make_host()
    trust(db, allow_installed_origin_change=False)
    pkg, upd = add_candidate(db, host)
    view = _view(db, pkg, upd)
    assert view["installed_origin"]["state"] == "unknown"
    assert view["installed_origin"]["repository"] is None
    assert view["origin"]["repository"] == GITLAB_REPO


def test_a_recorded_installed_origin_must_match_unless_reviewed(db, make_host):
    host = make_host("dnf")
    trust(db, "vendor", manager="rpm", allow_installed_origin_change=False)
    kw = dict(
        name="tool",
        installed="1.0-1",
        offered="1.1-1",
        repo="vendor",
        channel=None,
        priority=None,
        ptype="rpm",
        arch="x86_64",
    )
    same, same_upd = add_candidate(db, host, install_origin="vendor", **kw)
    view = _view(db, same, same_upd)
    assert view["installed_origin"] == {
        "repository": "vendor",
        "evidence": "dnf_from_repo",
        "state": "same",
    }
    assert view["eligible"] is True

    other_host = make_host("dnf")
    diff, diff_upd = add_candidate(db, other_host, install_origin="distro-base", **kw)
    view = _view(db, diff, diff_upd)
    assert view["installed_origin"]["state"] == "different"
    assert _codes(view) == ["installed_origin_differs"]
    third = make_host("dnf")
    unknown, unknown_upd = add_candidate(db, third, **kw)
    assert _codes(_view(db, unknown, unknown_upd)) == ["installed_origin_unknown"]


# -- listing, scope, pagination ---------------------------------------------------


def test_listing_respects_fleet_scope_and_the_governed_filter(db, make_host):
    a, b = make_host(), make_host()
    trust(db)
    add_candidate(db, a)
    add_candidate(db, b)
    add_candidate(db, a, name="curl", installed="1", offered="2", repo="http://x/y")
    everything = discovery.list_candidates(db, system_ids=None)
    assert everything["total"] == 3
    assert (
        discovery.list_candidates(db, system_ids=None, governed_only=True)["total"] == 2
    )
    assert {i["hostname"] for i in everything["items"]} == {a.hostname, b.hostname}
    assert discovery.list_candidates(db, system_ids={a.id})["total"] == 2
    assert discovery.list_candidates(db, system_ids=set())["items"] == []
    curl = [i for i in everything["items"] if i["name"] == "curl"][0]
    # Ordinary: selectable as always, with the policy's view kept as information.
    assert curl["path"] == "ordinary" and curl["eligible"] is True
    assert "untrusted_origin" in {b["code"] for b in curl["strict_blockers"]}


def test_listing_pages_beyond_one_hundred_candidates(db, make_host):
    host = make_host()
    trust(db, "http://repo.example.com/x")
    for i in range(130):
        add_candidate(
            db,
            host,
            name=f"pkg{i:03d}",
            installed="1",
            offered="2",
            repo="http://repo.example.com/x",
            channel="s/main",
        )
    first = discovery.list_candidates(db, system_ids=None, limit=100, offset=0)
    second = discovery.list_candidates(db, system_ids=None, limit=100, offset=100)
    assert first["total"] == second["total"] == 130
    assert len(first["items"]) == 100 and len(second["items"]) == 30
    names = [i["name"] for i in first["items"]] + [i["name"] for i in second["items"]]
    assert names == sorted(names) and len(set(names)) == 130
    assert (
        discovery.list_candidates(db, system_ids=None, limit=100, offset=130)["items"]
        == []
    )


def test_observed_origins_suggest_but_never_trust(db, make_host):
    host = make_host()
    add_candidate(db, host)
    rows = discovery.observed_origins(db, system_ids=None)
    assert rows[0]["repository"] == GITLAB_REPO
    assert (
        rows[0]["trust"] == "untrusted" and rows[0]["suggested_by_mapping"] == "gitlab"
    )
    assert origins.list_trusts(db) == []
    assert discovery.observed_origins(db, system_ids=set()) == []


def test_validate_detects_a_changed_installed_origin_for_the_same_identity(
    db, make_host
):
    host = make_host("dnf")
    trust(db, "vendor", manager="rpm", allow_installed_origin_change=False)
    pkg, _ = add_candidate(
        db,
        host,
        name="tool",
        installed="1.0-1",
        offered="1.1-1",
        repo="vendor",
        channel=None,
        priority=None,
        ptype="rpm",
        arch="x86_64",
        install_origin="vendor",
    )
    ok = discovery.validate_candidate(
        db, system_id=host.id, name="tool", version="1.1-1"
    )
    assert ok["valid"] is True
    snapshot = discovery.candidate_snapshot(ok["candidate"], "repository")
    assert snapshot["installed_origin_repo"] == "vendor"
    pkg.install_origin_repo = "distro-base"
    db.flush()
    changed = discovery.validate_candidate(
        db, system_id=host.id, name="tool", version="1.1-1", snapshot=snapshot
    )
    assert "installed_origin_changed" in {b["code"] for b in changed["blockers"]}
    # A record for another identity is ignored, so the origin reads as unknown.
    pkg.install_origin_identity = "0:0.9-1.x86_64"
    db.flush()
    stale = discovery.validate_candidate(
        db, system_id=host.id, name="tool", version="1.1-1", snapshot=snapshot
    )
    assert {"installed_origin_changed", "installed_origin_unknown"} <= {
        b["code"] for b in stale["blockers"]
    }


def test_validate_candidate_checks_inventory_hold_origin_and_installed_origin(
    db, make_host
):
    host = make_host()
    trust(db)
    pkg, upd = add_candidate(db, host)
    ok = discovery.validate_candidate(
        db, system_id=host.id, name="gitlab-ce", version="17.5.4-ce.0"
    )
    assert ok["valid"] is True
    snapshot = discovery.candidate_snapshot(ok["candidate"], "repository")
    assert snapshot["policy"] == "repository"
    assert snapshot["installed_origin_repo"] is None

    stale = discovery.validate_candidate(
        db, system_id=host.id, name="gitlab-ce", version="17.5.3-ce.0"
    )
    assert [b["code"] for b in stale["blockers"]] == ["candidate_changed"]
    gone = discovery.validate_candidate(
        db, system_id=host.id, name="missing", version="1"
    )
    assert gone["blockers"][0]["code"] == "candidate_not_offered"

    upd.origin_repo = "https://other.example.com/gitlab"
    db.flush()
    moved = discovery.validate_candidate(
        db,
        system_id=host.id,
        name="gitlab-ce",
        version="17.5.4-ce.0",
        snapshot=snapshot,
    )
    assert {"origin_changed", "untrusted_origin"} <= {
        b["code"] for b in moved["blockers"]
    }
    upd.origin_repo = GITLAB_REPO
    upd.origin_priority = 1001
    db.flush()
    pinned = discovery.validate_candidate(
        db,
        system_id=host.id,
        name="gitlab-ce",
        version="17.5.4-ce.0",
        snapshot=snapshot,
    )
    assert "pin_changed" in {b["code"] for b in pinned["blockers"]}
    upd.origin_priority = 500
    pkg.is_held = True
    db.flush()
    held = discovery.validate_candidate(
        db, system_id=host.id, name="gitlab-ce", version="17.5.4-ce.0"
    )
    assert [b["code"] for b in held["blockers"]] == ["held"]


# -- plan selection ----------------------------------------------------------------


def _policy(db, admin_user, slug, scope_kind="full", scope_packages=None):
    return patch_policy_service.create_policy(
        db,
        actor_user_id=admin_user.id,
        slug=slug,
        name=slug,
        scope_kind=scope_kind,
        scope_packages=scope_packages,
        rollout_cadence="immediate",
        requires_approval=False,
    )


def plan(db, admin_user, host, slug, **policy_kw):
    policy = _policy(db, admin_user, slug, **policy_kw)
    patch_policy_service.bind_host(
        db, policy_id=policy.id, system_id=host.id, actor_user_id=admin_user.id
    )
    return patch_update_plan_service.create_plan(
        db,
        actor_user_id=admin_user.id,
        policy_id=policy.id,
        name=f"plan-{slug}",
        target_system_ids=[host.id],
    )


def selected(db, plan_row):
    return {
        r.package_name: r
        for r in db.query(PatchUpdatePlanSelectedPackage)
        .join(
            PatchUpdatePlanHost,
            PatchUpdatePlanHost.id == PatchUpdatePlanSelectedPackage.plan_host_id,
        )
        .filter(PatchUpdatePlanHost.plan_id == plan_row.id)
    }


def test_selection_records_origin_evidence_for_a_qualifying_candidate(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    row = selected(db, plan(db, admin_user, host, "sel-ok"))["gitlab-ce"]
    assert row.state == "selected" and row.available_version_snapshot == "17.5.4-ce.0"
    assert row.details["policy_path"] == "repository"
    (evidence,) = row.details["candidates"]
    assert evidence["origin_repo"] == GITLAB_REPO and evidence["trust"] == "trusted"
    assert evidence["policy"] == "repository" and evidence["mapping_id"] == "gitlab"
    assert evidence["package_architecture"] == "amd64"
    assert evidence["installed_version"] == "17.5.1-ce.0"
    assert (
        evidence["installed_origin_repo"] is None
        and evidence["fix_claim"]["claimed"] is False
    )


@pytest.mark.parametrize("scope", ["full", "package_allowlist", "package_denylist"])
def test_ordinary_distribution_updates_are_selected_as_they_always_were(
    db, admin_user, make_host, scope
):
    """Nothing names these repositories or packages. Unknown or unreviewed
    origins, held packages, a failed listing and even a downgrade candidate
    keep the behaviour of the existing scopes."""
    host = make_host()
    add_candidate(
        db, host, name="vendor-tool", installed="1", offered="2", repo="http://x/y"
    )
    add_candidate(
        db, host, name="no-origin", installed="1", offered="2", repo=None, channel="s"
    )
    add_candidate(
        db,
        host,
        name="held-one",
        installed="1",
        offered="2",
        repo="http://x/y",
        held=True,
    )
    add_candidate(
        db,
        host,
        name="stale-one",
        installed="1",
        offered="2",
        repo="http://x/y",
        listing_state=None,
    )
    kw = {}
    if scope == "package_allowlist":
        kw["scope_packages"] = ["vendor-tool", "no-origin", "held-one", "stale-one"]
    if scope == "package_denylist":
        kw["scope_packages"] = ["nothing-else"]
    rows = selected(
        db, plan(db, admin_user, host, f"sel-{scope}", scope_kind=scope, **kw)
    )
    assert {n: r.state for n, r in rows.items()} == {
        "vendor-tool": "selected",
        "no-origin": "selected",
        "held-one": "selected",
        "stale-one": "selected",
    }
    assert {r.details["policy_path"] for r in rows.values()} == {"ordinary"}
    assert all("blockers" not in r.details for r in rows.values())


@pytest.mark.parametrize("scope", ["full", "package_allowlist", "package_denylist"])
def test_every_scope_holds_back_a_repository_candidate_that_does_not_qualify(
    db, admin_user, make_host, scope
):
    host = make_host()
    trust(db, "http://x/y")
    add_candidate(
        db,
        host,
        name="vendor-tool",
        installed="1",
        offered="2",
        repo="http://x/y",
        held=True,
    )
    add_candidate(db, host, name="fine", installed="1", offered="2", repo="http://x/y")
    kw = {}
    if scope == "package_allowlist":
        kw["scope_packages"] = ["vendor-tool", "fine"]
    if scope == "package_denylist":
        kw["scope_packages"] = ["nothing-else"]
    rows = selected(
        db, plan(db, admin_user, host, f"sel2-{scope}", scope_kind=scope, **kw)
    )
    assert rows["vendor-tool"].state == "unresolvable"
    assert rows["fine"].state == "selected"
    assert rows["vendor-tool"].details["policy_path"] == "repository"
    assert "held" in {b["code"] for b in rows["vendor-tool"].details["blockers"]}


@pytest.mark.parametrize(
    "setup,needle",
    [
        ("untrusted", "not a trusted origin"),
        ("held", "held"),
        ("skip", "skips the required upgrade stop"),
        ("failed", "latest update listing was failed"),
        ("downgrade", "older than the installed"),
    ],
)
def test_selection_holds_back_candidates_that_do_not_qualify(
    db, admin_user, make_host, setup, needle
):
    host = make_host()
    if setup != "untrusted":
        trust(db)
    kwargs = {"held": setup == "held"}
    if setup == "skip":
        kwargs.update(installed="17.4.0-ce.0", offered="17.8.1-ce.0")
    if setup == "downgrade":
        kwargs.update(installed="17.5.4-ce.0", offered="17.5.1-ce.0")
    add_candidate(db, host, **kwargs)
    if setup == "failed":
        host.update_listing_state = "failed"
        db.flush()
    row = selected(db, plan(db, admin_user, host, f"sel-{setup}"))["gitlab-ce"]
    assert row.state == "unresolvable" and row.selection_reason == "no_available_update"
    assert needle in row.details["message"] and row.details["blockers"]


def test_an_ambiguous_apt_source_is_held_back_at_selection_whatever_the_priority(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    _pkg, upd = add_candidate(db, host)
    upd.origin_instances = 2
    upd.origin_priority = 990  # a clear winner on priority is still ambiguous
    db.flush()
    row = selected(db, plan(db, admin_user, host, "sel-ambiguous"))["gitlab-ce"]
    assert row.state == "unresolvable"
    assert "ambiguous_origin" in {b["code"] for b in row.details["blockers"]}
    # An ordinary update from the same kind of source is not affected.
    other = make_host()
    _pkg, upd = add_candidate(
        db,
        other,
        name="libfoo",
        installed="1",
        offered="2",
        repo="http://x/y",
        channel="s/main",
    )
    upd.origin_instances = 2
    db.flush()
    assert (
        selected(db, plan(db, admin_user, other, "sel-ambiguous-ordinary"))[
            "libfoo"
        ].state
        == "selected"
    )


def test_a_generic_downgrade_is_never_selected(db, admin_user, make_host):
    host = make_host()
    trust(db, "http://repo.example.com/x")
    add_candidate(
        db,
        host,
        name="generic",
        installed="2.0",
        offered="1.0",
        repo="http://repo.example.com/x",
        channel="stable/main",
    )
    row = selected(db, plan(db, admin_user, host, "sel-generic-down"))["generic"]
    assert row.state == "unresolvable"
    assert {b["code"] for b in row.details["blockers"]} == {"downgrade"}


def test_a_failed_latest_listing_overrides_retained_rows_at_selection(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    host.update_listing_state = "failed"
    host.update_listing_checked_at = datetime.utcnow()
    db.flush()
    row = selected(db, plan(db, admin_user, host, "sel-listing"))["gitlab-ce"]
    assert row.state == "unresolvable"
    assert "unverified_metadata" in {b["code"] for b in row.details["blockers"]}


@pytest.mark.parametrize("state", ["partial", "cached"])
def test_other_unverified_latest_listings_also_override(db, make_host, state):
    host = make_host()
    trust(db)
    pkg, upd = add_candidate(db, host)
    host.update_listing_state = state
    db.flush()
    assert _view(db, pkg, upd, host)["metadata"]["state"] == "unverified"


def test_a_multiarch_package_is_selected_only_when_every_architecture_qualifies(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    for arch in ("amd64", "i386"):
        add_candidate(db, host, arch=arch)
    row = selected(db, plan(db, admin_user, host, "sel-multiarch"))["gitlab-ce"]
    assert row.state == "selected"
    # Each architecture keeps its own evidence; none stands for the other.
    assert "candidate" not in row.details
    assert {c["package_architecture"] for c in row.details["candidates"]} == {
        "amd64",
        "i386",
    }

    other = make_host()
    add_candidate(db, other, arch="amd64")
    _pkg, upd = add_candidate(db, other, arch="i386")
    upd.origin_repo = "https://other.example.com/gitlab"
    db.flush()
    held_back = selected(db, plan(db, admin_user, other, "sel-multiarch-bad"))[
        "gitlab-ce"
    ]
    assert held_back.state == "unresolvable"
    assert "untrusted_origin" in {b["code"] for b in held_back.details["blockers"]}


def test_architectures_offered_different_revisions_are_refused_before_approval(
    db, admin_user, make_host
):
    """A row carries one version, so two distinct revisions cannot be approved
    together. The refusal names both and happens at selection."""
    host = make_host()
    trust(db)
    add_candidate(db, host, arch="amd64", offered="17.5.4-ce.0")
    add_candidate(db, host, arch="i386", offered="17.5.5-ce.0")
    row = selected(db, plan(db, admin_user, host, "sel-differ"))["gitlab-ce"]
    assert row.state == "unresolvable" and row.selection_reason == "no_available_update"
    (blocker,) = [
        b
        for b in row.details["blockers"]
        if b["code"] == "architecture_versions_differ"
    ]
    assert (
        "amd64: 17.5.4-ce.0" in blocker["message"]
        and "i386: 17.5.5-ce.0" in blocker["message"]
    )
    # Nothing was approved for dispatch to carry.
    assert row.state != "selected"


def test_ordinary_architectures_with_different_revisions_are_unaffected(
    db, admin_user, make_host
):
    host = make_host()
    add_candidate(
        db,
        host,
        name="libfoo",
        installed="1",
        offered="2",
        repo="http://x/y",
        arch="amd64",
    )
    add_candidate(
        db,
        host,
        name="libfoo",
        installed="1",
        offered="3",
        repo="http://x/y",
        arch="i386",
    )
    row = selected(db, plan(db, admin_user, host, "sel-differ-ordinary"))["libfoo"]
    assert row.state == "selected" and row.details["policy_path"] == "ordinary"


def test_validate_names_one_architecture_for_a_multiarch_package(db, make_host):
    host = make_host()
    trust(db)
    for arch in ("amd64", "i386"):
        add_candidate(db, host, arch=arch)
    ambiguous = discovery.validate_candidate(
        db, system_id=host.id, name="gitlab-ce", version="17.5.4-ce.0"
    )
    assert [b["code"] for b in ambiguous["blockers"]] == ["ambiguous_architecture"]
    named = discovery.validate_candidate(
        db,
        system_id=host.id,
        name="gitlab-ce",
        version="17.5.4-ce.0",
        architecture="i386",
    )
    assert named["valid"] is True and named["candidate"]["architecture"] == "i386"
