"""PRA-189 - the checks made immediately before a repository update is installed."""

from __future__ import annotations

from datetime import datetime

import pytest

from app.db.models import (
    Package,
    PackageUpdate,
    PatchAdvisory,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionHostPackage,
    PatchUpdatePlanSelectedPackage,
)
from app.services import patch_execution_dispatch_service as dispatch
from app.services import patch_execution_service, patch_update_plan_service
from app.services import third_party_update_service as discovery
from app.services import update_origin_service as origins
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    GITLAB_REPO,
    add_candidate,
    cred,
    gitlab_answer,
    group,
    make_host,
    manual_finding,
    policy_text,
    trust,
)
from tests.services.test_pra189_third_party_discovery import (
    GENERIC_REPO,
    _scan_service,
    many_sources,
    plan,
    scan_sources,
    selected,
)


class Recorder:
    """A dispatch callable that answers the read-only probes from canned output
    and records every command, installs included."""

    def __init__(
        self,
        policy="",
        rpm_installed="",
        rpm_origin="",
        rpm_offered="",
        probe_exit=0,
        install_exit=0,
    ):
        self.calls = []
        self.policy = policy
        self.rpm_installed = rpm_installed
        self.rpm_origin = rpm_origin
        self.rpm_offered = rpm_offered
        self.probe_exit = probe_exit
        self.install_exit = install_exit

    def __call__(self, system, cmd):
        self.calls.append(list(cmd))
        stdout = gitlab_answer(cmd)
        if stdout is not None:
            return dispatch.DispatchResult(
                exit_code=self.probe_exit, stdout=stdout, transport_name="fake"
            )
        if cmd[0] == "apt-cache":
            stdout = self.policy
        elif cmd[0] == "rpm":
            stdout = self.rpm_installed
        elif cmd[:4] == ["dnf", "-q", "repoquery", "--installed"]:
            stdout = self.rpm_origin
        elif cmd[:4] == ["dnf", "-q", "repoquery", "--upgrades"]:
            stdout = self.rpm_offered
        if stdout is not None:
            return dispatch.DispatchResult(
                exit_code=self.probe_exit, stdout=stdout, transport_name="fake"
            )
        return dispatch.DispatchResult(
            exit_code=self.install_exit, stdout="done", transport_name="fake"
        )

    @property
    def installs(self):
        return [
            c
            for c in self.calls
            if c[:2] == ["apt-get", "install"] or c[:2] == ["dnf", "install"]
        ]


def start(db, admin_user, host, slug, **policy_kw):
    plan_row = plan(db, admin_user, host, slug, **policy_kw)
    plan_row = patch_update_plan_service.approve_directly(
        db, plan_row.id, actor_user_id=admin_user.id
    )
    return patch_execution_service.start_execution(
        db, plan_id=plan_row.id, actor_user_id=admin_user.id, max_parallel_per_wave=1
    )


def run(db, admin_user, execution, recorder):
    summary = dispatch.dispatch_next_batch(
        db, execution.id, actor_user_id=admin_user.id, dispatch_callable=recorder
    )
    row = db.query(PatchUpdateExecutionHost).filter_by(execution_id=execution.id).one()
    return summary, row


def execute(db, admin_user, host, slug, recorder):
    return run(db, admin_user, start(db, admin_user, host, slug), recorder)


def good_policy(**kw):
    return policy_text("gitlab-ce", "17.5.4-ce.0", GITLAB_REPO, "jammy/main", **kw)


def codes(row):
    return [b["code"] for b in row.error_details["failures"][0]["blockers"]]


# -- the happy path and withdrawn trust ----------------------------------------


def test_dispatch_checks_the_host_then_installs_the_verified_identity(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = Recorder(policy=good_policy())
    summary, host_row = execute(db, admin_user, host, "disp-ok", rec)
    assert summary.succeeded_count == 1 and host_row.state == "succeeded"
    assert rec.calls[0] == ["apt-cache", "policy", "--", "gitlab-ce:amd64"]
    assert rec.installs == [
        [
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            "gitlab-ce:amd64=17.5.4-ce.0",
        ]
    ]


def test_dispatch_refuses_when_trust_is_withdrawn_after_planning(
    db, admin_user, make_host
):
    host = make_host()
    entry = trust(db)
    add_candidate(db, host)
    execution = start(db, admin_user, host, "disp-revoked")
    origins.update_trust(db, entry.id, changes={"enabled": False}, actor={})
    rec = Recorder(policy=good_policy())
    _, host_row = run(db, admin_user, execution, rec)
    assert host_row.state == "failed"
    assert host_row.error_details["code"] == "candidate_revalidation_failed"
    assert rec.calls == []
    pkg_row = (
        db.query(PatchUpdateExecutionHostPackage)
        .filter_by(execution_host_id=host_row.id)
        .one()
    )
    assert (
        pkg_row.outcome == "failed"
        and pkg_row.error_code == "candidate_revalidation_failed"
    )


def test_dispatch_refuses_when_trust_is_deleted_after_planning(
    db, admin_user, make_host
):
    host = make_host()
    entry = trust(db, "http://repo.example.com/x")
    add_candidate(
        db,
        host,
        name="vendor-tool",
        installed="1.0",
        offered="1.1",
        repo="http://repo.example.com/x",
        channel="stable/main",
    )
    execution = start(db, admin_user, host, "disp-deleted")
    origins.delete_trust(db, entry.id, actor={})
    rec = Recorder()
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.calls == []
    assert "untrusted_origin" in codes(row)


def test_dispatch_refuses_a_package_held_after_planning(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    execution = start(db, admin_user, host, "disp-held")
    db.query(Package).filter_by(system_id=host.id, name="gitlab-ce").update(
        {"is_held": True}
    )
    db.flush()
    rec = Recorder(policy=good_policy())
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.calls == []
    assert codes(row)[0] == "held"


def test_dispatch_refuses_a_generic_package_held_after_planning(
    db, admin_user, make_host
):
    host = make_host()
    trust(db, "http://repo.example.com/x")
    add_candidate(
        db,
        host,
        name="vendor-tool",
        installed="1.0",
        offered="1.1",
        repo="http://repo.example.com/x",
        channel="stable/main",
    )
    execution = start(db, admin_user, host, "disp-generic-held")
    db.query(Package).filter_by(system_id=host.id).update({"is_held": True})
    db.flush()
    rec = Recorder()
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.calls == [] and "held" in codes(row)


def test_a_failed_latest_listing_overrides_retained_rows_at_dispatch(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    execution = start(db, admin_user, host, "disp-listing")
    host.update_listing_state = "failed"
    host.update_listing_checked_at = datetime.utcnow()
    db.flush()
    rec = Recorder(policy=good_policy())
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.calls == []
    assert "unverified_metadata" in codes(row)


def test_dispatch_refuses_a_candidate_that_became_a_downgrade(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    pkg, _ = add_candidate(db, host)
    execution = start(db, admin_user, host, "disp-downgrade")
    pkg.installed_version = "17.5.9-ce.0"
    db.flush()
    rec = Recorder(policy=good_policy())
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and "downgrade" in codes(row)


# -- the recorded path is never downgraded ------------------------------------------------


def rescan_with_failed_listing(db, host, installed_text):
    """A real rescan whose update listing fails: earlier candidate rows stay as
    last-known data and the host's latest listing is recorded as failed."""
    svc, _ = _scan_service(db, installed_text, "", policy="", manager="apt")
    original = svc.ssh_service.execute_command.side_effect

    def fail_listing(system_id, command, timeout=None, user_id=None):
        if "apt list" in command:
            return {
                "status": "error",
                "stdout": "",
                "stderr": "E: failed",
                "exit_code": 100,
            }
        return original(system_id, command, timeout, user_id)

    svc.ssh_service.execute_command.side_effect = fail_listing
    svc.scan_packages(host.id)
    db.expire_all()


INSTALLED_GITLAB = "gitlab-ce\t17.5.1-ce.0\tinstall ok installed\tamd64\t\n"
INSTALLED_VIM = "vim\t1\tinstall ok installed\tamd64\t\n"


def test_ordinary_distribution_plan_is_untouched_through_plan_approve_rescan_dispatch(
    db, admin_user, make_host
):
    host = make_host()
    add_candidate(
        db,
        host,
        name="vim",
        installed="1",
        offered="2",
        repo="http://archive.example.com/ubuntu",
        channel="jammy-updates/main",
        held=True,
    )
    execution = start(db, admin_user, host, "disp-ordinary")
    rescan_with_failed_listing(db, host, INSTALLED_VIM)
    assert host.update_listing_state != "fresh"
    rec = Recorder()
    summary, _ = run(db, admin_user, execution, rec)
    assert summary.succeeded_count == 1
    # No probe, no identity qualifier: exactly the command it always built.
    assert rec.calls == [
        ["apt-get", "install", "-y", "--no-install-recommends", "vim=2"]
    ]


def test_a_repository_row_is_refused_after_a_failed_rescan(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    execution = start(db, admin_user, host, "disp-repo-rescan")
    rescan_with_failed_listing(db, host, INSTALLED_GITLAB)
    rec = Recorder(policy=good_policy())
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.calls == []
    assert "unverified_metadata" in codes(row)


def _import_plan(db, admin_user, host, slug):
    return start(db, admin_user, host, slug, scope_kind="security_only")


def _import_host(db, make_host, *, governed_repo=None, **kw):
    host = make_host()
    pkg, upd = add_candidate(
        db,
        host,
        name="vim",
        installed="1",
        offered="2",
        repo="http://x/y",
        channel="s/main",
        **kw,
    )
    manual_finding(db, host, pkg, "DSA-189-1", "2")
    return host, pkg, upd


def path_of(db):
    (row,) = db.query(PatchUpdatePlanSelectedPackage).all()
    return row.details["policy_path"]


def test_a_genuine_legacy_manual_import_keeps_its_exception(db, admin_user, make_host):
    host, pkg, _ = _import_host(db, make_host, held=True)
    execution = _import_plan(db, admin_user, host, "disp-import-legacy")
    assert path_of(db) == "operator_import"
    rescan_with_failed_listing(db, host, INSTALLED_VIM)
    rec = Recorder()
    summary, _ = run(db, admin_user, execution, rec)
    assert summary.succeeded_count == 1
    assert rec.calls == [
        ["apt-get", "install", "-y", "--no-install-recommends", "vim=2"]
    ]


@pytest.mark.parametrize("withdraw", ["delete", "disable"])
def test_a_manual_import_approved_under_trust_is_refused_once_trust_is_withdrawn(
    db, admin_user, make_host, withdraw
):
    entry = trust(db, "http://x/y")
    host, pkg, _ = _import_host(db, make_host)
    execution = _import_plan(db, admin_user, host, f"disp-import-{withdraw}")
    # Approved under repository trust: the path is recorded and cannot be
    # downgraded to the legacy exception.
    assert path_of(db) == "repository"
    if withdraw == "delete":
        origins.delete_trust(db, entry.id, actor={})
    else:
        origins.update_trust(db, entry.id, changes={"enabled": False}, actor={})
    pkg.is_held = True
    db.flush()
    rescan_with_failed_listing(db, host, INSTALLED_VIM)
    rec = Recorder()
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.calls == []
    assert {"held", "untrusted_origin", "unverified_metadata"} <= set(codes(row))


def test_a_manual_import_for_a_mapped_package_is_a_repository_row(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    pkg, _ = add_candidate(db, host)
    manual_finding(db, host, pkg, "DSA-189-2", "17.5.4-ce.0")
    execution = _import_plan(db, admin_user, host, "disp-import-mapped")
    assert path_of(db) == "repository"
    host.update_listing_state = "failed"
    db.flush()
    rec = Recorder(policy=good_policy())
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.installs == []


def test_a_legacy_import_that_becomes_governed_is_judged_strictly_against_what_was_approved(
    db, admin_user, make_host
):
    host, pkg, _ = _import_host(db, make_host)
    execution = _import_plan(db, admin_user, host, "disp-import-governed-later")
    assert path_of(db) == "operator_import"
    trust(db, "http://x/y", allow_installed_origin_change=False)
    rec = Recorder(
        policy=policy_text("vim", "2", "http://x/y", "s/main", installed="1")
    )
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.installs == []
    assert "installed_origin_unknown" in codes(row)


def test_an_ordinary_row_that_becomes_governed_is_judged_strictly(
    db, admin_user, make_host
):
    host = make_host()
    add_candidate(
        db,
        host,
        name="vim",
        installed="1",
        offered="2",
        repo="http://x/y",
        channel="s/main",
    )
    execution = start(db, admin_user, host, "disp-ordinary-governed-later")
    assert path_of(db) == "ordinary"
    trust(db, "http://x/y")
    db.query(Package).filter_by(system_id=host.id).update({"is_held": True})
    db.flush()
    rec = Recorder(
        policy=policy_text("vim", "2", "http://x/y", "s/main", installed="1")
    )
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and "held" in codes(row)


# -- the approved identities are the only identities -------------------------------------------


def approved_multiarch(db, admin_user, make_host, slug):
    host = make_host()
    trust(db)
    for arch in ("amd64", "i386"):
        add_candidate(db, host, arch=arch)
    return host, start(db, admin_user, host, slug)


def test_an_added_architecture_is_refused(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host, arch="amd64")
    execution = start(db, admin_user, host, "disp-added-arch")
    add_candidate(db, host, arch="i386")
    rec = Recorder(policy=multiarch_policy())
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.calls == []
    assert codes(row) == ["identity_added"]


def test_a_missing_architecture_is_refused(db, admin_user, make_host):
    host, execution = approved_multiarch(db, admin_user, make_host, "disp-missing-arch")
    db.query(PackageUpdate).filter(
        PackageUpdate.system_id == host.id, PackageUpdate.available_arch == "i386"
    ).delete()
    db.flush()
    rec = Recorder(policy=multiarch_policy())
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.calls == []
    assert codes(row) == ["identity_missing"]


@pytest.mark.parametrize("field", ["available_version", "available_epoch"])
def test_a_changed_version_or_epoch_for_one_identity_is_refused(
    db, admin_user, make_host, field
):
    host, execution = approved_multiarch(
        db, admin_user, make_host, f"disp-changed-{field}"
    )
    sibling = (
        db.query(PackageUpdate)
        .filter(
            PackageUpdate.system_id == host.id, PackageUpdate.available_arch == "i386"
        )
        .one()
    )
    setattr(sibling, field, "17.5.9-ce.0" if field == "available_version" else 1)
    db.flush()
    rec = Recorder(policy=multiarch_policy())
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.installs == []
    assert "candidate_changed" in codes(row)


def test_dispatch_never_creates_an_approval_of_its_own(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    execution = start(db, admin_user, host, "disp-no-approval")
    for row in db.query(PatchUpdatePlanSelectedPackage):
        details = dict(row.details)
        details.pop("candidates")
        row.details = details
    db.flush()
    rec = Recorder(policy=good_policy())
    _, host_row = run(db, admin_user, execution, rec)
    assert host_row.state == "failed" and rec.calls == []
    assert codes(host_row) == ["identity_not_approved"]
    (row,) = db.query(PatchUpdatePlanSelectedPackage).all()
    assert "candidates" not in row.details and "candidate" not in row.details


def multiarch_policy(**kw):
    return good_policy(**kw) + policy_text(
        "gitlab-ce",
        "17.5.4-ce.0",
        GITLAB_REPO,
        "jammy/main",
        header="gitlab-ce:i386",
        **kw,
    )


def test_a_multiarch_package_is_probed_and_installed_per_architecture(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    for arch in ("amd64", "i386"):
        add_candidate(db, host, arch=arch)
    rec = Recorder(policy=multiarch_policy())
    summary, _ = execute(db, admin_user, host, "disp-multiarch", rec)
    assert summary.succeeded_count == 1
    probes = [c for c in rec.calls if c[0] == "apt-cache"]
    assert [c[-1] for c in probes] == ["gitlab-ce:amd64", "gitlab-ce:i386"]
    assert rec.installs == [
        [
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            "gitlab-ce:amd64=17.5.4-ce.0",
            "gitlab-ce:i386=17.5.4-ce.0",
        ]
    ]


def test_one_architecture_drifting_stops_the_whole_package(db, admin_user, make_host):
    host = make_host()
    trust(db)
    for arch in ("amd64", "i386"):
        add_candidate(db, host, arch=arch)
    execution = start(db, admin_user, host, "disp-multiarch-drift")
    sibling = (
        db.query(PackageUpdate)
        .filter(
            PackageUpdate.system_id == host.id, PackageUpdate.available_arch == "i386"
        )
        .one()
    )
    sibling.origin_repo = "https://other.example.com/gitlab"
    db.flush()
    rec = Recorder(policy=multiarch_policy())
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.installs == []
    assert "untrusted_origin" in codes(row) or "origin_changed" in codes(row)


# -- APT probe ------------------------------------------------------------------------


def apt_snapshot(**over):
    snap = {
        "package_manager": "apt",
        "package_architecture": "amd64",
        "offered_architecture": "amd64",
        "installed_version": "17.5.1-ce.0",
        "origin_repo": GITLAB_REPO,
        "origin_channel": "jammy/main",
        "origin_priority": 500,
        "governed": True,
    }
    snap.update(over)
    return snap


def apt_blockers(db, policy, **snap):
    if not origins.list_trusts(db):
        trust(db)
    return discovery.evaluate_probe(
        origins.list_trusts(db),
        manager="apt",
        name="gitlab-ce",
        version="17.5.4-ce.0",
        snapshot=apt_snapshot(**snap),
        outputs=[policy],
    )


def test_apt_probe_accepts_only_the_exact_reviewed_state(db):
    assert apt_blockers(db, good_policy()) == []


OTHER = "https://evil.example.com/x"


@pytest.mark.parametrize(
    "policy,code",
    [
        (good_policy(installed="17.5.0-ce.0"), "installed_changed"),
        (good_policy(candidate="17.5.9-ce.0"), "candidate_changed"),
        (good_policy(priority=1001), "pin_changed"),
        (
            policy_text("gitlab-ce", "17.5.4-ce.0", OTHER, "jammy/main"),
            "origin_changed",
        ),
        (
            policy_text("gitlab-ce", "17.5.4-ce.0", GITLAB_REPO, "other/main"),
            "origin_changed",
        ),
        (
            "gitlab-ce:\n  Installed: (none)\n  Candidate: (none)\n",
            "candidate_not_offered",
        ),
        ("", "candidate_not_offered"),
    ],
)
def test_apt_probe_fails_closed_on_any_drift(db, policy, code):
    assert code in {b["code"] for b in apt_blockers(db, policy)}


@pytest.mark.parametrize(
    "own,extra",
    [
        (500, [(OTHER, "jammy/main", 500)]),  # tied
        (600, [(OTHER, "jammy/main", 500)]),  # this one preferred
        (500, [(OTHER, "jammy/main", 600)]),  # the other preferred
        (500, [(GITLAB_REPO, "jammy/universe", 400)]),  # same repo, another channel
        (990, [("https://third.example.com/y", "stable/main", 100)]),
    ],
)
def test_several_instances_of_one_version_are_ambiguous_whatever_their_priorities(
    db, own, extra
):
    text = policy_text(
        "gitlab-ce",
        "17.5.4-ce.0",
        GITLAB_REPO,
        "jammy/main",
        priority=max(own, *(e[2] for e in extra)),
        source_priority=own,
        extra_sources=extra,
    )
    blockers = apt_blockers(db, text, origin_priority=max(own, *(e[2] for e in extra)))
    assert "ambiguous_origin" in {b["code"] for b in blockers}


def test_ambiguity_holds_even_when_every_instance_is_trusted(db):
    trust(db)
    trust(db, "https://second.example.com/gitlab")
    text = policy_text(
        "gitlab-ce",
        "17.5.4-ce.0",
        GITLAB_REPO,
        "jammy/main",
        extra_sources=[("https://second.example.com/gitlab", "jammy/main", 400)],
    )
    codes_found = {b["code"] for b in apt_blockers(db, text)}
    assert codes_found == {"ambiguous_origin"}


def test_apt_probe_names_the_architecture_for_multiarch_hosts(db):
    text = policy_text(
        "gitlab-ce", "17.5.4-ce.0", GITLAB_REPO, "jammy/main", header="gitlab-ce:i386"
    )
    assert (
        apt_blockers(db, text, package_architecture="i386", offered_architecture="i386")
        == []
    )
    assert [b["code"] for b in apt_blockers(db, text)] == ["candidate_not_offered"]


def test_dispatch_refuses_an_apt_drift_before_installing(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    execution = start(db, admin_user, host, "disp-aptdrift")
    rec = Recorder(policy=good_policy(candidate="17.5.9-ce.0"))
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.installs == []
    assert "candidate_changed" in codes(row)


def test_dispatch_refuses_two_repositories_with_unequal_priorities(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    trust(db, OTHER)
    add_candidate(db, host)
    execution = start(db, admin_user, host, "disp-unequal")
    text = good_policy(extra_sources=[(OTHER, "jammy/main", 400)])
    rec = Recorder(policy=text)
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.installs == []
    assert "ambiguous_origin" in codes(row)


def test_dispatch_fails_closed_when_the_host_cannot_answer(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = Recorder(probe_exit=1)
    _, row = execute(db, admin_user, host, "disp-probefail", rec)
    assert row.state == "failed" and rec.installs == []
    assert codes(row) == ["probe_failed"]


# -- installed origin at dispatch ---------------------------------------------------------


def test_dispatch_refuses_an_unknown_installed_origin_until_reviewed(
    db, admin_user, make_host
):
    host = make_host()
    entry = trust(db, allow_installed_origin_change=False)
    add_candidate(db, host)
    rec = Recorder(policy=good_policy())
    row = selected_row(db, admin_user, host, "sel-installed-origin")
    assert row.state == "unresolvable"
    assert row.details["blockers"][0]["code"] == "installed_origin_unknown"
    origins.update_trust(
        db, entry.id, changes={"allow_installed_origin_change": True}, actor={}
    )
    host2 = make_host()
    add_candidate(db, host2)
    summary, _ = execute(db, admin_user, host2, "disp-installed-origin", rec)
    assert summary.succeeded_count == 1


def selected_row(db, admin_user, host, slug):
    from tests.services.test_pra189_third_party_discovery import selected

    return selected(db, plan(db, admin_user, host, slug))["gitlab-ce"]


def test_dispatch_refuses_when_the_installed_origin_changed_since_the_snapshot(
    db, admin_user, make_host
):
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
    execution = start(db, admin_user, host, "disp-origin-moved")
    pkg.install_origin_repo = "distro-base"
    db.flush()
    rec = Recorder(
        rpm_installed="tool\tx86_64\t(none)\t1.0-1\n",
        rpm_origin="tool\tx86_64\t0:1.0-1\tdistro-base\n",
        rpm_offered="tool\tx86_64\t0:1.1-1\tvendor\n",
    )
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.installs == []
    assert {"installed_origin_changed", "installed_origin_differs"} & set(codes(row))


# -- RPM probe and install identity ------------------------------------------------------------


def rpm_snapshot(**over):
    snap = {
        "package_manager": "rpm",
        "package_architecture": "x86_64",
        "offered_architecture": "x86_64",
        "installed_version": "10.4.2-1",
        "installed_epoch": 0,
        "installed_origin_repo": "grafana",
        "offered_epoch": 0,
        "origin_repo": "grafana",
        "governed": True,
    }
    snap.update(over)
    return snap


RPM_INSTALLED = "grafana\tx86_64\t(none)\t10.4.2-1\n"
RPM_ORIGIN = "grafana\tx86_64\t0:10.4.2-1\tgrafana\n\n"
RPM_OFFERED = "grafana\tx86_64\t0:10.4.9-1\tgrafana\n\n"


def rpm_blockers(
    db, installed=RPM_INSTALLED, origin=RPM_ORIGIN, offered=RPM_OFFERED, **snap
):
    if not origins.list_trusts(db):
        trust(db, "grafana", manager="rpm")
    return discovery.evaluate_probe(
        origins.list_trusts(db),
        manager="rpm",
        name="grafana",
        version="10.4.9-1",
        snapshot=rpm_snapshot(**snap),
        outputs=[installed, origin, offered],
    )


def test_rpm_probe_accepts_the_exact_native_identity(db):
    assert rpm_blockers(db) == []


@pytest.mark.parametrize(
    "kwargs,code",
    [
        (
            dict(offered="grafana\tx86_64\t2:10.4.9-1\tgrafana\n"),
            "candidate_not_offered",
        ),
        (
            dict(offered="grafana\tx86_64\t(none):10.4.9-1\tgrafana\n"),
            "candidate_not_offered",
        ),
        (
            dict(offered="grafana\taarch64\t0:10.4.9-1\tgrafana\n"),
            "candidate_not_offered",
        ),
        (
            dict(offered="grafana\tx86_64\t0:10.4.9-2\tgrafana\n"),
            "candidate_not_offered",
        ),
        (
            dict(offered=RPM_OFFERED + "grafana\tx86_64\t0:10.4.9-1\tsketchy\n"),
            "ambiguous_origin",
        ),
        (dict(offered="grafana\tx86_64\t0:10.4.9-1\tsketchy\n"), "untrusted_origin"),
        (dict(installed="grafana\tx86_64\t(none)\t10.4.0-1\n"), "installed_changed"),
        (dict(installed="grafana\tx86_64\t1\t10.4.2-1\n"), "installed_changed"),
        (dict(installed=""), "installed_changed"),
        (
            dict(origin="grafana\tx86_64\t0:10.4.2-1\tother\n"),
            "installed_origin_changed",
        ),
        (dict(origin="grafana\tx86_64\t0:10.4.2-1\n"), "installed_origin_changed"),
        (dict(origin=""), "installed_origin_changed"),
        # DNF's answer names another identity: it is not evidence for this one.
        (
            dict(origin="grafana\tx86_64\t0:10.4.0-1\tgrafana\n"),
            "installed_origin_changed",
        ),
        (
            dict(origin="grafana\tx86_64\t1:10.4.2-1\tgrafana\n"),
            "installed_origin_changed",
        ),
        (dict(offered_epoch=None), "identity_incomplete"),
        (
            dict(offered_architecture=None, package_architecture=None),
            "identity_incomplete",
        ),
    ],
)
def test_rpm_probe_fails_closed_on_any_drift_or_unknown(db, kwargs, code):
    assert code in {b["code"] for b in rpm_blockers(db, **kwargs)}


def test_rpm_unrecorded_installed_origin_must_stay_unrecorded(db):
    ok = rpm_blockers(
        db, origin="grafana\tx86_64\t0:10.4.2-1\n", installed_origin_repo=None
    )
    assert ok == []
    appeared = rpm_blockers(db, origin=RPM_ORIGIN, installed_origin_repo=None)
    assert [b["code"] for b in appeared] == ["installed_origin_changed"]
    # An answer for a different identity leaves an unrecorded origin unrecorded.
    other = "grafana\tx86_64\t0:10.4.0-1\tgrafana\n"
    assert rpm_blockers(db, origin=other, installed_origin_repo=None) == []


def test_rpm_unknown_epoch_is_not_treated_as_zero(db):
    assert [b["code"] for b in rpm_blockers(db, offered_epoch=None)] == [
        "identity_incomplete"
    ]
    assert (
        discovery.install_spec(
            "rpm", "grafana", "10.4.9-1", rpm_snapshot(offered_epoch=None)
        )
        is None
    )
    assert discovery.install_spec("rpm", "grafana", "10.4.9-1", rpm_snapshot()) == (
        "grafana",
        "0:10.4.9-1.x86_64",
    )


def test_probe_commands_name_the_exact_identity():
    assert discovery.probe_argvs("apt", "gitlab-ce", apt_snapshot()) == [
        ["apt-cache", "policy", "--", "gitlab-ce:amd64"]
    ]
    rpm_cmds = discovery.probe_argvs("rpm", "grafana", rpm_snapshot())
    assert rpm_cmds[0][:2] == ["rpm", "-q"] and rpm_cmds[0][-1] == "grafana.x86_64"
    assert rpm_cmds[1][:4] == ["dnf", "-q", "repoquery", "--installed"]
    assert rpm_cmds[2][:4] == ["dnf", "-q", "repoquery", "--upgrades"]
    for cmd in rpm_cmds[1:]:
        assert cmd[cmd.index("--arch") + 1] == "x86_64"
    assert discovery.probe_argvs("apt", "x;y", apt_snapshot()) is None
    assert (
        discovery.probe_argvs(
            "apt",
            "gitlab-ce",
            apt_snapshot(package_architecture=None, offered_architecture=None),
        )
        is None
    )


def unassessed(listing):
    """The same RPM answers for a package no application assessor covers."""
    return listing.replace("grafana\tx86_64", "vendortool\tx86_64")


def rpm_host(db, make_host, **kw):
    host = make_host("dnf")
    trust(db, "grafana", manager="rpm")
    pkg, upd = add_candidate(
        db,
        host,
        name="vendortool",
        installed="10.4.2-1",
        offered="10.4.9-1",
        repo="grafana",
        channel=None,
        priority=None,
        ptype="rpm",
        arch="x86_64",
        install_origin="grafana",
        **kw,
    )
    return host, pkg, upd


def test_dispatch_installs_the_rpm_identity_the_host_confirmed(
    db, admin_user, make_host
):
    host, _, _ = rpm_host(db, make_host)
    rec = Recorder(
        rpm_installed=unassessed(RPM_INSTALLED),
        rpm_origin=unassessed(RPM_ORIGIN),
        rpm_offered=unassessed(RPM_OFFERED),
    )
    summary, row = execute(db, admin_user, host, "disp-rpm", rec)
    assert summary.succeeded_count == 1 and row.state == "succeeded"
    assert rec.installs == [["dnf", "install", "-y", "vendortool-0:10.4.9-1.x86_64"]]
    assert [c[0] for c in rec.calls[:3]] == ["rpm", "dnf", "dnf"]


def test_dispatch_refuses_an_rpm_candidate_offered_by_a_second_repository(
    db, admin_user, make_host
):
    host, _, _ = rpm_host(db, make_host)
    rec = Recorder(
        rpm_installed=unassessed(RPM_INSTALLED),
        rpm_origin=unassessed(RPM_ORIGIN),
        rpm_offered=unassessed(RPM_OFFERED + "grafana\tx86_64\t0:10.4.9-1\tother\n"),
    )
    _, row = execute(db, admin_user, host, "disp-rpm2", rec)
    assert row.state == "failed" and rec.installs == []
    assert "ambiguous_origin" in codes(row)


# -- bounded evidence through collection, selection and dispatch -----------------------------


def test_an_ordinary_row_is_refused_when_a_rescan_finds_more_sources_than_are_kept(
    db, admin_user, make_host
):
    """Approved as ordinary with one complete source. Trust is then configured
    and a rescan finds 21 distinct sources, the trusted one last and not kept:
    dispatch must not treat it as ordinary."""
    host = make_host()
    add_candidate(
        db,
        host,
        name="vendor-tool",
        installed="1.0",
        offered="1.1",
        repo="http://archive.example.com/ubuntu",
        channel="s/main",
    )
    execution = start(db, admin_user, host, "disp-21")
    assert path_of(db) == "ordinary"
    trust(db, GENERIC_REPO)
    scan_sources(db, host, many_sources(21))
    rec = Recorder(policy="")
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.installs == []
    assert "incomplete_origin_evidence" in codes(row)


def test_duplicate_lines_after_approval_do_not_change_the_instance_set(
    db, admin_user, make_host
):
    host = make_host()
    trust(db, GENERIC_REPO)
    add_candidate(
        db,
        host,
        name="vendor-tool",
        installed="1.0",
        offered="1.1",
        repo=GENERIC_REPO,
        channel="stable/main",
        sources=[{"repo": GENERIC_REPO, "channel": "stable/main", "priority": 500}],
    )
    execution = start(db, admin_user, host, "disp-dup")
    assert path_of(db) == "repository"
    scan_sources(db, host, [(GENERIC_REPO, "stable/main", 500)] * 5)
    rec = Recorder(
        policy=policy_text(
            "vendor-tool", "1.1", GENERIC_REPO, "stable/main", installed="1.0"
        )
    )
    summary, _ = run(db, admin_user, execution, rec)
    assert summary.succeeded_count == 1
    assert rec.installs[0][-1] == "vendor-tool:amd64=1.1"


def test_a_new_instance_after_approval_is_refused(db, admin_user, make_host):
    host = make_host()
    trust(db, GENERIC_REPO)
    add_candidate(
        db,
        host,
        name="vendor-tool",
        installed="1.0",
        offered="1.1",
        repo=GENERIC_REPO,
        channel="stable/main",
        sources=[{"repo": GENERIC_REPO, "channel": "stable/main", "priority": 500}],
    )
    execution = start(db, admin_user, host, "disp-new-instance")
    scan_sources(
        db,
        host,
        [
            (GENERIC_REPO, "stable/main", 500),
            ("https://new.example.com/x", "s/main", 400),
        ],
    )
    rec = Recorder(policy="")
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.installs == []
    assert {"origin_changed", "ambiguous_origin"} & set(codes(row))


def test_the_apt_probe_refuses_an_answer_that_was_not_read_in_full(db):
    cut = good_policy().rstrip("\n")  # output clipped before its final newline
    assert "incomplete_origin_evidence" in {b["code"] for b in apt_blockers(db, cut)}
    unreadable = good_policy().replace(
        " *** 17.5.1-ce.0",
        "        500 gopher://odd.example.com/x s/main amd64 Packages\n *** 17.5.1-ce.0",
    )
    assert "incomplete_origin_evidence" in {
        b["code"] for b in apt_blockers(db, unreadable)
    }
