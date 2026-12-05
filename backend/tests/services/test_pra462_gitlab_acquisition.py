"""PRA-462 - the one positive path for an APT package's installed origin.

dpkg records no source and a repository listing cannot say how a package got
onto the host, so an APT GitLab host is confirmed official only from Praxis's
own governed installation of that exact revision: the run succeeded on the
strict repository path from one fully known official repository, the host's
installed revision is exactly the approved one, a live operator-run
verification confirmed it on a fresh observation, and nothing since has
voided it. A locally built package under the same version string has no such
run and stays unknown.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest

from app.db.models import (
    AuditEvent,
    Package,
    PackageAcquisitionRevocation,
    PackageHistory,
    PackageUpdate,
    PatchPolicyHostBinding,
)
from app.services import gitlab_update_service as gitlab
from app.services import patch_policy_service
from app.services import third_party_update_service as discovery
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    GITLAB_REPO,
    add_candidate,
    cred,
    group,
    make_host,
    policy_text,
    trust,
)
from tests.services.test_pra189_third_party_dispatch import execute
from tests.services.test_pra462_gitlab_dispatch import GitlabRecorder
from tests.services.test_pra462_gitlab_pilot import import_records, verification_outputs

CHANNEL = "jammy/main"
INSTALLED = "17.5.1-ce.0"
TARGET = "17.5.2-ce.0"
OFFERED = "17.5.4-ce.0"
OTHER = "17.5.3-ce.0"
MIRROR = "https://mirror.example.com/gitlab-ce/ubuntu"


def governed(
    db,
    admin_user,
    host,
    slug="acq",
    *,
    repo=GITLAB_REPO,
    sources=None,
    target=TARGET,
    install_exit=0,
    arch="amd64",
):
    """A real governed run of the shared dispatcher against canned host output."""
    trust(db, origin=repo)
    pkg, upd = add_candidate(
        db,
        host,
        installed=INSTALLED,
        offered=target,
        repo=repo,
        arch=arch,
        sources=[{"repo": repo, "channel": CHANNEL}] if sources is None else sources,
    )
    recorder = GitlabRecorder()
    recorder.policy = policy_text(
        "gitlab-ce", target, repo, CHANNEL, installed=INSTALLED
    )
    recorder.install_exit = install_exit
    summary, _row = execute(db, admin_user, host, slug, recorder)
    return pkg, upd, summary


def observe(db, pkg, version=TARGET, when=None):
    """A scan after the run: the inventory lists ``version``, observed ``when``."""
    pkg.installed_version = version
    pkg.last_audited = when or datetime.utcnow()
    db.flush()


def verify(db, host, package=TARGET):
    """The operator-run verification with the host answering as a healthy
    instance of the release the package names (``None``: the package manager
    gives no answer, so the inventory is the only revision evidence)."""
    version = (package or TARGET).split(":")[-1].split("-")[0]
    answers = verification_outputs(package=package, code=version, runtime=version)
    assert len(answers) == 5
    ran = []

    class Out:
        error = None
        exit_code = 0

        def __init__(self, stdout):
            self.stdout = stdout

    def run(_system, argv):
        ran.append(argv)
        return Out(answers.pop(0))

    result = discovery.verify_application(db, host, "gitlab", run=run, actor={})
    # The verifier treats a runner error as an unanswered command, so the calls
    # are counted here.
    assert len(ran) == 5 and not answers
    return result


def vendor(db, host):
    items = [
        i for i in discovery.describe_applications(db, host) if i["role"] == "server"
    ]
    return items[0]["assessment"]["vendor"]


def offer_update(db, upd, version=OFFERED):
    upd.available_version = version
    db.flush()


def recorded(db, admin_user, host, **kw):
    pkg, upd, summary = governed(db, admin_user, host, **kw)
    assert summary.succeeded_count == 1
    observe(db, pkg)
    got = verify(db, host)
    assert got["state"] == "verified"
    return pkg, upd, got


def test_a_governed_exact_install_confirmed_live_supports_a_positive_claim(
    db, admin_user, make_host
):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd, got = recorded(db, admin_user, host)
    assert got["revision_source"] == "live"
    assert got["acquisition"] == {"state": "recorded", "repository": GITLAB_REPO}
    assert pkg.install_origin_evidence == gitlab.ACQUISITION_EVIDENCE
    assert pkg.install_origin_repo == GITLAB_REPO
    offer_update(db, upd)
    result = vendor(db, host)
    installed = result["identity"]["installed"]
    assert installed["status"] == "official" and installed["evidence"] == (
        gitlab.ACQUISITION_EVIDENCE
    )
    assert "governed installation of this exact revision" in installed["reason"]
    assert result["claimed"] is True and result["state"] == gitlab.FIX_OFFERED
    event = (
        db.query(AuditEvent)
        .filter_by(action=gitlab.VERIFICATION_ACTION)
        .order_by(AuditEvent.id.desc())
        .first()
    )
    context = json.loads(event.context_json)
    assert context["acquisition"] == "recorded" and context["revision_source"] == "live"


def test_the_generic_origin_gate_never_treats_it_as_package_manager_history(
    db, admin_user, make_host
):
    host = make_host()
    pkg, _upd, _got = recorded(db, admin_user, host)
    view = discovery.installed_origin_view(pkg, GITLAB_REPO)
    assert view == {"repository": None, "evidence": None, "state": "unknown"}


def test_a_same_version_package_with_no_governed_run_stays_unknown(db, make_host):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, _ = add_candidate(
        db,
        host,
        installed=TARGET,
        offered=OFFERED,
        sources=[{"repo": GITLAB_REPO, "channel": CHANNEL}],
    )
    pkg.last_audited = datetime.utcnow()
    db.flush()
    got = verify(db, host, TARGET)
    assert got["state"] == "verified"
    assert got["acquisition"]["state"] == "not_recorded"
    assert "no governed installation" in got["acquisition"]["reason"]
    assert pkg.install_origin_evidence is None
    result = vendor(db, host)
    assert result["identity"]["installed"]["status"] == "unknown"
    assert result["claimed"] is False


def test_a_revision_other_than_the_approved_one_is_not_the_governed_install(
    db, admin_user, make_host
):
    host = make_host()
    pkg, _upd, _summary = governed(db, admin_user, host)
    observe(db, pkg, OTHER)
    got = verify(db, host, OTHER)
    assert got["acquisition"]["state"] == "not_recorded"
    assert pkg.install_origin_evidence is None


def test_an_epoch_or_architecture_that_was_not_approved_is_not_recorded(
    db, admin_user, make_host
):
    host = make_host()
    pkg, _upd, _summary = governed(db, admin_user, host)
    observe(db, pkg)
    pkg.epoch = 1
    db.flush()
    got = verify(db, host, "1:" + TARGET)
    assert got["acquisition"]["state"] == "not_recorded"
    assert pkg.install_origin_evidence is None


def test_a_verification_that_fell_back_to_the_inventory_records_nothing(
    db, admin_user, make_host
):
    host = make_host()
    pkg, _upd, _summary = governed(db, admin_user, host)
    observe(db, pkg)
    got = verify(db, host, None)
    assert got["state"] == "verified" and got["revision_source"] == "audited"
    assert got["acquisition"]["state"] == "not_recorded"
    assert "live answer" in got["acquisition"]["reason"]
    assert pkg.install_origin_evidence is None


def test_an_inventory_observed_before_the_run_finished_records_nothing(
    db, admin_user, make_host
):
    host = make_host()
    pkg, _upd, _summary = governed(db, admin_user, host)
    observe(db, pkg, when=datetime.utcnow() - timedelta(hours=1))
    got = verify(db, host)
    assert got["acquisition"]["state"] == "not_recorded"
    assert pkg.install_origin_evidence is None


def test_a_failed_run_is_not_an_installation(db, admin_user, make_host):
    host = make_host()
    pkg, _upd, summary = governed(db, admin_user, host, install_exit=1)
    assert summary.succeeded_count == 0
    observe(db, pkg)
    got = verify(db, host)
    assert got["acquisition"]["state"] == "not_recorded"
    assert pkg.install_origin_evidence is None


def rewrite_approval(db, **changes):
    """Change what the plan recorded as approved for the run, as a snapshot that
    named another source would have."""
    from app.db.models import (  # pylint: disable=import-outside-toplevel
        PatchUpdatePlanSelectedPackage,
    )

    row = (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter_by(package_name="gitlab-ce")
        .one()
    )
    details = dict(row.details)
    details["candidates"] = [{**c, **changes} for c in details["candidates"]]
    row.details = details
    db.flush()


@pytest.mark.parametrize(
    "changes,why",
    [
        (
            {
                "origin_repo": MIRROR,
                "origin_sources": [{"repo": MIRROR, "channel": CHANNEL}],
            },
            "not the official repository",
        ),
        (
            {
                "origin_sources": [
                    {"repo": GITLAB_REPO, "channel": CHANNEL},
                    {"repo": GITLAB_REPO, "channel": "jammy/other"},
                ]
            },
            "exactly one known source",
        ),
        ({"origin_sources_complete": False}, "exactly one known source"),
        ({"policy": "ordinary"}, "strict repository path"),
        ({"package_architecture": "arm64"}, "not the revision"),
    ],
)
def test_a_run_whose_approval_names_any_other_or_unproven_source_is_not_official(
    db, admin_user, make_host, changes, why
):
    host = make_host()
    pkg, _upd, _summary = governed(db, admin_user, host)
    rewrite_approval(db, **changes)
    observe(db, pkg)
    got = verify(db, host)
    assert got["acquisition"]["state"] == "not_recorded"
    assert why in got["acquisition"]["reason"], got["acquisition"]
    assert pkg.install_origin_evidence is None


# -- invalidation of a record that was made -----------------------------------------


def age_run(db, hours):
    """Move the governed run, as the execution records show it, back in time."""
    from app.db.models import (  # pylint: disable=import-outside-toplevel
        PatchUpdateExecutionHost,
        PatchUpdateExecutionHostPackage,
    )

    then = datetime.utcnow() - timedelta(hours=hours)
    for host_row in db.query(PatchUpdateExecutionHost):
        host_row.completed_at = then
        host_row.created_at = then
    for package in db.query(PatchUpdateExecutionHostPackage):
        package.created_at = then
        package.updated_at = then
    db.flush()


def reason(db, host):
    return vendor(db, host)["identity"]["installed"]


@pytest.mark.parametrize("outcome", ["failed", "unknown"])
def test_a_newest_run_that_did_not_succeed_voids_the_record(
    db, admin_user, make_host, outcome
):
    from app.db.models import (  # pylint: disable=import-outside-toplevel
        PatchUpdateExecutionHostPackage,
    )

    import_records(db, "CVE-2099-10001")
    host = make_host()
    _pkg, upd, _got = recorded(db, admin_user, host)
    offer_update(db, upd)
    assert reason(db, host)["status"] == "official"
    run = db.query(PatchUpdateExecutionHostPackage).one()
    run.outcome = outcome
    db.flush()
    got = reason(db, host)
    assert got["status"] == "unknown"
    assert "did not succeed" in got["reason"]
    assert vendor(db, host)["claimed"] is False


def test_a_package_operation_recorded_after_the_run_voids_the_record(
    db, admin_user, make_host
):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd, _got = recorded(db, admin_user, host)
    offer_update(db, upd)
    assert reason(db, host)["status"] == "official"
    db.add(
        PackageHistory(
            package_id=pkg.id,
            system_id=host.id,
            operation="install",
            old_version=TARGET,
            new_version=TARGET,
            status="completed",
            performed_at=datetime.utcnow() + timedelta(seconds=1),
        )
    )
    db.flush()
    got = reason(db, host)
    assert got["status"] == "unknown"
    assert "package operation was recorded" in got["reason"]


def test_a_stale_inventory_voids_the_record(db, admin_user, make_host):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd, _got = recorded(db, admin_user, host)
    offer_update(db, upd)
    age_run(db, hours=40)
    pkg.last_audited = datetime.utcnow() - timedelta(hours=30)
    db.flush()
    got = reason(db, host)
    assert got["status"] == "unknown" and "more than" in got["reason"]


def test_a_revision_the_inventory_later_lists_voids_the_record_by_identity(
    db, admin_user, make_host
):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd, _got = recorded(db, admin_user, host)
    offer_update(db, upd)
    pkg.installed_version = OTHER
    db.flush()
    assert reason(db, host)["status"] == "unknown"


def test_a_scan_that_sees_another_revision_clears_the_record(db, admin_user, make_host):
    from tests.services.test_pra462_gitlab_apt_origin import installed_line, scan

    host = make_host()
    pkg, _upd, _got = recorded(db, admin_user, host)
    assert pkg.install_origin_evidence == gitlab.ACQUISITION_EVIDENCE
    scan(db, host, "", installed=installed_line(OTHER))
    db.refresh(pkg)
    assert pkg.install_origin_repo is None and pkg.install_origin_evidence is None


def test_a_later_verification_that_cannot_establish_it_clears_the_record(
    db, admin_user, make_host
):
    host = make_host()
    pkg, _upd, _got = recorded(db, admin_user, host)
    age_run(db, hours=40)
    pkg.last_audited = datetime.utcnow() - timedelta(hours=30)
    db.flush()
    got = verify(db, host)
    assert got["acquisition"]["state"] == "not_recorded"
    assert pkg.install_origin_evidence is None


# -- an observed departure withdraws the run for good ---------------------------


def revocations(db, host):
    return (
        db.query(PackageAcquisitionRevocation)
        .filter_by(system_id=host.id)
        .order_by(PackageAcquisitionRevocation.id)
        .all()
    )


def scan_listing(db, host, version=TARGET, name="gitlab-ce", arch="amd64"):
    from tests.services.test_pra462_gitlab_apt_origin import (  # pylint: disable=import-outside-toplevel
        installed_line,
        scan,
    )

    # What the production listing command prints: the rows, then its end marker
    # once dpkg-query has exited zero. Only such a listing can show a removal.
    scan(
        db,
        host,
        "",
        installed=installed_line(version, name=name, arch=arch)
        + "PRAXIS_DPKG_LISTING_END\n",
    )


def second_run(db, admin_user, host, *, installed, target, slug="acq-2"):
    """A newer governed run of the same package on the same host, from the
    revision the host has now."""
    # The earlier run's policy still targets the host directly; a second one
    # would conflict with it, so the host is released from it first.
    for binding in db.query(PatchPolicyHostBinding).filter_by(system_id=host.id).all():
        patch_policy_service.unbind_host(
            db,
            policy_id=binding.policy_id,
            system_id=host.id,
            actor_user_id=admin_user.id,
        )
    pkg = db.query(Package).filter_by(system_id=host.id, name="gitlab-ce").one()
    pkg.installed_version = installed
    db.query(PackageUpdate).filter_by(package_id=pkg.id).delete()
    db.add(
        PackageUpdate(
            package_id=pkg.id,
            system_id=host.id,
            available_version=target,
            available_arch="amd64",
            update_type="normal",
            discovered_on=datetime.utcnow(),
            observed_at=datetime.utcnow(),
            listing_state="fresh",
            source="listing",
            origin_repo=GITLAB_REPO,
            origin_channel=CHANNEL,
            origin_priority=500,
            origin_sources=[{"repo": GITLAB_REPO, "channel": CHANNEL}],
            origin_sources_complete=True,
            origin_instances=1,
        )
    )
    db.flush()
    recorder = GitlabRecorder(backup_version=installed.split("-")[0])
    recorder.policy = policy_text(
        "gitlab-ce", target, GITLAB_REPO, CHANNEL, installed=installed
    )
    summary, _row = execute(db, admin_user, host, slug, recorder)
    assert summary.succeeded_count == 1
    return pkg


def test_an_intervening_revision_withdraws_the_run_even_when_the_exact_one_returns(
    db, admin_user, make_host
):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, upd, _got = recorded(db, admin_user, host)
    offer_update(db, upd)

    # Scan 1: the approved revision is still there; nothing is withdrawn.
    scan_listing(db, host, TARGET)
    assert revocations(db, host) == []
    assert verify(db, host)["acquisition"]["state"] == "recorded"
    assert reason(db, host)["status"] == "official"

    # Scan 2: another revision (installed by hand, say). The authority goes.
    scan_listing(db, host, OTHER)
    (gone,) = revocations(db, host)
    assert gone.reason == "different_revision"
    assert gone.observed_identity == "0:17.5.3-ce.0.amd64"
    assert gone.package_name == "gitlab-ce" and gone.architecture == "amd64"
    assert reason(db, host)["status"] == "unknown"

    # Scan 3: the exact approved revision is back, and a live check passes.
    scan_listing(db, host, TARGET)
    got = verify(db, host)
    assert got["state"] == "verified" and got["revision_source"] == "live"
    assert got["acquisition"]["state"] == "not_recorded"
    assert "no longer vouches" in got["acquisition"]["reason"]
    assert "later scan" in got["acquisition"]["reason"]
    assert pkg.install_origin_evidence is None
    assert reason(db, host)["status"] == "unknown"
    assert vendor(db, host)["claimed"] is False
    # Still one record, and the later scans did not write another or clear it.
    assert [r.id for r in revocations(db, host)] == [gone.id]


def test_removal_and_reinstall_cannot_restore_the_run_but_a_newer_install_does(
    db, admin_user, make_host
):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    pkg, _upd, _got = recorded(db, admin_user, host)
    first_id = pkg.id

    # The package is removed: a scan that lists other packages only.
    scan_listing(db, host, "7.88.1-10", name="curl")
    assert db.query(Package).filter_by(system_id=host.id, name="gitlab-ce").count() == 0
    (gone,) = revocations(db, host)
    assert gone.reason == "removed" and gone.observed_identity is None

    # Put back by hand at the exact approved revision, scanned twice, and the
    # live check passes: the new row cannot inherit the old run's authority.
    scan_listing(db, host, TARGET)
    scan_listing(db, host, TARGET)
    row = db.query(Package).filter_by(system_id=host.id, name="gitlab-ce").one()
    assert row.id != first_id
    got = verify(db, host)
    assert got["state"] == "verified" and got["revision_source"] == "live"
    assert got["acquisition"]["state"] == "not_recorded"
    assert "no longer vouches" in got["acquisition"]["reason"]
    assert "no longer installed" in got["acquisition"]["reason"]
    assert reason(db, host)["status"] == "unknown"
    assert len(revocations(db, host)) == 1

    # A newer successful governed installation is a different run: it is
    # confirmed afresh by a scan and a live check, and the old record stays.
    second_run(db, admin_user, host, installed=TARGET, target=OTHER)
    scan_listing(db, host, OTHER)
    got = verify(db, host, package=OTHER)
    assert got["state"] == "verified"
    assert got["acquisition"] == {"state": "recorded", "repository": GITLAB_REPO}
    assert reason(db, host)["status"] == "official"
    assert [r.id for r in revocations(db, host)] == [gone.id]


def test_a_newer_run_is_withdrawn_in_its_own_right_by_a_later_departure(
    db, admin_user, make_host
):
    host = make_host()
    recorded(db, admin_user, host)
    scan_listing(db, host, OTHER)
    second_run(db, admin_user, host, installed=OTHER, target=OFFERED, slug="acq-3")
    scan_listing(db, host, OFFERED)
    assert verify(db, host, package=OFFERED)["acquisition"]["state"] == "recorded"
    scan_listing(db, host, TARGET)
    assert [r.reason for r in revocations(db, host)] == [
        "different_revision",
        "different_revision",
    ]
    assert len({r.execution_package_id for r in revocations(db, host)}) == 2


def test_a_repeated_departure_is_recorded_once(db, admin_user, make_host):
    host = make_host()
    recorded(db, admin_user, host)
    scan_listing(db, host, OTHER)
    scan_listing(db, host, OFFERED)
    scan_listing(db, host, "7.88.1-10", name="curl")
    (gone,) = revocations(db, host)
    assert gone.reason == "different_revision" and gone.observed_identity.startswith(
        "0:17.5.3"
    )


def test_a_listing_with_only_another_architecture_counts_as_removed(
    db, admin_user, make_host
):
    host = make_host()
    recorded(db, admin_user, host)
    scan_listing(db, host, TARGET, arch="arm64")
    (gone,) = revocations(db, host)
    assert gone.reason == "removed"


def test_an_observation_taken_before_the_run_completed_withdraws_nothing(
    db, admin_user, make_host
):
    host = make_host()
    pkg, _upd, _got = recorded(db, admin_user, host)
    listing = [{"name": "gitlab-ce", "version": OTHER, "architecture": "amd64"}]
    run = gitlab._latest_run(
        db, host.id, "gitlab-ce"
    )  # pylint: disable=protected-access
    moment = gitlab._run_moment(*run)  # pylint: disable=protected-access
    assert (
        gitlab.revoke_changed_acquisitions(
            db,
            host.id,
            listing,
            observed_at=moment - timedelta(seconds=1),
            complete=True,
        )
        == []
    )
    assert (
        gitlab.revoke_changed_acquisitions(
            db, host.id, listing, observed_at=moment, complete=True
        )
        == []
    )
    assert revocations(db, host) == []
    assert pkg.install_origin_evidence == gitlab.ACQUISITION_EVIDENCE
    written = gitlab.revoke_changed_acquisitions(
        db, host.id, listing, observed_at=moment + timedelta(seconds=1), complete=True
    )
    assert [r.reason for r in written] == ["different_revision"]


@pytest.mark.parametrize("outcome", ["failed", "unknown"])
def test_a_run_that_did_not_succeed_has_nothing_to_withdraw(
    db, admin_user, make_host, outcome
):
    host = make_host()
    recorded(db, admin_user, host)
    from app.db.models import (  # pylint: disable=import-outside-toplevel
        PatchUpdateExecutionHostPackage,
    )

    db.query(PatchUpdateExecutionHostPackage).update({"outcome": outcome})
    db.flush()
    scan_listing(db, host, OTHER)
    assert revocations(db, host) == []
