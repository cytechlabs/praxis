"""PRA-462 - what is checked on the host before a GitLab package is installed.

The checks are read-only and run through the same dispatcher as the repository
probes. Anything the host cannot confirm refuses the update before it is sent.
"""

from __future__ import annotations

from app.services import patch_execution_dispatch_service as dispatch
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    add_candidate,
    cred,
    declare_topology,
    gitlab_answer,
    gitlab_status_text,
    group,
    make_host,
    trust,
)
from tests.services.test_pra189_third_party_dispatch import (
    Recorder,
    execute,
    good_policy,
    run,
    start,
)


class GitlabRecorder(Recorder):
    """The repository probes of the base recorder plus overrides for the GitLab
    host checks."""

    def __init__(self, **gitlab_kw):
        super().__init__(policy=good_policy())
        self.gitlab_kw = gitlab_kw

    def __call__(self, system, cmd):
        out = gitlab_answer(cmd, **self.gitlab_kw)
        if out is not None:
            self.calls.append(list(cmd))
            return dispatch.DispatchResult(
                exit_code=0, stdout=out, transport_name="fake"
            )
        return super().__call__(system, cmd)

    def check_calls(self):
        return [c for c in self.calls if c[0] == "sh"]


def blockers(row):
    return row.error_details["failures"][0]["blockers"]


def test_the_host_checks_run_before_the_install_and_a_healthy_host_is_updated(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = GitlabRecorder()
    summary, row = execute(db, admin_user, host, "gl-ok", rec)
    assert summary.succeeded_count == 1 and row.state == "succeeded"
    assert len(rec.check_calls()) == 5 and len(rec.installs) == 1
    assert rec.calls.index(rec.check_calls()[-1]) < rec.calls.index(rec.installs[0])


def test_a_host_that_is_not_all_in_one_is_refused_before_anything_is_installed(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = GitlabRecorder(status=gitlab_status_text(missing=("postgresql",)))
    _, row = execute(db, admin_user, host, "gl-roles", rec)
    assert row.state == "failed" and rec.installs == []
    assert row.error_details["code"] == "candidate_revalidation_failed"
    assert any("postgresql" in b["message"] for b in blockers(row))


def test_stale_recovery_material_refuses_the_update(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = GitlabRecorder(backup_age=5 * 86400)
    _, row = execute(db, admin_user, host, "gl-backup", rec)
    assert row.state == "failed" and rec.installs == []
    assert any("recovery is not ready" in b["message"] for b in blockers(row))


def test_unfinished_background_migrations_refuse_the_update(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = GitlabRecorder(pending="Backfill|projects|id|[]\n")
    _, row = execute(db, admin_user, host, "gl-migrations", rec)
    assert row.state == "failed" and rec.installs == []
    assert any("background migration" in b["message"] for b in blockers(row))


def test_a_stopped_service_refuses_the_update(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = GitlabRecorder(status=gitlab_status_text(down=("puma",)))
    _, row = execute(db, admin_user, host, "gl-down", rec)
    assert row.state == "failed" and rec.installs == []


def test_a_topology_declaration_withdrawn_after_approval_refuses_the_update(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    execution = start(db, admin_user, host, "gl-withdrawn")
    declare_topology(db, host, admin_user, "multi")
    rec = GitlabRecorder()
    _, row = run(db, admin_user, execution, rec)
    assert row.state == "failed" and rec.installs == [] and rec.check_calls() == []
    assert any(
        "topology" in b["message"] or "guided" in b["message"] for b in blockers(row)
    )


def test_a_host_that_does_not_answer_the_checks_is_refused(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = GitlabRecorder()
    rec.probe_exit = 1
    _, row = execute(db, admin_user, host, "gl-silent", rec)
    assert row.state == "failed" and rec.installs == []


def test_low_live_disk_space_refuses_the_update(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = GitlabRecorder(free_kib=2 * 1024 * 1024)
    _, row = execute(db, admin_user, host, "gl-disk", rec)
    assert row.state == "failed" and rec.installs == []
    assert any("bytes free" in b["message"] for b in blockers(row))


def test_disk_space_the_host_does_not_report_refuses_the_update(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = GitlabRecorder(free_kib=None)
    _, row = execute(db, admin_user, host, "gl-disk-silent", rec)
    assert row.state == "failed" and rec.installs == []
    assert any("could not report free space" in b["message"] for b in blockers(row))


def test_an_unhealthy_instance_refuses_the_update(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = GitlabRecorder(ready="503")
    _, row = execute(db, admin_user, host, "gl-unhealthy", rec)
    assert row.state == "failed" and rec.installs == []
    assert any("readiness answered 503" in b["message"] for b in blockers(row))


def test_a_backup_from_another_release_does_not_count_as_recovery(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = GitlabRecorder(backup_version="17.3.0")
    _, row = execute(db, admin_user, host, "gl-backup-version", rec)
    assert row.state == "failed" and rec.installs == []
    assert any("installed version" in b["message"] for b in blockers(row))


def test_an_empty_backup_archive_does_not_count_as_recovery(db, admin_user, make_host):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    rec = GitlabRecorder(backup_size=0)
    _, row = execute(db, admin_user, host, "gl-backup-empty", rec)
    assert row.state == "failed" and rec.installs == []
    assert any("archives are empty" in b["message"] for b in blockers(row))


# -- verification after a new deployment ------------------------------------------

from app.services import gitlab_update_service as gitlab  # noqa: E402


def _verified(db, host, version, state="verified"):
    gitlab.record_verification(
        db,
        system=host,
        installed_version=version,
        result={"state": state, "running_version": version.split("-")[0], "checks": []},
        actor={},
    )
    db.flush()


def test_a_successful_new_deployment_invalidates_an_earlier_verified_result(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    pkg, _ = add_candidate(db, host)
    _verified(db, host, "17.5.1-ce.0")
    before = gitlab.verification_status(db, host.id, "17.5.1-ce.0", pkg.last_audited)
    assert before["state"] == "verified"

    summary, _ = execute(db, admin_user, host, "gl-stale", GitlabRecorder())
    assert summary.succeeded_count == 1

    # The inventory still lists the release that was replaced.
    stale = gitlab.verification_status(db, host.id, "17.5.1-ce.0", pkg.last_audited)
    assert stale["state"] == "pending"
    assert "17.5.4-ce.0 was deployed" in stale["reason"]
    target = gitlab.verification_target(db, host.id, "17.5.1-ce.0", pkg.last_audited)
    assert target["version"] == "17.5.4-ce.0"

    # Once the inventory shows the new release the old result still does not count.
    refreshed = gitlab.verification_status(db, host.id, "17.5.4-ce.0", None)
    assert refreshed["state"] == "pending"

    _verified(db, host, "17.5.4-ce.0")
    done = gitlab.verification_status(db, host.id, "17.5.1-ce.0", pkg.last_audited)
    assert done["state"] == "verified" and done["running_version"] == "17.5.4"


def test_a_check_that_predates_the_deployment_of_the_same_release_is_stale(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    # An older check of this very release, from before it was deployed again.
    _verified(db, host, "17.5.4-ce.0")
    summary, _ = execute(db, admin_user, host, "gl-redeploy", GitlabRecorder())
    assert summary.succeeded_count == 1
    # The inventory has caught up and shows the deployed release.
    after = gitlab.verification_status(db, host.id, "17.5.4-ce.0", None)
    assert after["state"] == "pending"
    assert "deployment finished after the last check" in after["reason"]
    _verified(db, host, "17.5.4-ce.0")
    assert (
        gitlab.verification_status(db, host.id, "17.5.4-ce.0", None)["state"]
        == "verified"
    )


def test_a_failed_deployment_does_not_invalidate_a_verified_result(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    pkg, _ = add_candidate(db, host)
    _verified(db, host, "17.5.1-ce.0")
    rec = GitlabRecorder(status=gitlab_status_text(down=("puma",)))
    _, row = execute(db, admin_user, host, "gl-failed", rec)
    assert row.state == "failed" and rec.installs == []
    kept = gitlab.verification_status(db, host.id, "17.5.1-ce.0", pkg.last_audited)
    assert kept["state"] == "verified"


def test_an_inventory_refreshed_after_the_deployment_is_not_second_guessed(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    _, _ = add_candidate(db, host)
    execute(db, admin_user, host, "gl-refresh", GitlabRecorder())
    from datetime import datetime, timedelta

    later = datetime.utcnow() + timedelta(minutes=5)
    target = gitlab.verification_target(
        db, host.id, "17.5.1-ce.0", later, now=later + timedelta(minutes=5)
    )
    assert target["version"] == "17.5.1-ce.0"
    # An audit stamped in the future is not evidence of anything.
    future = gitlab.verification_target(db, host.id, "17.5.1-ce.0", later)
    assert future["version"] == "17.5.4-ce.0"
    # An audit at the very moment the deployment finished does not cover it.
    dep = gitlab.latest_deployment(db, host.id)
    equal = gitlab.verification_target(db, host.id, "17.5.1-ce.0", dep["at"])
    assert equal["version"] == "17.5.4-ce.0"


def verify_after_deployment(db, host, package):
    from app.services import third_party_update_service as discovery
    from tests.services.test_pra462_gitlab_pilot import verification_outputs

    answers = verification_outputs(package=package)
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


def test_a_deployment_is_verified_only_when_the_host_reports_the_deployed_revision(
    db, admin_user, make_host
):
    host = make_host()
    trust(db)
    add_candidate(db, host)
    summary, _ = execute(db, admin_user, host, "gl-verify-real", GitlabRecorder())
    assert summary.succeeded_count == 1
    # The inventory still lists 17.5.1-ce.0; the host did not take the package.
    not_taken = verify_after_deployment(db, host, "17.5.1-ce.0")
    assert not_taken["state"] == "failed"
    assert not_taken["installed_version"] == "17.5.4-ce.0"
    # The host reports the deployed revision, with the runtime and readiness.
    taken = verify_after_deployment(db, host, "17.5.4-ce.0")
    assert taken["state"] == "verified" and taken["installed_version"] == "17.5.4-ce.0"
    assert taken["verification"]["state"] == "verified"


def test_the_approved_epoch_and_architecture_are_part_of_the_deployed_identity(
    db, admin_user, make_host
):
    from app.db.models import PatchUpdatePlanSelectedPackage

    host = make_host()
    trust(db)
    add_candidate(db, host)
    execute(db, admin_user, host, "gl-epoch", GitlabRecorder())
    row = (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter_by(package_name="gitlab-ce")
        .one()
    )
    details = dict(row.details)
    details["candidates"] = [
        {**c, "offered_epoch": 1, "package_architecture": "amd64"}
        for c in details["candidates"]
    ]
    row.details = details
    db.flush()
    dep = gitlab.latest_deployment(db, host.id)
    assert dep["epoch"] == 1 and dep["architecture"] == "amd64"
    # The host reports the same version and release at epoch zero: not the
    # package that was approved.
    zero = verify_after_deployment(db, host, "17.5.4-ce.0")
    assert zero["state"] == "failed"
    detail = {c["id"]: c["detail"] for c in zero["checks"]}["package_revision"]
    assert "0:17.5.4-ce.0 installed, not the expected 1:17.5.4-ce.0" in detail
    right = verify_after_deployment(db, host, "1:17.5.4-ce.0")
    assert right["state"] == "verified"
    assert right["verification"]["state"] == "verified"
    # A check recorded for epoch zero never counts for the epoch-one target.
    status = gitlab.verification_status(db, host.id, "17.5.1-ce.0", None)
    assert status["state"] == "verified"
    gitlab.record_verification(
        db,
        system=host,
        installed_version="17.5.4-ce.0",
        epoch=0,
        result={"state": "verified", "running_version": "17.5.4", "checks": []},
        actor={},
    )
    assert (
        gitlab.verification_status(db, host.id, "17.5.1-ce.0", None)["state"]
        == "pending"
    )
