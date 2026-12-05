"""PRA-462 - what an APT scan may conclude about a package that is not listed.

A governed GitLab installation is withdrawn for good when a later scan shows the
package at another revision or gone. Absence is only evidence when the listing
ran to its end: a producer that failed, diagnostics from dpkg-query, a clipped
capture or a listing with no closing marker proves nothing and writes nothing.
These tests run the production listing command through a real shell against a
stand-in dpkg-query, so a failure of the producer cannot be hidden by anything
after it, and drive the production scan entry point.

The withdrawal looks only at the mapping's configured server packages and at
governed runs that were eligible to vouch for them.
"""

from __future__ import annotations

import subprocess
from datetime import datetime
from unittest.mock import MagicMock

import pytest

from app.db.models import Package, PackageUpdate, System
from app.services import gitlab_update_service as gitlab
from app.services import third_party_update_service as discovery
from app.services.package_service import PKG_COMMANDS
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    GITLAB_REPO,
    add_candidate,
    cred,
    group,
    make_host,
    policy_text,
    trust,
)
from tests.services.test_pra189_third_party_discovery import _scan_service
from tests.services.test_pra189_third_party_dispatch import execute
from tests.services.test_pra462_gitlab_acquisition import (
    CHANNEL,
    MIRROR,
    OFFERED,
    OTHER,
    TARGET,
    governed,
    observe,
    reason,
    recorded,
    revocations,
    rewrite_approval,
    verify,
)
from tests.services.test_pra462_gitlab_dispatch import GitlabRecorder

COMMAND = PKG_COMMANDS["apt"]["list_installed"]

GITLAB_ROW = f"gitlab-ce\\t{TARGET}\\tinstall ok installed\\tamd64\\t\\n"
CURL_ROW = "curl\\t7.81.0-1\\tinstall ok installed\\tamd64\\tcurl\\n"
END = "echo PRAXIS_DPKG_LISTING_END"


def producer(*lines):
    """A stand-in dpkg-query: the given shell lines, in order."""
    return "\n".join(lines) + "\n"


def printf(row):
    return f"printf '{row}'"


COMPLETE = producer(printf(CURL_ROW), printf(GITLAB_ROW))
COMPLETE_WITHOUT_GITLAB = producer(printf(CURL_ROW))
FAILS_AFTER_PARTIAL_OUTPUT = producer(
    printf(CURL_ROW),
    "echo 'dpkg-query: error: unable to read the package database' >&2",
    "exit 2",
)
FAILS_SILENTLY_AFTER_PARTIAL_OUTPUT = producer(printf(CURL_ROW), "exit 2")
WARNS_AND_EXITS_ZERO = producer(
    "echo \"dpkg-query: warning: parsing file '/var/lib/dpkg/status' near line "
    "9201 package 'gitlab-ce': missing Maintainer\" >&2",
    printf(CURL_ROW),
)
GITLAB_ONLY_CONFIGURED = producer(
    printf(CURL_ROW),
    printf(f"gitlab-ce\\t{TARGET}\\tdeinstall ok config-files\\tamd64\\t\\n"),
)


def run_command(tmp_path, script):
    """The production listing command against a stand-in dpkg-query."""
    tool = tmp_path / "dpkg-query"
    tool.write_text("#!/bin/sh\n" + script, encoding="utf-8")
    tool.chmod(0o755)
    done = subprocess.run(
        ["sh", "-c", COMMAND],
        capture_output=True,
        text=True,
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
        check=False,
    )
    return {
        "status": "success" if done.returncode == 0 else "warning",
        "stdout": done.stdout,
        "stderr": done.stderr,
        "exit_code": done.returncode,
    }


def scan_entry(db, host, tmp_path, script, *, truncated=False, commands=None):
    """The production scan, its listing command run for real. ``commands``
    collects every command the scan sent to the host."""
    svc, _seen = _scan_service(db, "", "", "")
    inner = svc.ssh_service.execute_command.side_effect

    def run(system_id, command, timeout=None, user_id=None):
        if commands is not None:
            commands.append(command)
        if "dpkg-query" in command:
            out = run_command(tmp_path, script)
            if truncated:
                out["truncated"] = True
            return out
        return inner(system_id, command, timeout, user_id)

    svc.ssh_service.execute_command = MagicMock(side_effect=run)
    return svc.scan_packages(host.id)


def gitlab_rows(db, host):
    return db.query(Package).filter_by(system_id=host.id, name="gitlab-ce").all()


# -- the producer's failure is the command's failure -----------------------------------


def test_the_listing_command_has_no_pipeline_to_hide_a_failing_producer():
    assert "|" not in COMMAND and "grep" not in COMMAND
    assert COMMAND.startswith("dpkg-query -W")


def test_a_failing_producer_fails_the_command_and_prints_no_end_marker(tmp_path):
    got = run_command(tmp_path, FAILS_AFTER_PARTIAL_OUTPUT)
    assert got["exit_code"] == 2 and got["status"] == "warning"
    assert "PRAXIS_DPKG_LISTING_END" not in got["stdout"]
    # The producer's own diagnostic came through the listing, where it is seen.
    assert "unable to read the package database" in got["stdout"]


def test_a_healthy_producer_exits_zero_and_closes_the_listing(tmp_path):
    got = run_command(tmp_path, COMPLETE)
    assert got["exit_code"] == 0
    assert got["stdout"].splitlines()[-1] == "PRAXIS_DPKG_LISTING_END"


# -- the production scan: partial output never withdraws anything ----------------------


@pytest.mark.parametrize(
    "script,truncated",
    [
        (FAILS_AFTER_PARTIAL_OUTPUT, False),
        (FAILS_SILENTLY_AFTER_PARTIAL_OUTPUT, False),
        (WARNS_AND_EXITS_ZERO, False),
        (COMPLETE_WITHOUT_GITLAB, True),
    ],
    ids=["nonzero-exit", "silent-nonzero-exit", "warning-exit-zero", "clipped-capture"],
)
def test_a_listing_that_is_not_complete_leaves_inventory_and_authority_alone(
    db, admin_user, make_host, tmp_path, script, truncated
):
    host = make_host()
    pkg, _upd, _got = recorded(db, admin_user, host)
    got = scan_entry(db, host, tmp_path, script, truncated=truncated)
    assert got["status"] == "error", got
    # GitLab is missing from the output, yet nothing is concluded from that.
    assert revocations(db, host) == []
    assert [r.id for r in gitlab_rows(db, host)] == [pkg.id]
    assert pkg.install_origin_evidence == gitlab.ACQUISITION_EVIDENCE
    assert reason(db, host)["status"] == "official"


def test_a_complete_listing_with_the_package_missing_is_a_removal(
    db, admin_user, make_host, tmp_path
):
    host = make_host()
    recorded(db, admin_user, host)
    got = scan_entry(db, host, tmp_path, COMPLETE_WITHOUT_GITLAB)
    assert got["status"] == "success", got
    (gone,) = revocations(db, host)
    assert gone.reason == "removed" and gone.package_name == "gitlab-ce"
    assert gitlab_rows(db, host) == []


def test_a_package_dpkg_lists_as_only_configured_is_not_installed(
    db, admin_user, make_host, tmp_path
):
    host = make_host()
    recorded(db, admin_user, host)
    got = scan_entry(db, host, tmp_path, GITLAB_ONLY_CONFIGURED)
    assert got["status"] == "success", got
    assert gitlab_rows(db, host) == []
    assert [r.reason for r in revocations(db, host)] == ["removed"]


def test_a_complete_listing_that_holds_another_revision_still_withdraws(
    db, admin_user, make_host, tmp_path
):
    host = make_host()
    recorded(db, admin_user, host)
    other = producer(
        printf(CURL_ROW),
        printf(f"gitlab-ce\\t{OTHER}\\tinstall ok installed\\tamd64\\t\\n"),
    )
    assert scan_entry(db, host, tmp_path, other)["status"] == "success"
    (gone,) = revocations(db, host)
    assert gone.reason == "different_revision"


def test_a_complete_listing_with_the_approved_revision_withdraws_nothing(
    db, admin_user, make_host, tmp_path
):
    host = make_host()
    pkg, _upd, _got = recorded(db, admin_user, host)
    assert scan_entry(db, host, tmp_path, COMPLETE)["status"] == "success"
    assert revocations(db, host) == []
    assert pkg.install_origin_evidence == gitlab.ACQUISITION_EVIDENCE


def stored(db, host):
    """Everything a successful scan would rewrite: the package rows, the update
    rows (and so their listing state and freshness) and the host's own audit
    time and APT observation."""
    db.expire_all()
    system = db.get(System, host.id)
    return {
        "packages": [
            (p.id, p.name, p.installed_version, p.last_audited, p.is_held)
            + (p.install_origin_evidence, p.install_origin_identity)
            for p in db.query(Package).filter_by(system_id=host.id).order_by(Package.id)
        ],
        "updates": [
            (u.id, u.package_id, u.available_version, u.listing_state, u.observed_at)
            for u in db.query(PackageUpdate)
            .filter_by(system_id=host.id)
            .order_by(PackageUpdate.id)
        ],
        "system": {c.key: getattr(system, c.key) for c in System.__table__.columns},
    }


def test_a_listing_with_no_packages_is_unusable_and_changes_nothing(
    db, admin_user, make_host, tmp_path, monkeypatch
):
    from app.services import (  # pylint: disable=import-outside-toplevel
        package_service,
        patch_advisory_service,
    )

    host = make_host()
    recorded(db, admin_user, host)
    before = stored(db, host)
    assert before["packages"] and before["updates"]
    advisory = MagicMock()
    notice = MagicMock()
    monkeypatch.setattr(
        patch_advisory_service, "recompute_host_after_inventory_change", advisory
    )
    monkeypatch.setattr(package_service.PackageService, "_notify_package_scan", notice)
    sent = []
    # dpkg-query prints nothing and exits zero for a database directory it
    # cannot find: the production command then prints only its end marker.
    got = scan_entry(db, host, tmp_path, producer("exit 0"), commands=sent)
    assert got["status"] == "error" and got["evidence_incomplete"] is True
    assert "no packages" in got["message"]
    assert got["packages_found"] == 0
    # Nothing was reconciled, refreshed, recomputed or announced, and nothing
    # past the listing was even asked of the host.
    assert stored(db, host) == before
    assert len(sent) == 1 and "dpkg-query" in sent[0]
    advisory.assert_not_called()
    notice.assert_not_called()
    assert revocations(db, host) == []


def test_a_listing_with_packages_still_reconciles_and_removes_what_is_gone(
    db, admin_user, make_host, tmp_path
):
    host = make_host()
    recorded(db, admin_user, host)
    healthy = producer(
        printf(CURL_ROW),
        printf("bash\\t5.2.15-2\\tinstall ok installed\\tamd64\\tbash\\n"),
    )
    got = scan_entry(db, host, tmp_path, healthy)
    assert got["status"] == "success" and got["packages_found"] == 2
    assert {p.name for p in db.query(Package).filter_by(system_id=host.id)} == {
        "curl",
        "bash",
    }
    assert [r.reason for r in revocations(db, host)] == ["removed"]


# -- dpkg's installed state is the state word, whatever was selected --------------------


def row_with(status, version=TARGET):
    return printf(f"gitlab-ce\\t{version}\\t{status}\\tamd64\\t\\n")


@pytest.mark.parametrize(
    "status",
    [
        "hold ok installed",
        "deinstall ok installed",
        "purge ok installed",
        "install reinstreq installed",
    ],
)
def test_a_package_dpkg_reports_installed_is_installed_whatever_was_selected(
    db, admin_user, make_host, tmp_path, status
):
    host = make_host()
    pkg, _upd, _got = recorded(db, admin_user, host)
    got = scan_entry(db, host, tmp_path, producer(printf(CURL_ROW), row_with(status)))
    assert got["status"] == "success", got
    assert revocations(db, host) == []
    (row,) = gitlab_rows(db, host)
    assert row.id == pkg.id and row.installed_version == TARGET
    assert row.install_origin_evidence == gitlab.ACQUISITION_EVIDENCE
    assert reason(db, host)["status"] == "official"
    # The live check reads the same word (${db:Status-Status}), so a later
    # verification still records it.
    assert verify(db, host)["acquisition"]["state"] == "recorded"


@pytest.mark.parametrize(
    "status",
    [
        "install ok config-files",
        "deinstall ok config-files",
        "install ok half-installed",
        "install ok unpacked",
        "install ok not-installed",
        "install ok",
    ],
)
def test_a_package_dpkg_does_not_report_as_installed_is_a_removal(
    db, admin_user, make_host, tmp_path, status
):
    host = make_host()
    recorded(db, admin_user, host)
    got = scan_entry(db, host, tmp_path, producer(printf(CURL_ROW), row_with(status)))
    assert got["status"] == "success", got
    assert gitlab_rows(db, host) == []
    assert [r.reason for r in revocations(db, host)] == ["removed"]


def offer_gitlab(db, host, version=OFFERED):
    pkg = db.query(Package).filter_by(system_id=host.id, name="gitlab-ce").one()
    db.query(PackageUpdate).filter_by(package_id=pkg.id).delete()
    db.add(
        PackageUpdate(
            package_id=pkg.id,
            system_id=host.id,
            available_version=version,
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


def blockers(db, host):
    got = discovery.validate_candidate(
        db, system_id=host.id, name="gitlab-ce", version=OFFERED
    )
    return {b["code"] for b in got["blockers"]}


def test_a_package_dpkg_holds_stays_held_for_the_plan_time_gate(
    db, admin_user, make_host, tmp_path
):
    host = make_host()
    pkg, _upd, _got = recorded(db, admin_user, host)
    offer_gitlab(db, host)
    assert "held" not in blockers(db, host)
    held = scan_entry(
        db, host, tmp_path, producer(printf(CURL_ROW), row_with("hold ok installed"))
    )
    assert held["status"] == "success", held
    db.refresh(pkg)
    assert pkg.is_held is True
    offer_gitlab(db, host)
    assert "held" in blockers(db, host)
    # A later scan that no longer sees the hold does not clear the flag; only
    # an unhold through the product does.
    scan_entry(
        db, host, tmp_path, producer(printf(CURL_ROW), row_with("install ok installed"))
    )
    db.refresh(pkg)
    assert pkg.is_held is True


def test_a_package_first_seen_on_hold_is_recorded_as_held(db, make_host, tmp_path):
    host = make_host()
    got = scan_entry(
        db, host, tmp_path, producer(printf(CURL_ROW), row_with("hold ok installed"))
    )
    assert got["status"] == "success", got
    (row,) = gitlab_rows(db, host)
    assert row.is_held is True
    other = db.query(Package).filter_by(system_id=host.id, name="curl").one()
    assert other.is_held is False


# -- the observer itself ---------------------------------------------------------------


def test_absence_needs_a_complete_listing_but_another_revision_does_not(
    db, admin_user, make_host
):
    host = make_host()
    recorded(db, admin_user, host)
    run = gitlab._latest_run(  # pylint: disable=protected-access
        db, host.id, "gitlab-ce"
    )
    moment = gitlab._run_moment(*run)  # pylint: disable=protected-access
    from datetime import timedelta  # pylint: disable=import-outside-toplevel

    later = moment + timedelta(seconds=5)
    curl = [{"name": "curl", "version": "7.81.0-1", "architecture": "amd64"}]
    assert (
        gitlab.revoke_changed_acquisitions(
            db, host.id, curl, observed_at=later, complete=False
        )
        == []
    )
    assert revocations(db, host) == []
    other = curl + [{"name": "gitlab-ce", "version": OTHER, "architecture": "amd64"}]
    written = gitlab.revoke_changed_acquisitions(
        db, host.id, other, observed_at=later, complete=False
    )
    assert [r.reason for r in written] == ["different_revision"]


# -- only configured server packages and eligible repository executions ----------------


def governed_curl(db, admin_user, host):
    """A successful governed run of a package the mapping does not configure,
    approved on the strict repository path from the official repository with a
    revision that even carries the edition marker: only the package itself keeps
    it out of the withdrawal."""
    trust(db, origin=GITLAB_REPO)
    add_candidate(
        db,
        host,
        name="curl",
        installed="7.81.0-ce.0",
        offered="7.81.0-ce.1",
        repo=GITLAB_REPO,
        sources=[{"repo": GITLAB_REPO, "channel": CHANNEL}],
    )
    recorder = GitlabRecorder()
    recorder.policy = policy_text(
        "curl", "7.81.0-ce.1", GITLAB_REPO, CHANNEL, installed="7.81.0-ce.0"
    )
    summary, _row = execute(db, admin_user, host, "curl-run", recorder)
    assert summary.succeeded_count == 1
    return summary


def test_an_unrelated_package_with_a_governed_run_is_never_revoked(
    db, admin_user, make_host, tmp_path
):
    host = make_host()
    governed_curl(db, admin_user, host)
    changed = producer(
        printf("curl\\t7.88.1-10\\tinstall ok installed\\tamd64\\tcurl\\n")
    )
    assert scan_entry(db, host, tmp_path, changed)["status"] == "success"
    removed = producer(printf("bash\\t5.2-1\\tinstall ok installed\\tamd64\\tbash\\n"))
    assert scan_entry(db, host, tmp_path, removed)["status"] == "success"
    assert revocations(db, host) == []


@pytest.mark.parametrize(
    "changes",
    [
        {"policy": "ordinary"},
        {
            "origin_repo": MIRROR,
            "origin_sources": [{"repo": MIRROR, "channel": CHANNEL}],
        },
        {
            "origin_sources": [
                {"repo": GITLAB_REPO, "channel": CHANNEL},
                {"repo": GITLAB_REPO, "channel": "jammy/other"},
            ]
        },
        {"origin_sources_complete": False},
    ],
    ids=["ordinary-policy", "unofficial-source", "two-sources", "incomplete-sources"],
)
def test_a_gitlab_run_that_was_not_an_eligible_repository_execution_is_not_revoked(
    db, admin_user, make_host, tmp_path, changes
):
    host = make_host()
    pkg, _upd, _summary = governed(db, admin_user, host)
    rewrite_approval(db, **changes)
    observe(db, pkg)
    assert verify(db, host)["acquisition"]["state"] == "not_recorded"
    other = producer(
        printf(f"gitlab-ce\\t{OTHER}\\tinstall ok installed\\tamd64\\t\\n")
    )
    assert scan_entry(db, host, tmp_path, other)["status"] == "success"
    assert (
        scan_entry(db, host, tmp_path, COMPLETE_WITHOUT_GITLAB)["status"] == "success"
    )
    assert revocations(db, host) == []
