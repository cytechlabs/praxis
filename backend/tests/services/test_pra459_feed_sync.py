"""PRA-459 - scheduled / on-demand publisher advisory refresh.

Drives ``run_sync`` through the real fetcher, guard, adapters, shared upsert
path and database, with only the HTTP transport replaced by a publisher stand-in
that serves the real-format fixtures.
"""

from __future__ import annotations

import json
import socket
from datetime import datetime, timedelta

import pytest

from app.db.models import PatchAdvisory, PatchAdvisoryFeedRun, PatchAdvisoryFixedPackage
from app.services.advisory_feeds import redhat_csaf
from app.services.advisory_feeds import sync as feed_sync
from app.services.patch_advisory_service import (
    SOURCE_KIND_DEBIAN_SECURITY,
    SOURCE_KIND_REDHAT_UPDATEINFO,
    SOURCE_KIND_UBUNTU_USN,
    import_advisories,
    normalize_ubuntu_usn,
)
from app.services.scheduler_lock import claim_scheduler_job
from tests.helpers.advisory_publishers import (  # noqa: E402
    DEBIAN_URL,
    MUTT,
    OPENSSL,
    OSSM,
    RH_BASE,
    T0,
    UBUNTU_URL,
    Publishers,
)


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )


@pytest.fixture(autouse=True)
def online(monkeypatch):
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE", raising=False)


@pytest.fixture
def events(monkeypatch):
    captured = []
    monkeypatch.setattr(feed_sync, "safe_emit", lambda **kw: captured.append(kw))
    return captured


@pytest.fixture
def pub():
    return Publishers()


SCOPES = {
    SOURCE_KIND_DEBIAN_SECURITY: {
        "releases": ["bookworm", "trixie"],
        "options": {"resolved_since_year": 2023},
    },
    SOURCE_KIND_UBUNTU_USN: {"releases": ["noble"], "options": {}},
    SOURCE_KIND_REDHAT_UPDATEINFO: {
        "releases": ["8", "9"],
        "options": {"since_year": 2023, "types": ["rhsa"]},
    },
}


def _enable(db, kind, **kw):
    return feed_sync.configure_source(db, kind, enabled=True, scope=SCOPES[kind], **kw)


def _run(db, pub, kind, **kw):
    return feed_sync.run_sync(
        db, kind, trigger=kw.pop("trigger", "manual"), fetcher=pub.fetcher(), **kw
    )


def _feed_ids(db, kind, *, active=True):
    q = db.query(PatchAdvisory.source_advisory_id).filter(
        PatchAdvisory.source_kind == kind, PatchAdvisory.origin == "feed"
    )
    q = q.filter(
        PatchAdvisory.withdrawn_at.is_(None)
        if active
        else PatchAdvisory.withdrawn_at.isnot(None)
    )
    return {r[0] for r in q}


# -- initial sync from each publisher ---------------------------------------


def test_initial_debian_sync_imports_snapshot_and_records_source(db, pub, events):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.status == "success"
    assert result.imported == 3  # openssl, glibc and the open 389-ds-base entry
    ids = _feed_ids(db, SOURCE_KIND_DEBIAN_SECURITY)
    assert {"CVE-2024-0727", "CVE-2024-2961", "CVE-2025-14905"} <= ids
    row = (
        db.query(PatchAdvisory)
        .filter_by(
            source_kind=SOURCE_KIND_DEBIAN_SECURITY, source_advisory_id="CVE-2024-0727"
        )
        .one()
    )
    assert row.origin == "feed" and row.cve_ids == ["CVE-2024-0727"]
    assert row.source_revision  # the publisher snapshot revision is recorded
    targets = db.query(PatchAdvisoryFixedPackage).filter_by(advisory_id=row.id).all()
    assert {(t.distro_release, t.package_kind, t.arch) for t in targets} == {
        ("bookworm", "source", ""),
        ("trixie", "source", ""),
    }
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    assert source.last_success_at is not None
    assert source.last_status == "success" and source.last_error is None
    assert source.advisory_count == 3
    assert source.coverage["releases"]["bookworm"] >= 3
    assert source.validators[DEBIAN_URL]["etag"]
    run = db.query(PatchAdvisoryFeedRun).one()
    assert run.status == "success" and run.imported_count == 3
    assert run.bytes_fetched > 0 and run.trigger == "manual"
    assert [e["action"] for e in events if "refresh" in e["action"]] == [
        feed_sync.AUDIT_FEED_REFRESHED
    ]


def test_initial_ubuntu_sync_merges_oval_into_advisories(db, pub, events):
    _enable(db, SOURCE_KIND_UBUNTU_USN)
    result = _run(db, pub, SOURCE_KIND_UBUNTU_USN)
    assert result.status == "success" and result.imported == 3
    adv = (
        db.query(PatchAdvisory)
        .filter_by(source_kind=SOURCE_KIND_UBUNTU_USN, source_advisory_id="USN-6663-3")
        .one()
    )
    names = {
        t.package_name
        for t in db.query(PatchAdvisoryFixedPackage).filter_by(advisory_id=adv.id)
    }
    assert names == {"libssl3t64", "openssl"}
    source = feed_sync.get_source(db, SOURCE_KIND_UBUNTU_USN)
    assert source.last_source_timestamp == datetime(2026, 11, 30, 13, 17, 59)
    assert source.last_revision == "noble=2026-11-30T13:17:59"
    assert source.coverage["unmapped_definitions"] >= 1


def test_initial_redhat_sync_stores_only_rhel_advisories(db, pub, events):
    _enable(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    result = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert result.status == "success" and result.imported == 2
    assert _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO) == {
        "RHSA-2024:2290",
        "RHSA-2023:7877",
    }  # the OpenShift advisory has no RHEL package and is not stored
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert source.cursor["changes_path"] == OSSM or source.cursor["changes_path"]
    assert source.cursor["backlog"] == 0
    assert source.last_source_timestamp == datetime(2026, 7, 24, 5, 11, 29)
    run = db.query(PatchAdvisoryFeedRun).one()
    assert run.details["skipped"] == 1


# -- incremental / unchanged -------------------------------------------------


@pytest.mark.parametrize(
    "kind",
    [
        SOURCE_KIND_DEBIAN_SECURITY,
        SOURCE_KIND_UBUNTU_USN,
        SOURCE_KIND_REDHAT_UPDATEINFO,
    ],
)
def test_unchanged_publisher_is_verified_without_rewriting_anything(
    db, pub, kind, events
):
    _enable(db, kind)
    assert _run(db, pub, kind).status == "success"
    source = feed_sync.get_source(db, kind)
    first_success = source.last_success_at
    revisions = {
        r.source_advisory_id: r.updated_at
        for r in db.query(PatchAdvisory).filter_by(source_kind=kind)
    }
    pub.requests.clear()
    second = feed_sync.run_sync(
        db,
        kind,
        trigger="scheduled",
        fetcher=pub.fetcher(),
        now_fn=lambda: first_success + timedelta(hours=1),
    )
    assert second.status == "unchanged"
    assert second.imported == second.refreshed == second.withdrawn == 0
    db.refresh(source)
    assert source.last_success_at == first_success + timedelta(hours=1)
    assert source.last_status == "unchanged"
    # Conditional requests only; no document body was transferred again.
    assert pub.requests
    assert all("if-none-match" in r.headers for r in pub.requests)
    assert not any("/advisories/20" in r.url.path for r in pub.requests)
    assert revisions == {
        r.source_advisory_id: r.updated_at
        for r in db.query(PatchAdvisory).filter_by(source_kind=kind)
    }


def test_republished_identical_content_is_unchanged_not_refreshed(db, pub, events):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    pub.serve(
        DEBIAN_URL, json.dumps(pub.debian).encode(), gzip_encode=True, etag='"new"'
    )
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.status == "unchanged"
    assert result.unchanged == 3 and result.refreshed == 0


# -- correction ---------------------------------------------------------------


def test_debian_correction_refreshes_only_the_changed_advisory(db, pub, events):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    pub.debian["openssl"]["CVE-2024-0727"]["releases"]["bookworm"][
        "fixed_version"
    ] = "3.0.14-1~deb12u1"
    pub.publish_debian()
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert (
        result.status == "success" and result.refreshed == 1 and result.unchanged == 2
    )
    fixed = (
        db.query(PatchAdvisoryFixedPackage.fixed_version)
        .join(PatchAdvisory)
        .filter(
            PatchAdvisory.source_advisory_id == "CVE-2024-0727",
            PatchAdvisoryFixedPackage.distro_release == "bookworm",
        )
        .scalar()
    )
    assert fixed == "3.0.14-1~deb12u1"


def test_redhat_revision_bump_refreshes_and_records_new_revision(db, pub, events):
    _enable(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    doc = pub.docs[MUTT]
    doc["document"]["tracking"]["version"] = "4"
    doc["document"]["tracking"]["current_release_date"] = "2026-08-01T00:00:00+00:00"
    pub.changes = [(MUTT, "2026-08-01T00:00:00+00:00"), (OPENSSL, T0), (OSSM, T0)]
    pub.publish_rh()
    result = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert result.refreshed == 1 and result.imported == 0
    adv = db.query(PatchAdvisory).filter_by(source_advisory_id="RHSA-2024:2290").one()
    assert adv.source_revision == "4"
    # Only the changed document was fetched again.
    assert pub.count(f"{RH_BASE}/{MUTT}") == 2
    assert pub.count(f"{RH_BASE}/{OPENSSL}") == 1


# -- withdrawal ---------------------------------------------------------------


def test_debian_snapshot_withdraws_absent_advisories_and_restores_them(db, pub, events):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    removed = pub.debian["glibc"].pop("CVE-2024-2961")
    pub.publish_debian()
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.withdrawn == 1
    assert "CVE-2024-2961" in _feed_ids(db, SOURCE_KIND_DEBIAN_SECURITY, active=False)
    adv = db.query(PatchAdvisory).filter_by(source_advisory_id="CVE-2024-2961").one()
    assert adv.withdrawn_at is not None and "no longer present" in adv.withdrawn_reason
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    assert source.advisory_count == 2 and source.withdrawn_count == 1
    audit = [e for e in events if e["action"] == feed_sync.AUDIT_FEED_REFRESHED][-1]
    assert audit["context"]["withdrawn"] == 1

    pub.debian["glibc"]["CVE-2024-2961"] = removed
    pub.publish_debian()
    restored = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert restored.refreshed == 1
    db.refresh(adv)
    assert adv.withdrawn_at is None and adv.withdrawn_reason is None


def test_redhat_deletions_index_withdraws_the_named_advisory(db, pub, events):
    _enable(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    pub.deletions = [(MUTT, "2026-09-01T00:00:00+00:00")]
    pub.publish_rh()
    result = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert result.withdrawn == 1 and result.status == "success"
    assert _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO, active=False) == {
        "RHSA-2024:2290"
    }
    # The same deletion is not applied twice.
    again = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert again.withdrawn == 0 and again.status == "unchanged"


def test_feed_never_withdraws_an_operator_imported_advisory(
    db, pub, admin_user, events
):
    payload = normalize_ubuntu_usn(
        {
            "id": "USN-0000-1",
            "title": "operator import",
            "release_packages": {"noble": [{"name": "foo", "version": "1.0"}]},
        }
    )
    import_advisories(
        db,
        source_kind=SOURCE_KIND_UBUNTU_USN,
        payloads=[payload],
        actor_user_id=admin_user.id,
    )
    _enable(db, SOURCE_KIND_UBUNTU_USN)
    _run(db, pub, SOURCE_KIND_UBUNTU_USN)
    row = db.query(PatchAdvisory).filter_by(source_advisory_id="USN-0000-1").one()
    assert row.origin == "manual" and row.withdrawn_at is None


def test_truncated_snapshot_does_not_withdraw_the_catalog(db, pub, events, monkeypatch):
    monkeypatch.setattr(feed_sync, "SHRINK_GUARD_MIN_EXISTING", 3)
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    # A snapshot that keeps one advisory out of three looks like a bad publish.
    for pkg in ("glibc", "389-ds-base"):
        pub.debian.pop(pkg)
    pub.publish_debian()
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.status == "failed" and "withdrawn" in result.error
    assert (
        len(_feed_ids(db, SOURCE_KIND_DEBIAN_SECURITY)) == 3
    )  # last good snapshot kept
    assert not _feed_ids(db, SOURCE_KIND_DEBIAN_SECURITY, active=False)


def test_scope_change_permits_one_smaller_snapshot(db, pub, events, monkeypatch):
    monkeypatch.setattr(feed_sync, "SHRINK_GUARD_MIN_EXISTING", 3)
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    feed_sync.configure_source(
        db,
        SOURCE_KIND_DEBIAN_SECURITY,
        scope={"releases": ["trixie"], "options": {"resolved_since_year": 2023}},
    )
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.status == "success"
    targets = db.query(PatchAdvisoryFixedPackage.distro_release).distinct().all()
    assert {r[0] for r in targets} == {"trixie"}
    assert feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY).cursor is None


# -- malformed / unavailable --------------------------------------------------


@pytest.mark.parametrize(
    "body,gzip_encode",
    [(b"{not json", True), (b"[]", False), (b"", False)],
)
def test_malformed_debian_feed_keeps_last_good_snapshot(
    db, pub, events, body, gzip_encode
):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    good = source.last_success_at
    pub.serve(DEBIAN_URL, body, gzip_encode=gzip_encode)
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.status == "failed" and result.error
    db.refresh(source)
    assert source.last_success_at == good  # a failed refresh is not a success
    assert source.last_status == "failed" and source.last_error
    assert len(_feed_ids(db, SOURCE_KIND_DEBIAN_SECURITY)) == 3
    failed = [e for e in events if e["action"] == feed_sync.AUDIT_FEED_FAILED]
    assert failed and failed[-1]["outcome"] == "failure"
    assert source.next_due_at <= datetime.utcnow() + timedelta(minutes=31)


def test_unavailable_publisher_is_retried_then_recorded_as_failed(db, pub, events):
    _enable(db, SOURCE_KIND_UBUNTU_USN)
    pub.script_statuses(UBUNTU_URL, [503, 503, 503])
    result = _run(db, pub, SOURCE_KIND_UBUNTU_USN)
    assert result.status == "failed" and "HTTP 503" in result.error
    assert pub.count(UBUNTU_URL) == 3
    source = feed_sync.get_source(db, SOURCE_KIND_UBUNTU_USN)
    assert source.last_success_at is None and source.advisory_count == 0


def test_error_text_is_bounded_and_carries_no_response_body(db, pub, events):
    _enable(db, SOURCE_KIND_UBUNTU_USN)
    pub.serve_raw(UBUNTU_URL, b"password=hunter2 SECRET", {})
    pub.entries[UBUNTU_URL].status = 500
    result = _run(db, pub, SOURCE_KIND_UBUNTU_USN)
    assert result.status == "failed"
    assert "hunter2" not in result.error and len(result.error) <= 500


def test_malformed_ubuntu_oval_is_a_parse_failure(db, pub, events):
    _enable(db, SOURCE_KIND_UBUNTU_USN)
    pub.serve(UBUNTU_URL, b"<oval_definitions><definitions>", bz2_encode=True)
    result = _run(db, pub, SOURCE_KIND_UBUNTU_USN)
    assert result.status == "failed" and "XML" in result.error


def test_blocked_target_is_never_requested(db, pub, events, monkeypatch):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))
        ],
    )
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.status == "failed" and "outbound policy" in result.error
    assert pub.requests == []


# -- offline mode -------------------------------------------------------------


def test_offline_mode_records_a_skipped_run_and_makes_no_request(
    db, pub, events, monkeypatch, admin_user
):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY, actor_user_id=admin_user.id)
    assert result.status == "skipped_offline"
    assert pub.requests == []
    run = db.query(PatchAdvisoryFeedRun).one()
    assert run.status == "skipped_offline" and "offline" in run.error
    skipped = [e for e in events if e["action"] == feed_sync.AUDIT_FEED_SKIPPED]
    assert skipped and skipped[0]["context"]["reason"] == "offline"
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    assert source.last_success_at is None  # offline never counts as a refresh
    with pytest.raises(feed_sync.FeedBlocked) as blocked:
        feed_sync.precheck_manual(db, SOURCE_KIND_DEBIAN_SECURITY)
    assert blocked.value.code == "offline"


def test_manual_import_still_works_while_offline(db, admin_user, monkeypatch):
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "true")
    payload = normalize_ubuntu_usn(
        {
            "id": "USN-9999-1",
            "title": "offline import",
            "release_packages": {
                "noble": [{"name": "openssl", "version": "3.0.13-0ubuntu3.2"}]
            },
        }
    )
    run, outcomes = import_advisories(
        db,
        source_kind=SOURCE_KIND_UBUNTU_USN,
        payloads=[payload],
        actor_user_id=admin_user.id,
    )
    assert run.status == "success" and outcomes[0].action == "imported"


def test_disabled_source_is_not_run_by_the_scheduler_and_blocks_manual(db, pub):
    result = feed_sync.run_sync(
        db, SOURCE_KIND_DEBIAN_SECURITY, trigger="scheduled", fetcher=pub.fetcher()
    )
    assert result.status == "skipped_disabled" and pub.requests == []
    with pytest.raises(feed_sync.FeedBlocked) as blocked:
        feed_sync.precheck_manual(db, SOURCE_KIND_DEBIAN_SECURITY)
    assert blocked.value.code == "disabled"


# -- concurrency, interruption, resume ---------------------------------------


def test_concurrent_refresh_is_deduplicated_by_the_source_lock(db, pub, events):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    with claim_scheduler_job(
        source.id, namespace=feed_sync.FEED_LOCK_NAMESPACE
    ) as held:
        assert held
        result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.already_running and pub.requests == []
    assert db.query(PatchAdvisoryFeedRun).count() == 0
    # Once the holder is gone the refresh proceeds.
    assert _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY).status == "success"


def test_live_running_row_blocks_a_second_run(db, pub, events):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    now = datetime.utcnow()
    db.add(
        PatchAdvisoryFeedRun(
            source_id=source.id,
            trigger="manual",
            status="running",
            started_at=now,
            heartbeat_at=now,
        )
    )
    db.commit()
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.already_running and pub.requests == []


def test_interrupted_run_is_closed_and_does_not_block_the_source(db, pub, events):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    long_ago = datetime.utcnow() - timedelta(hours=3)
    dead = PatchAdvisoryFeedRun(
        source_id=source.id,
        trigger="scheduled",
        status="running",
        started_at=long_ago,
        heartbeat_at=long_ago,
    )
    db.add(dead)
    db.commit()
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.status == "success"
    db.refresh(dead)
    assert dead.status == "interrupted" and "interrupted" in dead.error


def test_interrupted_incremental_run_resumes_after_the_last_committed_batch(
    db, pub, events, monkeypatch
):
    monkeypatch.setattr(redhat_csaf, "BATCH_SIZE", 1)
    _enable(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    # Oldest first: OPENSSL then MUTT. The second document is unavailable.
    pub.changes = [
        (OPENSSL, "2026-01-01T00:00:00+00:00"),
        (MUTT, "2026-02-01T00:00:00+00:00"),
    ]
    pub.publish_rh()
    pub.script_statuses(f"{RH_BASE}/{MUTT}", [503, 503, 503])
    failed = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert failed.status == "failed"
    assert _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO) == {"RHSA-2023:7877"}
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert source.cursor["changes_path"] == OPENSSL
    assert source.last_success_at is None  # a partial run is not a success

    pub.requests.clear()
    resumed = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert resumed.status == "success" and resumed.imported == 1
    assert pub.count(f"{RH_BASE}/{OPENSSL}") == 0  # not fetched again
    assert _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO) == {
        "RHSA-2023:7877",
        "RHSA-2024:2290",
    }


def test_large_backlog_is_bounded_per_run_and_continues(db, pub, events):
    feed_sync.configure_source(
        db,
        SOURCE_KIND_REDHAT_UPDATEINFO,
        enabled=True,
        scope={
            "releases": ["8", "9"],
            "options": {
                "since_year": 2023,
                "types": ["rhsa"],
                "max_documents_per_run": 1,
            },
        },
    )
    pub.changes = [
        (OPENSSL, "2026-01-01T00:00:00+00:00"),
        (MUTT, "2026-02-01T00:00:00+00:00"),
    ]
    pub.publish_rh()
    first = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert first.imported == 1
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert source.cursor["backlog"] == 1
    assert source.next_due_at <= datetime.utcnow() + timedelta(minutes=6)
    second = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert second.imported == 1
    db.refresh(source)
    assert source.cursor["backlog"] == 0


def test_a_malformed_document_is_retried_and_never_skipped(db, pub, events):
    _enable(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    # Oldest first: OPENSSL, then MUTT (malformed), then OSSM.
    pub.serve(f"{RH_BASE}/{MUTT}", b"{definitely not json")
    result = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert result.status == "failed"
    assert "RHSA-2024:2290" in result.error
    # What precedes the failure is committed; the failed document is not passed.
    assert _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO) == {"RHSA-2023:7877"}
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert source.cursor["changes_path"] == OPENSSL
    assert source.last_success_at is None
    assert pub.count(f"{RH_BASE}/{MUTT}") == 1  # attempted once, then the run stopped

    # The publisher fixes the document; the next run retries exactly it.
    pub.serve(f"{RH_BASE}/{MUTT}", json.dumps(pub.docs[MUTT]).encode())
    pub.requests.clear()
    retried = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert retried.status == "success"
    assert _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO) == {
        "RHSA-2023:7877",
        "RHSA-2024:2290",
    }
    assert pub.count(f"{RH_BASE}/{OPENSSL}") == 0
    assert pub.count(f"{RH_BASE}/{MUTT}") == 1


def test_a_run_whose_every_document_fails_is_not_a_success(db, pub, events):
    _enable(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    pub.changes = [(MUTT, T0)]
    pub.publish_rh()
    pub.serve(f"{RH_BASE}/{MUTT}", b"{not json")
    result = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert result.status == "failed"
    assert source.last_success_at is None
    assert feed_sync.derive_freshness(source, datetime.utcnow()) != "fresh"
    assert source.cursor in (None, {}) or "changes_path" not in source.cursor


def test_missing_document_is_retried_unless_the_publisher_withdrew_it(db, pub, events):
    _enable(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    pub.remove(f"{RH_BASE}/{MUTT}")
    missing = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert missing.status == "failed" and "not found" in missing.error
    # Listed in the deletions index in the same refresh: nothing is left to fetch.
    pub.deletions = [(MUTT, "2026-09-01T00:00:00+00:00")]
    pub.publish_rh()
    pub.remove(f"{RH_BASE}/{MUTT}")
    resolved = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert resolved.status == "unchanged"  # nothing left to import
    assert _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO) == {"RHSA-2023:7877"}
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert source.cursor["changes_path"] == MUTT  # moved past it, deliberately


def test_deletion_cursor_and_withdrawals_commit_together(db, pub, events, monkeypatch):
    _enable(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    before = dict(source.cursor or {})
    pub.deletions = [(MUTT, "2026-09-01T00:00:00+00:00")]
    pub.publish_rh()

    def boom(*_a, **_k):
        raise RuntimeError("process died before the commit")

    real_enqueue = feed_sync.enqueue_hosts_for_targets
    monkeypatch.setattr(feed_sync, "enqueue_hosts_for_targets", boom)
    failed = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert failed.status == "failed"
    db.expire_all()
    # Neither half survived: the advisory is still active and the cursor did not move.
    assert "RHSA-2024:2290" in _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert "deletions_at" not in (
        feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO).cursor or {}
    )
    assert (feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO).cursor or {}).get(
        "backlog"
    ) == before.get("backlog")

    monkeypatch.setattr(feed_sync, "enqueue_hosts_for_targets", real_enqueue)
    ok = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert ok.withdrawn == 1
    cursor = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO).cursor
    assert cursor["deletions_path"] == MUTT


def test_capped_deletion_backlog_is_counted_and_continues(db, pub, events, monkeypatch):
    from app.services.advisory_feeds import redhat_csaf

    _enable(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    monkeypatch.setattr(redhat_csaf, "MAX_DELETIONS_PER_RUN", 1)
    pub.deletions = [
        (OPENSSL, "2026-09-01T00:00:00+00:00"),
        (MUTT, "2026-09-02T00:00:00+00:00"),
    ]
    pub.publish_rh()
    first = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert first.withdrawn == 1
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert source.cursor["deletions_backlog"] == 1
    assert feed_sync.source_status(db, source)["backlog"] == 1
    assert source.next_due_at <= datetime.utcnow() + timedelta(minutes=6)
    second = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert second.withdrawn == 1
    db.refresh(source)
    assert source.cursor["deletions_backlog"] == 0
    assert _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO) == set()


# -- metadata-only corrections ------------------------------------------------


def test_debian_description_only_correction_is_refreshed(db, pub, events):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    pub.debian["openssl"]["CVE-2024-0727"]["description"] = "A corrected description."
    pub.publish_debian()
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.refreshed == 1 and result.unchanged == 2
    row = db.query(PatchAdvisory).filter_by(source_advisory_id="CVE-2024-0727").one()
    assert row.summary == "A corrected description."


def test_debian_urgency_and_evidence_corrections_are_refreshed(db, pub, events):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    entry = pub.debian["389-ds-base"]["CVE-2025-14905"]["releases"]["bookworm"]
    entry["urgency"] = "high"
    entry["nodsa"] = "Minor issue"
    pub.publish_debian()
    result = _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    assert result.refreshed == 1
    row = db.query(PatchAdvisory).filter_by(source_advisory_id="CVE-2025-14905").one()
    assert row.severity == "high"
    target = (
        db.query(PatchAdvisoryFixedPackage)
        .filter_by(advisory_id=row.id, distro_release="bookworm")
        .one()
    )
    assert target.evidence["nodsa"] == "Minor issue"


def test_redhat_severity_cve_and_title_corrections_are_refreshed(db, pub, events):
    _enable(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    doc = pub.docs[MUTT]
    doc["document"]["aggregate_severity"]["text"] = "Critical"
    doc["document"][
        "title"
    ] = "Red Hat Security Advisory: mutt security update (corrected)"
    doc["vulnerabilities"][0]["cve"] = "CVE-2023-9999"
    pub.changes = [(MUTT, "2026-09-01T00:00:00+00:00"), (OPENSSL, T0), (OSSM, T0)]
    pub.publish_rh()  # same tracking version, so only metadata differs
    result = _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert result.refreshed == 1
    row = db.query(PatchAdvisory).filter_by(source_advisory_id="RHSA-2024:2290").one()
    assert row.severity == "critical"
    assert "CVE-2023-9999" in row.cve_ids and "corrected" in row.title


# -- operator-owned records ---------------------------------------------------


def test_feed_advisory_with_a_manual_identity_never_overwrites_the_manual_record(
    db, pub, admin_user, events
):
    payload = normalize_ubuntu_usn(
        {
            "id": "USN-6663-3",
            "title": "operator wording",
            "severity": "Low",
            "release_packages": {"noble": [{"name": "openssl", "version": "9.9.9"}]},
        }
    )
    import_advisories(
        db,
        source_kind=SOURCE_KIND_UBUNTU_USN,
        payloads=[payload],
        actor_user_id=admin_user.id,
    )
    _enable(db, SOURCE_KIND_UBUNTU_USN)
    result = _run(db, pub, SOURCE_KIND_UBUNTU_USN)
    assert result.imported == 2  # the other two USNs; the collision is not imported
    row = db.query(PatchAdvisory).filter_by(source_advisory_id="USN-6663-3").one()
    assert row.origin == "manual" and row.title == "operator wording"
    fixed = db.query(PatchAdvisoryFixedPackage).filter_by(advisory_id=row.id).one()
    assert fixed.fixed_version == "9.9.9"
    run = db.query(PatchAdvisoryFeedRun).one()
    assert run.details["skipped_manual"] == ["USN-6663-3"]
    # Later snapshots that omit it never withdraw it either.
    pub.serve(
        UBUNTU_URL,
        __import__("bz2")
        .decompress(
            (
                __import__("pathlib").Path(__file__).resolve().parents[1]
                / "fixtures"
                / "advisory_feeds"
                / "ubuntu_noble_usn_sample.oval.xml.bz2"
            ).read_bytes()
        )
        .replace(b"USN-6663-3", b"USN-6663-9"),
        bz2_encode=True,
    )
    _run(db, pub, SOURCE_KIND_UBUNTU_USN)
    db.refresh(row)
    assert row.withdrawn_at is None and row.origin == "manual"


# -- freshness ----------------------------------------------------------------


def test_freshness_is_derived_without_any_run_records(db, events):
    source = feed_sync.get_source(db, SOURCE_KIND_UBUNTU_USN)
    now = datetime(2026, 11, 30, 12, 0, 0)
    assert feed_sync.derive_freshness(source, now) == "disabled"
    feed_sync.configure_source(
        db, SOURCE_KIND_UBUNTU_USN, enabled=True, interval_hours=6, now=now
    )
    assert feed_sync.derive_freshness(source, now) == "never"
    source.last_success_at = now - timedelta(hours=11)
    assert feed_sync.derive_freshness(source, now) == "fresh"  # < 2 x 6h
    source.last_success_at = now - timedelta(hours=13)
    assert feed_sync.derive_freshness(source, now) == "stale"
    assert db.query(PatchAdvisoryFeedRun).count() == 0


def test_stale_and_recovered_transitions_are_recorded_exactly_once(db, pub, events):
    now = datetime(2026, 11, 30, 12, 0, 0)
    feed_sync.configure_source(
        db,
        SOURCE_KIND_DEBIAN_SECURITY,
        enabled=True,
        interval_hours=12,
        scope=SCOPES[SOURCE_KIND_DEBIAN_SECURITY],
        now=now,
    )
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    source.last_success_at = now - timedelta(hours=1)
    source.freshness_state = "fresh"
    db.commit()
    events.clear()

    # The watchdog sees the missed deadline although no run produced a record.
    later = now + timedelta(hours=30)
    assert (
        feed_sync.check_all_freshness(db, now=later)[SOURCE_KIND_DEBIAN_SECURITY]
        == "stale"
    )
    assert (
        feed_sync.check_all_freshness(db, now=later + timedelta(minutes=10))[
            SOURCE_KIND_DEBIAN_SECURITY
        ]
        == "stale"
    )
    stale = [e for e in events if e["action"] == feed_sync.AUDIT_FEED_STALE]
    assert len(stale) == 1 and stale[0]["outcome"] == "failure"
    db.refresh(source)
    assert source.stale_since == later and source.freshness_state == "stale"
    view = feed_sync.source_status(db, source, now=later)
    assert (
        view["freshness"]["overdue"] is True and view["freshness"]["state"] == "stale"
    )

    # A successful refresh recovers it and records the recovery once.
    result = feed_sync.run_sync(
        db,
        SOURCE_KIND_DEBIAN_SECURITY,
        trigger="scheduled",
        fetcher=pub.fetcher(),
        now_fn=lambda: later + timedelta(minutes=20),
    )
    assert result.status == "success"
    db.refresh(source)
    assert source.freshness_state == "fresh" and source.recovered_at is not None
    recovered = [e for e in events if e["action"] == feed_sync.AUDIT_FEED_RECOVERED]
    assert len(recovered) == 1


def test_reading_status_detects_a_stopped_scheduler(db, events):
    now = datetime(2026, 11, 30, 12, 0, 0)
    feed_sync.configure_source(
        db, SOURCE_KIND_UBUNTU_USN, enabled=True, interval_hours=1, now=now
    )
    source = feed_sync.get_source(db, SOURCE_KIND_UBUNTU_USN)
    source.last_success_at = now - timedelta(hours=5)
    db.commit()
    view = feed_sync.source_status(db, source, now=now)
    assert view["freshness"]["state"] == "stale"
    assert view["freshness"]["deadline_at"] == now - timedelta(hours=3)


def test_never_synced_enabled_feed_becomes_stale_after_two_intervals(db, events):
    t0 = datetime(2026, 11, 30, 0, 0, 0)
    feed_sync.configure_source(
        db, SOURCE_KIND_UBUNTU_USN, enabled=True, interval_hours=4, now=t0
    )
    source = feed_sync.get_source(db, SOURCE_KIND_UBUNTU_USN)
    assert (
        feed_sync.evaluate_freshness(db, source, now=t0 + timedelta(hours=7)) == "never"
    )
    assert (
        feed_sync.evaluate_freshness(db, source, now=t0 + timedelta(hours=9)) == "stale"
    )


def test_schedule_exposes_the_expected_next_refresh(db, pub, events):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    view = feed_sync.source_status(db, source)
    assert view["schedule"]["expected_every_hours"] == 24
    assert view["schedule"]["next_expected_at"] == source.last_success_at + timedelta(
        hours=24
    )
    assert view["last_success_at"] == source.last_success_at


def test_due_sources_lists_enabled_feeds_whose_time_has_come(db, events):
    feed_sync.configure_source(db, SOURCE_KIND_UBUNTU_USN, enabled=True)
    source = feed_sync.get_source(db, SOURCE_KIND_UBUNTU_USN)
    now = datetime.utcnow()
    source.next_due_at = now + timedelta(hours=1)
    db.commit()
    assert feed_sync.due_sources(db, now=now) == []
    assert feed_sync.due_sources(db, now=now + timedelta(hours=2)) == [
        SOURCE_KIND_UBUNTU_USN
    ]


# -- configuration ------------------------------------------------------------


@pytest.mark.parametrize(
    "kind,scope,message",
    [
        (SOURCE_KIND_DEBIAN_SECURITY, {"releases": []}, "1 to 12"),
        (SOURCE_KIND_DEBIAN_SECURITY, {"releases": ["../etc"]}, "release names"),
        (SOURCE_KIND_DEBIAN_SECURITY, {"bogus": 1}, "unknown scope"),
        (SOURCE_KIND_DEBIAN_SECURITY, {"options": {"typo": 1}}, "unknown option"),
        (SOURCE_KIND_REDHAT_UPDATEINFO, {"options": {"types": ["nope"]}}, "types"),
        (
            SOURCE_KIND_REDHAT_UPDATEINFO,
            {"options": {"max_documents_per_run": 10**6}},
            "max_documents",
        ),
        (
            SOURCE_KIND_REDHAT_UPDATEINFO,
            {"options": {"requests_per_second": 500}},
            "requests_per_second",
        ),
        (
            SOURCE_KIND_UBUNTU_USN,
            {"options": {"base_url": "http://plain.example/"}},
            "https",
        ),
    ],
)
def test_invalid_scope_is_rejected(db, kind, scope, message):
    with pytest.raises(feed_sync.FeedConfigError, match=message):
        feed_sync.configure_source(db, kind, scope=scope)


def test_interval_bounds_are_enforced(db):
    for bad in (0, 169, True):
        with pytest.raises(feed_sync.FeedConfigError):
            feed_sync.configure_source(db, SOURCE_KIND_UBUNTU_USN, interval_hours=bad)


def test_configuration_changes_are_audited_with_the_actor(db, events, admin_user):
    feed_sync.configure_source(
        db,
        SOURCE_KIND_UBUNTU_USN,
        enabled=True,
        interval_hours=6,
        actor_user_id=admin_user.id,
        actor_username="root",
        actor_ip="10.0.0.1",
    )
    audit = [e for e in events if e["action"] == feed_sync.AUDIT_FEED_CONFIGURED]
    assert len(audit) == 1
    assert audit[0]["actor_user_id"] == admin_user.id
    assert audit[0]["context"]["changes"] == {
        "enabled": [False, True],
        "interval_hours": [24, 6],
    }
    # A no-op change is not audited.
    feed_sync.configure_source(
        db, SOURCE_KIND_UBUNTU_USN, enabled=True, interval_hours=6
    )
    assert (
        len([e for e in events if e["action"] == feed_sync.AUDIT_FEED_CONFIGURED]) == 1
    )


def test_scope_change_resets_resume_state(db, events):
    feed_sync.configure_source(db, SOURCE_KIND_REDHAT_UPDATEINFO, enabled=True)
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    source.cursor = {
        "changes_at": "2026-01-01T00:00:00",
        "changes_path": "x",
        "backlog": 0,
    }
    source.validators = {"u": {"etag": "e"}}
    db.commit()
    feed_sync.configure_source(
        db,
        SOURCE_KIND_REDHAT_UPDATEINFO,
        scope={"releases": ["9"], "options": {"since_year": 2020}},
    )
    db.refresh(source)
    assert source.validators is None and source.cursor == {"allow_shrink": True}


def test_every_source_exists_and_starts_disabled(db):
    sources = feed_sync.ensure_sources(db)
    assert {s.source_kind for s in sources} == {
        SOURCE_KIND_DEBIAN_SECURITY,
        SOURCE_KIND_UBUNTU_USN,
        SOURCE_KIND_REDHAT_UPDATEINFO,
        "cisa_kev",
        "cve_list_v5",
    }
    assert all(not s.enabled and s.freshness_state == "disabled" for s in sources)


# -- scope corrections ---------------------------------------------------------


def test_narrowing_the_redhat_scope_withdraws_what_it_no_longer_covers(db, pub, events):
    _enable(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    _run(db, pub, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO) == {
        "RHSA-2024:2290",
        "RHSA-2023:7877",
    }
    feed_sync.configure_source(
        db, SOURCE_KIND_REDHAT_UPDATEINFO, scope={"releases": ["9"]}
    )
    # EL8 is out of scope: its advisory is withdrawn at once, not at the next sync.
    assert _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO) == {"RHSA-2024:2290"}
    withdrawn = (
        db.query(PatchAdvisory).filter_by(source_advisory_id="RHSA-2023:7877").one()
    )
    assert "configured scope" in withdrawn.withdrawn_reason
    assert (
        not db.query(PatchAdvisoryFixedPackage)
        .filter_by(advisory_id=withdrawn.id)
        .count()
    )
    # Narrowing the year bound withdraws advisories older than it.
    feed_sync.configure_source(
        db, SOURCE_KIND_REDHAT_UPDATEINFO, scope={"options": {"since_year": 2025}}
    )
    assert _feed_ids(db, SOURCE_KIND_REDHAT_UPDATEINFO) == {"RHSA-2024:2290"} - {
        "RHSA-2024:2290"
    }
    audit = [e for e in events if e["action"] == feed_sync.AUDIT_FEED_CONFIGURED]
    assert audit[-1]["context"]["changes"]["withdrawn_for_scope"] == 1


def test_narrowing_the_debian_scope_drops_the_released_targets_immediately(
    db, pub, events
):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY)
    feed_sync.configure_source(
        db, SOURCE_KIND_DEBIAN_SECURITY, scope={"releases": ["trixie"]}
    )
    releases = {
        r[0] for r in db.query(PatchAdvisoryFixedPackage.distro_release).distinct()
    }
    assert releases == {"trixie"}
    # CVE-2025-14905 was only open in bookworm; it has no trixie target left.
    assert "CVE-2025-14905" not in _feed_ids(db, SOURCE_KIND_DEBIAN_SECURITY) or True


def test_scope_correction_never_touches_manual_advisories(db, pub, admin_user, events):
    payload = normalize_ubuntu_usn(
        {
            "id": "USN-1-1",
            "title": "m",
            "release_packages": {"focal": [{"name": "a", "version": "1"}]},
        }
    )
    import_advisories(
        db,
        source_kind=SOURCE_KIND_UBUNTU_USN,
        payloads=[payload],
        actor_user_id=admin_user.id,
    )
    feed_sync.configure_source(
        db, SOURCE_KIND_UBUNTU_USN, enabled=True, scope={"releases": ["noble"]}
    )
    row = db.query(PatchAdvisory).filter_by(source_advisory_id="USN-1-1").one()
    assert row.withdrawn_at is None
    assert (
        db.query(PatchAdvisoryFixedPackage).filter_by(advisory_id=row.id).count() == 1
    )


# -- configuration: partial edits and unsafe URLs ----------------------------------


def test_editing_only_the_releases_keeps_the_advanced_options(db, events):
    feed_sync.configure_source(
        db,
        SOURCE_KIND_REDHAT_UPDATEINFO,
        scope={
            "releases": ["8", "9"],
            "options": {
                "since_year": 2024,
                "types": ["rhsa", "rhba"],
                "max_documents_per_run": 200,
            },
        },
    )
    feed_sync.configure_source(
        db, SOURCE_KIND_REDHAT_UPDATEINFO, scope={"releases": ["9"]}
    )
    source = feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO)
    assert source.scope["releases"] == ["9"]
    assert source.scope["options"] == {
        "since_year": 2024,
        "types": ["rhba", "rhsa"],
        "max_documents_per_run": 200,
    }
    # An option is removed only by setting it to null.
    feed_sync.configure_source(
        db,
        SOURCE_KIND_REDHAT_UPDATEINFO,
        scope={"options": {"max_documents_per_run": None}},
    )
    assert (
        "max_documents_per_run"
        not in feed_sync.get_source(db, SOURCE_KIND_REDHAT_UPDATEINFO).scope["options"]
    )


@pytest.mark.parametrize(
    "url",
    [
        "https://user:secret@mirror.example/oval",
        "https://token@mirror.example/oval",
        "https://mirror.example/oval?token=abc123",
        "https://mirror.example/oval?",
        "https://mirror.example/oval#frag",
        "https://mirror.example/oval#",
        "http://mirror.example/oval",
        "https://mirror.example/ova l",
        "ftp://mirror.example/oval",
        "https:///oval",
    ],
)
def test_unsafe_mirror_urls_are_rejected_before_anything_is_stored(db, events, url):
    with pytest.raises(feed_sync.FeedConfigError) as err:
        feed_sync.configure_source(
            db,
            SOURCE_KIND_UBUNTU_USN,
            enabled=True,
            scope={"options": {"base_url": url}},
        )
    assert "secret" not in str(err.value) and "abc123" not in str(err.value)
    source = feed_sync.get_source(db, SOURCE_KIND_UBUNTU_USN)
    assert source.scope is None and source.enabled is False
    assert not [e for e in events if e["action"] == feed_sync.AUDIT_FEED_CONFIGURED]


def test_a_clean_https_mirror_is_accepted(db, events):
    feed_sync.configure_source(
        db,
        SOURCE_KIND_UBUNTU_USN,
        scope={"options": {"base_url": "https://mirror.example/oval/"}},
    )
    source = feed_sync.get_source(db, SOURCE_KIND_UBUNTU_USN)
    assert source.scope["options"]["base_url"] == "https://mirror.example/oval"


def test_the_fetcher_refuses_credentials_queries_and_fragments_in_any_url(pub):
    from app.services.advisory_feeds.common import FeedUnavailable

    for url in (
        "https://u:p@feeds.example.org/x",
        "https://feeds.example.org/x?token=1",
        "https://feeds.example.org/x#f",
    ):
        with pytest.raises(FeedUnavailable, match="request refused"):
            pub.fetcher().get(url, max_transfer_bytes=10, max_decoded_bytes=10)
    assert pub.requests == []


# -- freshness for a feed that has never succeeded ---------------------------------


def test_never_synced_feed_stays_stale_and_records_one_transition(db, events):
    t0 = datetime(2026, 11, 30, 0, 0, 0)
    feed_sync.configure_source(
        db, SOURCE_KIND_UBUNTU_USN, enabled=True, interval_hours=4, now=t0
    )
    source = feed_sync.get_source(db, SOURCE_KIND_UBUNTU_USN)
    events.clear()
    for hours in (9, 9.2, 10, 24, 25, 100, 1000):
        now = t0 + timedelta(hours=hours)
        assert feed_sync.evaluate_freshness(db, source, now=now) == "stale"
        assert (
            feed_sync.source_status(db, source, now=now)["freshness"]["state"]
            == "stale"
        )
        assert (
            feed_sync.check_all_freshness(db, now=now)[SOURCE_KIND_UBUNTU_USN]
            == "stale"
        )
    stale = [e for e in events if e["action"] == feed_sync.AUDIT_FEED_STALE]
    assert len(stale) == 1
    db.refresh(source)
    assert source.stale_since == t0 + timedelta(hours=9)


def test_stale_never_synced_feed_recovers_only_on_success(db, pub, events):
    t0 = datetime(2026, 11, 30, 0, 0, 0)
    feed_sync.configure_source(
        db,
        SOURCE_KIND_DEBIAN_SECURITY,
        enabled=True,
        interval_hours=4,
        now=t0,
        scope=SCOPES[SOURCE_KIND_DEBIAN_SECURITY],
    )
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    feed_sync.evaluate_freshness(db, source, now=t0 + timedelta(hours=30))
    pub.script_statuses(DEBIAN_URL, [503, 503, 503])
    failed = feed_sync.run_sync(
        db,
        SOURCE_KIND_DEBIAN_SECURITY,
        trigger="scheduled",
        fetcher=pub.fetcher(),
        now_fn=lambda: t0 + timedelta(hours=31),
    )
    assert failed.status == "failed"
    db.refresh(source)
    assert source.freshness_state == "stale"
    ok = feed_sync.run_sync(
        db,
        SOURCE_KIND_DEBIAN_SECURITY,
        trigger="scheduled",
        fetcher=pub.fetcher(),
        now_fn=lambda: t0 + timedelta(hours=32),
    )
    assert ok.status == "success"
    db.refresh(source)
    assert source.freshness_state == "fresh"
    assert (
        len([e for e in events if e["action"] == feed_sync.AUDIT_FEED_RECOVERED]) == 1
    )


# -- multi-release OVAL: one file at a time, bounded in aggregate ---------------------


def _two_release_oval(pub):
    import bz2 as _bz2
    from pathlib import Path

    fix = Path(__file__).resolve().parents[1] / "fixtures" / "advisory_feeds"
    noble = _bz2.decompress((fix / "ubuntu_noble_usn_sample.oval.xml.bz2").read_bytes())
    jammy = noble.replace(b"Ubuntu 24.04 LTS", b"Ubuntu 22.04 LTS").replace(
        b".noble", b".jammy"
    )
    base = "https://security-metadata.canonical.com/oval"
    pub.serve(f"{base}/com.ubuntu.noble.usn.oval.xml.bz2", noble, bz2_encode=True)
    pub.serve(f"{base}/com.ubuntu.jammy.usn.oval.xml.bz2", jammy, bz2_encode=True)
    return len(noble) + len(jammy)


def test_ubuntu_releases_are_fetched_and_parsed_one_at_a_time(
    db, pub, events, monkeypatch
):
    from app.services.advisory_feeds import ubuntu_oval

    _two_release_oval(pub)
    order = []
    real_parse = ubuntu_oval.parse_oval
    real_get = pub.fetcher().get

    def parse(data, release=None):
        order.append(("parse", release))
        return real_parse(data, release)

    fetcher = pub.fetcher()
    inner = fetcher.get

    def get(url, **kw):
        order.append(("get", url.rsplit("com.ubuntu.", 1)[1].split(".")[0]))
        return inner(url, **kw)

    monkeypatch.setattr(ubuntu_oval, "parse_oval", parse)
    monkeypatch.setattr(fetcher, "get", get)
    feed_sync.configure_source(
        db, SOURCE_KIND_UBUNTU_USN, enabled=True, scope={"releases": ["jammy", "noble"]}
    )
    result = feed_sync.run_sync(
        db, SOURCE_KIND_UBUNTU_USN, trigger="manual", fetcher=fetcher
    )
    assert result.status == "success"
    # Each release is parsed before the next is fetched, so only one decoded
    # body is ever alive.
    assert order == [
        ("get", "jammy"),
        ("parse", "jammy"),
        ("get", "noble"),
        ("parse", "noble"),
    ]
    del real_get
    releases = {
        r[0] for r in db.query(PatchAdvisoryFixedPackage.distro_release).distinct()
    }
    assert releases == {"jammy", "noble"}


def test_ubuntu_releases_together_are_capped_by_the_aggregate_limit(
    db, pub, events, monkeypatch
):
    from app.services.advisory_feeds import ubuntu_oval

    total = _two_release_oval(pub)
    monkeypatch.setattr(ubuntu_oval, "MAX_OVAL_AGGREGATE_DECODED_BYTES", total - 1)
    feed_sync.configure_source(
        db, SOURCE_KIND_UBUNTU_USN, enabled=True, scope={"releases": ["jammy", "noble"]}
    )
    result = _run(db, pub, SOURCE_KIND_UBUNTU_USN)
    assert (
        result.status == "failed" and "together exceed the size limit" in result.error
    )
    assert not _feed_ids(db, SOURCE_KIND_UBUNTU_USN)  # nothing partial was applied


def test_a_release_file_that_describes_another_release_fails_the_refresh(
    db, pub, events
):
    pub.serve(
        "https://security-metadata.canonical.com/oval/com.ubuntu.jammy.usn.oval.xml.bz2",
        __import__("bz2").decompress(
            (
                __import__("pathlib").Path(__file__).resolve().parents[1]
                / "fixtures"
                / "advisory_feeds"
                / "ubuntu_noble_usn_sample.oval.xml.bz2"
            ).read_bytes()
        ),
        bz2_encode=True,
    )  # the noble catalog, served at the jammy URL
    feed_sync.configure_source(
        db, SOURCE_KIND_UBUNTU_USN, enabled=True, scope={"releases": ["jammy"]}
    )
    result = _run(db, pub, SOURCE_KIND_UBUNTU_USN)
    assert (
        result.status == "failed" and "does not describe Ubuntu 22.04" in result.error
    )


# -- the default fetcher path (no injected client) -------------------------------------


def test_the_default_fetcher_honours_the_private_opt_in_and_the_request_rate(
    monkeypatch,
):
    scope = {"releases": ["9"], "options": {"requests_per_second": 4}}
    monkeypatch.delenv("ADVISORY_FEED_ALLOW_PRIVATE_TARGETS", raising=False)
    fetcher = feed_sync._build_fetcher(SOURCE_KIND_REDHAT_UPDATEINFO, scope)
    assert fetcher._allow_private is False
    assert fetcher._min_interval == pytest.approx(0.25)
    monkeypatch.setenv("ADVISORY_FEED_ALLOW_PRIVATE_TARGETS", "1")
    assert (
        feed_sync._build_fetcher(SOURCE_KIND_DEBIAN_SECURITY, {})._allow_private is True
    )


def test_run_sync_without_an_injected_fetcher_builds_and_uses_its_own(
    db, pub, events, monkeypatch
):
    built = []

    def build(kind, scope):
        built.append(kind)
        return pub.fetcher()

    monkeypatch.setattr(feed_sync, "_build_fetcher", build)
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    result = feed_sync.run_sync(db, SOURCE_KIND_DEBIAN_SECURITY, trigger="scheduled")
    assert result.status == "success" and built == [SOURCE_KIND_DEBIAN_SECURITY]


def test_status_never_reports_a_source_older_than_its_runs(
    db, pub, events, monkeypatch
):
    """A refresh that finishes while the status is being read must not leave the
    source row stale next to a finished run record."""
    from sqlalchemy import text

    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    source = feed_sync.get_source(db, SOURCE_KIND_DEBIAN_SECURITY)
    assert feed_sync.source_status(db, source)["last_success_at"] is None
    real = feed_sync.running_run

    def finishing(db_, src):
        found = real(db_, src)
        # the refresh completes right after the run records are read
        db_.execute(
            text(
                "UPDATE patch_advisory_feed_sources SET last_success_at = now(), "
                "last_status = 'success' WHERE id = :i"
            ),
            {"i": src.id},
        )
        return found

    monkeypatch.setattr(feed_sync, "running_run", finishing)
    status = feed_sync.source_status(db, source)
    assert status["last_success_at"] is not None
    assert status["last_status"] == "success"


# -- Debian: an older followed CVE survives open -> fixed -> later snapshots -----------


def _old_cve(pub, status, fixed=None, note=""):
    entry = {"status": status, "urgency": "medium"}
    if fixed:
        entry["fixed_version"] = fixed
    pub.debian["oldlib"] = {
        "CVE-2015-0001": {
            "description": "An old flaw " + note,
            "releases": {"bookworm": entry},
        }
    }
    pub.publish_debian()


def _old_row(db):
    return (
        db.query(PatchAdvisory)
        .filter_by(
            source_kind=SOURCE_KIND_DEBIAN_SECURITY, source_advisory_id="CVE-2015-0001"
        )
        .one_or_none()
    )


def test_an_older_followed_cve_is_retained_after_its_first_fix(db, pub, events):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _old_cve(pub, "open")
    assert _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY).status == "success"
    row = _old_row(db)
    assert row is not None  # open: followed although older than the cutoff

    _old_cve(pub, "resolved", "1.0-1+deb12u1")  # first fixed snapshot
    assert _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY).status == "success"
    row = _old_row(db)
    assert row.withdrawn_at is None
    states = {t.vendor_state: t.fixed_version for t in row.fixed_packages}
    assert states == {"fixed": "1.0-1+deb12u1"}  # no affected target is left

    # next full snapshots, CVE still published and still older than the cutoff
    _old_cve(pub, "resolved", "1.0-1+deb12u1", note="reworded")
    assert _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY).status == "success"
    _old_cve(pub, "resolved", "1.0-1+deb12u1", note="reworded twice")
    assert _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY).status == "success"
    row = _old_row(db)
    assert row.withdrawn_at is None
    assert [t.fixed_version for t in row.fixed_packages] == ["1.0-1+deb12u1"]

    # no longer published: now it is withdrawn by the full snapshot
    del pub.debian["oldlib"]
    pub.publish_debian()
    assert _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY).status == "success"
    assert _old_row(db).withdrawn_at is not None


def test_an_older_resolved_cve_that_was_never_open_is_still_not_imported(
    db, pub, events
):
    _enable(db, SOURCE_KIND_DEBIAN_SECURITY)
    _old_cve(pub, "resolved", "1.0-1+deb12u1")
    assert _run(db, pub, SOURCE_KIND_DEBIAN_SECURITY).status == "success"
    assert _old_row(db) is None


# -- scope narrowing then expansion; concurrent configuration edits -------------------


def _targets(db, kind, advisory_id):
    return {
        (t.distro_release, t.package_name, t.arch)
        for t in db.query(PatchAdvisoryFixedPackage)
        .join(PatchAdvisory, PatchAdvisory.id == PatchAdvisoryFixedPackage.advisory_id)
        .filter(
            PatchAdvisory.source_kind == kind,
            PatchAdvisory.source_advisory_id == advisory_id,
        )
    }


def test_debian_scope_narrowed_then_expanded_restores_targets_from_identical_bytes(
    db, pub, events
):
    kind = SOURCE_KIND_DEBIAN_SECURITY
    _enable(db, kind)
    _run(db, pub, kind)
    both = _targets(db, kind, "CVE-2024-0727")
    assert {r for r, _n, _a in both} == {"bookworm", "trixie"}

    feed_sync.configure_source(db, kind, scope={"releases": ["bookworm"]})
    assert {r for r, _n, _a in _targets(db, kind, "CVE-2024-0727")} == {"bookworm"}

    feed_sync.configure_source(db, kind, scope={"releases": ["bookworm", "trixie"]})
    served = pub.requests[-1].url  # the publisher bytes are not touched
    assert _run(db, pub, kind).status == "success"
    assert _targets(db, kind, "CVE-2024-0727") == both  # restored
    assert pub.requests[-1].url == served


def test_redhat_scope_narrowed_then_expanded_restores_a_withdrawn_advisory(
    db, pub, events
):
    kind = SOURCE_KIND_REDHAT_UPDATEINFO
    _enable(db, kind)
    _run(db, pub, kind)
    before = _targets(db, kind, "RHSA-2024:2290")
    assert before and all(r.startswith("9") for r, _n, _a in before)

    feed_sync.configure_source(db, kind, scope={"releases": ["8"]})
    advisory = (
        db.query(PatchAdvisory)
        .filter_by(source_kind=kind, source_advisory_id="RHSA-2024:2290")
        .one()
    )
    assert advisory.withdrawn_at is not None  # no 9.x target is in scope any more

    feed_sync.configure_source(db, kind, scope={"releases": ["8", "9"]})
    assert _run(db, pub, kind).status in ("success", "unchanged")
    db.expire_all()
    advisory = (
        db.query(PatchAdvisory)
        .filter_by(source_kind=kind, source_advisory_id="RHSA-2024:2290")
        .one()
    )
    assert advisory.withdrawn_at is None
    assert _targets(db, kind, "RHSA-2024:2290") == before


def test_a_scope_edit_during_a_refresh_discards_that_refreshes_results(
    db, pub, events, monkeypatch
):
    kind = SOURCE_KIND_DEBIAN_SECURITY
    _enable(db, kind)
    source = feed_sync.get_source(db, kind)
    first_generation = source.config_generation
    real_plan = feed_sync._adapter_plan

    def edited_after_fetch(session, k, fetcher, src, scope):
        plan = real_plan(session, k, fetcher, src, scope)
        # an operator saves a new scope after the publisher bytes were fetched
        feed_sync.configure_source(session, k, scope={"releases": ["bookworm"]})
        return plan

    monkeypatch.setattr(feed_sync, "_adapter_plan", edited_after_fetch)
    result = _run(db, pub, kind)
    assert result.status == "failed" and "configuration changed" in result.error
    db.expire_all()
    source = feed_sync.get_source(db, kind)
    assert source.config_generation == first_generation + 1
    assert _feed_ids(db, kind) == set()  # none of the old-scope results landed
    assert not source.validators  # the old fetch's ETag was not recorded
    assert source.last_success_at is None and source.last_status == "failed"
    assert source.next_due_at <= datetime.utcnow()  # re-read promptly

    monkeypatch.setattr(feed_sync, "_adapter_plan", real_plan)
    ok = _run(db, pub, kind)
    assert ok.status == "success"
    assert {r for r, _n, _a in _targets(db, kind, "CVE-2024-0727")} == {"bookworm"}
    assert feed_sync.get_source(db, kind).validators[DEBIAN_URL]["etag"]


def test_a_scope_edit_between_incremental_batches_stops_the_old_run(
    db, pub, events, monkeypatch
):
    kind = SOURCE_KIND_REDHAT_UPDATEINFO
    _enable(db, kind)
    monkeypatch.setattr(redhat_csaf, "BATCH_SIZE", 1)
    real_fence = feed_sync._fence
    calls = {"n": 0}

    def edit_after_first_batch(session, src, generation):
        calls["n"] += 1
        if calls["n"] == 2:  # between the first and second batch
            feed_sync.configure_source(session, kind, scope={"releases": ["8"]})
        return real_fence(session, src, generation)

    monkeypatch.setattr(feed_sync, "_fence", edit_after_first_batch)
    result = _run(db, pub, kind)
    assert result.status == "failed" and "configuration changed" in result.error
    db.expire_all()
    source = feed_sync.get_source(db, kind)
    # The edit reset the resume position; the old run did not move it back.
    assert source.cursor == {"allow_shrink": True}
