"""PRA-192 - CISA Known Exploited Vulnerabilities catalog.

Drives the real refresh path (guarded fetcher, parser, shared run, freshness and
audit machinery) with only the HTTP transport replaced, using a trimmed copy of
the catalog CISA publishes.
"""

from __future__ import annotations

import copy
import json
import socket
from datetime import datetime, timedelta

import pytest

from app.db.models import (
    CisaKevEntry,
    PatchAdvisory,
    PatchAdvisoryFeedRun,
    PatchAdvisoryFeedSource,
)
from app.services.advisory_feeds import kev
from app.services.advisory_feeds import sync as feed_sync
from app.services.advisory_feeds.common import FeedParseError
from tests.helpers.enrichment_publishers import KEV_URL, EnrichmentPublishers

KIND = "cisa_kev"
SHELLSHOCK, POLKIT, GLIBC, TYPO3 = (
    "CVE-2014-6271",
    "CVE-2021-4034",
    "CVE-2023-4911",
    "CVE-2026-125160",
)


@pytest.fixture(autouse=True)
def network(monkeypatch):
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )


@pytest.fixture
def events(monkeypatch):
    captured = []
    monkeypatch.setattr(feed_sync, "safe_emit", lambda **kw: captured.append(kw))
    return captured


@pytest.fixture
def pub():
    return EnrichmentPublishers()


def _enable(db, **kw):
    return feed_sync.configure_source(db, KIND, enabled=True, **kw)


def _run(db, pub, **kw):
    return feed_sync.run_sync(
        db, KIND, trigger=kw.pop("trigger", "manual"), fetcher=pub.fetcher(), **kw
    )


def _active(db):
    return {
        r.cve_id
        for r in db.query(CisaKevEntry).filter(CisaKevEntry.removed_at.is_(None))
    }


def _advisory(db, cve_ids, *, withdrawn=False, source_id="CVE-ADV-1"):
    row = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id=source_id,
        advisory_class="security",
        severity="high",
        title="t",
        distro_family="debian",
        digest=source_id,
        cve_ids=cve_ids,
        origin="feed",
        withdrawn_at=datetime.utcnow() if withdrawn else None,
    )
    db.add(row)
    db.flush()
    return row


# -- the first refresh -------------------------------------------------------


def test_first_refresh_stores_the_catalog_with_provenance(db, pub, events):
    _enable(db)
    result = _run(db, pub)
    assert result.status == "success" and result.imported == 4
    assert _active(db) == {SHELLSHOCK, POLKIT, GLIBC, TYPO3}
    row = db.query(CisaKevEntry).filter_by(cve_id=GLIBC).one()
    assert row.vendor_project and row.product and row.vulnerability_name
    assert row.date_added == datetime(2023, 11, 21) and row.due_date
    assert row.known_ransomware_use in ("Known", "Unknown")
    assert row.cwes and row.origin == "feed" and row.catalog_revision == "2026.11.30"
    source = db.query(PatchAdvisoryFeedSource).filter_by(source_kind=KIND).one()
    assert source.last_revision == "2026.11.30"
    assert source.last_source_timestamp == datetime(2026, 11, 30, 19, 44, 39, 273300)
    assert source.last_success_at and source.freshness_state == "fresh"
    assert source.advisory_count == 4 and source.withdrawn_count == 0
    assert events[-1]["action"] == feed_sync.AUDIT_FEED_REFRESHED
    assert events[-1]["context"]["revision"] == "2026.11.30"


def test_unmatched_listings_are_counted_not_dropped(db, pub):
    _advisory(db, [GLIBC, "CVE-2000-0001"])
    _enable(db)
    _run(db, pub)
    summary = kev.join_summary(db)
    assert summary == {
        "active": 4,
        "removed": 0,
        "joined_to_advisories": 1,
        "unmatched": 3,
    }
    source = db.query(PatchAdvisoryFeedSource).filter_by(source_kind=KIND).one()
    assert source.coverage["unmatched"] == 3
    assert source.coverage["joined_to_advisories"] == 1
    # The unmatched listings are still stored and readable.
    assert POLKIT in _active(db)


def test_withdrawn_advisories_do_not_count_as_a_join(db, pub):
    _advisory(db, [GLIBC], withdrawn=True)
    _enable(db)
    _run(db, pub)
    assert kev.join_summary(db)["joined_to_advisories"] == 0


# -- repeat sync, corrections, removals ---------------------------------------


def test_repeat_sync_is_conditional_and_changes_nothing(db, pub, events):
    _enable(db)
    _run(db, pub)
    before = {
        r.cve_id: (r.digest, r.first_seen_at, r.removed_at)
        for r in db.query(CisaKevEntry)
    }
    second = _run(db, pub)
    assert second.status == "unchanged" and second.imported == 0
    assert {
        r.cve_id: (r.digest, r.first_seen_at, r.removed_at)
        for r in db.query(CisaKevEntry)
    } == before
    # The unchanged answer still counts as a verification of freshness.
    source = db.query(PatchAdvisoryFeedSource).filter_by(source_kind=KIND).one()
    assert source.last_status == "unchanged" and source.last_success_at


def test_identical_content_republished_changes_no_entry(db, pub):
    _enable(db)
    _run(db, pub)
    pub.publish_kev({**pub.kev, "catalogVersion": "2026.12.01"})
    result = _run(db, pub)
    assert result.status == "unchanged"
    assert {r.cve_id: r.digest for r in db.query(CisaKevEntry)}.keys() == {
        SHELLSHOCK,
        POLKIT,
        GLIBC,
        TYPO3,
    }


def test_a_corrected_entry_is_refreshed_and_a_new_one_imported(db, pub):
    _enable(db)
    _run(db, pub)
    changed = copy.deepcopy(pub.kev)
    for item in changed["vulnerabilities"]:
        if item["cveID"] == GLIBC:
            item["knownRansomwareCampaignUse"] = "Known"
            item["dueDate"] = "2030-01-01"
    changed["vulnerabilities"].append(
        {**changed["vulnerabilities"][0], "cveID": "CVE-2026-999999"}
    )
    changed["count"] = len(changed["vulnerabilities"])
    changed["catalogVersion"] = "2026.12.01"
    pub.publish_kev(changed)
    result = _run(db, pub)
    assert (result.imported, result.refreshed, result.unchanged) == (1, 1, 3)
    row = db.query(CisaKevEntry).filter_by(cve_id=GLIBC).one()
    assert row.known_ransomware_use == "Known" and row.due_date.year == 2030
    assert row.catalog_revision == "2026.12.01"


def test_a_delisted_entry_keeps_history_and_a_relisting_restores_it(db, pub):
    _enable(db)
    _run(db, pub)
    original = copy.deepcopy(pub.kev)
    without = copy.deepcopy(pub.kev)
    without["vulnerabilities"] = [
        v for v in without["vulnerabilities"] if v["cveID"] != POLKIT
    ]
    without["count"] = len(without["vulnerabilities"])
    without["catalogVersion"] = "2026.12.01"
    pub.publish_kev(without)
    result = _run(db, pub)
    assert result.withdrawn == 1
    row = db.query(CisaKevEntry).filter_by(cve_id=POLKIT).one()
    assert row.removed_at is not None and row.removed_reason
    assert row.vulnerability_name  # the history survives the delisting
    assert POLKIT not in _active(db)
    source = db.query(PatchAdvisoryFeedSource).filter_by(source_kind=KIND).one()
    assert (source.advisory_count, source.withdrawn_count) == (3, 1)
    # A delisted CVE no longer prioritizes, and says it was once listed.
    standing = kev.prioritization_for_cves(db, [[POLKIT]])[0]["kev"]
    assert standing["status"] == "removed" and standing["entries"] == []
    assert standing["removed_entries"][0]["cve_id"] == POLKIT

    restored = copy.deepcopy(without)
    restored["vulnerabilities"] = original["vulnerabilities"]
    restored["count"] = len(restored["vulnerabilities"])
    restored["catalogVersion"] = "2026.12.02"
    pub.publish_kev(restored)
    result = _run(db, pub)
    assert result.refreshed == 1
    row = db.query(CisaKevEntry).filter_by(cve_id=POLKIT).one()
    assert row.removed_at is None and row.removed_reason is None
    assert POLKIT in _active(db)


def test_a_catalog_older_than_the_applied_one_is_refused(db, pub):
    _enable(db)
    _run(db, pub)
    older = {**pub.kev, "dateReleased": "2026-01-01T00:00:00Z", "catalogVersion": "old"}
    older["vulnerabilities"] = older["vulnerabilities"][:1]
    older["count"] = 1
    pub.publish_kev(older)
    result = _run(db, pub)
    assert result.status == "failed" and "older" in result.error
    assert _active(db) == {SHELLSHOCK, POLKIT, GLIBC, TYPO3}


# -- outages, truncation and offline ------------------------------------------


def test_an_outage_keeps_the_last_good_catalog_and_its_age(db, pub, events):
    _enable(db)
    _run(db, pub)
    good_at = (
        db.query(PatchAdvisoryFeedSource).filter_by(source_kind=KIND).one()
    ).last_success_at
    pub.script_statuses(KEV_URL, [503, 503, 503])
    result = _run(db, pub)
    assert result.status == "failed" and "503" in result.error
    assert _active(db) == {SHELLSHOCK, POLKIT, GLIBC, TYPO3}
    source = db.query(PatchAdvisoryFeedSource).filter_by(source_kind=KIND).one()
    assert source.last_success_at == good_at and source.last_status == "failed"
    assert source.next_due_at <= datetime.utcnow() + timedelta(minutes=31)
    assert events[-1]["action"] == feed_sync.AUDIT_FEED_FAILED
    # Past the stale deadline the catalog is still served, marked stale.
    later = good_at + timedelta(hours=2 * source.interval_hours + 1)
    assert feed_sync.derive_freshness(source, later) == "stale"
    state = kev.catalog_state(db, now=later)
    assert state["known"] is True and state["freshness"] == "stale"
    standing = kev.prioritization_for_cves(db, [[GLIBC]], catalog=state)[0]["kev"]
    assert standing["status"] == "listed"
    assert standing["catalog"]["freshness"] == "stale"


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda d: d.update(count=d["count"] + 5), "count does not match"),
        (lambda d: d.update(vulnerabilities=[], count=0), "no vulnerabilities"),
        (lambda d: d.pop("vulnerabilities"), "no vulnerabilities list"),
    ],
)
def test_a_truncated_or_empty_catalog_never_replaces_the_good_one(
    db, pub, mutate, message
):
    _enable(db)
    _run(db, pub)
    broken = copy.deepcopy(pub.kev)
    mutate(broken)
    pub.publish_kev(broken)
    result = _run(db, pub)
    assert result.status == "failed" and message in result.error
    assert _active(db) == {SHELLSHOCK, POLKIT, GLIBC, TYPO3}


def test_a_body_that_is_not_json_is_refused(db, pub):
    _enable(db)
    pub.serve(KEV_URL, b"<html>maintenance</html>")
    result = _run(db, pub)
    assert result.status == "failed" and "not valid JSON" in result.error
    assert db.query(CisaKevEntry).count() == 0


def test_a_catalog_that_collapses_is_refused_as_a_bad_publish(db, pub):
    _enable(db)
    big = copy.deepcopy(pub.kev)
    template = big["vulnerabilities"][0]
    big["vulnerabilities"] = [
        {**template, "cveID": f"CVE-2020-{n:05d}"} for n in range(1, 41)
    ]
    big["count"] = 40
    pub.publish_kev(big)
    _run(db, pub)
    assert len(_active(db)) == 40
    small = copy.deepcopy(big)
    small["vulnerabilities"] = small["vulnerabilities"][:5]
    small["count"] = 5
    small["catalogVersion"] = "2026.12.01"
    pub.publish_kev(small)
    result = _run(db, pub)
    assert result.status == "failed" and "half" in result.error
    assert len(_active(db)) == 40


def test_malformed_entries_are_reported_but_a_mostly_good_catalog_is_used():
    document = {
        "catalogVersion": "x",
        "dateReleased": "2026-11-30T00:00:00Z",
        "count": 3,
        "vulnerabilities": [
            {"cveID": "CVE-2020-0001", "product": "a"},
            {"cveID": "not-a-cve"},
            {"cveID": "CVE-2020-0001", "product": "dup"},
        ],
    }
    catalog = kev.parse_catalog(document)
    assert [e.cve_id for e in catalog.entries] == ["CVE-2020-0001"]
    assert {e["error"] for e in catalog.errors} == {
        "entry has no valid CVE identifier",
        "duplicate entry ignored",
    }


def test_offline_mode_makes_no_request_and_keeps_what_was_learned(
    db, pub, monkeypatch, events
):
    _enable(db)
    _run(db, pub)
    requests = len(pub.requests)
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    result = _run(db, pub, trigger="scheduled")
    assert result.status == "skipped_offline" and len(pub.requests) == requests
    assert _active(db) == {SHELLSHOCK, POLKIT, GLIBC, TYPO3}
    standing = kev.prioritization_for_cves(db, [[POLKIT]])[0]["kev"]
    assert standing["status"] == "listed" and standing["catalog"]["offline"] is True


def test_nothing_is_called_not_listed_before_a_catalog_exists(db):
    states = kev.prioritization_for_cves(db, [[GLIBC], [], None])
    assert [s["kev"]["status"] for s in states] == ["unknown", "no_cve_id", "no_cve_id"]
    assert states[0]["kev"]["catalog"]["known"] is False


# -- the join -----------------------------------------------------------------


def test_the_join_is_by_exact_cve_identifier_only(db, pub):
    _enable(db)
    _run(db, pub)
    near = kev.prioritization_for_cves(
        db, [["CVE-2023-49110"], ["CVE-2023-4911", "CVE-2023-0001"], ["CVE-2023-0001"]]
    )
    assert [n["kev"]["status"] for n in near] == ["not_listed", "listed", "not_listed"]
    assert [e["cve_id"] for e in near[1]["kev"]["entries"]] == [GLIBC]
    # Case and surrounding space never matter; spelling does.
    assert (
        kev.prioritization_for_cves(db, [[" cve-2023-4911 "]])[0]["kev"]["status"]
        == "listed"
    )


# -- scope, import, schedule --------------------------------------------------


def test_the_catalog_has_no_release_scope_and_unknown_options_are_refused(db):
    with pytest.raises(feed_sync.FeedConfigError, match="no release scope"):
        feed_sync.configure_source(db, KIND, scope={"releases": ["bookworm"]})
    with pytest.raises(feed_sync.FeedConfigError, match="unknown option"):
        feed_sync.configure_source(db, KIND, scope={"options": {"types": ["rhsa"]}})
    with pytest.raises(feed_sync.FeedConfigError, match="https"):
        feed_sync.configure_source(
            db, KIND, scope={"options": {"base_url": "http://example.com"}}
        )
    source = feed_sync.configure_source(
        db, KIND, scope={"options": {"base_url": "https://mirror.example/kev"}}
    )
    assert source.scope == {
        "releases": [],
        "options": {"base_url": "https://mirror.example/kev"},
    }


def test_a_mirror_base_url_is_used_for_the_request(db, pub):
    mirror = "https://mirror.example/kev"
    pub.serve(
        f"{mirror}/known_exploited_vulnerabilities.json", json.dumps(pub.kev).encode()
    )
    _enable(db, scope={"options": {"base_url": mirror}})
    assert _run(db, pub).status == "success"
    hosts = {r.headers["host"] for r in pub.requests}
    assert hosts == {"mirror.example"}


def test_the_scheduler_selects_the_source_when_due(db, pub):
    _enable(db)
    assert KIND in feed_sync.due_sources(db)
    _run(db, pub, trigger="scheduled")
    assert KIND not in feed_sync.due_sources(db)
    source = db.query(PatchAdvisoryFeedSource).filter_by(source_kind=KIND).one()
    assert source.next_due_at > datetime.utcnow() + timedelta(hours=11)


def test_import_works_offline_with_the_feed_disabled_and_is_audited(
    db, pub, monkeypatch, events
):
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    result = feed_sync.run_import(db, KIND, pub.kev, actor_user_id=None)
    assert result.status == "success" and result.imported == 4
    assert not pub.requests
    row = db.query(CisaKevEntry).filter_by(cve_id=GLIBC).one()
    assert row.origin == "import" and row.catalog_revision == "2026.11.30"
    assert events[-1]["action"] == feed_sync.AUDIT_FEED_IMPORTED
    assert events[-1]["context"]["import"] is True
    run = (
        db.query(PatchAdvisoryFeedRun).order_by(PatchAdvisoryFeedRun.id.desc()).first()
    )
    assert run.trigger == "manual" and run.status == "success"
    # The same file again is a no-op, and an older file is refused.
    assert feed_sync.run_import(db, KIND, pub.kev).status == "unchanged"
    older = {**pub.kev, "dateReleased": "2020-01-01T00:00:00Z"}
    refused = feed_sync.run_import(db, KIND, older)
    assert refused.status == "failed" and "older" in refused.error


def test_an_unusable_import_is_refused_before_anything_is_stored(db):
    with pytest.raises(FeedParseError):
        feed_sync.run_import(db, KIND, {"vulnerabilities": []})
    with pytest.raises(FeedParseError):
        feed_sync.run_import(db, KIND, ["not", "a", "catalog"])
    assert db.query(CisaKevEntry).count() == 0
    with pytest.raises(feed_sync.FeedConfigError):
        feed_sync.run_import(db, "debian_security", {})


# -- the scheduler entry points ------------------------------------------------


class _SessionShim:
    """The scheduler opens and closes its own session; the test keeps its one."""

    def __init__(self, session):
        self._session = session

    def __getattr__(self, name):
        return getattr(self._session, name)

    def close(self):
        return None


def test_the_scheduler_sweep_refreshes_due_enrichment_sources_only(
    db, pub, monkeypatch
):
    from app.db.models import CveRecord
    from app.services import scheduler_service

    real_run_sync = feed_sync.run_sync
    monkeypatch.setattr(scheduler_service, "SessionLocal", lambda: _SessionShim(db))
    monkeypatch.setattr(
        feed_sync,
        "run_sync",
        lambda session, kind, **kw: real_run_sync(
            session, kind, fetcher=pub.fetcher(), **kw
        ),
    )
    feed_sync.configure_source(db, KIND, enabled=True)
    feed_sync.configure_source(db, "cve_list_v5", enabled=False)
    sweep = scheduler_service.SchedulerService._run_advisory_feed_due.__wrapped__
    sweep(scheduler_service.SchedulerService())
    assert _active(db) == {SHELLSHOCK, POLKIT, GLIBC, TYPO3}
    assert db.query(CveRecord).count() == 0  # a disabled source is never read
    run = db.query(PatchAdvisoryFeedRun).one()
    assert run.trigger == "scheduled" and run.status == "success"
    # Not due again until its interval has passed.
    sweep(scheduler_service.SchedulerService())
    assert db.query(PatchAdvisoryFeedRun).count() == 1


def test_the_watchdog_flags_a_source_that_never_refreshed_as_stale(
    db, monkeypatch, events
):
    from app.services import scheduler_service

    monkeypatch.setattr(scheduler_service, "SessionLocal", lambda: _SessionShim(db))
    _enable(db)
    source = db.query(PatchAdvisoryFeedSource).filter_by(source_kind=KIND).one()
    source.enabled_at = datetime.utcnow() - timedelta(
        hours=2 * source.interval_hours + 1
    )
    db.flush()
    watchdog = (
        scheduler_service.SchedulerService._run_advisory_feed_watchdog.__wrapped__
    )
    watchdog(scheduler_service.SchedulerService())
    db.refresh(source)
    assert source.freshness_state == "stale" and source.stale_since
    assert [
        e["context"]["source_kind"]
        for e in events
        if e["action"] == feed_sync.AUDIT_FEED_STALE
    ] == [KIND]
