"""PRA-192 - structured CVE records (CVE List V5) through the shared refresh path.

The records are real publisher documents; only the HTTP transport is replaced,
so the guarded fetcher, the bounded delta-log walk, the resume cursor and the
shared run, freshness and audit machinery are all exercised.
"""

from __future__ import annotations

import copy
import json
import socket
from datetime import datetime

import pytest

from app.db.models import (
    CveRecord,
    CveRecordProduct,
    PatchAdvisoryFeedSource,
    PatchAdvisoryRecomputeQueue,
)
from app.services.advisory_feeds import cve_list
from app.services.advisory_feeds import sync as feed_sync
from app.services.advisory_feeds.common import FeedParseError
from tests.helpers.enrichment_publishers import (
    CVE_BASE,
    DELTA_URL,
    EnrichmentPublishers,
    delta,
    load_record,
    record_url,
)

KIND = "cve_list_v5"
OPENSSL, XZ, GLIBC, POLKIT, REQUESTS, REJECTED = (
    "CVE-2024-0727",
    "CVE-2024-3094",
    "CVE-2023-4911",
    "CVE-2021-4034",
    "CVE-2024-35195",
    "CVE-2025-33851",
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


def _source(db):
    return db.query(PatchAdvisoryFeedSource).filter_by(source_kind=KIND).one()


def _record(db, cve_id):
    return db.query(CveRecord).filter_by(cve_id=cve_id).one()


# -- normalization of real records ---------------------------------------------


def test_the_openssl_record_is_reduced_to_ranges_and_a_version_type():
    payload = cve_list.normalize_cve_record(load_record(OPENSSL))
    assert payload.state == "published" and payload.assigner == "openssl"
    assert payload.record_revision.startswith("2026-10-15")
    entry = payload.affected[0]
    assert (entry["vendor"], entry["product"], entry["default_status"]) == (
        "OpenSSL",
        "OpenSSL",
        "unaffected",
    )
    first = entry["versions"][0]
    assert (first["version"], first["less_than"], first["version_type"]) == (
        "3.2.0",
        "3.2.1",
        "semver",
    )
    assert {v["version_type"] for v in entry["versions"]} == {"semver", "custom"}
    assert {(k, kind) for k, kind, _ in payload.keys} >= {
        ("openssl", "product"),
    }


def test_the_xz_record_keeps_package_identity_cpes_and_platform_scoped_entries():
    payload = cve_list.normalize_cve_record(load_record(XZ))
    generic = payload.affected[0]
    assert generic["package_name"] == "xz" and generic["default_status"] == "unaffected"
    assert [v["version"] for v in generic["versions"]] == ["5.6.0", "5.6.1"]
    assert all(v["version_type"] is None for v in generic["versions"])
    redhat = [e for e in payload.affected if e["vendor"] == "Red Hat"]
    assert redhat and all(e["cpes"] for e in redhat)
    kinds = {(k, kind) for k, kind, _ in payload.keys}
    assert ("xz", "package_name") in kinds


def test_cpe_product_extraction_covers_both_cpe_forms_and_skips_operating_systems():
    assert (
        cve_list.cpe_product("cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*") == "openssl"
    )
    assert cve_list.cpe_product("cpe:/a:redhat:enterprise_linux:8::appstream") == (
        "enterprise_linux"
    )
    assert cve_list.cpe_product("cpe:/o:redhat:enterprise_linux:8") is None
    assert cve_list.cpe_product("cpe:2.3:a:vendor:*:1.0") is None
    assert cve_list.cpe_product("not a cpe") is None


def test_the_rejected_record_keeps_its_reason_and_offers_no_candidates():
    payload = cve_list.normalize_cve_record(load_record(REJECTED))
    assert payload.state == "rejected" and payload.affected == []
    assert payload.rejected_reason == "Rejected via bulk action"
    assert payload.date_rejected and payload.keys == []


def test_replacements_and_ghsa_aliases_are_kept_as_aliases_only():
    doc = {
        "cveMetadata": {"cveId": "CVE-2025-0001", "state": "REJECTED"},
        "containers": {"cna": {"replacedBy": ["CVE-2025-0002"], "rejectedReasons": []}},
    }
    assert cve_list.normalize_cve_record(doc).replaced_by == ["CVE-2025-0002"]
    published = {
        "cveMetadata": {"cveId": "CVE-2025-0003", "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "affected": [],
                "references": [
                    {
                        "url": "https://github.com/x/y/security/advisories/GHSA-J8R2-6X86-Q33Q"
                    }
                ],
            }
        },
    }
    assert cve_list.normalize_cve_record(published).aliases == ["GHSA-j8r2-6x86-q33q"]


@pytest.mark.parametrize(
    "document,message",
    [
        ([], "not a JSON object"),
        ({}, "no cveMetadata"),
        ({"cveMetadata": {"cveId": "bogus", "state": "PUBLISHED"}}, "no valid CVE"),
        (
            {"cveMetadata": {"cveId": "CVE-2025-0001", "state": "RESERVED"}},
            "unsupported",
        ),
        (
            {"cveMetadata": {"cveId": "CVE-2025-0001", "state": "PUBLISHED"}},
            "no CNA container",
        ),
    ],
)
def test_malformed_records_are_refused(document, message):
    with pytest.raises(cve_list.CveRecordError, match=message):
        cve_list.normalize_cve_record(document)


def test_a_record_for_a_different_cve_is_refused():
    with pytest.raises(cve_list.CveRecordError, match="different CVE"):
        cve_list.normalize_cve_record(load_record(OPENSSL), expected_id=GLIBC)


def test_oversized_statements_are_bounded():
    doc = load_record(OPENSSL)
    versions = doc["containers"]["cna"]["affected"][0]["versions"]
    doc["containers"]["cna"]["affected"][0]["versions"] = versions * 400
    doc["containers"]["cna"]["affected"] = doc["containers"]["cna"]["affected"] * 300
    payload = cve_list.normalize_cve_record(doc)
    assert len(payload.affected) == cve_list.MAX_AFFECTED_ENTRIES
    assert len(payload.affected[0]["versions"]) == cve_list.MAX_VERSION_STATEMENTS
    assert len(payload.keys) <= cve_list.MAX_KEYS_PER_RECORD


# -- the scheduled refresh ------------------------------------------------------


def test_first_refresh_stores_every_record_with_provenance(db, pub, events):
    _enable(db)
    result = _run(db, pub)
    assert result.status == "success" and result.imported == 6 and result.errors == 0
    assert db.query(CveRecord).count() == 6
    openssl = _record(db, OPENSSL)
    assert openssl.state == "published" and openssl.origin == "feed"
    assert openssl.record_revision.startswith("2026-10-15")
    assert openssl.affected[0]["versions"][0]["version_type"] == "semver"
    assert _record(db, REJECTED).state == "rejected"
    keys = {
        (r.key, r.key_kind)
        for r in db.query(CveRecordProduct).filter_by(record_id=openssl.id)
    }
    assert ("openssl", "product") in keys
    source = _source(db)
    assert source.last_revision == "2026-11-30T11:00:00"
    assert source.last_success_at and source.freshness_state == "fresh"
    assert (source.advisory_count, source.withdrawn_count) == (5, 1)
    assert source.coverage["records"] == {"published": 5, "rejected": 1}
    assert source.cursor == {
        "backlog": 0,
        "changes_at": "2026-11-30T11:00:00",
        "changes_pos": 1,
    }
    assert events[-1]["action"] == feed_sync.AUDIT_FEED_REFRESHED


def test_repeat_refresh_is_conditional_and_stores_nothing_new(db, pub):
    _enable(db)
    _run(db, pub)
    before = {r.cve_id: r.digest for r in db.query(CveRecord)}
    requests = len(pub.requests)
    second = _run(db, pub)
    assert second.status == "unchanged"
    assert len(pub.requests) == requests + 1  # only the change log, answered 304
    assert {r.cve_id: r.digest for r in db.query(CveRecord)} == before


def test_a_new_change_log_entry_updates_only_what_it_names(db, pub):
    _enable(db)
    _run(db, pub)
    changed = copy.deepcopy(load_record(GLIBC))
    changed["cveMetadata"]["dateUpdated"] = "2026-12-01T09:00:00.000Z"
    changed["containers"]["cna"]["title"] = "corrected title"
    pub.records[GLIBC] = changed
    pub.deltas.append(delta("2026-12-01T09:05:00.000Z", updated=[GLIBC]))
    pub.publish_cves()
    result = _run(db, pub)
    assert (result.imported, result.refreshed, result.unchanged) == (0, 1, 0)
    assert _record(db, GLIBC).title == "corrected title"
    assert _record(db, GLIBC).record_revision == "2026-12-01T09:00:00.000Z"
    assert _record(db, OPENSSL).title != "corrected title"


def test_an_older_revision_than_the_stored_one_is_ignored(db, pub):
    _enable(db)
    _run(db, pub)
    stale = copy.deepcopy(load_record(OPENSSL))
    stale["cveMetadata"]["dateUpdated"] = "2020-01-01T00:00:00.000Z"
    stale["containers"]["cna"]["title"] = "an old replay"
    pub.records[OPENSSL] = stale
    pub.deltas.append(delta("2026-12-01T09:05:00.000Z", updated=[OPENSSL]))
    pub.publish_cves()
    result = _run(db, pub)
    assert result.status == "unchanged"
    assert _record(db, OPENSSL).title != "an old replay"
    assert _record(db, OPENSSL).record_revision.startswith("2026-10-15")


def test_a_published_record_that_is_later_rejected_loses_its_candidates(db, pub):
    _enable(db)
    _run(db, pub)
    assert db.query(CveRecordProduct).filter_by(record_id=_record(db, XZ).id).count()
    rejected = {
        "dataType": "CVE_RECORD",
        "cveMetadata": {
            "cveId": XZ,
            "state": "REJECTED",
            "dateUpdated": "2026-12-01T09:00:00.000Z",
            "dateRejected": "2026-12-01T09:00:00.000Z",
        },
        "containers": {
            "cna": {
                "rejectedReasons": [{"lang": "en", "value": "duplicate"}],
                "replacedBy": [GLIBC],
            }
        },
    }
    pub.records[XZ] = rejected
    pub.deltas.append(delta("2026-12-01T09:05:00.000Z", updated=[XZ]))
    pub.publish_cves()
    result = _run(db, pub)
    assert result.refreshed == 1
    row = _record(db, XZ)
    assert row.state == "rejected" and row.rejected_reason == "duplicate"
    assert row.replaced_by == [GLIBC] and row.affected is None
    assert db.query(CveRecordProduct).filter_by(record_id=row.id).count() == 0
    assert (_source(db).advisory_count, _source(db).withdrawn_count) == (4, 2)


def test_record_urls_come_from_the_identifier_never_from_the_publisher_data(db, pub):
    entry = pub.deltas[0]["new"][0]
    entry["githubLink"] = "https://evil.example/exfil.json"
    entry["cveOrgLink"] = "https://evil.example/api"
    pub.publish_cves()
    _enable(db)
    assert _run(db, pub).status == "success"
    hosts = {r.headers["host"] for r in pub.requests}
    assert hosts == {"raw.githubusercontent.com"}


def test_the_per_run_bound_resumes_from_the_cursor(db, pub):
    _enable(db, scope={"options": {"max_documents_per_run": 2}})
    first = _run(db, pub)
    assert first.imported == 2 and db.query(CveRecord).count() == 2
    source = _source(db)
    assert source.cursor["backlog"] == 4
    assert source.next_due_at < datetime.utcnow() + feed_sync.BACKLOG_RETRY * 2
    seen = [first.imported]
    while db.query(CveRecord).count() < 6:
        result = _run(db, pub)
        assert result.status == "success"
        seen.append(result.imported)
    assert seen == [2, 2, 2]
    assert _source(db).cursor["backlog"] == 0
    assert _run(db, pub).status == "unchanged"


def test_a_record_that_cannot_be_fetched_stops_the_run_in_front_of_it(db, pub):
    _enable(db)
    pub.script_statuses(record_url(GLIBC), [503, 503, 503])
    result = _run(db, pub)
    # Records before the failing one are kept and the cursor sits before it.
    assert result.status == "failed"
    stored = {r.cve_id for r in db.query(CveRecord)}
    assert OPENSSL in stored and XZ in stored and GLIBC not in stored
    source = _source(db)
    assert source.last_error and "503" in source.last_error
    retry = _run(db, pub)
    assert retry.status == "success"
    assert {r.cve_id for r in db.query(CveRecord)} >= {GLIBC, POLKIT, REJECTED}


def test_a_malformed_record_stops_the_run_and_names_it(db, pub):
    pub.serve(record_url(GLIBC), b"{not json")
    _enable(db)
    result = _run(db, pub)
    assert result.status == "failed"
    assert GLIBC in (_source(db).last_error or "")
    assert db.query(CveRecord).filter_by(cve_id=GLIBC).count() == 0
    pub.serve(record_url(GLIBC), json.dumps(load_record(GLIBC)).encode())
    assert _run(db, pub).status == "success"
    assert db.query(CveRecord).filter_by(cve_id=GLIBC).count() == 1


def test_a_record_for_another_cve_is_not_accepted_under_the_requested_name(db, pub):
    pub.serve(record_url(GLIBC), json.dumps(load_record(OPENSSL)).encode())
    _enable(db)
    result = _run(db, pub)
    assert result.status == "failed" and "different CVE" in result.error
    assert db.query(CveRecord).filter_by(cve_id=GLIBC).count() == 0


def test_an_unreadable_change_log_leaves_everything_as_it_was(db, pub):
    _enable(db)
    _run(db, pub)
    good = _source(db).last_success_at
    pub.serve(DELTA_URL, b"<html>")
    result = _run(db, pub)
    assert result.status == "failed" and "not valid JSON" in result.error
    assert db.query(CveRecord).count() == 6 and _source(db).last_success_at == good


def test_a_gap_between_the_cursor_and_the_change_log_is_reported(db, pub):
    _enable(db)
    _run(db, pub)
    # The publisher's log no longer reaches back to where this install stopped.
    pub.deltas = [delta("2026-12-01T08:00:00.000Z", updated=[OPENSSL])]
    pub.publish_cves()
    result = _run(db, pub)
    assert result.status in ("success", "unchanged")
    assert _source(db).coverage["delta_log_gap"] is True


def test_since_year_leaves_older_cves_out_and_still_moves_the_cursor(db, pub):
    _enable(db, scope={"options": {"since_year": 2025}})
    result = _run(db, pub)
    assert {r.cve_id for r in db.query(CveRecord)} == {REJECTED}
    assert result.imported == 1
    assert _source(db).coverage["skipped_outside_scope"] == 5
    assert _source(db).cursor["changes_at"] == "2026-11-30T11:00:00"


def test_offline_mode_makes_no_request_and_keeps_the_records(db, pub, monkeypatch):
    _enable(db)
    _run(db, pub)
    requests = len(pub.requests)
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    result = _run(db, pub, trigger="scheduled")
    assert result.status == "skipped_offline" and len(pub.requests) == requests
    assert db.query(CveRecord).count() == 6


def test_record_changes_queue_the_hosts_that_hold_a_candidate_package(
    db, pub, seed_distro
):
    from tests.helpers.enrichment_lab import Lab

    lab = Lab(db, seed_distro)
    holder = lab.host("holder", "debian", "12")
    lab.pkg(holder, "libssl3", "3.0.11-1~deb12u2", source_name="openssl")
    bystander = lab.host("bystander", "debian", "12")
    lab.pkg(bystander, "curl", "7.88.1-10")
    db.commit()
    _enable(db)
    result = feed_sync.run_sync(db, KIND, trigger="manual", fetcher=pub.fetcher())
    assert result.status == "success"
    # The run drains its queue; the holder was reassessed, the bystander never queued.
    assert db.query(PatchAdvisoryRecomputeQueue).count() == 0
    from app.db.models import CveHostMatch

    assert {m.system_id for m in db.query(CveHostMatch)} == {holder.id}


# -- configuration and offline import ------------------------------------------


def test_scope_options_are_validated_and_there_is_no_release_scope(db):
    with pytest.raises(feed_sync.FeedConfigError, match="no release scope"):
        feed_sync.configure_source(db, KIND, scope={"releases": ["12"]})
    with pytest.raises(feed_sync.FeedConfigError, match="unknown option"):
        feed_sync.configure_source(db, KIND, scope={"options": {"types": ["rhsa"]}})
    with pytest.raises(feed_sync.FeedConfigError, match="from 1 to 5000"):
        feed_sync.configure_source(
            db, KIND, scope={"options": {"max_documents_per_run": 5001}}
        )
    source = feed_sync.configure_source(
        db, KIND, scope={"options": {"since_year": 2024, "max_documents_per_run": 100}}
    )
    assert source.scope["options"] == {"since_year": 2024, "max_documents_per_run": 100}
    assert source.cursor is None


def test_import_accepts_a_record_a_list_or_a_wrapper_and_works_offline(
    db, pub, monkeypatch, events
):
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    one = feed_sync.run_import(db, KIND, load_record(OPENSSL))
    assert one.status == "success" and one.imported == 1
    many = feed_sync.run_import(db, KIND, [load_record(XZ), load_record(GLIBC)])
    assert many.imported == 2
    wrapped = feed_sync.run_import(db, KIND, {"records": [load_record(REJECTED)]})
    assert wrapped.imported == 1
    assert not pub.requests
    assert {r.origin for r in db.query(CveRecord)} == {"import"}
    again = feed_sync.run_import(db, KIND, load_record(OPENSSL))
    assert again.status == "unchanged"
    assert events[-1]["action"] == feed_sync.AUDIT_FEED_IMPORTED
    # An import never moves the scheduled refresh position.
    assert _source(db).cursor is None


def test_import_reports_unusable_records_and_refuses_a_document_with_none_usable(db):
    mixed = feed_sync.run_import(db, KIND, [load_record(OPENSSL), {"nope": 1}])
    assert mixed.imported == 1 and mixed.errors == 1
    with pytest.raises(FeedParseError, match="none of the supplied"):
        feed_sync.run_import(db, KIND, [{"nope": 1}])
    with pytest.raises(FeedParseError):
        feed_sync.run_import(db, KIND, "text")
    with pytest.raises(FeedParseError, match="at most"):
        feed_sync.run_import(
            db, KIND, [load_record(OPENSSL)] * (cve_list.MAX_IMPORT_RECORDS + 1)
        )


def test_the_default_base_serves_the_published_repository_layout():
    assert cve_list.record_url(CVE_BASE, "CVE-2024-0727") == record_url("CVE-2024-0727")
    assert cve_list.record_url(CVE_BASE, "CVE-2026-136587").endswith(
        "/cves/2026/136xxx/CVE-2026-136587.json"
    )
