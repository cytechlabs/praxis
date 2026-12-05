"""PRA-192 - the enrichment refreshes over a real HTTP connection.

The other suites replace the transport. This one serves the real-format KEV
catalog and CVE records from a loopback HTTP server and lets ``run_sync`` use
the real client, so socket setup, the pinned-address request, gzip transfer
decoding, ETag revalidation, server errors and the cursor walk over several
requests are exercised for real. The private-address opt-in is the only
relaxation, and it is what an operator-run internal mirror would also need.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.db.models import CisaKevEntry, CveRecord
from app.services.advisory_feeds import sync as feed_sync
from app.services.advisory_feeds.fetcher import Fetcher
from tests.helpers.enrichment_publishers import delta, load_kev, load_record, record_url

CVES = ("CVE-2024-0727", "CVE-2024-3094", "CVE-2023-4911", "CVE-2025-33851")


class _Site:
    def __init__(self):
        self.files = {}
        self.hits = []
        self.fail = {}

    def put(self, path, body, headers=None):
        etag = '"' + hashlib.sha256(body).hexdigest()[:12] + '"'
        self.files[path] = (body, {"ETag": etag, **(headers or {})})


@pytest.fixture
def site(monkeypatch):
    monkeypatch.setenv("ADVISORY_FEED_ALLOW_PRIVATE_TARGETS", "1")
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE", raising=False)
    monkeypatch.setattr(feed_sync, "safe_emit", lambda **kw: None)
    state = _Site()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            """Keep request logging out of the test output."""

        def do_GET(self):  # noqa: N802
            state.hits.append((self.path, self.headers.get("If-None-Match")))
            if state.fail.get(self.path):
                self.send_response(state.fail[self.path])
                self.end_headers()
                return
            entry = state.files.get(self.path)
            if entry is None:
                self.send_response(404)
                self.end_headers()
                return
            body, headers = entry
            if self.headers.get("If-None-Match") == headers["ETag"]:
                self.send_response(304)
                self.send_header("ETag", headers["ETag"])
                self.end_headers()
                return
            self.send_response(200)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    state.base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _fetcher():
    return Fetcher(allow_private=True, min_interval=0.0, backoff=0.01)


def _run(db, kind):
    return feed_sync.run_sync(db, kind, trigger="manual", fetcher=_fetcher())


def _publish_cves(site):
    log = [
        delta("2026-11-30T10:00:00.000Z", new=list(CVES[:3])),
        delta("2026-11-30T11:00:00.000Z", updated=[CVES[3]]),
    ]
    site.put("/cves/deltaLog.json", json.dumps(list(reversed(log))).encode())
    for cve_id in CVES:
        path = record_url(cve_id, "").replace("//", "/")
        site.put(path, json.dumps(load_record(cve_id)).encode())


def test_real_http_kev_refresh_then_conditional_revalidation(db, site):
    site.put(
        "/feeds/known_exploited_vulnerabilities.json",
        gzip.compress(json.dumps(load_kev()).encode()),
        {"Content-Encoding": "gzip"},
    )
    feed_sync.configure_source(
        db,
        "cisa_kev",
        enabled=True,
        scope={"options": {"base_url": f"{site.base}/feeds"}},
    )
    first = _run(db, "cisa_kev")
    assert first.status == "success" and first.imported == 4
    assert db.query(CisaKevEntry).count() == 4
    site.hits.clear()
    second = _run(db, "cisa_kev")
    assert second.status == "unchanged"
    assert site.hits and all(etag for _path, etag in site.hits)


def test_real_http_kev_outage_is_retried_and_keeps_the_catalog(db, site):
    path = "/feeds/known_exploited_vulnerabilities.json"
    site.put(path, json.dumps(load_kev()).encode())
    feed_sync.configure_source(
        db,
        "cisa_kev",
        enabled=True,
        scope={"options": {"base_url": f"{site.base}/feeds"}},
    )
    assert _run(db, "cisa_kev").status == "success"
    site.fail[path] = 503
    site.hits.clear()
    result = _run(db, "cisa_kev")
    assert result.status == "failed" and "HTTP 503" in result.error
    assert len(site.hits) == 3  # three attempts
    assert db.query(CisaKevEntry).filter(CisaKevEntry.removed_at.is_(None)).count() == 4


def test_real_http_cve_records_walk_the_change_log_in_bounded_runs(db, site):
    _publish_cves(site)
    feed_sync.configure_source(
        db,
        "cve_list_v5",
        enabled=True,
        scope={"options": {"base_url": site.base, "max_documents_per_run": 3}},
    )
    first = _run(db, "cve_list_v5")
    assert first.status == "success" and first.imported == 3
    assert db.query(CveRecord).count() == 3
    second = _run(db, "cve_list_v5")
    assert second.status == "success" and second.imported == 1
    assert {r.cve_id: r.state for r in db.query(CveRecord)} == {
        "CVE-2024-0727": "published",
        "CVE-2024-3094": "published",
        "CVE-2023-4911": "published",
        "CVE-2025-33851": "rejected",
    }
    site.hits.clear()
    third = _run(db, "cve_list_v5")
    assert third.status == "unchanged"
    # Only the change log is asked for, and it is revalidated, not re-read.
    assert [p for p, _ in site.hits] == ["/cves/deltaLog.json"]
    assert site.hits[0][1]


def test_real_http_record_outage_resumes_where_it_stopped(db, site):
    _publish_cves(site)
    feed_sync.configure_source(
        db,
        "cve_list_v5",
        enabled=True,
        scope={"options": {"base_url": site.base}},
    )
    broken = record_url("CVE-2023-4911", "").replace("//", "/")
    site.fail[broken] = 503
    failed = _run(db, "cve_list_v5")
    assert failed.status == "failed" and "HTTP 503" in failed.error
    assert db.query(CveRecord).count() == 2  # the two before it were kept
    del site.fail[broken]
    resumed = _run(db, "cve_list_v5")
    assert resumed.status == "success" and resumed.imported == 2
    assert db.query(CveRecord).count() == 4
