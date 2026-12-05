"""PRA-459 - the refresh over a real HTTP connection.

The other suites replace the transport. This one serves the same real-format
fixtures from a loopback HTTP server and lets ``run_sync`` use its default
client, so socket setup, the pinned-address request, gzip and bzip2 transfer
decoding, ETag revalidation and server errors are all exercised for real. The
private-address opt-in is the only relaxation, and it is what an operator-run
internal mirror would also need.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from app.db.models import PatchAdvisory
from app.services.advisory_feeds import sync as feed_sync
from app.services.advisory_feeds.fetcher import Fetcher
from app.services.patch_advisory_service import (
    SOURCE_KIND_DEBIAN_SECURITY,
    SOURCE_KIND_REDHAT_UPDATEINFO,
    SOURCE_KIND_UBUNTU_USN,
)

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "advisory_feeds"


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
        def log_message(self, *args):  # keep test output quiet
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


def _populate(site):
    debian = (FIX / "debian_tracker_sample.json").read_bytes()
    site.put("/tracker/data/json", gzip.compress(debian), {"Content-Encoding": "gzip"})
    oval = bz2.decompress((FIX / "ubuntu_noble_usn_sample.oval.xml.bz2").read_bytes())
    site.put("/oval/com.ubuntu.noble.usn.oval.xml.bz2", bz2.compress(oval))
    site.put(
        "/csaf/changes.csv",
        b'"2024/rhsa-2024_2290.json","2026-07-24T05:11:29+00:00"\n'
        b'"2023/rhsa-2023_7877.json","2026-07-24T05:11:29+00:00"\n',
    )
    site.put("/csaf/deletions.csv", b"")
    for name, doc in (
        ("2024/rhsa-2024_2290.json", "rhsa-2024_2290.csaf.json"),
        ("2023/rhsa-2023_7877.json", "rhsa-2023_7877.csaf.json"),
    ):
        site.put(f"/csaf/{name}", (FIX / doc).read_bytes())


def _enable(db, site, kind):
    scopes = {
        SOURCE_KIND_DEBIAN_SECURITY: {
            "releases": ["bookworm", "trixie"],
            "options": {
                "resolved_since_year": 2023,
                "base_url": f"{site.base}/tracker/data/json",
            },
        },
        SOURCE_KIND_UBUNTU_USN: {
            "releases": ["noble"],
            "options": {"base_url": f"{site.base}/oval"},
        },
        SOURCE_KIND_REDHAT_UPDATEINFO: {
            "releases": ["8", "9"],
            "options": {
                "since_year": 2023,
                "types": ["rhsa"],
                "base_url": f"{site.base}/csaf",
                "requests_per_second": 20,
            },
        },
    }
    feed_sync.configure_source(db, kind, enabled=True, scope=scopes[kind])


def _run(db, kind):
    return feed_sync.run_sync(
        db,
        kind,
        trigger="manual",
        fetcher=Fetcher(allow_private=True, min_interval=0.0, backoff=0.01),
    )


@pytest.mark.parametrize(
    "kind,expected",
    [
        (SOURCE_KIND_DEBIAN_SECURITY, 3),
        (SOURCE_KIND_UBUNTU_USN, 3),
        (SOURCE_KIND_REDHAT_UPDATEINFO, 2),
    ],
)
def test_real_http_initial_sync_then_conditional_refresh(db, site, kind, expected):
    _populate(site)
    _enable(db, site, kind)
    first = _run(db, kind)
    assert first.status == "success" and first.imported == expected
    assert (
        db.query(PatchAdvisory).filter_by(source_kind=kind, origin="feed").count()
        == expected
    )

    site.hits.clear()
    second = _run(db, kind)
    assert second.status == "unchanged"
    assert site.hits and all(
        etag for _path, etag in site.hits
    )  # revalidated, not re-downloaded


def test_real_http_server_error_is_retried_and_recorded(db, site):
    _populate(site)
    _enable(db, site, SOURCE_KIND_UBUNTU_USN)
    site.fail["/oval/com.ubuntu.noble.usn.oval.xml.bz2"] = 503
    result = _run(db, SOURCE_KIND_UBUNTU_USN)
    assert result.status == "failed" and "HTTP 503" in result.error
    assert len(site.hits) == 3  # three attempts


def test_real_http_blocked_without_the_private_opt_in(db, site, monkeypatch):
    _populate(site)
    _enable(db, site, SOURCE_KIND_DEBIAN_SECURITY)
    monkeypatch.delenv("ADVISORY_FEED_ALLOW_PRIVATE_TARGETS")
    result = feed_sync.run_sync(
        db, SOURCE_KIND_DEBIAN_SECURITY, trigger="manual", fetcher=Fetcher(backoff=0.01)
    )
    assert result.status == "failed" and "outbound policy" in result.error
    assert site.hits == []  # the guard refused before any connection was made
