"""In-process stand-in for the three advisory publishers.

Requests still travel the real guarded path (``Fetcher`` -> outbound guard ->
pinned URL); only the transport is replaced, so SSRF validation, size and
decompression bounds, retries and conditional requests are exercised exactly as
in production.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import httpx

from app.services.advisory_feeds.fetcher import Fetcher


@dataclass
class _Entry:
    body: bytes
    headers: Dict[str, str] = field(default_factory=dict)
    status: int = 200


class FakePublisher:
    def __init__(self) -> None:
        self.entries: Dict[str, _Entry] = {}
        self.requests: List[httpx.Request] = []
        self.sleeps: List[float] = []
        self._scripted: Dict[str, List[int]] = {}

    # -- content ------------------------------------------------------------
    def serve(
        self,
        url: str,
        body: bytes,
        *,
        gzip_encode: bool = False,
        bz2_encode: bool = False,
        content_type: str = "application/octet-stream",
        etag: Optional[str] = None,
    ) -> None:
        raw = body
        headers = {"content-type": content_type}
        if gzip_encode:
            raw = gzip.compress(body)
            headers["content-encoding"] = "gzip"
        if bz2_encode:
            raw = bz2.compress(body)
        headers["etag"] = etag or '"' + hashlib.sha256(raw).hexdigest()[:16] + '"'
        self.entries[url] = _Entry(body=raw, headers=headers)

    def serve_raw(self, url: str, body: bytes, headers: Dict[str, str]) -> None:
        self.entries[url] = _Entry(body=body, headers=dict(headers))

    def remove(self, url: str) -> None:
        self.entries.pop(url, None)

    def script_statuses(self, url: str, statuses: List[int]) -> None:
        """Answer the next requests for ``url`` with these statuses first."""
        self._scripted[url] = list(statuses)

    def count(self, url: str) -> int:
        return sum(1 for r in self.requests if self._key(r) == url)

    # -- transport ----------------------------------------------------------
    @staticmethod
    def _key(request: httpx.Request) -> str:
        host = request.headers.get("host", request.url.host)
        return f"https://{host}{request.url.path}"

    def _handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        key = self._key(request)
        scripted = self._scripted.get(key)
        if scripted:
            status = scripted.pop(0)
            if status != 200:
                return httpx.Response(status, headers={"retry-after": "1"})
        entry = self.entries.get(key)
        if entry is None:
            return httpx.Response(404)
        etag = entry.headers.get("etag")
        if etag and request.headers.get("if-none-match") == etag:
            return httpx.Response(304, headers={"etag": etag})
        # A byte stream (not ``content=``) keeps the body unread, so the fetcher's
        # raw streaming path is exercised the way a real connection delivers it.
        return httpx.Response(
            entry.status, headers=entry.headers, stream=httpx.ByteStream(entry.body)
        )

    def fetcher(self, **kwargs) -> Fetcher:
        return Fetcher(
            client_factory=lambda: httpx.Client(
                transport=httpx.MockTransport(self._handler), follow_redirects=False
            ),
            sleep=self.sleeps.append,
            monotonic=lambda: 0.0,
            **kwargs,
        )
