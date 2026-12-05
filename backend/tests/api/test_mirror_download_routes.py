"""Mirror downloads stream the very file the serve check authorized, with the
usual range and validator semantics.

Every tree is synthetic. Changes to a tree are made from the test, at the points
between resolving, authorizing and sending a file.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import os
from email.utils import formatdate
from pathlib import Path

import anyio
import pytest

from app.services import mirror_download, mirror_trace
from app.services.mirror_download import open_download
from app.services.mirror_serve_credential_service import MirrorServeCredentialService
from tests.api.test_mirror_url_credentials_routes import (  # noqa: F401; pylint: disable=unused-import
    _stored_mirror,
    host,
    mirror_root,
)
from tests.helpers import mirror_trace_layouts as layouts

CONTENT = bytes(range(256)) * 1024  # more than one chunk
PACKAGE = "pool/new/large.deb"
# A file the trace directory of the tree leads to.
REACHED = "pool/old/package"

serving = importlib.import_module("app.api.routes.mirror_serve")


class Mirror:
    """One published synthetic tree and a credential to download from it."""

    def __init__(self, client, db, host, mirror_root) -> None:
        self.client = client
        row = _stored_mirror(db, package_family="deb", distribution="jammy")
        self.slug = row.slug
        self.live = mirror_root / row.slug / "live"
        self.live.mkdir(parents=True)
        layouts.linked_among_healthy_files(self.live)
        (self.live / PACKAGE).write_bytes(CONTENT)
        (self.live / REACHED).write_bytes(CONTENT)
        token = MirrorServeCredentialService(db).issue(
            host_id=host.id, mirror_id=row.id
        )
        self.headers = {"Authorization": f"Bearer {token.plaintext}"}

    def request(self, requested=PACKAGE, *, method="GET", **headers):
        extra = {name.replace("_", "-"): value for name, value in headers.items()}
        return self.client.request(
            method,
            f"/mirrors/{self.slug}/serve/{requested}",
            headers={**self.headers, **extra},
        )

    def open_handles(self) -> list:
        """Handles of this process that point into the tree."""
        found = []
        for name in os.listdir("/proc/self/fd"):
            try:
                target = os.readlink(f"/proc/self/fd/{name}")
            except OSError:
                continue
            if target.startswith(str(self.live)):
                found.append(target)
        return found


@pytest.fixture
def mirror(client, db, host, mirror_root):  # noqa: F811
    return Mirror(client, db, host, mirror_root)


def test_a_whole_download_carries_the_usual_headers(mirror):
    res = mirror.request()

    assert res.status_code == 200
    assert res.content == CONTENT
    assert res.headers["content-length"] == str(len(CONTENT))
    assert res.headers["content-type"] == "application/octet-stream"
    assert res.headers["accept-ranges"] == "bytes"
    assert res.headers["etag"] and res.headers["last-modified"]
    assert not mirror.open_handles()


@pytest.mark.parametrize(
    "requested_range,expected",
    [
        ("bytes=10-19", CONTENT[10:20]),
        ("bytes=70000-", CONTENT[70000:]),
        ("bytes=-100", CONTENT[-100:]),
    ],
)
def test_a_single_range_is_served(mirror, requested_range, expected):
    res = mirror.request(range=requested_range)

    assert res.status_code == 206
    assert res.content == expected
    assert res.headers["content-length"] == str(len(expected))
    assert res.headers["content-range"].endswith(f"/{len(CONTENT)}")
    assert not mirror.open_handles()


def test_several_ranges_are_served(mirror):
    res = mirror.request(range="bytes=0-9,100000-100009")

    assert res.status_code == 206
    assert res.headers["content-type"].startswith("multipart/byteranges")
    assert CONTENT[0:10] in res.content and CONTENT[100000:100010] in res.content
    assert res.headers["content-length"] == str(len(res.content))
    assert not mirror.open_handles()


@pytest.mark.parametrize(
    "requested_range,status",
    [(f"bytes={len(CONTENT)}-", 416), ("lines=1-2", 400)],
)
def test_an_unusable_range_is_refused(mirror, requested_range, status):
    assert mirror.request(range=requested_range).status_code == status
    assert not mirror.open_handles()


def test_if_range_follows_the_validators(mirror):
    etag = mirror.request().headers["etag"]

    same = mirror.request(range="bytes=0-9", if_range=etag)
    other = mirror.request(range="bytes=0-9", if_range='"another"')

    assert (same.status_code, same.content) == (206, CONTENT[:10])
    assert (other.status_code, other.content) == (200, CONTENT)


def test_head_is_still_not_offered(mirror):
    assert mirror.request(method="HEAD").status_code == 405


@pytest.mark.parametrize(
    "requested", ["pool/old/host", "project/trace/old/host", "pool/new/absent"]
)
def test_a_refused_download_leaves_no_handle(mirror, requested):
    assert mirror.request(requested).status_code == 404
    assert not mirror.open_handles()


def _after_authorizing(monkeypatch, change):
    """Run ``change`` once the file is authorized and before it is sent."""
    authorize = serving.open_download

    def authorizing(root, requested):
        download = authorize(root, requested)
        change()
        return download

    monkeypatch.setattr(serving, "open_download", authorizing)


def _replaced(mirror):
    other = mirror.live / "pool/new/replacement"
    other.write_text(layouts.EXPOSING)
    os.replace(other, mirror.live / PACKAGE)


def _removed(mirror):
    (mirror.live / PACKAGE).unlink()


def _pointed_elsewhere(mirror):
    (mirror.live / PACKAGE).unlink()
    (mirror.live / PACKAGE).symlink_to("../old/host")


def _directory_swapped(mirror):
    (mirror.live / "pool/new").rename(mirror.live / "pool/moved")
    (mirror.live / "pool/new").symlink_to("old")


@pytest.mark.parametrize(
    "change", [_replaced, _removed, _pointed_elsewhere, _directory_swapped]
)
@pytest.mark.parametrize("requested_range", [None, "bytes=5-24"])
def test_what_was_authorized_is_what_is_sent(
    mirror, monkeypatch, change, requested_range
):
    _after_authorizing(monkeypatch, lambda: change(mirror))
    headers = {"range": requested_range} if requested_range else {}

    res = mirror.request(**headers)

    assert res.content == (CONTENT[5:25] if requested_range else CONTENT)
    assert layouts.MARK not in res.text
    assert not mirror.open_handles()


@pytest.mark.parametrize(
    "change,status",
    [(_replaced, 200), (_pointed_elsewhere, 404), (_removed, 404)],
)
def test_a_name_that_moves_during_the_check_is_checked_again(
    mirror, monkeypatch, change, status
):
    """``_replaced`` puts an ordinary file nothing in the trace leads to at the
    name, so the second check releases that file.
    """
    verdict = mirror_download.trace_verdict
    seen = []

    def moving(root, requested, target, found):
        result = verdict(root, requested, target, found)
        if not seen:
            change(mirror)
        seen.append(result)
        return result

    monkeypatch.setattr(mirror_download, "trace_verdict", moving)

    res = mirror.request()

    assert res.status_code == status
    if status == 200:
        assert res.text == layouts.EXPOSING
        assert len(seen) == 2
    assert not mirror.open_handles()


def test_a_name_that_never_holds_still_is_not_served(mirror, monkeypatch):
    monkeypatch.setattr(mirror_download, "_still_names", lambda *a: False)

    assert mirror.request().status_code == 404
    assert not mirror.open_handles()


# ---------------------------------------------------------------------------
# A file the trace policy concerns
# ---------------------------------------------------------------------------

OTHER = bytes(reversed(range(256))) * 1024
EXPOSING_BYTES = (layouts.EXPOSING.encode() * 8000)[: len(CONTENT)]


def _rewrite_keeping_times(path: Path, content: bytes) -> None:
    """Rewrite a file in place, leaving its size and times looking as before."""
    before = path.stat()
    assert len(content) == before.st_size
    with path.open("r+b") as stream:
        stream.write(content)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert path.stat().st_mtime_ns == before.st_mtime_ns


def _open_count() -> int:
    return len(os.listdir("/proc/self/fd"))


def test_a_reached_file_is_served_with_its_content_as_validator(mirror):
    res = mirror.request(REACHED)

    assert res.status_code == 200
    assert res.content == CONTENT
    assert res.headers["etag"] == f'"{hashlib.sha256(CONTENT).hexdigest()}"'
    assert res.headers["content-length"] == str(len(CONTENT))
    assert res.headers["accept-ranges"] == "bytes"
    stamp = (mirror.live / REACHED).stat().st_mtime
    assert res.headers["last-modified"] == formatdate(stamp, usegmt=True)


@pytest.mark.parametrize(
    "requested_range,expected",
    [
        (None, CONTENT),
        ("bytes=70000-", CONTENT[70000:]),
        ("bytes=-100", CONTENT[-100:]),
    ],
)
def test_a_rewrite_after_authorizing_does_not_reach_the_response(
    mirror, monkeypatch, requested_range, expected
):
    target = mirror.live / REACHED
    _after_authorizing(
        monkeypatch, lambda: _rewrite_keeping_times(target, EXPOSING_BYTES)
    )
    headers = {"range": requested_range} if requested_range else {}

    res = mirror.request(REACHED, **headers)

    assert res.content == expected
    assert target.read_bytes() == EXPOSING_BYTES


def test_a_rewrite_during_delivery_does_not_reach_the_response(tmp_path):
    live = tmp_path / "live"
    (live / "pool").mkdir(parents=True)
    (live / "pool/file").write_bytes(CONTENT)
    layouts.link(live / "project/trace/file", "../../pool/file")
    response = serving._OpenFileResponse(open_download(live, "pool/file"))
    sent = []

    async def send(message):
        if message["type"] == "http.response.body":
            if not sent:
                _rewrite_keeping_times(live / "pool/file", EXPOSING_BYTES)
            sent.append(message["body"])

    async def receive():
        return {"type": "http.disconnect"}

    anyio.run(response, {"type": "http", "method": "GET", "headers": []}, receive, send)

    assert len(sent) > 1
    assert b"".join(sent) == CONTENT


def test_a_rewrite_before_the_request_is_inspected(mirror):
    assert mirror.request(REACHED).status_code == 200

    _rewrite_keeping_times(mirror.live / REACHED, EXPOSING_BYTES)

    assert mirror.request(REACHED).status_code == 404
    assert mirror.request(REACHED, range="bytes=0-99").status_code == 404


def test_if_range_for_a_reached_file_must_name_its_content(mirror):
    first = mirror.request(REACHED)
    etag, date = first.headers["etag"], first.headers["last-modified"]
    same = mirror.request(REACHED, range="bytes=0-9", if_range=etag)
    by_date = mirror.request(REACHED, range="bytes=0-9", if_range=date)

    _rewrite_keeping_times(mirror.live / REACHED, OTHER)
    resumed = mirror.request(REACHED, range="bytes=100-", if_range=etag)
    ranged = mirror.request(REACHED, range="bytes=0-9")

    assert (same.status_code, same.content) == (206, CONTENT[:10])
    assert (by_date.status_code, by_date.content) == (200, CONTENT)
    assert (resumed.status_code, resumed.content) == (200, OTHER)
    assert (ranged.status_code, ranged.content) == (206, OTHER[:10])
    assert ranged.headers["etag"] != etag


@pytest.mark.parametrize("times", [1, 100])
def test_a_file_that_changes_while_copied_is_copied_again(mirror, monkeypatch, times):
    read = os.pread
    changes = []

    def changing(handle, size, offset):
        data = read(handle, size, offset)
        if offset == 0 and len(changes) < times:
            changes.append(True)
            with (mirror.live / REACHED).open("ab") as stream:
                stream.write(b"+")
        return data

    monkeypatch.setattr(os, "pread", changing)

    res = mirror.request(REACHED)

    if times == 1:
        assert (res.status_code, res.content) == (200, CONTENT + b"+")
    else:
        assert res.status_code == 404
        assert len(changes) == 3


def test_downloads_leave_no_handle_or_per_mirror_state(mirror):
    mirror.request(REACHED)
    before = _open_count()

    for _ in range(10):
        assert mirror.request(REACHED).status_code == 200
        assert mirror.request(REACHED, range="bytes=0-9").status_code == 206
        assert mirror.request("pool/old/host").status_code == 404
        assert mirror.request(PACKAGE).status_code == 200

    assert _open_count() == before
    assert not serving._openers


def test_a_server_cannot_be_asked_to_send_the_file_by_path(tmp_path):
    layouts.write(tmp_path / "live/pool/file", "healthy")
    response = serving._OpenFileResponse(open_download(tmp_path / "live", "pool/file"))
    messages = []

    async def send(message):
        messages.append(message["type"])

    async def receive():
        return {"type": "http.disconnect"}

    scope = {
        "type": "http",
        "method": "GET",
        "headers": [],
        "extensions": {"http.response.pathsend": {}},
    }

    anyio.run(response, scope, receive, send)

    assert "http.response.pathsend" not in messages
    assert "http.response.body" in messages


def test_a_download_is_authorized_off_the_event_loop(mirror, monkeypatch):
    authorize = serving.open_download
    on_loop = []

    def watched(root, requested):
        try:
            asyncio.get_running_loop()
            on_loop.append(True)
        except RuntimeError:
            on_loop.append(False)
        return authorize(root, requested)

    monkeypatch.setattr(serving, "open_download", watched)

    assert mirror.request().status_code == 200
    assert on_loop == [False]


def test_a_large_package_is_not_read_before_it_streams(mirror, monkeypatch):
    inspect = mirror_trace.open_regular
    inspected: list = []

    def watched(path):
        inspected.append(Path(path))
        return inspect(path)

    monkeypatch.setattr(mirror_trace, "open_regular", watched)

    assert mirror.request().content == CONTENT
    assert inspected
    assert (mirror.live / PACKAGE).resolve() not in inspected
