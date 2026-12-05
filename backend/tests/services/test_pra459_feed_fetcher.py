"""PRA-459 - guarded, bounded retrieval for publisher advisory feeds.

Covers the properties the refresh depends on for safety:

* the outbound guard decides the target (private, loopback and metadata
  addresses refused; plain http refused for a public host; redirects never
  followed);
* bodies are bounded before and after decompression, so neither a large body
  nor a gzip or bzip2 bomb is materialized;
* transient failures are retried with backoff and ``Retry-After`` is honoured
  within a bound, while a non-retryable status fails at once;
* conditional validators produce a body-less 304;
* requests are paced by the configured minimum interval.
"""

from __future__ import annotations

import bz2
import socket

import httpx
import pytest

from app.services.advisory_feeds.common import (
    FeedNotFound,
    FeedParseError,
    FeedUnavailable,
)
from app.services.advisory_feeds.fetcher import Fetcher
from tests.helpers.fake_publisher import FakePublisher

URL = "https://feeds.example.org/data/file.json"


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    """Resolve every name to a public documentation-range address."""

    def fake_getaddrinfo(host, *_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)


def _get(pub, url=URL, **kw):
    return pub.fetcher(**kw.pop("fetcher_kw", {})).get(
        url,
        max_transfer_bytes=kw.pop("max_transfer_bytes", 1024 * 1024),
        max_decoded_bytes=kw.pop("max_decoded_bytes", 1024 * 1024),
        **kw,
    )


def test_returns_decoded_body_for_gzip_transfer():
    pub = FakePublisher()
    pub.serve(URL, b'{"ok": true}' * 100, gzip_encode=True)
    result = _get(pub)
    assert result.body == b'{"ok": true}' * 100
    assert result.transferred_bytes < result.decoded_bytes  # compressed on the wire


def test_decodes_raw_bzip2_file_when_asked():
    pub = FakePublisher()
    pub.serve(URL, b"<oval/>" * 500, bz2_encode=True)
    assert _get(pub, decode="bz2").body == b"<oval/>" * 500


def test_gzip_bomb_is_refused_by_decoded_limit():
    pub = FakePublisher()
    pub.serve(URL, b"\0" * (5 * 1024 * 1024), gzip_encode=True)
    # Tiny on the wire, huge when decoded.
    with pytest.raises(FeedParseError, match="size limit"):
        _get(pub, max_decoded_bytes=64 * 1024)


def test_bzip2_bomb_is_refused_by_decoded_limit():
    pub = FakePublisher()
    pub.serve(URL, b"\0" * (5 * 1024 * 1024), bz2_encode=True)
    with pytest.raises(FeedParseError, match="size limit"):
        _get(pub, decode="bz2", max_decoded_bytes=64 * 1024)


def test_oversized_transfer_is_refused_before_reading_it_all():
    pub = FakePublisher()
    pub.serve(URL, b"x" * 200_000)
    with pytest.raises(FeedParseError, match="transfer size limit"):
        _get(pub, max_transfer_bytes=10_000)


def test_declared_content_length_over_limit_is_refused():
    pub = FakePublisher()
    pub.serve_raw(URL, b"x" * 50, {"content-length": "999999999"})
    with pytest.raises(FeedParseError, match="transfer size limit"):
        _get(pub, max_transfer_bytes=10_000)


def test_truncated_bzip2_is_an_error_not_a_short_success():
    pub = FakePublisher()
    full = bz2.compress(b"<oval>" * 4000)
    pub.serve_raw(URL, full[: len(full) // 2], {})
    with pytest.raises(FeedParseError, match="truncated|corrupt"):
        _get(pub, decode="bz2")


def test_corrupt_gzip_is_an_error():
    pub = FakePublisher()
    pub.serve_raw(URL, b"not gzip data at all", {"content-encoding": "gzip"})
    with pytest.raises(FeedParseError, match="corrupt"):
        _get(pub)


def test_unsupported_content_encoding_is_refused():
    pub = FakePublisher()
    pub.serve_raw(URL, b"x", {"content-encoding": "br"})
    with pytest.raises(FeedParseError, match="encoding"):
        _get(pub)


@pytest.mark.parametrize(
    "url",
    [
        "https://localhost/data.json",
        "https://metadata.google.internal/data.json",
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/data.json",
        "https://10.0.0.5/data.json",
        "https://[::1]/data.json",
        "https://[::ffff:127.0.0.1]/data.json",
    ],
)
def test_private_and_metadata_targets_are_blocked(url):
    pub = FakePublisher()
    with pytest.raises(FeedUnavailable, match="blocked by outbound policy"):
        _get(pub, url)
    assert pub.requests == []  # nothing was sent


def test_plain_http_to_a_public_host_is_refused():
    pub = FakePublisher()
    with pytest.raises(FeedUnavailable, match="blocked by outbound policy"):
        _get(pub, "http://feeds.example.org/data.json")
    assert pub.requests == []


def test_private_target_allowed_only_with_explicit_opt_in(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 443))
        ],
    )
    pub = FakePublisher()
    pub.serve("https://mirror.internal.example/f.json", b"{}")
    with pytest.raises(FeedUnavailable, match="blocked"):
        _get(pub, "https://mirror.internal.example/f.json")
    got = pub.fetcher(allow_private=True).get(
        "https://mirror.internal.example/f.json",
        max_transfer_bytes=1000,
        max_decoded_bytes=1000,
    )
    assert got.body == b"{}"


def test_request_is_pinned_to_the_validated_ip_with_original_host_header():
    pub = FakePublisher()
    pub.serve(URL, b"{}")
    _get(pub)
    request = pub.requests[0]
    assert request.url.host == "93.184.216.34"  # connect target is the pinned IP
    assert request.headers["host"] == "feeds.example.org"  # routing by name
    assert request.extensions["sni_hostname"] == "feeds.example.org"


def test_redirect_is_not_followed():
    pub = FakePublisher()
    pub.serve_raw(URL, b"", {"location": "https://169.254.169.254/"})
    pub.entries[URL].status = 302
    with pytest.raises(FeedUnavailable, match="redirect"):
        _get(pub)
    assert len(pub.requests) == 1


def test_not_found_is_distinct_and_not_retried():
    pub = FakePublisher()
    with pytest.raises(FeedNotFound):
        _get(pub)
    assert len(pub.requests) == 1


def test_transient_errors_are_retried_with_backoff_then_succeed():
    pub = FakePublisher()
    pub.serve(URL, b"{}")
    pub.script_statuses(URL, [503, 429])
    result = _get(pub, fetcher_kw={"backoff": 2.0})
    assert result.body == b"{}"
    assert pub.count(URL) == 3
    # Retry-After: 1 is honoured for both scripted responses.
    assert pub.sleeps == [1.0, 1.0]


def test_retry_gives_up_after_max_attempts_and_reports_unavailable():
    pub = FakePublisher()
    pub.serve(URL, b"{}")
    pub.script_statuses(URL, [500, 500, 500, 500])
    with pytest.raises(FeedUnavailable, match="HTTP 500 after 3 attempts"):
        _get(pub)
    assert pub.count(URL) == 3


def test_retry_after_is_capped():
    pub = FakePublisher()
    pub.serve(URL, b"{}")

    def handler(request):
        return httpx.Response(503, headers={"retry-after": "86400"})

    sleeps = []
    fetcher = Fetcher(
        client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=sleeps.append,
        monotonic=lambda: 0.0,
        max_attempts=2,
    )
    with pytest.raises(FeedUnavailable):
        fetcher.get(URL, max_transfer_bytes=10, max_decoded_bytes=10)
    assert sleeps == [30.0]


def test_connection_errors_are_retried():
    calls = []

    def handler(request):
        calls.append(1)
        if len(calls) < 3:
            raise httpx.ConnectError("boom")
        return httpx.Response(200, stream=httpx.ByteStream(b"{}"))

    fetcher = Fetcher(
        client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _s: None,
        monotonic=lambda: 0.0,
    )
    assert fetcher.get(URL, max_transfer_bytes=10, max_decoded_bytes=10).body == b"{}"
    assert len(calls) == 3


def test_conditional_request_returns_not_modified_without_body():
    pub = FakePublisher()
    pub.serve(URL, b"{}", etag='"v1"')
    first = _get(pub)
    assert first.etag == '"v1"'
    second = _get(pub, validators=first.validators())
    assert second.not_modified is True and second.body is None
    assert pub.requests[-1].headers["if-none-match"] == '"v1"'


def test_last_modified_validator_is_sent_when_no_etag():
    pub = FakePublisher()
    pub.serve_raw(URL, b"{}", {"last-modified": "Mon, 30 Nov 2026 13:18:16 GMT"})
    _get(pub, validators={"last_modified": "Mon, 30 Nov 2026 13:18:16 GMT"})
    assert (
        pub.requests[0].headers["if-modified-since"] == "Mon, 30 Nov 2026 13:18:16 GMT"
    )


def test_requests_are_rate_limited():
    pub = FakePublisher()
    pub.serve(URL, b"{}")
    clock = {"t": 100.0}
    sleeps = []

    def monotonic():
        return clock["t"]

    def sleep(seconds):
        sleeps.append(seconds)
        clock["t"] += seconds

    fetcher = Fetcher(
        client_factory=lambda: httpx.Client(
            transport=httpx.MockTransport(pub._handler)
        ),
        sleep=sleep,
        monotonic=monotonic,
        min_interval=0.25,
    )
    for _ in range(3):
        fetcher.get(URL, max_transfer_bytes=100, max_decoded_bytes=100)
    assert sleeps == [0.25, 0.25]


def test_a_retry_uses_the_next_validated_address_not_the_same_dead_one(monkeypatch):
    addresses = ["93.184.216.34", "93.184.216.35"]
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in addresses
        ],
    )
    tried = []

    def handler(request):
        tried.append(request.url.host)
        if request.url.host == addresses[0]:
            raise httpx.ConnectError("unreachable")
        return httpx.Response(200, stream=httpx.ByteStream(b"{}"))

    fetcher = Fetcher(
        client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _s: None,
        monotonic=lambda: 0.0,
    )
    assert fetcher.get(URL, max_transfer_bytes=10, max_decoded_bytes=10).body == b"{}"
    assert tried == addresses  # first address failed, second was pinned on the retry


def test_ipv4_is_tried_before_ipv6(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("2606:4700::1111", 443, 0, 0),
            ),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        ],
    )
    tried = []

    def handler(request):
        tried.append(request.url.host)
        return httpx.Response(200, stream=httpx.ByteStream(b"{}"))

    Fetcher(
        client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _s: None,
        monotonic=lambda: 0.0,
    ).get(URL, max_transfer_bytes=10, max_decoded_bytes=10)
    assert tried == ["93.184.216.34"]


def test_a_name_that_changes_its_answer_to_a_blocked_address_is_refused(monkeypatch):
    lookups = []

    def rebinding(*_a, **_k):
        lookups.append("93.184.216.34" if not lookups else "169.254.169.254")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (lookups[-1], 443))]

    monkeypatch.setattr(socket, "getaddrinfo", rebinding)
    pub = FakePublisher()
    pub.serve(URL, b"{}")
    with pytest.raises(FeedUnavailable, match="outbound policy"):
        _get(pub)
    assert pub.requests == []  # the rebound address was never connected to
    # The check and the address selection of one attempt; a refusal is not retried.
    assert lookups == ["93.184.216.34", "169.254.169.254"]


# -- the same scheme and address policy for every exact pinned destination ---------------


def _answers(monkeypatch, *lookups):
    """Resolve successive lookups of any name to the given address lists."""
    queue = list(lookups)

    def fake(*_a, **_k):
        current = queue.pop(0) if len(queue) > 1 else queue[0]
        return [
            (
                socket.AF_INET6 if ":" in ip else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (ip, 443, 0, 0) if ":" in ip else (ip, 443),
            )
            for ip in current
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake)


def _opted_in(pub):
    return pub.fetcher(allow_private=True)


def _fetch(fetcher, url):
    return fetcher.get(url, max_transfer_bytes=100, max_decoded_bytes=100)


MIRROR_HTTP = "http://mirror.example/f.json"
MIRROR_HTTPS = "https://mirror.example/f.json"


def test_plain_http_is_only_sent_to_a_private_address_the_operator_allowed(
    monkeypatch,
):
    pub = FakePublisher()
    pub.serve(MIRROR_HTTPS, b"{}")  # the stand-in is keyed by host and path
    _answers(monkeypatch, ["10.1.2.3"])
    assert _fetch(_opted_in(pub), MIRROR_HTTP).body == b"{}"
    with pytest.raises(FeedUnavailable, match="outbound policy"):
        _fetch(pub.fetcher(), MIRROR_HTTP)  # no opt-in


def test_a_name_with_a_public_and_a_private_address_never_gets_plain_http(
    monkeypatch,
):
    pub = FakePublisher()
    pub.serve(MIRROR_HTTP, b"{}")
    for order in (["10.1.2.3", "93.184.216.34"], ["93.184.216.34", "10.1.2.3"]):
        pub.requests.clear()
        _answers(monkeypatch, order)
        with pytest.raises(FeedUnavailable, match="must use https"):
            _fetch(_opted_in(pub), MIRROR_HTTP)
        assert pub.requests == []  # neither address was contacted
    # over https the same mixed answer is acceptable
    pub.serve(MIRROR_HTTPS, b"{}")
    _answers(monkeypatch, ["10.1.2.3", "93.184.216.34"])
    assert _fetch(_opted_in(pub), MIRROR_HTTPS).body == b"{}"


@pytest.mark.parametrize(
    "address",
    [
        "169.254.169.254",  # cloud metadata
        "169.254.10.10",
        "0.0.0.0",
        "224.0.0.251",
        "240.0.0.1",
        "::ffff:169.254.169.254",
        "fe80::1",
        "ff02::1",
        "::",
    ],
)
def test_addresses_that_are_never_reachable_stay_blocked_with_the_opt_in(
    monkeypatch, address
):
    pub = FakePublisher()
    pub.serve(MIRROR_HTTPS, b"{}")
    for answer in ([address], ["10.1.2.3", address], [address, "93.184.216.34"]):
        pub.requests.clear()
        _answers(monkeypatch, answer)
        with pytest.raises(FeedUnavailable, match="outbound policy"):
            _fetch(_opted_in(pub), MIRROR_HTTPS)
        assert pub.requests == []


def test_a_rebind_to_a_forbidden_address_after_validation_is_refused_with_opt_in(
    monkeypatch,
):
    pub = FakePublisher()
    pub.serve(MIRROR_HTTPS, b"{}")
    # the guard's own lookup sees a private address, the pinning lookup sees metadata
    _answers(monkeypatch, ["10.1.2.3"], ["169.254.169.254"])
    with pytest.raises(FeedUnavailable, match="outbound policy"):
        _fetch(_opted_in(pub), MIRROR_HTTPS)
    assert pub.requests == []


def test_a_rebind_from_private_to_public_cannot_downgrade_plain_http(monkeypatch):
    pub = FakePublisher()
    pub.serve(MIRROR_HTTP, b"{}")
    _answers(monkeypatch, ["10.1.2.3"], ["93.184.216.34"])  # validated, then pinned
    with pytest.raises(FeedUnavailable, match="must use https"):
        _fetch(_opted_in(pub), MIRROR_HTTP)
    assert pub.requests == []


def test_the_exact_pin_is_rechecked_even_if_candidate_selection_misbehaves(
    monkeypatch,
):
    import ipaddress

    from app.services.advisory_feeds import fetcher as fetcher_module

    pub = FakePublisher()
    pub.serve(MIRROR_HTTPS, b"{}")
    _answers(monkeypatch, ["93.184.216.34"])
    monkeypatch.setattr(
        fetcher_module,
        "_candidate_addresses",
        lambda *a, **k: [ipaddress.ip_address("169.254.169.254")],
    )
    with pytest.raises(FeedUnavailable, match="outbound policy"):
        _fetch(_opted_in(pub), MIRROR_HTTPS)
    assert pub.requests == []


@pytest.mark.parametrize("url", ["ftp://mirror.example/f", "file:///etc/passwd"])
def test_only_http_and_https_are_ever_requested(monkeypatch, url):
    pub = FakePublisher()
    _answers(monkeypatch, ["93.184.216.34"])
    with pytest.raises(FeedUnavailable, match="outbound policy"):
        _fetch(_opted_in(pub), url)
    assert pub.requests == []
