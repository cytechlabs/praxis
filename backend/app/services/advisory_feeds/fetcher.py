"""Guarded, bounded HTTP retrieval for publisher feeds.

Every request:

* is validated by ``outbound_http_guard.validate_target`` (address checks fail
  closed) and connects to the validated IP while keeping the real hostname for
  TLS SNI and the ``Host`` header;
* never follows redirects;
* is bounded twice, on the bytes received and on the bytes after
  decompression, so neither a large body nor a compression bomb can exhaust
  memory;
* is retried with exponential backoff on connection errors, timeouts, 429 and
  5xx, honouring a bounded ``Retry-After``;
* is rate limited per fetcher so a large catalog cannot hammer a publisher.

Conditional validators (ETag / Last-Modified) are sent when supplied and a 304
is reported as ``not_modified`` without a body.
"""

from __future__ import annotations

import bz2
import dataclasses
import ipaddress
import logging
import random
import socket
import time
import zlib
from typing import Callable, Dict, Optional
from urllib.parse import urlparse, urlunparse

import httpx

from .. import outbound_http_guard
from .common import FeedNotFound, FeedParseError, FeedUnavailable

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=10.0)
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_BACKOFF_SECONDS = 1.0
MAX_RETRY_AFTER_SECONDS = 30.0
USER_AGENT = "praxis-advisory-sync"

_CHUNK = 64 * 1024


@dataclasses.dataclass
class FetchResult:
    """Outcome of one conditional GET."""

    status: int
    body: Optional[bytes]
    not_modified: bool = False
    etag: Optional[str] = None
    last_modified: Optional[str] = None
    transferred_bytes: int = 0
    decoded_bytes: int = 0

    def validators(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        if self.etag:
            out["etag"] = self.etag
        if self.last_modified:
            out["last_modified"] = self.last_modified
        return out


class _BoundedDecoder:
    """Incremental decompressor that refuses to grow past ``limit`` bytes."""

    def __init__(self, kind: str, limit: int):
        self._kind = kind
        self._limit = limit
        self._total = 0
        if kind == "gzip":
            self._d = zlib.decompressobj(wbits=31)
        elif kind == "deflate":
            self._d = zlib.decompressobj()
        elif kind == "bz2":
            self._d = bz2.BZ2Decompressor()
        elif kind == "identity":
            self._d = None
        else:  # pragma: no cover - guarded by callers
            raise FeedParseError("unsupported content encoding")

    @property
    def total(self) -> int:
        return self._total

    def feed(self, data: bytes) -> bytes:
        if self._d is None:
            out = data
        elif self._kind == "bz2":
            out = self._feed_bz2(data)
        else:
            out = self._feed_zlib(data)
        self._total += len(out)
        if self._total > self._limit:
            raise FeedParseError("decoded content exceeds the size limit")
        return out

    def _feed_zlib(self, data: bytes) -> bytes:
        room = self._limit - self._total + 1
        out = self._d.decompress(data, room)
        if self._d.unconsumed_tail:
            raise FeedParseError("decoded content exceeds the size limit")
        return out

    def _feed_bz2(self, data: bytes) -> bytes:
        room = self._limit - self._total + 1
        out = self._d.decompress(data, max_length=room)
        if not self._d.needs_input and not self._d.eof:
            # More output is pending than the remaining room allows.
            raise FeedParseError("decoded content exceeds the size limit")
        return out

    def finish(self) -> None:
        if self._kind == "bz2" and self._d is not None and not self._d.eof:
            raise FeedParseError("truncated compressed content")
        if self._kind in ("gzip", "deflate") and self._d is not None:
            if not self._d.eof:
                raise FeedParseError("truncated compressed content")


def _check_destination(
    host: str, scheme: str, ip: ipaddress._BaseAddress, allow_private: bool
) -> None:
    """The scheme and address policy for one exact destination.

    Applied to every address a request may be pinned to, with or without the
    private-target opt-in:

    * the scheme is http or https, and plain http is only ever sent to an address
      that is itself private and that the operator allowed, never to a public
      address (a name that resolves to both a private and a public address does
      not make the public one an acceptable plain-http destination);
    * a private or loopback address needs the opt-in;
    * unspecified, multicast, reserved and link-local addresses (which include
      the cloud metadata address) are never reachable, opt-in or not.
    """
    if scheme not in ("http", "https"):
        raise outbound_http_guard.SsrfBlocked("target must be an http or https URL")
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_link_local:
        raise outbound_http_guard.SsrfBlocked(
            f"target {host!r} resolves to an address that is never allowed ({ip})"
        )
    internal = outbound_http_guard.ip_is_blocked(ip)
    if internal and not allow_private:
        raise outbound_http_guard.SsrfBlocked(
            f"target {host!r} resolves to a disallowed address ({ip})"
        )
    if scheme == "http" and not internal:
        raise outbound_http_guard.SsrfBlocked(
            f"target {host!r} resolves to a public address ({ip}); it must use https"
        )


def _candidate_addresses(
    host: str, port: Optional[int], allow_private: bool, scheme: str = "https"
):
    """Every address the name resolves to that the policy allows, IPv4 first.

    The caller has already passed the guard's validation of the target; each
    address is checked again here against the full scheme and address policy
    (the name is resolved a second time, so a name that changed its answer
    between the two lookups cannot slip a blocked address in). A connection that
    cannot reach the first address is retried on the next one instead of failing
    every retry the same way, and every one of them has passed the policy.
    """
    try:
        infos = socket.getaddrinfo(
            host, port or 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
        )
    except socket.gaierror as exc:
        raise outbound_http_guard.SsrfBlocked(
            f"could not resolve host {host!r}"
        ) from exc
    found = []
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        _check_destination(host, scheme, ip, allow_private)
        if ip not in found:
            found.append(ip)
    if not found:
        raise outbound_http_guard.SsrfBlocked(f"no usable address for host {host!r}")
    found.sort(key=lambda ip: ip.version)  # IPv4 before IPv6
    return found


def _pinned_request(url: str, *, allow_private: bool, attempt: int = 1):
    """Validate ``url`` and return ``(pinned_url, headers, sni_host)``.

    Mirrors the guard's validate-then-pin core using only its public
    ``validate_target`` and ``ip_is_blocked`` so the SSRF decision stays in one
    place. ``attempt`` rotates through the validated addresses.
    """
    # https is always required for a public target; plain http is only possible
    # for an address the operator explicitly allowed as private.
    outbound_http_guard.validate_target(
        url, allow_private=allow_private, require_https=True
    )
    parsed = urlparse(url)
    host = parsed.hostname or ""
    addresses = _candidate_addresses(host, parsed.port, allow_private, parsed.scheme)
    ip = addresses[(attempt - 1) % len(addresses)]
    _check_destination(host, parsed.scheme, ip, allow_private)  # the exact pin
    port_suffix = f":{parsed.port}" if parsed.port else ""
    ip_text = f"[{ip}]" if isinstance(ip, ipaddress.IPv6Address) else str(ip)
    pinned = urlunparse(
        (
            parsed.scheme,
            f"{ip_text}{port_suffix}",
            parsed.path or "/",
            parsed.params,
            parsed.query,
            "",
        )
    )
    return pinned, {"Host": f"{host}{port_suffix}"}, host


class Fetcher:
    """Retrying, rate-limited, size-bounded GET client for publisher feeds."""

    def __init__(
        self,
        *,
        allow_private: bool = False,
        min_interval: float = 0.0,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        backoff: float = DEFAULT_BACKOFF_SECONDS,
        timeout: Optional[httpx.Timeout] = None,
        client_factory: Optional[Callable[[], httpx.Client]] = None,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self._allow_private = allow_private
        self._min_interval = max(0.0, min_interval)
        self._max_attempts = max(1, max_attempts)
        self._backoff = backoff
        self._timeout = timeout or DEFAULT_TIMEOUT
        self._client_factory = client_factory or (
            lambda: httpx.Client(timeout=self._timeout, follow_redirects=False)
        )
        self._sleep = sleep
        self._monotonic = monotonic
        self._last_request_at: Optional[float] = None
        self.requests_made = 0
        self.transferred_bytes = 0

    def _pace(self) -> None:
        if self._min_interval and self._last_request_at is not None:
            wait = self._min_interval - (self._monotonic() - self._last_request_at)
            if wait > 0:
                self._sleep(wait)
        self._last_request_at = self._monotonic()

    def _retry_delay(self, attempt: int, response: Optional[httpx.Response]) -> float:
        if response is not None:
            header = response.headers.get("retry-after", "")
            if header.strip().isdigit():
                return min(float(header), MAX_RETRY_AFTER_SECONDS)
        base = self._backoff * (2 ** (attempt - 1))
        return min(base + random.uniform(0, base / 4), MAX_RETRY_AFTER_SECONDS)

    def get(
        self,
        url: str,
        *,
        max_transfer_bytes: int,
        max_decoded_bytes: int,
        decode: Optional[str] = None,
        validators: Optional[Dict[str, str]] = None,
    ) -> FetchResult:
        """GET ``url`` and return the decoded body.

        ``decode`` forces a decoder (``"bz2"`` for files served as raw bzip2);
        otherwise the response ``Content-Encoding`` selects gzip/deflate/none.
        Raises ``FeedUnavailable`` for a transient or unreachable publisher and
        ``FeedParseError`` when a bound is exceeded.
        """
        parsed = urlparse(url)
        if (
            parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise FeedUnavailable(
                "request refused: URLs with credentials, a query string or a fragment are not used"
            )
        base_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
        if validators:
            if validators.get("etag"):
                base_headers["If-None-Match"] = validators["etag"]
            elif validators.get("last_modified"):
                base_headers["If-Modified-Since"] = validators["last_modified"]

        last_error = "no attempt made"
        for attempt in range(1, self._max_attempts + 1):
            self._pace()
            response: Optional[httpx.Response] = None
            try:
                # Validated again on every attempt: a retry re-resolves the
                # name, so a transient resolution result or an unreachable
                # first address does not pin every retry to the same failure,
                # and a name that changes meaning between attempts is caught.
                pinned, host_header, sni_host = _pinned_request(
                    url, allow_private=self._allow_private, attempt=attempt
                )
                result = self._attempt(
                    pinned,
                    {**host_header, **base_headers},
                    sni_host,
                    max_transfer_bytes=max_transfer_bytes,
                    max_decoded_bytes=max_decoded_bytes,
                    decode=decode,
                )
                if isinstance(result, FetchResult):
                    return result
                response = result  # retryable HTTP status
                last_error = f"publisher answered HTTP {response.status_code}"
            except outbound_http_guard.SsrfBlocked as exc:
                raise FeedUnavailable(
                    f"target blocked by outbound policy: {exc}"
                ) from exc
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = f"connection failed ({type(exc).__name__})"
            if attempt < self._max_attempts:
                self._sleep(self._retry_delay(attempt, response))
        raise FeedUnavailable(f"{last_error} after {self._max_attempts} attempts")

    def _attempt(
        self,
        pinned: str,
        headers: Dict[str, str],
        sni_host: str,
        *,
        max_transfer_bytes: int,
        max_decoded_bytes: int,
        decode: Optional[str],
    ):
        """One request. Returns a FetchResult, or the Response when the status
        is retryable. Raises for non-retryable failures."""
        self.requests_made += 1
        with self._client_factory() as client:
            with client.stream(
                "GET",
                pinned,
                headers=headers,
                extensions={"sni_hostname": sni_host},
            ) as response:
                status = response.status_code
                if status == 304:
                    return FetchResult(
                        status=304,
                        body=None,
                        not_modified=True,
                        etag=response.headers.get("etag"),
                        last_modified=response.headers.get("last-modified"),
                    )
                if status == 429 or status >= 500:
                    return response
                if 300 <= status < 400:
                    raise FeedUnavailable("publisher answered with a redirect")
                if status == 404:
                    raise FeedNotFound("publisher answered HTTP 404")
                if status != 200:
                    raise FeedUnavailable(f"publisher answered HTTP {status}")
                declared = response.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > max_transfer_bytes:
                    raise FeedParseError("response exceeds the transfer size limit")
                return self._read(
                    response,
                    max_transfer_bytes=max_transfer_bytes,
                    max_decoded_bytes=max_decoded_bytes,
                    decode=decode,
                )

    def _read(
        self,
        response: httpx.Response,
        *,
        max_transfer_bytes: int,
        max_decoded_bytes: int,
        decode: Optional[str],
    ) -> FetchResult:
        encoding = (response.headers.get("content-encoding") or "identity").lower()
        if decode:
            kind = decode
            # A body served with Content-Encoding: gzip around a bz2 payload
            # would need two stages; refuse rather than guess.
            if encoding not in ("identity", ""):
                raise FeedParseError("unexpected content encoding for this file")
        elif encoding in ("gzip", "x-gzip"):
            kind = "gzip"
        elif encoding in ("identity", ""):
            kind = "identity"
        else:
            raise FeedParseError("unsupported content encoding")
        decoder = _BoundedDecoder(kind, max_decoded_bytes)
        parts = []
        transferred = 0
        try:
            for chunk in response.iter_raw(chunk_size=_CHUNK):
                transferred += len(chunk)
                if transferred > max_transfer_bytes:
                    raise FeedParseError("response exceeds the transfer size limit")
                out = decoder.feed(chunk)
                if out:
                    parts.append(out)
        except (zlib.error, OSError, EOFError, ValueError) as exc:
            raise FeedParseError("compressed content is corrupt") from exc
        decoder.finish()
        self.transferred_bytes += transferred
        return FetchResult(
            status=200,
            body=b"".join(parts),
            etag=response.headers.get("etag"),
            last_modified=response.headers.get("last-modified"),
            transferred_bytes=transferred,
            decoded_bytes=decoder.total,
        )
