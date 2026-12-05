"""Credential handling for mirror upstream URLs.

A new upstream URL must be a plain ``scheme://host[:port]/path``. Userinfo,
query strings and fragments are refused because each can carry a credential.

Rows stored before that rule may still hold such a URL. They are never
rewritten: the stored value stays as it is, syncing from it is refused, and an
operator replaces it. Every helper here fails closed: a URL that cannot be
parsed is treated as carrying a credential. Nothing in this module writes to
disk or to the database.
"""

from __future__ import annotations

import re
from typing import NamedTuple, Optional
from urllib.parse import urlsplit

REDACTED = "REDACTED"

_URL_RE = re.compile(
    r"\A(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://"
    r"(?P<authority>[^/?#]*)"
    r"(?P<path>[^?#]*)"
    r"(?P<query>\?[^#]*)?"
    r"(?P<fragment>#.*)?\Z",
    re.DOTALL,
)
_SCHEME_RE = re.compile(r"\A([A-Za-z][A-Za-z0-9+.-]*)://")

_TEXT_USERINFO_RE = re.compile(r"(?<=://)[^\s/?#'\"<>]*@")
_TEXT_QUERY_RE = re.compile(r"(://[^\s?#'\"<>]*)([?#])[^\s'\"<>]+")


class _UrlParts(NamedTuple):
    scheme: str
    userinfo: Optional[str]
    hostport: str
    path: str
    query: Optional[str]
    fragment: Optional[str]


def _split(url: str) -> Optional[_UrlParts]:
    """Split ``url``, or return ``None`` if it is not unambiguously a URL
    with a host.
    """
    if any(c.isspace() or not c.isprintable() or c == "\\" for c in url):
        return None
    match = _URL_RE.match(url)
    if match is None:
        return None
    userinfo, at, hostport = match.group("authority").rpartition("@")
    query = match.group("query")
    fragment = match.group("fragment")
    # An "@" that only appears after "?" or "#" usually means an unencoded
    # delimiter inside a password, so the apparent host cannot be trusted.
    if not at and "@" in (query or "") + (fragment or ""):
        return None
    try:
        urlsplit(url)
        parsed = urlsplit(f"//{hostport}")
        parsed.port  # pylint: disable=pointless-statement
        if not parsed.hostname:
            return None
    except ValueError:
        return None
    return _UrlParts(
        scheme=match.group("scheme"),
        userinfo=userinfo if at else None,
        hostport=hostport,
        path=match.group("path"),
        query=query,
        fragment=fragment,
    )


def url_is_sensitive(url: Optional[str]) -> bool:
    """True when a stored URL carries, or may carry, a credential."""
    url = (url or "").strip()
    if not url:
        return False
    parts = _split(url)
    if parts is None:
        return True
    return any(v is not None for v in (parts.userinfo, parts.query, parts.fragment))


def new_url_problem(url: str) -> Optional[str]:
    """Why ``url`` may not be stored as a new upstream, or ``None``.

    The returned text never includes any part of the URL.
    """
    parts = _split(url)
    if parts is None:
        return (
            "upstream_url must be a valid URL with a host and no whitespace, "
            "control characters or backslashes"
        )
    if parts.userinfo is not None:
        return (
            "upstream_url must not contain embedded credentials "
            "(a user or password before the host)"
        )
    if parts.query is not None or parts.fragment is not None:
        return (
            "upstream_url must not contain a query string or fragment, "
            "which can carry credentials"
        )
    return None


def redact_url(url: Optional[str]) -> str:
    """The form of a stored URL that may be shown or logged."""
    url = (url or "").strip()
    if not url_is_sensitive(url):
        return url
    parts = _split(url)
    if parts is None:
        scheme = _SCHEME_RE.match(url)
        return f"{scheme.group(1)}://{REDACTED}" if scheme else REDACTED
    out = f"{parts.scheme}://"
    if parts.userinfo is not None:
        out += f"{REDACTED}@"
    out += parts.hostport + parts.path
    if parts.query is not None:
        out += f"?{REDACTED}"
    if parts.fragment is not None:
        out += f"#{REDACTED}"
    return out


def is_redaction_placeholder(url: str) -> bool:
    """True when ``url`` has the shape ``redact_url`` produces for a
    credential-bearing value. Such a string holds no secret and must never
    replace a stored URL.
    """
    if url == REDACTED:
        return True
    scheme = _SCHEME_RE.match(url)
    if scheme and url[scheme.end() :] == REDACTED:
        return True
    parts = _split(url)
    if parts is None:
        return False
    marked = [
        (parts.userinfo, REDACTED),
        (parts.query, f"?{REDACTED}"),
        (parts.fragment, f"#{REDACTED}"),
    ]
    present = [(value, marker) for value, marker in marked if value is not None]
    return bool(present) and all(value == marker for value, marker in present)


def redact_urls_in_text(text: str) -> str:
    """Remove userinfo, query strings and fragments from any URL in ``text``."""
    text = _TEXT_USERINFO_RE.sub(f"{REDACTED}@", text)
    return _TEXT_QUERY_RE.sub(rf"\1\2{REDACTED}", text)
