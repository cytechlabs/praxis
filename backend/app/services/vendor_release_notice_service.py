"""Structured official vendor release notices (GitLab patch releases).

Source: the vendor's own patch release feed (Atom, one entry per patch release,
the rendered release post in each entry). A notice is read into the facts a host
assessment needs and nothing else: which releases it announces, for which
editions, and for each security fix the CVE, the severity, the editions the
vendor names and the affected version ranges.

The notice complements the vendor's CVE records, it does not replace them:

* **Corroboration, not discovery.** A CVE record says what is affected; the
  notice says which release the vendor shipped the fix in and, in its own
  words, which editions are affected. A fix claim needs both, and they must
  agree.
* **Prose is read narrowly.** The edition and the ranges are stated in a
  sentence, so they are read with a small grammar. Anything the grammar does not
  fully account for (a range written another way, two statements of the
  edition, several CVEs in one section) is stored flagged ``ambiguous`` and
  contributes nothing: ambiguity never counts as agreement and never as
  disagreement.
* **Bounded and hostile-input safe.** The feed is size bounded, parsed with
  declarations refused, and an entry that does not validate is reported and
  skipped, never half stored. Links must be https on the vendor's own hosts.
* **Operator triggered.** A document is imported by an operator, or the fixed
  official feed URL is fetched on request through the guarded fetcher. There is
  no schedule: the report shows when notices were last observed.
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.parsers.expat as expat
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from sqlalchemy import text as sql_text
from sqlalchemy.orm import Session

from ..db.models import VendorReleaseNotice
from .audit_event_service import emit

VENDOR_GITLAB = "gitlab"
OFFICIAL_FEED_URL = "https://docs.gitlab.com/releases/patch-releases.xml"
OFFICIAL_HOSTS = frozenset({"docs.gitlab.com", "about.gitlab.com"})
OFFICIAL_PATH_PREFIX = "/releases/"
ORIGIN_IMPORT = "import"
ORIGIN_FETCH = "fetch"
MAX_FEED_BYTES = 16 * 1024 * 1024
MAX_ENTRIES = 600
MAX_FIXES = 100
MAX_RANGES = 24
MAX_STATEMENT = 700
MAX_CLOCK_SKEW = timedelta(days=1)
# Bumped when the stored shape or its reading changes, so a notice seen again is
# stored again under the new reading.
NORMALIZATION = 1

AUDIT_IMPORTED = "vendor_release_notices.imported"

_VERSION = r"\d+(?:\.\d+){1,2}"
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_TITLE_VERSION = re.compile(r"\b(\d+\.\d+\.\d+)\b")
_SEVERITY = re.compile(r"\b(critical|high|medium|low)\s+severity\b", re.I)
_CVSS = re.compile(r",\s*(\d{1,2}\.\d)\)")
_BOTH = re.compile(
    r"\bGitLab\s+(?:CE\s*/\s*EE|EE\s*/\s*CE|CE\s+and\s+EE|EE\s+and\s+CE|"
    r"Community\s+Edition\s+and\s+Enterprise\s+Edition|"
    r"Enterprise\s+Edition\s+and\s+Community\s+Edition)\b",
    re.I,
)
_EE_ONLY = re.compile(r"\bGitLab\s+(?:EE|Enterprise\s+Edition)\b", re.I)
_CE_ONLY = re.compile(r"\bGitLab\s+(?:CE|Community\s+Edition)\b", re.I)
_PAIR = re.compile(
    rf"(?:starting\s+)?from\s+(?P<from>{_VERSION})\s*,?\s*(?:prior(?:\s+to)?|before)"
    rf"\s+(?P<before>{_VERSION})",
    re.I,
)
_BARE = re.compile(rf"(?:prior(?:\s+to)?|before)\s+(?P<before>{_VERSION})", re.I)
_QUALIFIER = re.compile(
    r"\b(through|including|until|up\s+to|only|except|excluding|and\s+later)\b", re.I
)
_RELEASED = (
    r"we\s+released\s+versions?\s+(?P<versions>[\d.,\s]+(?:and\s+[\d.]+)?)\s*for\s+"
)
_RELEASED_FOR = re.compile(_RELEASED + r"GitLab\s+(?P<editions>[^.]*?)\.(?:\s|$)", re.I)
_RELEASED_VERSIONS = re.compile(_RELEASED, re.I)


class NoticeError(ValueError):
    """A document that is not a usable notice feed."""


class OfflineMode(RuntimeError):
    """The deployment is in offline mode, so nothing is retrieved."""


@dataclass
class NoticePayload:  # pylint: disable=too-many-instance-attributes
    """One validated notice, ready to store."""

    notice_id: str
    title: str
    url: str
    published_at: datetime
    effective_at: datetime
    revision: Optional[str]
    versions: List[str]
    editions: List[str]
    fixes: List[Dict[str, Any]]
    digest: str


@dataclass
class ParsedFeed:
    notices: List[NoticePayload] = field(default_factory=list)
    errors: List[Dict[str, str]] = field(default_factory=list)


# -- the Atom document ---------------------------------------------------------


def _refuse_declaration(*_args: Any) -> None:
    raise NoticeError("the document declares a DTD or an entity, which is refused")


_ENTRY_FIELDS = ("id", "title", "published", "updated", "content")


class _AtomEntries:
    """Parser handlers that collect the ``<entry>`` elements of an Atom feed."""

    def __init__(self) -> None:
        self.entries: List[Dict[str, Any]] = []
        self.text: List[str] = []
        self._stack: List[str] = []
        self._current: Dict[str, Any] = {}

    def start(self, name: str, attrs: Dict[str, str]) -> None:
        local = name.rsplit("}", 1)[-1] if "}" in name else name
        self._stack.append(local)
        self.text.clear()
        if local == "entry" and len(self._stack) == 2:
            self._current = {"links": []}
        elif local == "link" and self._current and len(self._stack) == 3:
            self._current["links"].append(dict(attrs))

    def end(self, name: str) -> None:
        local = name.rsplit("}", 1)[-1] if "}" in name else name
        depth = len(self._stack)
        if self._current and depth == 3 and local in _ENTRY_FIELDS:
            self._current[local] = "".join(self.text)
        if local == "entry" and depth == 2 and self._current:
            self.entries.append(self._current)
            if len(self.entries) > MAX_ENTRIES:
                raise NoticeError("the feed has more entries than the bound")
            self._current = {}
        self._stack.pop()
        self.text.clear()


def _atom_entries(data: bytes) -> List[Dict[str, Any]]:
    """The ``<entry>`` elements of an Atom feed with the fields read from each.
    Declarations are refused, so no entity can be expanded."""
    if len(data) > MAX_FEED_BYTES:
        raise NoticeError("the feed is larger than the bound")
    collector = _AtomEntries()
    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.StartDoctypeDeclHandler = _refuse_declaration
    parser.EntityDeclHandler = _refuse_declaration
    parser.ExternalEntityRefHandler = _refuse_declaration
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.StartElementHandler = collector.start
    parser.EndElementHandler = collector.end
    parser.CharacterDataHandler = collector.text.append
    try:
        parser.Parse(data, True)
    except expat.ExpatError as exc:
        raise NoticeError(f"the document is not well formed XML ({exc})") from exc
    return collector.entries


# -- the rendered release post --------------------------------------------------


class _Blocks(HTMLParser):
    """The headings and paragraphs of a rendered release post, in order, with
    links and inline markup flattened to their text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.blocks: List[Tuple[str, str]] = []
        self._tag: Optional[str] = None
        self._buf: List[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: Any) -> None:  # noqa: ARG002
        if tag in ("script", "style"):
            self._skip += 1
        elif tag in ("h2", "h3", "h4", "p", "li", "td"):
            self._flush()
            self._tag = tag

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style"):
            self._skip = max(0, self._skip - 1)
        elif tag in ("h2", "h3", "h4", "p", "li", "td"):
            self._flush()

    def handle_data(self, data: str) -> None:
        if self._tag and not self._skip:
            self._buf.append(data)

    def _flush(self) -> None:
        if self._tag:
            text = " ".join("".join(self._buf).split())
            if text:
                self.blocks.append((self._tag, text))
        self._tag = None
        self._buf = []

    def close(self) -> None:
        super().close()
        self._flush()


def _sections(content: str) -> List[Tuple[str, List[str]]]:
    """``[(heading, [paragraph, ...])]`` for each ``h3`` under the security
    fixes ``h2``, in order. The table of fixes and the recommendations are not
    fixes."""
    parser = _Blocks()
    parser.feed(content)
    parser.close()
    out: List[Tuple[str, List[str]]] = []
    in_security = False
    current: Optional[Tuple[str, List[str]]] = None
    for tag, text in parser.blocks:
        if tag == "h2":
            in_security = text.strip().lower() in ("security fixes", "security fix")
            current = None
        elif tag == "h3" and in_security:
            if text.lower().startswith("table of"):
                current = None
            else:
                current = (text, [])
                out.append(current)
        elif tag in ("p", "li") and current is not None:
            current[1].append(text)
    return out


def _scope_sentence(text: str) -> Optional[str]:
    """The sentence that states what is affected, from ``affecting`` to its end.
    A period inside a version is followed by a digit, a sentence end is not."""
    start = re.search(r"\baffect(?:ing|s)\b", text, re.I)
    if not start:
        return None
    rest = text[start.start() :]
    end = re.search(r"\.(?=\s|$)", rest)
    return rest[: end.start()] if end else rest


def _editions(text: str, scope_start: int) -> Tuple[Optional[List[str]], bool]:
    """``(editions, ambiguous)`` from the statement before ``affecting``."""
    head = text[:scope_start]
    both = bool(_BOTH.search(head))
    rest = _BOTH.sub(" ", head)
    ee = bool(_EE_ONLY.search(rest))
    ce = bool(_CE_ONLY.search(rest))
    if both and not (ee or ce):
        return ["ce", "ee"], False
    if both:
        return None, True
    if ee and ce:
        return None, True
    if ee:
        return ["ee"], False
    if ce:
        return ["ce"], False
    return None, False


def _ranges(scope: str) -> Tuple[List[Dict[str, Optional[str]]], bool]:
    """``(ranges, ambiguous)``: ``from`` inclusive, ``before`` exclusive, from
    None meaning every earlier release. Text the grammar does not account for
    makes the whole statement ambiguous."""
    found: List[Dict[str, Optional[str]]] = []
    remainder = scope
    for match in _PAIR.finditer(scope):
        found.append({"from": match.group("from"), "before": match.group("before")})
    remainder = _PAIR.sub(" ", remainder)
    for match in _BARE.finditer(remainder):
        found.append({"from": None, "before": match.group("before")})
    remainder = _BARE.sub(" ", remainder)
    ambiguous = bool(re.search(r"\d+\.\d+", remainder)) or bool(
        _QUALIFIER.search(scope)
    )
    if len(found) > MAX_RANGES:
        return found[:MAX_RANGES], True
    return found, ambiguous


def _fix(heading: str, paragraphs: Sequence[str]) -> List[Dict[str, Any]]:
    text = " ".join(paragraphs)
    cves = list(dict.fromkeys(_CVE.findall(text)))
    if not cves:
        return []
    scope = _scope_sentence(text)
    start = re.search(r"\baffect(?:ing|s)\b", text, re.I)
    editions, editions_ambiguous = (
        _editions(text, start.start()) if start else (None, False)
    )
    parsed, range_ambiguous = _ranges(scope) if scope else ([], False)
    severity = _SEVERITY.search(text)
    cvss = _CVSS.search(text)
    shared = len(cves) > 1
    out = []
    for cve in cves:
        out.append(
            {
                "cve_id": cve,
                "title": heading[:300],
                "severity": severity.group(1).lower() if severity else None,
                "cvss": cvss.group(1) if cvss else None,
                "editions": editions,
                "ranges": parsed,
                "ranges_complete": bool(parsed) and not range_ambiguous,
                "ambiguous": shared
                or editions_ambiguous
                or range_ambiguous
                or not scope,
                "statement": (scope or "")[:MAX_STATEMENT],
            }
        )
    return out


def _released_editions(content_text: str) -> List[str]:
    match = _RELEASED_FOR.search(content_text)
    if not match:
        return []
    named = match.group("editions")
    both = bool(_BOTH.search("GitLab " + named)) or (
        re.search(r"\bCommunity\b|\bCE\b", named)
        and re.search(r"\bEnterprise\b|\bEE\b", named)
    )
    if both:
        return ["ce", "ee"]
    if re.search(r"\bEnterprise\b|\bEE\b", named):
        return ["ee"]
    if re.search(r"\bCommunity\b|\bCE\b", named):
        return ["ce"]
    return []


def _timestamp(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _official_link(links: Iterable[Dict[str, str]]) -> Optional[str]:
    for link in links:
        if (link.get("rel") or "alternate") != "alternate":
            continue
        href = (link.get("href") or "").strip()
        parts = urlsplit(href)
        if (
            parts.scheme == "https"
            and parts.hostname in OFFICIAL_HOSTS
            and parts.port is None
            and not parts.username
            and parts.path.startswith(OFFICIAL_PATH_PREFIX)
            and len(href) <= 1024
        ):
            return href
    return None


def _entry_identity(entry: Dict[str, Any]) -> Tuple[str, str]:
    """The entry's identifier and its link to the vendor's own pages."""
    notice_id = (entry.get("id") or "").strip()
    if not notice_id or len(notice_id) > 512:
        raise NoticeError("the entry has no usable identifier")
    url = _official_link(entry.get("links") or [])
    if url is None:
        raise NoticeError("the entry does not link to the vendor's own release pages")
    return notice_id, url


def _named_versions(title: str, flat: str) -> List[str]:
    """The releases the entry's title and release sentence name."""
    titled = list(dict.fromkeys(_TITLE_VERSION.findall(title)))
    sentence = _RELEASED_VERSIONS.search(flat)
    stated = (
        list(dict.fromkeys(_TITLE_VERSION.findall(sentence.group("versions"))))
        if sentence
        else []
    )
    # A release the title and the sentence both name is certain; when they
    # differ only the versions both name are kept.
    if titled and stated:
        versions = [v for v in titled if v in stated]
    else:
        versions = titled or stated
    if not versions:
        raise NoticeError("the entry names no released version")
    return versions


def _security_fixes(content: str) -> List[Dict[str, Any]]:
    fixes: List[Dict[str, Any]] = []
    for heading, paragraphs in _sections(content):
        fixes.extend(_fix(heading, paragraphs))
    if len(fixes) > MAX_FIXES:
        raise NoticeError("the entry has more security fixes than the bound")
    return fixes


def _entry_dates(
    entry: Dict[str, Any], now: Optional[datetime]
) -> Tuple[datetime, datetime, str]:
    """``(published, effective, revision text)``. Missing, invalid and future
    dates are refused."""
    published = _timestamp(entry.get("published"))
    if published is None:
        raise NoticeError("the entry has no valid publication date")
    revision_text = (entry.get("updated") or "").strip()
    revised = _timestamp(revision_text) if revision_text else None
    if revision_text and revised is None:
        raise NoticeError("the entry has an invalid revision date")
    horizon = (now or datetime.utcnow()) + MAX_CLOCK_SKEW
    effective = max(published, revised) if revised else published
    if effective > horizon:
        raise NoticeError("the entry is dated in the future")
    return published, effective, revision_text


def _payload(entry: Dict[str, Any], now: Optional[datetime] = None) -> NoticePayload:
    notice_id, url = _entry_identity(entry)
    title = " ".join((entry.get("title") or "").split())[:512]
    body = _Blocks()
    body.feed(entry.get("content") or "")
    body.close()
    flat = " ".join(text for _tag, text in body.blocks)
    versions = _named_versions(title, flat)
    fixes = _security_fixes(entry.get("content") or "")
    published, effective, revision_text = _entry_dates(entry, now)
    editions = _released_editions(flat)
    body_digest = json.dumps(
        {
            "normalization": NORMALIZATION,
            "title": title,
            "url": url,
            "published": published.isoformat(),
            "versions": versions,
            "editions": editions,
            "fixes": fixes,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return NoticePayload(
        notice_id=notice_id,
        title=title,
        url=url,
        published_at=published,
        effective_at=effective,
        revision=revision_text[:64] or None,
        versions=versions,
        editions=editions,
        fixes=fixes,
        digest=hashlib.sha256(body_digest.encode("utf-8")).hexdigest(),
    )


def parse_feed(data: bytes, now: Optional[datetime] = None) -> ParsedFeed:
    """Every entry of an Atom feed that validates; the rest are reported."""
    parsed = ParsedFeed()
    entries = _atom_entries(data)
    if not entries:
        raise NoticeError("the document has no entries")
    seen = set()
    for entry in entries:
        try:
            payload = _payload(entry, now)
        except NoticeError as exc:
            parsed.errors.append(
                {"entry": (entry.get("id") or "")[:200], "error": str(exc)}
            )
            continue
        if payload.notice_id in seen:
            parsed.errors.append(
                {"entry": payload.notice_id[:200], "error": "the entry repeats an id"}
            )
            continue
        seen.add(payload.notice_id)
        parsed.notices.append(payload)
    return parsed


# -- storage ---------------------------------------------------------------------


def authoritative(origin: Optional[str]) -> bool:
    """Only a notice retrieved by Praxis from the vendor's own address is the
    publisher's statement. A document an operator supplies is unsigned and could
    be anything, so it is kept and shown but never corroborates a fix."""
    return origin == ORIGIN_FETCH


def _replaces(row: VendorReleaseNotice, payload: NoticePayload, origin: str) -> bool:
    """Whether a different reading of a stored notice replaces it. A retrieved
    notice always replaces an unsigned import of the same notice; otherwise the
    new one must not be dated before the stored one."""
    if authoritative(origin) and not authoritative(row.origin):
        return True
    return payload.effective_at >= row.effective_at


def _serialize_writes(db: Session) -> None:
    """One writer at a time for the notice table, held to the end of the
    transaction, so two loads of the same notice cannot interleave their reads
    and writes. The unique key is the backstop."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(
            sql_text("SELECT pg_advisory_xact_lock(hashtext('vendor_release_notices'))")
        )


def _assign(row: VendorReleaseNotice, payload: NoticePayload, origin: str) -> None:
    row.title = payload.title
    row.url = payload.url
    row.published_at = payload.published_at
    row.effective_at = payload.effective_at
    row.revision = payload.revision
    row.versions = payload.versions
    row.editions = payload.editions
    row.fixes = payload.fixes
    row.digest = payload.digest
    row.origin = origin


def store_notices(
    db: Session, parsed: ParsedFeed, *, origin: str, observed: datetime
) -> Dict[str, int]:
    """Write parsed notices under the writer lock. A repeated notice is a no-op;
    an unsigned import never creates a retrieved notice's replacement; a stored
    notice is replaced only by one not dated before it."""
    _serialize_writes(db)
    counts = {
        "imported": 0,
        "refreshed": 0,
        "unchanged": 0,
        "stale": 0,
        "protected": 0,
    }
    existing = {
        r.notice_id: r
        for r in db.query(VendorReleaseNotice).filter_by(vendor=VENDOR_GITLAB)
    }
    for payload in parsed.notices:
        row = existing.get(payload.notice_id)
        if row is None:
            row = VendorReleaseNotice(
                vendor=VENDOR_GITLAB,
                notice_id=payload.notice_id,
                observed_at=observed,
            )
            _assign(row, payload, origin)
            db.add(row)
            counts["imported"] += 1
        elif authoritative(row.origin) and not authoritative(origin):
            counts["protected"] += 1
        elif row.digest == payload.digest:
            row.observed_at = observed
            if authoritative(origin) and not authoritative(row.origin):
                row.origin = origin
                counts["refreshed"] += 1
            else:
                counts["unchanged"] += 1
        elif _replaces(row, payload, origin):
            _assign(row, payload, origin)
            row.observed_at = observed
            counts["refreshed"] += 1
        else:
            counts["stale"] += 1
    db.flush()
    return counts


def import_feed(
    db: Session,
    data: bytes,
    *,
    origin: str,
    actor: Dict[str, Any],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Store the notices of an Atom feed and audit the load. An entry that does
    not validate, including one with a missing or invalid date, is reported and
    skipped."""
    observed = now or datetime.utcnow()
    parsed = parse_feed(data, observed)
    counts = store_notices(db, parsed, origin=origin, observed=observed)
    emit(
        db,
        action=AUDIT_IMPORTED,
        outcome="success",
        actor_user_id=actor.get("user_id"),
        actor_username=actor.get("username"),
        actor_ip=actor.get("ip"),
        target_kind="vendor_release_notices",
        target_id=VENDOR_GITLAB,
        context={
            "vendor": VENDOR_GITLAB,
            "origin": origin,
            **counts,
            "skipped": len(parsed.errors),
        },
    )
    return {**counts, "errors": parsed.errors}


def fetch_official_feed(fetcher: Any = None) -> bytes:
    """The vendor's patch release feed, through the guarded fetcher: validated
    address, no redirects, bounded bytes. The URL is the fixed official one."""
    from .advisory_feeds.common import (  # pylint: disable=import-outside-toplevel
        allow_private_targets,
        is_offline_mode,
    )
    from .advisory_feeds.fetcher import (  # pylint: disable=import-outside-toplevel
        Fetcher,
    )

    if is_offline_mode():
        raise OfflineMode("offline mode is on; import the notices from a file instead")
    client = fetcher or Fetcher(allow_private=allow_private_targets())
    result = client.get(
        OFFICIAL_FEED_URL,
        max_transfer_bytes=MAX_FEED_BYTES,
        max_decoded_bytes=MAX_FEED_BYTES,
    )
    if result.body is None:
        raise NoticeError("the vendor feed returned no document")
    return result.body


# -- reading ---------------------------------------------------------------------


def _series_key(version: str) -> Tuple[int, ...]:
    parts = [int(p) for p in version.split(".")]
    return tuple(parts + [0] * (3 - len(parts)))[:3]


def in_ranges(ranges_: Sequence[Dict[str, Optional[str]]], version: str) -> bool:
    """Whether ``version`` is inside any ``[from, before)`` range."""
    value = _series_key(version)
    for item in ranges_:
        lower = _series_key(item["from"]) if item.get("from") else None
        upper = _series_key(item["before"]) if item.get("before") else None
        if upper is None:
            continue
        if (lower is None or value >= lower) and value < upper:
            return True
    return False


def _held(db: Session) -> List[VendorReleaseNotice]:
    """The notices that may corroborate a fix: those retrieved from the vendor,
    newest first. Unsigned imports are never among them."""
    return (
        db.query(VendorReleaseNotice)
        .filter_by(vendor=VENDOR_GITLAB, origin=ORIGIN_FETCH)
        .order_by(VendorReleaseNotice.effective_at.desc())
        .all()
    )


def summary(db: Session) -> Dict[str, Any]:
    """What is held: how many retrieved notices (the only ones that count), the
    newest by publication, when they were last observed, and how many unsigned
    imports are stored but not used. Shown so an operator can see how current
    the release evidence is."""
    rows = _held(db)
    unverified = (
        db.query(VendorReleaseNotice)
        .filter(
            VendorReleaseNotice.vendor == VENDOR_GITLAB,
            VendorReleaseNotice.origin != ORIGIN_FETCH,
        )
        .count()
    )
    if not rows:
        return {
            "count": 0,
            "unverified_imports": unverified,
            "newest_published": None,
            "last_observed": None,
        }
    return {
        "count": len(rows),
        "unverified_imports": unverified,
        "newest_published": max(r.published_at for r in rows).isoformat() + "Z",
        "last_observed": max(r.observed_at for r in rows).isoformat() + "Z",
    }


def released_in(
    db: Session, upstream_version: str, edition_id: str
) -> Optional[Dict[str, Any]]:
    """The newest retrieved notice that announces ``upstream_version`` for
    ``edition_id``, or None. A notice that does not say which editions it
    announces for is not evidence for either."""
    for row in _held(db):
        if upstream_version in (row.versions or []) and edition_id in (
            row.editions or []
        ):
            return meta(row)
    return None


def meta(row: VendorReleaseNotice) -> Dict[str, Any]:
    """The facts about a notice that are safe to show beside a result."""
    return {
        "title": row.title,
        "url": row.url,
        "published": row.published_at.isoformat() + "Z",
    }


def fixes_by_cve(
    db: Session, cve_ids: Optional[Iterable[str]] = None
) -> Dict[str, Dict[str, Any]]:
    """For each CVE a retrieved notice names (or only ``cve_ids``), the vendor's
    statement about it, with the versions the notice announces.

    A CVE named by several notices keeps the newest notice's statement, and is
    flagged ambiguous when another notice states a different edition or range,
    since the two cannot both be right and neither is preferred."""
    wanted = None if cve_ids is None else set(cve_ids)
    if wanted is not None and not wanted:
        return {}
    found: Dict[str, Dict[str, Any]] = {}
    for row in _held(db):
        for item in row.fixes or []:
            cve = item.get("cve_id")
            if not cve or (wanted is not None and cve not in wanted):
                continue
            entry = {**item, "notice": meta(row), "notice_versions": row.versions}
            if cve not in found:
                found[cve] = entry
                continue
            first = found[cve]
            if (first.get("editions"), first.get("ranges")) != (
                entry.get("editions"),
                entry.get("ranges"),
            ):
                first["ambiguous"] = True
    return found
