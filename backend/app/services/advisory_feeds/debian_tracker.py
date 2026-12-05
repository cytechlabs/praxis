"""Debian Security Tracker adapter.

Source: ``https://security-tracker.debian.org/tracker/data/json``. The document
maps ``source package -> CVE -> {description, scope, releases}`` where each
release carries ``status`` (``resolved``, ``open`` or ``undetermined``), the
``fixed_version`` for a resolved status and an ``urgency``.

Mapping into the advisory model:

* One advisory per CVE (``source_advisory_id`` is the CVE identifier), merging
  every source package the tracker lists for it.
* Targets are ``source`` packages. A host's binary packages are joined through
  the source package recorded in its inventory, never by guessing that binary
  and source names agree.
* ``resolved`` with a real fixed version is a vendor ``fixed`` target.
  ``open`` is a vendor-confirmed ``affected`` target with no published fix.
  ``undetermined`` and ``resolved`` with fixed version ``0`` (never affected)
  produce no target, so a host is neither flagged nor cleared by them.
* The tracker does not say whether a release fix is a backport, so none is
  claimed. The unstable (``sid``) fix version is kept as evidence so an operator
  can compare it with the release fix.
* A CVE that is still open is always followed. When the tracker later records its
  fix, the fix is received even if the CVE is older than the history cutoff that
  limits how many already-resolved CVEs are imported. The advisory carries a
  ``tracked`` marker from then on, so it is retained by every later snapshot
  while the tracker still publishes it, not only while it is open.

The 90 MB document is parsed member by member so only one source package entry
is materialized at a time.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import AbstractSet, Any, Dict, Iterator, List, Optional, Tuple

from ..patch_advisory_service import (
    ADVISORY_CLASS_SECURITY,
    DISTRO_FAMILY_DEBIAN,
    SOURCE_KIND_DEBIAN_SECURITY,
    CanonicalAdvisoryPayload,
    PatchAdvisoryError,
    _validate_payload,
    normalize_severity,
)
from .common import (
    MAX_DEBIAN_DECODED_BYTES,
    MAX_DEBIAN_TRANSFER_BYTES,
    FeedBatch,
    FeedParseError,
    FeedPlan,
    bounded_text,
    parse_utc,
)
from .fetcher import Fetcher

DEFAULT_URL = "https://security-tracker.debian.org/tracker/data/json"
DEFAULT_RELEASES = ("bookworm", "trixie")
SKIPPED_URGENCIES = frozenset({"unimportant", "end-of-life"})
_CVE_YEAR = re.compile(r"^CVE-(\d{4})-")
_URGENCY_RANK = {"high": 3, "medium": 2, "low": 1}
_URL_RE = re.compile(r"^https?://[^\s]+$")


def default_scope(now: Optional[datetime] = None) -> Dict[str, Any]:
    year = (now or datetime.utcnow()).year
    return {
        "releases": list(DEFAULT_RELEASES),
        "options": {"resolved_since_year": year - 2},
    }


def _skip_ws(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] in " \t\r\n":
        i += 1
    return i


def iter_source_packages(text: str) -> Iterator[Tuple[str, Dict[str, Any]]]:
    """Yield ``(source_package, {cve: entry})`` from the tracker document one
    member at a time."""
    decoder = json.JSONDecoder()
    n = len(text)
    try:
        i = _skip_ws(text, 0)
        if i >= n or text[i] != "{":
            raise FeedParseError("Debian tracker document is not a JSON object")
        i += 1
        while True:
            i = _skip_ws(text, i)
            if i >= n:
                raise FeedParseError("Debian tracker document is truncated")
            if text[i] == "}":
                if text[i + 1 :].strip():
                    raise FeedParseError("Debian tracker document has trailing data")
                return
            key, i = decoder.raw_decode(text, i)
            i = _skip_ws(text, i)
            if i >= n or text[i] != ":":
                raise FeedParseError("Debian tracker document is malformed")
            i = _skip_ws(text, i + 1)
            value, i = decoder.raw_decode(text, i)
            if not isinstance(key, str) or not isinstance(value, dict):
                raise FeedParseError("Debian tracker member has an unexpected shape")
            yield key, value
            i = _skip_ws(text, i)
            if i < n and text[i] == ",":
                i += 1
    except json.JSONDecodeError as exc:
        raise FeedParseError("Debian tracker document is not valid JSON") from exc


def _target_evidence(
    source: str,
    info: Dict[str, Any],
    status: str,
    urgency: str,
    sid_fixed: Optional[str],
) -> Dict[str, Any]:
    evidence: Dict[str, Any] = {
        "publisher": "debian-security-tracker",
        "source_package": source,
        "status": status,
        "urgency": urgency or None,
        "unstable_fixed_version": sid_fixed if sid_fixed != "0" else None,
    }
    if info.get("nodsa"):
        evidence["nodsa"] = str(info["nodsa"])[:200]
    if info.get("nodsa_reason"):
        evidence["nodsa_reason"] = str(info["nodsa_reason"])[:200]
    return evidence


def _source_target(
    source: str,
    release: str,
    fixed: Optional[str],
    vendor_state: str,
    evidence: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "distro_id": "debian",
        "distro_release": release,
        "package_name": source,
        "package_kind": "source",
        "arch": "",
        "fixed_version": fixed,
        "vendor_state": vendor_state,
        "backport": None,
        "evidence": evidence,
    }


def _resolved_before_scope(
    cve_year: Optional[int], resolved_since_year: Optional[int]
) -> bool:
    return (
        resolved_since_year is not None
        and cve_year is not None
        and cve_year < resolved_since_year
    )


def _release_target(
    source: str,
    release: str,
    info: Dict[str, Any],
    sid_fixed: Optional[str],
    *,
    cve_year: Optional[int],
    resolved_since_year: Optional[int],
    tracked_open: bool = False,
) -> Optional[Dict[str, Any]]:
    status = str(info.get("status") or "").lower()
    urgency = str(info.get("urgency") or "").lower()
    evidence = _target_evidence(source, info, status, urgency, sid_fixed)
    if status == "open":
        if urgency in SKIPPED_URGENCIES:
            return None
        return _source_target(source, release, None, "affected", evidence)
    if status == "resolved":
        fixed = str(info.get("fixed_version") or "").strip()
        if not fixed or fixed == "0":
            return None
        if not tracked_open and _resolved_before_scope(cve_year, resolved_since_year):
            return None
        return _source_target(source, release, fixed, "fixed", evidence)
    return None


def _cve_targets(
    source: str,
    cve: str,
    entry: Any,
    wanted: AbstractSet[str],
    since_year: Optional[int],
    tracked: bool,
) -> List[Dict[str, Any]]:
    """The targets one source package entry contributes to ``cve``."""
    if not isinstance(entry, dict) or not str(cve).startswith("CVE-"):
        return []
    rels = entry.get("releases")
    if not isinstance(rels, dict):
        return []
    year_match = _CVE_YEAR.match(cve)
    cve_year = int(year_match.group(1)) if year_match else None
    sid = rels.get("sid") if isinstance(rels.get("sid"), dict) else {}
    sid_fixed = str(sid.get("fixed_version") or "") or None
    targets: List[Dict[str, Any]] = []
    for release in wanted:
        info = rels.get(release)
        if not isinstance(info, dict):
            continue
        target = _release_target(
            source,
            release,
            info,
            sid_fixed,
            cve_year=cve_year,
            resolved_since_year=since_year,
            tracked_open=tracked,
        )
        if target is not None:
            targets.append(target)
    return targets


def _add_source(
    slot: Dict[str, Any],
    source: str,
    entry: Dict[str, Any],
    targets: List[Dict[str, Any]],
) -> None:
    slot["targets"].extend(targets)
    slot["sources"][source] = {
        "scope": entry.get("scope"),
        "releases": {
            t["distro_release"]: {
                "status": t["evidence"]["status"],
                "fixed_version": t["fixed_version"],
                "urgency": t["evidence"]["urgency"],
            }
            for t in targets
        },
    }
    if slot["description"] is None:
        slot["description"] = bounded_text(entry.get("description"))


def _group_by_cve(
    text: str,
    wanted: AbstractSet[str],
    since_year: Optional[int],
    tracked_open: AbstractSet[str],
) -> Dict[str, Dict[str, Any]]:
    per_cve: Dict[str, Dict[str, Any]] = {}
    seen_packages = 0
    for source, cves in iter_source_packages(text):
        seen_packages += 1
        for cve, entry in cves.items():
            targets = _cve_targets(
                source, cve, entry, wanted, since_year, cve in tracked_open
            )
            if not targets:
                continue
            slot = per_cve.setdefault(
                cve, {"targets": [], "sources": {}, "description": None}
            )
            _add_source(slot, source, entry, targets)
    if seen_packages == 0:
        raise FeedParseError("Debian tracker document lists no packages")
    return per_cve


def _advisory_payload(
    cve: str, slot: Dict[str, Any], tracked_open: AbstractSet[str]
) -> CanonicalAdvisoryPayload:
    severity = _max_urgency(slot["targets"])
    sources = sorted(slot["sources"])
    title = f"{cve} ({', '.join(sources[:4])}{', ...' if len(sources) > 4 else ''})"
    return CanonicalAdvisoryPayload(
        source_kind=SOURCE_KIND_DEBIAN_SECURITY,
        source_advisory_id=cve,
        advisory_class=ADVISORY_CLASS_SECURITY,
        severity=severity,
        title=title[:512],
        summary=slot["description"],
        distro_family=DISTRO_FAMILY_DEBIAN,
        cve_ids=[cve],
        external_refs=[f"https://security-tracker.debian.org/tracker/{cve}"],
        raw=_raw(cve, slot, tracked_open),
        fixed_packages=_dedupe_targets(slot["targets"]),
        origin="feed",
    )


def collect_advisories(
    text: str,
    scope: Dict[str, Any],
    tracked_open: AbstractSet[str] = frozenset(),
) -> Tuple[List[CanonicalAdvisoryPayload], int, Dict[str, int]]:
    """Normalize a tracker document into canonical advisories.

    Returns ``(advisories, skipped, per_release_targets)``.
    """
    releases = [str(r) for r in (scope.get("releases") or DEFAULT_RELEASES)]
    options = scope.get("options") or {}
    since = options.get("resolved_since_year")
    since_year = int(since) if isinstance(since, int) else None
    per_cve = _group_by_cve(text, set(releases), since_year, tracked_open)

    advisories: List[CanonicalAdvisoryPayload] = []
    skipped = 0
    per_release: Dict[str, int] = {r: 0 for r in releases}
    for cve in sorted(per_cve):
        payload = _advisory_payload(cve, per_cve[cve], tracked_open)
        try:
            _validate_payload(payload)
        except PatchAdvisoryError:
            skipped += 1
            continue
        for target in payload.fixed_packages:
            per_release[target["distro_release"]] = (
                per_release.get(target["distro_release"], 0) + 1
            )
        advisories.append(payload)
    return advisories, skipped, per_release


def _raw(cve: str, slot: Dict[str, Any], tracked_open: AbstractSet[str]) -> Dict:
    raw: Dict[str, Any] = {"id": cve, "sources": slot["sources"]}
    if cve in tracked_open or any(
        t["vendor_state"] == "affected" for t in slot["targets"]
    ):
        raw["tracked"] = True
    return raw


def _max_urgency(targets: List[Dict[str, Any]]) -> str:
    best = "unknown"
    best_rank = 0
    for target in targets:
        urgency = target["evidence"].get("urgency") or ""
        rank = _URGENCY_RANK.get(urgency, 0)
        if rank > best_rank:
            best_rank = rank
            best = normalize_severity(urgency)
    return best


def _dedupe_targets(targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One target per (release, source package); a repeated pair keeps the
    entry that names a fix."""
    chosen: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for target in targets:
        key = (target["distro_release"], target["package_name"])
        current = chosen.get(key)
        if current is None or (
            current["fixed_version"] is None and target["fixed_version"] is not None
        ):
            chosen[key] = target
    return [chosen[k] for k in sorted(chosen)]


def build_plan(
    fetcher: Fetcher,
    scope: Dict[str, Any],
    validators: Dict[str, Dict[str, str]],
    tracked_open: AbstractSet[str] = frozenset(),
) -> FeedPlan:
    options = scope.get("options") or {}
    url = str(options.get("base_url") or DEFAULT_URL)
    if not _URL_RE.match(url):
        raise FeedParseError("configured Debian tracker URL is not valid")
    result = fetcher.get(
        url,
        max_transfer_bytes=MAX_DEBIAN_TRANSFER_BYTES,
        max_decoded_bytes=MAX_DEBIAN_DECODED_BYTES,
        validators=validators.get(url),
    )
    if result.not_modified:
        return FeedPlan(unchanged=True, bytes_fetched=0)
    try:
        text = (result.body or b"").decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FeedParseError("Debian tracker document is not valid UTF-8") from exc
    advisories, skipped, per_release = collect_advisories(text, scope, tracked_open)
    revision = result.etag or (result.last_modified or "")[:128] or None
    timestamp = parse_utc(result.last_modified)
    for advisory in advisories:
        advisory.source_revision = revision
    return FeedPlan(
        complete=True,
        batches=iter([FeedBatch(advisories=advisories, skipped=skipped)]),
        source_timestamp=timestamp,
        revision=revision[:128] if revision else None,
        validators={url: result.validators()},
        coverage={
            "releases": per_release,
            "resolved_since_year": (scope.get("options") or {}).get(
                "resolved_since_year"
            ),
        },
        bytes_fetched=result.transferred_bytes,
    )
