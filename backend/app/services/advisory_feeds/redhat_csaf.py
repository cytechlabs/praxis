"""Red Hat CSAF 2.0 advisory adapter.

Source: ``https://security.access.redhat.com/data/csaf/v2/advisories/``. The
directory publishes ``changes.csv`` (advisory path and last change time),
``deletions.csv`` (withdrawn advisories) and one CSAF document per advisory
(for example ``2024/rhsa-2024_2290.json``).

Mapping into the advisory model:

* One advisory per Red Hat advisory (``RHSA-2024:2290``).
* Only products whose CPE is ``enterprise_linux`` become targets: layered
  products, OpenShift images and the EUS/E4S/AUS/TUS streams are not matched
  to a standard RHEL host, and an advisory with no RHEL target is not stored.
* A target is a binary RPM with its fixed ``epoch:version-release`` and
  architecture, taken from the product's package URL. Source RPMs are skipped.
* The release is the stream's ``major.minor`` when the product id carries it
  (``AppStream-9.4.0.GA`` is ``9.4``), otherwise the major release.

Incremental refresh walks ``changes.csv`` oldest first from the persisted
cursor so an interrupted run resumes without skipping an advisory.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from ..package_version_compare import (
    SCHEME_RPM,
    InvalidPackageVersion,
    compare_versions,
)
from ..patch_advisory_service import (
    ADVISORY_CLASS_BUGFIX,
    ADVISORY_CLASS_ENHANCEMENT,
    ADVISORY_CLASS_OTHER,
    ADVISORY_CLASS_SECURITY,
    DISTRO_FAMILY_RHEL,
    SOURCE_KIND_REDHAT_UPDATEINFO,
    CanonicalAdvisoryPayload,
    PatchAdvisoryError,
    _validate_payload,
    normalize_severity,
)
from .common import (
    MAX_CSAF_DOCUMENT_BYTES,
    MAX_INDEX_BYTES,
    FeedBatch,
    FeedError,
    FeedNotFound,
    FeedParseError,
    FeedPlan,
    bounded_text,
    clean_cve_ids,
    parse_utc,
)
from .fetcher import Fetcher

DEFAULT_BASE_URL = "https://security.access.redhat.com/data/csaf/v2/advisories"
DEFAULT_RELEASES = ("8", "9", "10")
DEFAULT_TYPES = ("rhsa",)
DEFAULT_MAX_DOCUMENTS = 1000
HARD_MAX_DOCUMENTS = 5000
BATCH_SIZE = 25
MAX_DELETIONS_PER_RUN = 2000

_PATH_RE = re.compile(r"^(\d{4})/(rhsa|rhba|rhea)-(\d{4})_(\d{4,6})\.json$")
_ID_RE = re.compile(r"^RH[SBE]A-\d{4}:\d{4,6}$")
_RHEL_CPE = re.compile(r"^cpe:/[ao]:redhat:enterprise_linux:(\d+)(?:\.(\d+))?(?:::|$)")
_STREAM_MINOR = re.compile(r"(?:^|[-_])(\d+)\.(\d+)\.\d+")
_URL_RE = re.compile(r"^https?://[^\s]+$")
_CLASS_BY_PREFIX = {
    "RHSA": ADVISORY_CLASS_SECURITY,
    "RHBA": ADVISORY_CLASS_BUGFIX,
    "RHEA": ADVISORY_CLASS_ENHANCEMENT,
}


def default_scope(now: Optional[datetime] = None) -> Dict[str, Any]:
    year = (now or datetime.utcnow()).year
    return {
        "releases": list(DEFAULT_RELEASES),
        "options": {
            "since_year": year - 1,
            "types": list(DEFAULT_TYPES),
            "max_documents_per_run": DEFAULT_MAX_DOCUMENTS,
            "requests_per_second": 4,
        },
    }


def advisory_id_from_path(path: str) -> Optional[str]:
    match = _PATH_RE.match(path)
    if not match:
        return None
    return f"{match.group(2).upper()}-{match.group(1)}:{match.group(4)}"


def parse_index(data: bytes) -> List[Tuple[str, datetime]]:
    """Parse ``changes.csv`` or ``deletions.csv`` into ``(path, time)`` rows.
    Malformed rows are ignored; a file with no valid row is an error."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FeedParseError("Red Hat index is not valid UTF-8") from exc
    rows: List[Tuple[str, datetime]] = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2 or not _PATH_RE.match(row[0].strip()):
            continue
        when = parse_utc(row[1])
        if when is not None:
            rows.append((row[0].strip(), when))
    if not rows and data.strip():
        raise FeedParseError("Red Hat index contains no valid rows")
    return rows


# -- CSAF product tree ------------------------------------------------------


def _walk_branches(branches: Any, out: Dict[str, Dict[str, Any]]) -> None:
    if not isinstance(branches, list):
        return
    for branch in branches:
        if not isinstance(branch, dict):
            continue
        product = branch.get("product")
        if isinstance(product, dict) and product.get("product_id"):
            helper = product.get("product_identification_helper") or {}
            out[str(product["product_id"])] = {
                "cpe": helper.get("cpe") if isinstance(helper, dict) else None,
                "purl": helper.get("purl") if isinstance(helper, dict) else None,
            }
        _walk_branches(branch.get("branches"), out)


def _parse_purl(purl: str) -> Optional[Dict[str, Optional[str]]]:
    """``pkg:rpm/redhat/name@version-release?arch=x&epoch=n`` -> parts."""
    if not purl.startswith("pkg:rpm/"):
        return None
    parsed = urlparse(purl)
    path = unquote(parsed.path)
    # path is "rpm/redhat/name@version"; the scheme "pkg" is parsed as scheme
    tail = path.split("/", 2)
    if len(tail) < 3 or "@" not in tail[2]:
        return None
    name, _, version = tail[2].partition("@")
    query = parse_qs(parsed.query)
    arch = (query.get("arch") or [""])[0]
    epoch = (query.get("epoch") or ["0"])[0]
    module = (query.get("rpmmod") or [None])[0]
    if not name or not version or not arch:
        return None
    return {
        "name": name,
        "version": version,
        "arch": arch,
        "epoch": epoch if epoch.isdigit() else "0",
        "module": module,
    }


def _stream_release(product_id: str, cpe: str, majors: set) -> Optional[str]:
    cpe_match = _RHEL_CPE.match(cpe or "")
    if not cpe_match:
        return None
    major = cpe_match.group(1)
    if major not in majors:
        return None
    minor_match = _STREAM_MINOR.search(product_id)
    if minor_match and minor_match.group(1) == major:
        return f"{major}.{minor_match.group(2)}"
    if cpe_match.group(2):
        return f"{major}.{cpe_match.group(2)}"
    return major


def normalize_csaf(
    document: Dict[str, Any], scope: Dict[str, Any]
) -> Optional[CanonicalAdvisoryPayload]:
    """Normalize one CSAF document. Returns ``None`` when it has no standard
    RHEL package target (not an error: most Red Hat advisories are for other
    products). Raises ``FeedParseError`` for a document that is not a usable
    CSAF advisory."""
    if not isinstance(document, dict) or not isinstance(document.get("document"), dict):
        raise FeedParseError("not a CSAF document")
    doc = document["document"]
    tracking = doc.get("tracking") or {}
    advisory_id = str(tracking.get("id") or "")
    if not _ID_RE.match(advisory_id):
        raise FeedParseError("CSAF tracking id is not a Red Hat advisory id")
    if str(doc.get("csaf_version") or "") != "2.0":
        raise FeedParseError("unsupported CSAF version")
    if str(tracking.get("status") or "").lower() not in ("final", "interim"):
        return None

    majors = {
        str(r).split(".", maxsplit=1)[0]
        for r in (scope.get("releases") or DEFAULT_RELEASES)
    }
    tree = document.get("product_tree") or {}
    products: Dict[str, Dict[str, Any]] = {}
    _walk_branches(tree.get("branches"), products)
    streams: Dict[str, str] = {}
    for pid, info in products.items():
        release = _stream_release(pid, info.get("cpe") or "", majors)
        if release:
            streams[pid] = release
    if not streams:
        return None
    components: Dict[str, Tuple[str, str]] = {}
    for rel in tree.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        full = rel.get("full_product_name") or {}
        child = rel.get("product_reference")
        parent = rel.get("relates_to_product_reference")
        if full.get("product_id") and child and parent in streams:
            components[str(full["product_id"])] = (str(child), streams[parent])

    targets: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
    cves: List[str] = []
    for vuln in document.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        if vuln.get("cve"):
            cves.append(str(vuln["cve"]))
        status = vuln.get("product_status") or {}
        for state_key, vendor_state in (
            ("fixed", "fixed"),
            ("known_affected", "affected"),
        ):
            for entry in status.get(state_key) or []:
                resolved = components.get(str(entry))
                if resolved is None:
                    continue
                child, release = resolved
                purl = _parse_purl((products.get(child) or {}).get("purl") or "")
                if purl is None or purl["arch"] == "src":
                    continue
                _add_target(targets, release, purl, vendor_state)

    if not targets:
        return None

    prefix = advisory_id.split("-", 1)[0]
    summary = None
    for note in doc.get("notes") or []:
        if isinstance(note, dict) and note.get("category") in ("summary", "general"):
            summary = bounded_text(note.get("text"))
            if summary:
                break
    refs: List[str] = []
    for ref in doc.get("references") or []:
        if (
            isinstance(ref, dict)
            and ref.get("url")
            and str(ref["url"]).startswith("http")
        ):
            refs.append(str(ref["url"]))
        if len(refs) >= 20:
            break
    title = str(doc.get("title") or advisory_id)
    for lead in (
        "Red Hat Security Advisory: ",
        "Red Hat Bug Fix Advisory: ",
        "Red Hat Enhancement Advisory: ",
    ):
        if title.startswith(lead):
            title = title[len(lead) :]
    severity_text = (doc.get("aggregate_severity") or {}).get("text")
    version = str(tracking.get("version") or "")[:128] or None
    ordered = [targets[k] for k in sorted(targets)]
    payload = CanonicalAdvisoryPayload(
        source_kind=SOURCE_KIND_REDHAT_UPDATEINFO,
        source_advisory_id=advisory_id,
        advisory_class=_CLASS_BY_PREFIX.get(prefix, ADVISORY_CLASS_OTHER),
        severity=normalize_severity(severity_text),
        title=f"{advisory_id}: {title}"[:512],
        summary=summary,
        distro_family=DISTRO_FAMILY_RHEL,
        published_at=parse_utc(tracking.get("initial_release_date")),
        source_updated_at=parse_utc(tracking.get("current_release_date")),
        cve_ids=clean_cve_ids(cves) or None,
        external_refs=refs or None,
        raw={
            "id": advisory_id,
            "title": title,
            "version": version,
            "targets": [
                [
                    t["distro_release"],
                    t["package_name"],
                    t["arch"],
                    t["module"],
                    t["fixed_version"],
                ]
                for t in ordered
            ],
        },
        fixed_packages=ordered,
        origin="feed",
        source_revision=version,
    )
    try:
        _validate_payload(payload)
    except PatchAdvisoryError as exc:
        raise FeedParseError(f"CSAF advisory is not importable: {exc}") from exc
    return payload


def _module_key(module: Optional[str]) -> str:
    """``name:stream`` of an RPM module (``rpmmod`` is name:stream:version:...)."""
    if not module:
        return ""
    parts = module.split(":")
    return ":".join(parts[:2])[:128]


def _add_target(
    targets: Dict[Tuple[str, str, str, str], Dict[str, Any]],
    release: str,
    purl: Dict[str, Optional[str]],
    vendor_state: str,
) -> None:
    module = _module_key(purl.get("module"))
    key = (release, str(purl["name"]), str(purl["arch"]), module)
    fixed = f"{purl['epoch']}:{purl['version']}" if vendor_state == "fixed" else None
    current = targets.get(key)
    if current is not None:
        if vendor_state == "affected":
            return  # a fix for the same package and release always wins
        if current["fixed_version"] is not None and fixed is not None:
            try:
                if compare_versions(SCHEME_RPM, fixed, current["fixed_version"]) <= 0:
                    return
            except InvalidPackageVersion:
                return
    evidence: Dict[str, Any] = {"publisher": "redhat-csaf"}
    if module:
        evidence["module"] = module
    targets[key] = {
        "distro_id": "rhel",
        "distro_release": release,
        "package_name": str(purl["name"]),
        "package_kind": "binary",
        "arch": str(purl["arch"]),
        "module": module,
        "fixed_version": fixed,
        "vendor_state": vendor_state,
        "backport": None,
        "evidence": evidence,
    }


class FeedDocumentError(FeedError):
    """One advisory document could not be used. The refresh stops at it, keeps
    everything before it and retries it next time; it is never skipped."""


# -- refresh plan -----------------------------------------------------------

_Position = Tuple[datetime, str]


def _options(scope: Dict[str, Any]) -> Dict[str, Any]:
    return scope.get("options") or {}


def _position(cursor: Dict[str, Any], key: str) -> Optional[_Position]:
    when = parse_utc(cursor.get(f"{key}_at"))
    if when is None:
        return None
    return when, str(cursor.get(f"{key}_path") or "")


def _selected(
    rows: List[Tuple[str, datetime]],
    since_year: Optional[int],
    types: set,
    after: Optional[_Position],
) -> List[Tuple[str, datetime]]:
    """Index rows newer than the cursor position, oldest first. Ordering is by
    ``(time, path)`` so entries that share a timestamp still have one total
    order and a cursor can resume strictly after the last one processed."""
    chosen = []
    for path, when in rows:
        match = _PATH_RE.match(path)
        if not match:
            continue
        if since_year is not None and int(match.group(1)) < since_year:
            continue
        if match.group(2) not in types:
            continue
        if after is not None and (when, path) <= after:
            continue
        chosen.append((path, when))
    chosen.sort(key=lambda r: (r[1], r[0]))
    return chosen


def build_plan(
    fetcher: Fetcher,
    scope: Dict[str, Any],
    validators: Dict[str, Dict[str, str]],
    cursor: Optional[Dict[str, Any]],
) -> FeedPlan:
    options = _options(scope)
    base = str(options.get("base_url") or DEFAULT_BASE_URL).rstrip("/")
    if not _URL_RE.match(base):
        raise FeedParseError("configured Red Hat CSAF URL is not valid")
    since_year = options.get("since_year")
    since_year = int(since_year) if isinstance(since_year, int) else None
    types = {str(t).lower() for t in (options.get("types") or DEFAULT_TYPES)}
    limit = max(
        1,
        min(
            int(options.get("max_documents_per_run") or DEFAULT_MAX_DOCUMENTS),
            HARD_MAX_DOCUMENTS,
        ),
    )
    cursor = dict(cursor or {})
    changes_after = _position(cursor, "changes")
    deletions_after = _position(cursor, "deletions")
    backlog = int(cursor.get("backlog") or 0) + int(
        cursor.get("deletions_backlog") or 0
    )

    # A pending backlog means the indexes must be re-read even if they did not
    # change, so validators are only used when nothing is outstanding.
    changes_url = f"{base}/changes.csv"
    changes = fetcher.get(
        changes_url,
        max_transfer_bytes=MAX_INDEX_BYTES,
        max_decoded_bytes=MAX_INDEX_BYTES,
        validators=None if backlog else validators.get(changes_url),
    )
    deletions_url = f"{base}/deletions.csv"
    deletions = fetcher.get(
        deletions_url,
        max_transfer_bytes=MAX_INDEX_BYTES,
        max_decoded_bytes=MAX_INDEX_BYTES,
        validators=None if backlog else validators.get(deletions_url),
    )
    new_validators = {
        changes_url: (
            validators.get(changes_url, {})
            if changes.not_modified
            else changes.validators()
        ),
        deletions_url: (
            validators.get(deletions_url, {})
            if deletions.not_modified
            else deletions.validators()
        ),
    }
    if changes.not_modified and deletions.not_modified:
        return FeedPlan(unchanged=True, validators=new_validators)

    pending: List[Tuple[str, datetime]] = []
    if not changes.not_modified:
        pending = _selected(
            parse_index(changes.body or b""), since_year, types, changes_after
        )

    withdrawn: List[str] = []
    withdrawn_paths = set()
    deletions_mark = deletions_after
    deletions_remaining = 0
    if not deletions.not_modified:
        rows = sorted(parse_index(deletions.body or b""), key=lambda r: (r[1], r[0]))
        fresh = [
            r for r in rows if deletions_after is None or (r[1], r[0]) > deletions_after
        ]
        applied = fresh[:MAX_DELETIONS_PER_RUN]
        deletions_remaining = len(fresh) - len(applied)
        for path, when in applied:
            advisory_id = advisory_id_from_path(path)
            if advisory_id:
                withdrawn.append(advisory_id)
                withdrawn_paths.add(path)
            deletions_mark = (when, path)

    selected = pending[:limit]
    remaining = max(0, len(pending) - len(selected))
    newest = max((w for _p, w in pending), default=None)
    plan = FeedPlan(
        complete=False,
        withdrawn_ids=withdrawn,
        source_timestamp=newest,
        revision=newest.isoformat() if newest else None,
        validators=new_validators,
        coverage={
            "releases": sorted(
                {
                    str(r).split(".", maxsplit=1)[0]
                    for r in (scope.get("releases") or DEFAULT_RELEASES)
                }
            ),
            "since_year": since_year,
            "types": sorted(types),
        },
        bytes_fetched=changes.transferred_bytes + deletions.transferred_bytes,
        remaining=remaining,
        deletions_remaining=deletions_remaining,
    )
    if deletions_mark is not None and deletions_mark != deletions_after:
        plan.deletions_cursor = _cursor_part("deletions", deletions_mark)
    elif deletions_after is not None and not deletions.not_modified:
        plan.deletions_cursor = _cursor_part("deletions", deletions_after)
    plan.batches = _document_batches(
        fetcher,
        base,
        scope,
        selected,
        plan,
        withdrawn_paths=withdrawn_paths,
        remaining=remaining,
    )
    return plan


def _document_batches(
    fetcher: Fetcher,
    base: str,
    scope: Dict[str, Any],
    selected: List[Tuple[str, datetime]],
    plan: FeedPlan,
    *,
    withdrawn_paths: set,
    remaining: int,
) -> Iterator[FeedBatch]:
    """Fetch and normalize the selected documents, one batch at a time.

    The cursor reported with a batch is the ``(time, path)`` of the last
    document the batch fully handled, so the next run resumes strictly after it.
    A document that cannot be fetched or parsed stops the refresh: the documents
    before it are yielded and committed, then the failure is raised and the
    cursor stays in front of the failed document, which is retried next run
    instead of being skipped. The one exception is a document the publisher
    withdrew in the same refresh (it is listed in the deletions index), which has
    nothing left to fetch.
    """
    batch: List[CanonicalAdvisoryPayload] = []
    gone: List[str] = []
    skipped = 0
    handled = 0
    last_ok: Optional[_Position] = None
    for index, (path, when) in enumerate(selected):
        advisory_id = advisory_id_from_path(path) or path
        try:
            result = fetcher.get(
                f"{base}/{path}",
                max_transfer_bytes=MAX_CSAF_DOCUMENT_BYTES,
                max_decoded_bytes=MAX_CSAF_DOCUMENT_BYTES,
            )
            plan.bytes_fetched += result.transferred_bytes
            document = json.loads((result.body or b"").decode("utf-8"))
            payload = normalize_csaf(document, scope)
        except FeedNotFound as exc:
            if path in withdrawn_paths:
                skipped += 1
                handled += 1
                last_ok = (when, path)
                continue
            failure = FeedDocumentError(f"{advisory_id}: advisory not found")
            failure.__cause__ = exc
        except FeedParseError as exc:
            failure = FeedDocumentError(f"{advisory_id}: {str(exc)[:160]}")
            failure.__cause__ = exc
        except (ValueError, UnicodeDecodeError) as exc:
            failure = FeedDocumentError(f"{advisory_id}: document is not valid JSON")
            failure.__cause__ = exc
        else:
            if payload is None:
                skipped += 1
                gone.append(advisory_id)
            else:
                batch.append(payload)
            handled += 1
            last_ok = (when, path)
            if handled >= BATCH_SIZE:
                yield FeedBatch(
                    advisories=batch,
                    skipped=skipped,
                    cursor=_cursor(last_ok, remaining + (len(selected) - index - 1)),
                    withdraw_ids=gone,
                )
                batch, gone, skipped, handled = [], [], 0, 0
            continue
        # A document failed: commit what precedes it, then stop here.
        if handled:
            yield FeedBatch(
                advisories=batch,
                skipped=skipped,
                cursor=_cursor(last_ok, remaining + (len(selected) - index)),
                withdraw_ids=gone,
            )
        raise failure
    if handled:
        yield FeedBatch(
            advisories=batch,
            skipped=skipped,
            cursor=_cursor(last_ok, remaining),
            withdraw_ids=gone,
        )


def _cursor_part(prefix: str, position: _Position) -> Dict[str, Any]:
    return {f"{prefix}_at": position[0].isoformat(), f"{prefix}_path": position[1]}


def _cursor(changes: Optional[_Position], backlog: int) -> Dict[str, Any]:
    out: Dict[str, Any] = {"backlog": backlog}
    if changes is not None:
        out.update(_cursor_part("changes", changes))
    return out
