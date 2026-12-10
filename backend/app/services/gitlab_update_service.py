"""Assessment of self-managed GitLab installed from the official Linux packages.

This is the product-specific assessor the ``gitlab`` application mapping names.
The generic discovery service asks it about a candidate and merges what it says
into the candidate view; nothing here connects to a host except the read-only
argv lists it builds for the dispatcher and the report route to run.

What it decides, from evidence Praxis already holds:

* **Which hosts are servers.** ``gitlab-ce`` and ``gitlab-ee`` packages are
  server editions. A host with only ``gitlab-runner`` has no server and is
  excluded from server findings. Container, Helm and source installations are
  not observed at all, so coverage for them is reported as unknown, never as
  absent.
* **What the vendor says is fixed.** Vendor-authored CVE records (published by
  GitLab as its own CVE numbering authority and held by the structured CVE
  record intake) give the affected ranges. Which editions a record affects is
  read from the vendor's own wording and never assumed. The installed, offered
  and fixed versions are shown together and the gap between them is named:
  ``fix_offered``, ``repository_lag`` (the vendor has a fix for this branch that
  the repository does not offer yet, or the offered version still lies in a
  later range), ``no_branch_fix``, ``no_vendor_finding`` or
  ``insufficient_evidence``. A fix is claimed only when the offered version is
  proved outside every applicable affected range and is the official release of
  the installed edition, offered by that edition's official repository.
* **Which route an update takes.** A patch or packaging revision inside one
  release series of an installation declared single-node, from the official
  edition repository, with its prerequisites met, is a pinned package update
  through the ordinary patch plan. Anything else (multi-node, unknown or
  conflicting topology, an unverified release identity, another series, a
  required upgrade stop) is a guided upgrade and is refused as a package update.
  Guided steps are bound to the release the repository offers and never name a
  stop above it as the next step.
* **What must hold on the host first.** Checked by read-only commands
  immediately before the install, with anything missing or ambiguous refusing
  it: all server roles running locally, free space on each path, the readiness
  endpoint answering, finished background migrations and nonempty regular
  recovery archives (data and configuration) with plausible times, the data
  archive taken from the installed version and edition.
* **Whether the update took effect.** An installed package alone leaves
  verification pending. It becomes verified only when the running web process
  reports the installed version and code revision, every server role runs, the
  services restarted after the installed code arrived on the host and the local
  readiness endpoint answers. A version file or a process age alone is never
  enough.

Outcomes are never inferred from absence: no vendor record, an unreadable
version or a command that could not run is ``insufficient_evidence`` or
``unconfirmed``, not a clean result.
"""

from __future__ import annotations

import re
import shlex
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
)

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..db.models import (
    CveRecord,
    Package,
    PackageUpdate,
    PatchUpdateExecutionHostPackage,
    System,
)
from . import application_mapping_service as mappings
from . import cve_version_ranges as ranges
from . import governed_application_service as governed
from . import update_origin_service as origins
from . import vendor_release_notice_service as notices
from .governed_application_service import (  # noqa: F401; pylint: disable=unused-import
    ACQUISITION_EVIDENCE,
    AT_DISPATCH,
    CODE_NOT_QUALIFIED,
    CODE_PROBE_FAILED,
    FIX_OFFERED,
    INSUFFICIENT,
    MET,
    NO_BRANCH_FIX,
    NO_VENDOR_FINDING,
    REPOSITORY_LAG,
    ROUTE_BLOCKED,
    ROUTE_GUIDED,
    ROUTE_NONE,
    ROUTE_PACKAGE,
    TOPOLOGY_CONFLICT,
    TOPOLOGY_MULTI,
    TOPOLOGY_SINGLE,
    TOPOLOGY_UNKNOWN,
    UNKNOWN,
    UNMET,
    VERIFICATION_ACTION,
    audited_revision,
    changed_since,
    coverage,
    installed_revisions,
    revision_key,
    snapshot,
    topology,
)

MAPPING_ID = "gitlab"


_SERVICE_LINE = re.compile(
    r"^\s*(?P<state>run|down|finish):\s+(?P<name>[A-Za-z0-9_.-]+):\s*(?P<rest>.*)$"
)
_UPTIME = re.compile(r"\(pid\s+\d+\)\s+(\d+)s")
_RUNTIME_LINE = re.compile(r"^deployments\{(?P<labels>[^}]*)\}\s+1(?:\.0)?\s*$")
_LABEL = re.compile(r'(\w+)="([^"]*)"')
_VERSION_HEAD = re.compile(r"^\s*(\d+\.\d+\.\d+)")

_MIGRATION_SQL = (
    "SELECT job_class_name, table_name, column_name, job_arguments "
    "FROM batched_background_migrations WHERE status NOT IN(3, 6);"
)
_UNAVAILABLE = "PRAXIS_UNAVAILABLE"
_QUERY_OK = "PRAXIS_QUERY_OK"


def config(doc: Dict[str, Any]) -> Dict[str, Any]:
    """The mapping's assessor configuration."""
    return doc.get("assessor_config") or {}


def _scheme(manager: Optional[str]) -> Optional[str]:
    return {"apt": "deb", "rpm": "rpm"}.get(manager or "")


def _series(version: str) -> Tuple[int, ...]:
    return mappings.parse_numeric(version)[:2]


def _series_text(version: str) -> str:
    return ".".join(str(n) for n in _series(version))


# -- host classification and coverage ----------------------------------------


def classify_packages(
    doc: Dict[str, Any], manager: str, packages: Iterable[Tuple[str, str]]
) -> Dict[str, Any]:
    """What a host's package inventory says about the product: its server
    installations, and components that are not the server."""
    items = list(packages)
    servers = mappings.detect_installations(doc, manager, items)
    excluded = []
    for name, version in items:
        found = mappings.find_component_for_package(manager, name)
        if found is not None and found[0]["id"] == doc["id"]:
            excluded.append(
                {
                    "package": name,
                    "installed_version": version,
                    "role": found[1]["role"],
                    "reason": found[1]["reason"],
                }
            )
    if servers:
        role = "server"
    elif excluded:
        role = "excluded_component_only"
    else:
        role = "none"
    return {"role": role, "servers": servers, "excluded_components": excluded}


# -- release identity and vendor-authored CVE records --------------------------

_RELEASE_MARK = re.compile(r"^(?:\d+:)?\d+\.\d+\.\d+-([a-z]+)\.\d+")


def _sources(upd: PackageUpdate) -> List[str]:
    return [repo for repo, _channel in governed.sources(upd)]


def _release_marker_problem(
    version: Optional[str], marker: str, label: str
) -> Optional[str]:
    found = _RELEASE_MARK.match(version or "")
    if not found or found.group(1) != marker:
        return f"the {label} release {version!r} is not marked as a {marker} release"
    return None


def installed_provenance(
    pkg: Package,
    *,
    manager: str,
    marker: Optional[str],
    bases: Sequence[str],
    acquisition: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Where the installed package came from, judged apart from any offer.
    Official only when the package manager recorded the repository for exactly
    the installed identity and it is the edition's official repository. A
    record that is missing or was made for another revision is unknown, and a
    repository that is not the official one is unofficial; neither confirms the
    installed release is the vendor's."""
    repo, evidence, problem = governed.recorded_origin(pkg, acquisition)
    if problem is not None:
        return problem
    if not marker:
        return {
            "status": "unknown",
            "repository": repo,
            "reason": "the mapping names no release marker for this edition",
        }
    problem = _release_marker_problem(pkg.installed_version, marker, "installed")
    if problem:
        return {"status": "unofficial", "repository": repo, "reason": problem}
    if not any(governed.repo_matches(manager, repo, base) for base in bases):
        return {
            "status": "unofficial",
            "repository": repo,
            "reason": f"the installed revision came from {repo}, which is not the "
            f"official repository of the {marker} edition",
        }
    return {
        "status": "official",
        "repository": repo,
        "evidence": evidence,
        "reason": "installed from the official repository of its edition"
        + (
            " by a governed installation of this exact revision"
            if evidence == ACQUISITION_EVIDENCE
            else ""
        ),
    }


def _offered_identity(
    upd: Optional[PackageUpdate],
    *,
    manager: str,
    marker: str,
    bases: Sequence[str],
) -> Dict[str, str]:
    """Whether the offered release is positively the official release of the
    edition that ``marker`` and ``bases`` describe."""
    if upd is None:
        return {"status": "none", "reason": "no update is offered"}
    problem = _release_marker_problem(upd.available_version, marker, "offered")
    if problem:
        return {"status": "unofficial", "reason": problem}
    sources = _sources(upd)
    if not sources or upd.origin_sources_complete is False:
        return {
            "status": "unofficial",
            "reason": "the repositories offering this version are not fully known",
        }
    for repo in sources:
        if not any(governed.repo_matches(manager, repo, base) for base in bases):
            return {
                "status": "unofficial",
                "reason": f"{repo} is not the official repository of the "
                f"{marker} edition",
            }
    return {"status": "official", "reason": "offered by the official repository"}


def release_identity(
    cfg: Dict[str, Any],
    *,
    edition_id: Optional[str],
    manager: str,
    pkg: Package,
    upd: Optional[PackageUpdate],
    acquisition: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Whether the installed package and the offered release are each positively
    the official release of the installed edition, kept apart. The installed side
    needs recorded, official provenance; the offered side needs the edition
    marker in its release string and every repository that offers it to be the
    edition's official repository. Unknown or known unofficial provenance on
    either side is unconfirmed, and a vendor result is never claimed from it. The
    installed side is judged even when nothing is offered."""
    spec = (cfg.get("editions") or {}).get(edition_id or "") or {}
    marker = spec.get("release_marker")
    bases = (spec.get("repositories") or {}).get(manager) or []
    if not marker or not bases:
        why = "the mapping names no official repository for this edition"
        return {
            "verified": False,
            "edition": edition_id,
            "installed": {"status": "unknown", "repository": None, "reason": why},
            "offered": {"status": "unofficial", "reason": why},
            "reason": why,
        }
    installed = installed_provenance(
        pkg, manager=manager, marker=marker, bases=bases, acquisition=acquisition
    )
    offered = _offered_identity(upd, manager=manager, marker=marker, bases=bases)
    verified = installed["status"] == "official" and offered["status"] == "official"
    if installed["status"] != "official":
        reason = f"installed package: {installed['reason']}"
    elif offered["status"] != "official":
        reason = offered["reason"]
    else:
        reason = (
            "installed from, and offered by, the official repository of the edition"
        )
    return {
        "verified": verified,
        "edition": edition_id,
        "installed": installed,
        "offered": offered,
        "reason": reason,
    }


def record_editions(cfg: Dict[str, Any], row: CveRecord) -> Optional[set]:
    """The editions a vendor record says it affects, read from the vendor's own
    wording ("GitLab CE/EE", "GitLab EE"). None when the record does not say, in
    which case no edition is assumed."""
    spec = cfg.get("vendor_records") or {}
    labels = {
        label.lower(): edition
        for edition, names in (spec.get("edition_labels") or {}).items()
        for label in names
    }
    product = re.escape(str(spec.get("product") or "").lower())
    if not labels or not product:
        return None
    alt = "|".join(re.escape(x) for x in sorted(labels, key=len, reverse=True))
    phrase = re.compile(
        rf"\b{product}\s+((?:{alt})(?:\s*(?:/|,|and|or)\s*(?:{alt}))*)(?![\w])",
        re.I,
    )
    found = set()
    for match in phrase.finditer(row.description or ""):
        for label in re.finditer(rf"(?<![\w])(?:{alt})(?![\w])", match.group(1), re.I):
            found.add(labels[label.group(0).lower()])
    return found or None


def _vendor_entries(
    db: Session, cfg: Dict[str, Any]
) -> List[Tuple[CveRecord, Dict[str, Any]]]:
    spec = cfg.get("vendor_records") or {}
    assigners = [str(a).lower() for a in spec.get("assigners") or []]
    if not assigners:
        return []
    vendor = str(spec.get("vendor") or "").lower()
    product = str(spec.get("product") or "").lower()
    rows = (
        db.query(CveRecord)
        .filter(
            CveRecord.state == "published",
            func.lower(CveRecord.assigner).in_(assigners),
        )
        .order_by(CveRecord.cve_id)
        .all()
    )
    found = []
    for row in rows:
        for entry in row.affected or []:
            if (
                str(entry.get("vendor") or "").lower() == vendor
                and str(entry.get("product") or "").lower() == product
            ):
                found.append((row, entry))
    return found


def _fixed_bounds(entry: Dict[str, Any]) -> List[str]:
    """Every version the record names as the end of an affected range."""
    bounds: List[str] = []
    for stmt in entry.get("versions") or []:
        if str(stmt.get("status") or "").lower() != "affected":
            continue
        if ranges.normalize_scheme(stmt.get("version_type")) != ranges.SCHEME_SEMVER:
            continue
        candidates = [stmt.get("less_than")]
        for change in stmt.get("changes") or []:
            if str(change.get("status") or "").lower() == "unaffected":
                candidates.append(change.get("at"))
        for value in candidates:
            if (
                value
                and value != "*"
                and re.match(r"^\d+(\.\d+)+$", value)
                and value not in bounds
            ):
                bounds.append(value)
    return bounds


def _branch_fixes(entry: Dict[str, Any]) -> List[Dict[str, str]]:
    """Every branch the record gives a fixed version for, whatever the host runs."""
    return [{"branch": _series_text(b), "fixed": b} for b in _fixed_bounds(entry)]


def _state_at(
    entry: Dict[str, Any], version: str, scheme: str, epoch: Optional[int]
) -> Tuple[str, str]:
    try:
        outcome = ranges.evaluate_entry(
            entry, ranges.InstalledVersion(version, scheme, epoch)
        )
    except ranges.RangeUnsupported as exc:
        return ranges.STATE_UNKNOWN, str(exc)
    return outcome.state, outcome.reason


def _upstream_tuple(version: Optional[str]) -> Optional[Tuple[int, ...]]:
    if not version or not re.match(r"^\d+(\.\d+)*$", version):
        return None
    return mappings.parse_numeric(version)


def _padded(value: Tuple[int, ...]) -> Tuple[int, ...]:
    return value + (0,) * (4 - len(value))


def _first_clear_bound(
    scoped: Sequence[Tuple[CveRecord, Dict[str, Any]]], installed_up: str
) -> Optional[str]:
    """The lowest range end above the installed version at which no in-scope
    vendor record places a release in an affected range. Ranges that are
    disjoint within one series are each cleared in turn."""
    floor = _padded(mappings.parse_numeric(installed_up))
    bounds = sorted(
        {b for _row, entry in scoped for b in _fixed_bounds(entry)},
        key=lambda b: _padded(mappings.parse_numeric(b)),
    )
    for bound in bounds:
        if _padded(mappings.parse_numeric(bound)) <= floor:
            continue
        if all(
            _state_at(entry, bound, "deb", None)[0] == ranges.STATE_OUT_OF_RANGE
            for _row, entry in scoped
        ):
            return bound
    return None


def vendor_findings(
    db: Session,
    doc: Dict[str, Any],
    *,
    manager: str,
    installed_version: str,
    installed_epoch: Optional[int],
    offered_version: Optional[str],
    offered_epoch: Optional[int] = None,
    edition_id: Optional[str] = None,
    identity: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The vendor evidence, with every result held unconfirmed unless the
    installed package is positively the official release of its edition. A clean
    answer or a finding about a release whose provenance is unknown or unofficial
    says nothing about the vendor's software, so it is never presented as one."""
    out = _vendor_findings(
        db,
        doc,
        manager=manager,
        installed_version=installed_version,
        installed_epoch=installed_epoch,
        offered_version=offered_version,
        offered_epoch=offered_epoch,
        edition_id=edition_id,
        identity=identity,
    )
    installed = ((identity or {}).get("installed") or {}).get("status")
    if installed != "official":
        detail = ((identity or {}).get("installed") or {}).get(
            "reason", "no provenance evidence"
        )
        out["claimed"] = False
        out["state"] = INSUFFICIENT
        out["reason"] = (
            f"the installed package is not confirmed as the official GitLab release "
            f"({detail}); " + (out["reason"] or "no vendor result was reached")
        )
    return out


class _RecordEvidence(NamedTuple):
    """What the vendor records say about the installed and offered releases."""

    scoped: List[Tuple[CveRecord, Dict[str, Any]]]
    findings: List[Dict[str, Any]]
    unresolved: List[Dict[str, str]]
    offered_affected: List[str]
    states: Dict[str, Tuple[str, str]]


def _installed_finding(
    row: CveRecord, entry: Dict[str, Any], installed_up: str
) -> Dict[str, Any]:
    """A record that places the installed release in an affected range, with the
    release of this series that clears that record."""
    return {
        "cve_id": row.cve_id,
        "title": row.title,
        "affected_branch": _series_text(installed_up),
        "fixed_in": _same_series(
            _first_clear_bound([(row, entry)], installed_up), installed_up
        ),
        "fixed_branches": _branch_fixes(entry),
        "published": (
            row.date_published.isoformat() + "Z" if row.date_published else None
        ),
    }


def _weigh_records(
    cfg: Dict[str, Any],
    entries: Sequence[Tuple[CveRecord, Dict[str, Any]]],
    *,
    scheme: str,
    edition_id: Optional[str],
    installed_up: str,
    installed: Tuple[str, Optional[int]],
    offered: Tuple[Optional[str], Optional[int]],
) -> _RecordEvidence:
    """Judge every vendor record at the ``(version, epoch)`` installed and
    offered. A record that touches either release without naming its editions is
    unresolved; no edition is assumed for it. Unresolved installed answers are
    listed before unresolved offered ones."""
    scoped: List[Tuple[CveRecord, Dict[str, Any]]] = []
    findings: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, str]] = []
    offered_affected: List[str] = []
    offered_unresolved: List[Dict[str, str]] = []
    states: Dict[str, Tuple[str, str]] = {}
    offered_version, offered_epoch = offered
    for row, entry in entries:
        editions = record_editions(cfg, row)
        applies = editions is not None and edition_id in editions
        if applies:
            scoped.append((row, entry))
        have, why = _state_at(entry, installed[0], scheme, installed[1])
        if offered_version:
            off, off_why = _state_at(entry, offered_version, scheme, offered_epoch)
        else:
            off, off_why = ranges.STATE_OUT_OF_RANGE, ""
        states[row.cve_id] = (have, off)
        if have == ranges.STATE_OUT_OF_RANGE and off == ranges.STATE_OUT_OF_RANGE:
            continue
        if editions is None:
            unresolved.append(
                {
                    "cve_id": row.cve_id,
                    "reason": "the record does not state which editions it affects, "
                    "and none is assumed",
                }
            )
            continue
        if not applies:
            continue
        if have == ranges.STATE_UNKNOWN:
            unresolved.append({"cve_id": row.cve_id, "reason": why})
        elif have == ranges.STATE_IN_RANGE:
            findings.append(_installed_finding(row, entry, installed_up))
        if off == ranges.STATE_UNKNOWN:
            offered_unresolved.append({"cve_id": row.cve_id, "reason": off_why})
        elif off == ranges.STATE_IN_RANGE:
            offered_affected.append(row.cve_id)
    return _RecordEvidence(
        scoped,
        findings,
        unresolved + offered_unresolved,
        sorted(set(offered_affected)),
        states,
    )


def _withhold_disputed(out: Dict[str, Any], review: Dict[str, Any]) -> bool:
    """When the notices dispute a finding, remove its fixed version from the
    result and say why. Returns whether anything was withheld."""
    findings = out["findings"]
    disputed = set(review["disputed"]) & {f["cve_id"] for f in findings}
    if not disputed:
        return False
    # The record and the vendor's notice cannot both be right about where the fix
    # is, so neither is shown as the fixed version.
    for item in findings:
        if item["cve_id"] in disputed:
            item["fixed_in"] = None
            item["fixed_branches"] = []
    out["notices"] = review
    out["required_fixed_version"] = None
    out["reason"] = (
        "the vendor record and the release notice disagree about "
        + ", ".join(sorted(disputed)[:5])
        + ", so the fixed version is withheld"
    )
    return True


def _judge_without_findings(
    out: Dict[str, Any], review_notices: Callable[..., Dict[str, Any]]
) -> None:
    """The result when no record places the installed release in a range. It is
    clean only if the offered release is unaffected and the notices agree."""
    if out["offered_affected"]:
        out["reason"] = (
            f"the offered version {out['offered_upstream']} is itself affected by "
            + ", ".join(out["offered_affected"][:5])
        )
        return
    review = review_notices(claim=False)
    out["notices"] = review
    if review["problems"]:
        out["reason"] = (
            "the vendor records show no finding, but the official release "
            "notices do not agree: " + review["problems"][0]["reason"]
        )
        return
    out["state"] = NO_VENDOR_FINDING
    out["reason"] = (
        "no imported vendor record places the installed release and edition in "
        "an affected range"
    )


def _offer_lag(offered_up: str, installed_up: str, required: str) -> Optional[str]:
    """Why a readable offered release does not deliver the fix of this branch, or
    None when it reaches it."""
    offered = _padded(_upstream_tuple(offered_up))
    if offered <= _padded(mappings.parse_numeric(installed_up)):
        return (
            f"the offered version {offered_up} is not newer than the installed "
            f"{installed_up}; the vendor fix is {required}"
        )
    if offered < _padded(mappings.parse_numeric(required)):
        return f"the offered version {offered_up} is below the vendor fix {required}"
    if _series(offered_up) != _series(installed_up):
        return (
            "the offered version is in another release series; the fix for "
            f"this branch is {required}, which the repository does not offer"
        )
    return None


def _claim_fix(
    out: Dict[str, Any], required: str, review_notices: Callable[..., Dict[str, Any]]
) -> None:
    """Claim the offered fix only when the release notices confirm it."""
    review = review_notices(claim=True)
    out["notices"] = review
    if review["problems"]:
        out["reason"] = (
            "the offered release is outside every affected range in the vendor "
            "records, but the official release notices do not confirm it: "
            + review["problems"][0]["reason"]
        )
        return
    out["state"] = FIX_OFFERED
    out["claimed"] = True
    out["reason"] = (
        f"the offered version {out['offered_upstream']} is outside every vendor "
        f"affected range for this edition; the vendor fix is {required}"
    )


def _judge_findings(
    out: Dict[str, Any],
    scoped: Sequence[Tuple[CveRecord, Dict[str, Any]]],
    *,
    offered_version: Optional[str],
    review_notices: Callable[..., Dict[str, Any]],
) -> None:
    """The result when records place the installed release in a range: which
    release of this series fixes it, and whether the offer delivers that."""
    installed_up = out["installed_upstream"]
    offered_up = out["offered_upstream"]
    required = _same_series(_first_clear_bound(scoped, installed_up), installed_up)
    if required is None:
        out["state"] = NO_BRANCH_FIX
        out["reason"] = (
            "the vendor names no fixed version for this release branch in "
            + ", ".join(sorted(f["cve_id"] for f in out["findings"])[:5])
            + "; the fix is in another series"
        )
        return
    out["required_fixed_version"] = required
    if not offered_version:
        out["state"] = REPOSITORY_LAG
        out["reason"] = (
            f"the vendor fixed this branch in {required} but the repository offers "
            "no update"
        )
        return
    if out["offered_affected"]:
        # The offered release sits in a later range of the same series, so the
        # fix that matters is the next release clear of every range above it.
        later = _same_series(_first_clear_bound(scoped, offered_up), installed_up)
        out["required_fixed_version"] = later
        out["state"] = REPOSITORY_LAG
        out["reason"] = (
            f"the offered version {offered_up} is still affected by "
            + ", ".join(out["offered_affected"][:5])
            + (f"; the vendor fix is {later}" if later else "")
        )
        return
    if _upstream_tuple(offered_up) is None:
        out["reason"] = "the offered version cannot be read as a GitLab release"
        return
    lag = _offer_lag(offered_up, installed_up, required)
    identity = out["identity"]
    if lag is not None:
        out["state"] = REPOSITORY_LAG
        out["reason"] = lag
    elif identity is None or not identity.get("verified"):
        out["reason"] = (
            "the offered release is outside every affected range, but it is not "
            "verified as the official release of this edition: "
            + str((identity or {}).get("reason") or "no identity evidence")
        )
    else:
        _claim_fix(out, required, review_notices)


def _vendor_findings(
    db: Session,
    doc: Dict[str, Any],
    *,
    manager: str,
    installed_version: str,
    installed_epoch: Optional[int],
    offered_version: Optional[str],
    offered_epoch: Optional[int] = None,
    edition_id: Optional[str] = None,
    identity: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Installed, offered and fixed versions, and the gap between them, from the
    vendor's own CVE records. A fix is claimed only when the offered release is
    proved outside every affected range of every record that applies to the
    installed edition, and is the official release of that edition."""
    cfg = config(doc)
    scheme = _scheme(manager)
    installed_up = mappings.upstream_version(doc, installed_version)
    offered_up = (
        mappings.upstream_version(doc, offered_version) if offered_version else None
    )
    out: Dict[str, Any] = {
        "installed_upstream": installed_up,
        "offered_upstream": offered_up,
        "required_fixed_version": None,
        "state": INSUFFICIENT,
        "reason": "",
        "records_considered": 0,
        "findings": [],
        "unresolved": [],
        "offered_affected": [],
        "identity": identity,
        "notices": _empty_notice_review(db),
        "claimed": False,
    }
    if scheme is None or installed_up is None:
        out["reason"] = "the installed version cannot be read as a GitLab release"
        return out
    entries = _vendor_entries(db, cfg)
    out["records_considered"] = len({row.cve_id for row, _e in entries})
    if not entries:
        out["reason"] = (
            "no vendor-authored GitLab CVE records have been imported, so the "
            "installed release cannot be judged"
        )
        return out

    evidence = _weigh_records(
        cfg,
        entries,
        scheme=scheme,
        edition_id=edition_id,
        installed_up=installed_up,
        installed=(installed_version, installed_epoch),
        offered=(offered_version, offered_epoch),
    )
    out["findings"] = evidence.findings
    out["unresolved"] = evidence.unresolved
    out["offered_affected"] = evidence.offered_affected
    if out["unresolved"]:
        out["reason"] = (
            f"{len(out['unresolved'])} vendor record(s) could not be settled for "
            "this release and edition: " + out["unresolved"][0]["reason"]
        )
        return out

    def review_notices(*, claim: bool) -> Dict[str, Any]:
        return _notice_review(
            db,
            entries=entries,
            cfg=cfg,
            edition_id=edition_id,
            installed_up=installed_up,
            offered_up=offered_up,
            states=evidence.states,
            claim=claim,
        )

    if not evidence.findings:
        _judge_without_findings(out, review_notices)
    elif not _withhold_disputed(out, review_notices(claim=False)):
        _judge_findings(
            out,
            evidence.scoped,
            offered_version=offered_version,
            review_notices=review_notices,
        )
    return out


_VERSION_MENTION = re.compile(r"\b(\d+)\.(\d+)(?:\.\d+)?\b")


def _series_pair(version: Optional[str]) -> Optional[Tuple[int, int]]:
    found = _VERSION_MENTION.match(version or "")
    return (int(found.group(1)), int(found.group(2))) if found else None


def _predecessor(version: str) -> Optional[str]:
    """The patch release just below ``version`` in its series, when it has one."""
    parts = version.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts) or int(parts[2]) == 0:
        return None
    return f"{parts[0]}.{parts[1]}.{int(parts[2]) - 1}"


def _affected_starts(entry: Dict[str, Any]) -> List[str]:
    """Every readable version the record names as the start of an affected range."""
    found = []
    for stmt in entry.get("versions") or []:
        start = stmt.get("version")
        if (
            str(stmt.get("status") or "").lower() == "affected"
            and start
            and re.match(r"^\d+(\.\d+)+$", start)
        ):
            found.append(start)
    return found


def _probes(
    entry: Dict[str, Any],
    note_ranges: Sequence[Dict[str, Optional[str]]],
    extra: Sequence[Optional[str]],
) -> List[str]:
    """Every version at which a record and a notice must agree: each range end
    either states and the release just below it, each range start, and the
    installed and offered releases. Agreement at the two endpoints alone would
    miss a fix the record places in 17.4.2 and the notice in 17.4.3."""
    found = {v for v in extra if v}
    for bound in _fixed_bounds(entry):
        found.add(bound)
        found.add(_predecessor(bound) or bound)
    found.update(_affected_starts(entry))
    for item in note_ranges:
        for key in ("from", "before"):
            if item.get(key):
                found.add(item[key])
        if item.get("before"):
            found.add(_predecessor(item["before"]) or item["before"])
    return sorted(found, key=lambda v: _padded(mappings.parse_numeric(v)) if v else ())


def _unreadable_notice_applies(
    note: Dict[str, Any],
    edition_id: Optional[str],
    installed_up: str,
    offered_up: Optional[str],
) -> bool:
    """Whether a notice statement that cannot be read as ranges still bears on the
    host's branch: the vendor names the host's edition or none, and either the
    statement mentions the installed or offered release series or the notice
    announces a release in one of them."""
    editions = note.get("editions")
    if editions and edition_id not in editions:
        return False
    series = {_series_pair(v) for v in (installed_up, offered_up) if v}
    mentioned = {
        (int(m.group(1)), int(m.group(2)))
        for m in _VERSION_MENTION.finditer(note.get("statement") or "")
    }
    announced = {_series_pair(v) for v in note.get("notice_versions") or []}
    return bool(series & (mentioned | announced))


def _record_is_elsewhere(
    entry: Dict[str, Any], installed_up: str, offered_up: Optional[str]
) -> bool:
    """Whether a vendor record plainly does not concern the host's release branch:
    it places neither the installed nor the offered release, nor the start of
    their series, in an affected range, and none of its range starts or ends lies
    inside that series. A record that cannot be evaluated is never elsewhere."""
    versions = [v for v in (installed_up, offered_up) if v]
    series = {_series_pair(v) for v in versions}
    if None in series:
        return False
    probes = set(versions)
    probes.update(f"{major}.{minor}.0" for major, minor in series if major is not None)
    for version in probes:
        if _state_at(entry, version, "deb", None)[0] != ranges.STATE_OUT_OF_RANGE:
            return False
    marks = set(_fixed_bounds(entry))
    for stmt in entry.get("versions") or []:
        if stmt.get("version") and re.match(r"^\d+(\.\d+)+$", stmt["version"]):
            marks.add(stmt["version"])
    return not any(_series_pair(mark) in series for mark in marks)


def _first_disagreement(
    entry: Dict[str, Any],
    note_ranges: Sequence[Dict[str, Optional[str]]],
    installed_up: str,
    offered_up: Optional[str],
) -> Optional[str]:
    """The lowest probed version at which the record and the notice ranges give
    different answers. Versions the record cannot evaluate are not compared."""
    for version in _probes(entry, note_ranges, (installed_up, offered_up)):
        record_state = _state_at(entry, version, "deb", None)[0]
        if record_state == ranges.STATE_UNKNOWN:
            continue
        if notices.in_ranges(note_ranges, version) != (
            record_state == ranges.STATE_IN_RANGE
        ):
            return version
    return None


def _dispute(review: Dict[str, Any], cve_id: str, reason: str) -> None:
    review["disputed"].append(cve_id)
    review["problems"].append({"cve_id": cve_id, "reason": reason})


def _compare_with_notice(
    review: Dict[str, Any],
    row: CveRecord,
    entry: Dict[str, Any],
    note: Dict[str, Any],
    *,
    record_eds: Optional[set],
    edition_id: Optional[str],
    installed_up: str,
    offered_up: Optional[str],
) -> None:
    """Add to ``review`` what the notice for a recorded CVE says about the record:
    corroborated, disputed, a problem, or nothing when neither concerns the
    host's edition."""
    applies = record_eds is not None and edition_id in record_eds
    note_eds = note.get("editions")
    if not (applies or (note_eds and edition_id in note_eds)):
        return
    if note.get("ambiguous") or not note.get("ranges_complete") or not note_eds:
        if _record_is_elsewhere(
            entry, installed_up, offered_up
        ) and not _unreadable_notice_applies(
            note, edition_id, installed_up, offered_up
        ):
            # The notice cannot be read, but the record puts nothing of the
            # host's branch in range and the notice names no release in it: the
            # unreadable statement concerns other branches.
            return
        review["problems"].append(
            {
                "cve_id": row.cve_id,
                "reason": f"the release notice states the edition or ranges of "
                f"{row.cve_id} ambiguously, so it neither confirms nor refutes "
                "the record",
            }
        )
        return
    if record_eds is None or set(note_eds) != set(record_eds):
        _dispute(
            review,
            row.cve_id,
            f"the release notice and the record disagree on the "
            f"editions {row.cve_id} affects",
        )
        return
    disagreement = _first_disagreement(entry, note["ranges"], installed_up, offered_up)
    if disagreement is not None:
        _dispute(
            review,
            row.cve_id,
            f"the release notice and the record disagree on "
            f"whether {disagreement} is affected by {row.cve_id}, so no "
            "fixed version is shown",
        )
    else:
        review["corroborated"].append(row.cve_id)


def _unrecorded_notice_problem(
    cve: str,
    note: Dict[str, Any],
    *,
    edition_id: Optional[str],
    installed_up: str,
    offered_up: Optional[str],
) -> Optional[str]:
    """Why a notice naming a CVE that no vendor record covers stands against the
    host's branch, or None when it does not bear on it."""
    note_eds = note.get("editions")
    if note_eds and edition_id not in note_eds:
        return None
    readable = (
        note.get("ranges") and note.get("ranges_complete") and not note.get("ambiguous")
    )
    if readable:
        bears = any(
            version and notices.in_ranges(note["ranges"], version)
            for version in (installed_up, offered_up)
        )
        why = f"a release notice names {cve} for this release, and no vendor record has been imported for it"
    else:
        bears = _unreadable_notice_applies(note, edition_id, installed_up, offered_up)
        why = (
            f"a release notice names {cve} for this branch in a statement that "
            "cannot be read as ranges, and no vendor record has been imported "
            "for it"
        )
    return why if bears else None


def _require_announcement(
    db: Session,
    review: Dict[str, Any],
    offered_up: Optional[str],
    edition_id: Optional[str],
) -> None:
    """A fix claim needs a retrieved notice announcing the offered release."""
    if offered_up and edition_id:
        review["released"] = notices.released_in(db, offered_up, edition_id)
    if review["released"] is None:
        review["problems"].append(
            {
                "cve_id": None,
                "reason": f"no retrieved release notice announces {offered_up} "
                "for this edition",
            }
        )


def _empty_notice_review(db: Session) -> Dict[str, Any]:
    """The notice review before any comparison, with every field present so an
    assessment that stops early reports the same shape as a completed one."""
    return {
        "held": notices.summary(db),
        "released": None,
        "corroborated": [],
        "problems": [],
        "disputed": [],
    }


def _notice_review(
    db: Session,
    *,
    entries: Sequence[Tuple[CveRecord, Dict[str, Any]]],
    cfg: Dict[str, Any],
    edition_id: Optional[str],
    installed_up: str,
    offered_up: Optional[str],
    states: Dict[str, Tuple[str, str]],
    claim: bool,
) -> Dict[str, Any]:
    """Whether the official release notices bear out the vendor CVE records.

    Only notices retrieved from the vendor count. The notice states the edition
    and the affected ranges in the vendor's own words, so each in-scope record
    must be matched by a notice entry for the same CVE that names the same
    editions and agrees with the record at every range boundary either states,
    not only at the installed and offered releases. A fix claim also needs a
    notice that announces the offered release for the edition. A statement made
    ambiguously, a disagreement, and a notice that names a CVE for the host's
    branch that no record covers (including one whose ranges cannot be read) are
    all problems; none of them is resolved in favour of the fix. ``disputed``
    lists the CVEs whose record and notice disagree, so their fixed version is
    never shown."""
    review = _empty_notice_review(db)
    problems: List[Dict[str, Optional[str]]] = review["problems"]
    if claim and not review["held"]["count"]:
        problems.append(
            {
                "cve_id": None,
                "reason": "no official GitLab release notice has been retrieved "
                "from the vendor",
            }
        )
        return review
    if claim:
        _require_announcement(db, review, offered_up, edition_id)
    held = notices.fixes_by_cve(db)
    known = set()
    for row, entry in entries:
        known.add(row.cve_id)
        have, _ = states.get(row.cve_id, (ranges.STATE_UNKNOWN, ranges.STATE_UNKNOWN))
        record_eds = record_editions(cfg, row)
        note = held.get(row.cve_id)
        if note is not None:
            _compare_with_notice(
                review,
                row,
                entry,
                note,
                record_eds=record_eds,
                edition_id=edition_id,
                installed_up=installed_up,
                offered_up=offered_up,
            )
        elif (
            claim
            and record_eds is not None
            and edition_id in record_eds
            and have == ranges.STATE_IN_RANGE
        ):
            problems.append(
                {
                    "cve_id": row.cve_id,
                    "reason": f"no retrieved release notice names {row.cve_id}",
                }
            )
    for cve, note in sorted(held.items()):
        if cve in known:
            continue
        why = _unrecorded_notice_problem(
            cve,
            note,
            edition_id=edition_id,
            installed_up=installed_up,
            offered_up=offered_up,
        )
        if why is not None:
            problems.append({"cve_id": cve, "reason": why})
    review["corroborated"].sort()
    review["disputed"].sort()
    return review


def release_notice_status(db: Session) -> Dict[str, Any]:
    """How many official release notices are held and how current they are."""
    return notices.summary(db)


def _same_series(version: Optional[str], installed_up: str) -> Optional[str]:
    if version is None or _series(version) != _series(installed_up):
        return None
    return version


# -- topology and inventory prerequisites -------------------------------------


def _prerequisites(
    db: Session,
    system: System,
    topo: Dict[str, Any],
    qualification: Optional[Dict[str, Any]],
    cfg: Dict[str, Any],
) -> List[Dict[str, Any]]:
    items = [
        {
            "id": "single_node",
            "label": "Single-node installation",
            "status": (
                MET
                if topo["state"] == TOPOLOGY_SINGLE
                else (UNKNOWN if topo["state"] == TOPOLOGY_UNKNOWN else UNMET)
            ),
            "detail": topo["detail"],
        }
    ]
    if qualification is not None:
        stop = qualification.get("required_stop")
        items.append(
            {
                "id": "upgrade_path",
                "label": "Validated upgrade path",
                "status": MET if qualification.get("qualified") else UNMET,
                "detail": (
                    "a patch or packaging revision inside the installed release series"
                    if qualification.get("qualified")
                    else qualification.get("reason")
                    or (f"required stop {stop}" if stop else "not qualified")
                ),
            }
        )
    items.append(governed.free_space(db, system.id, cfg))
    for ident, label, detail in (
        (
            "recovery_readiness",
            "Recovery readiness",
            "a data backup and a configuration backup newer than the configured age",
        ),
        (
            "background_migrations",
            "Background migrations finished",
            "no batched background migration is unfinished",
        ),
        (
            "server_roles",
            "All server roles running locally",
            "the services of a single-node installation are running on this host",
        ),
    ):
        items.append(
            {"id": ident, "label": label, "status": AT_DISPATCH, "detail": detail}
        )
    return items


def _stop_text(stop: Dict[str, Any]) -> str:
    if stop.get("patch") is not None:
        return f"{stop['series']}.{stop['patch']}"
    return stop["series"]


def _stop_tuple(stop: Dict[str, Any]) -> Tuple[int, ...]:
    return _padded(mappings.parse_numeric(stop["series"]) + (stop.get("patch") or 0,))


def _reachable_stops(
    stops: Sequence[Dict[str, Any]],
    installed: Optional[Tuple[int, ...]],
    target: Optional[Tuple[int, ...]],
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """The required stops the target does not fall short of, and the first stop
    above the target that the installed release has not reached."""
    reachable: List[Dict[str, Any]] = []
    beyond: Optional[str] = None
    for stop in stops:
        here = _stop_tuple(stop)
        if target is None or here <= target:
            reachable.append(dict(stop))
        elif beyond is None and (installed is None or installed < here):
            beyond = _stop_text(stop)
    return reachable, beyond


def _ordered_path(
    reachable: Sequence[Dict[str, Any]],
    installed: Optional[Tuple[int, ...]],
    target: Optional[Tuple[int, ...]],
    target_up: Optional[str],
) -> List[Dict[str, Any]]:
    """Every release to install, in order: the reachable stops still ahead of the
    installed release, then the target. An unknown installed release names no
    stop."""
    path: List[Dict[str, Any]] = []
    for stop in reachable:
        if installed is None or installed >= _stop_tuple(stop):
            continue
        if (
            target_up
            and stop.get("patch") is None
            and _series_text(target_up) == stop["series"]
        ):
            continue  # the target itself is a release of this stop series
        path.append(
            {
                "version": _stop_text(stop),
                "kind": "required_stop",
                "conditional": bool(stop.get("conditional")),
            }
        )
    if target_up and (not path or path[-1]["version"] != target_up):
        if target is not None and (installed is None or target > installed):
            path.append({"version": target_up, "kind": "target", "conditional": False})
    elif path and target_up:
        path[-1]["target"] = True
    return path


def _upgrade_steps(path: Sequence[Dict[str, Any]]) -> List[str]:
    """The operator instructions for an ordered upgrade path."""
    steps = [
        "Back up the data and the configuration, and keep both off the host.",
        "Confirm every background migration has finished.",
    ]
    for number, entry in enumerate(path, start=1):
        label = (
            "the required stop"
            if entry["kind"] == "required_stop"
            else "the release the repository offers"
        )
        note = (
            " (the vendor lists this stop for some starting releases only; "
            "follow its guide)"
            if entry["conditional"]
            else ""
        )
        steps.append(
            f"Step {number}: upgrade to {entry['version']}, {label}{note}, then "
            "confirm every background migration has finished before the next step."
        )
    steps.append("Verify the running version and health after the last step.")
    return steps


def guided_upgrade(
    doc: Dict[str, Any],
    installed_up: Optional[str],
    reasons: Sequence[Dict[str, str]],
    target_up: Optional[str] = None,
) -> Dict[str, Any]:
    """What the operator follows when the update is not a package update.

    ``ordered_path`` lists every release to install, in order: each required
    upgrade stop the installed release has not reached and the target has, then
    the target. The path is bound to the target, so no stop above the offered
    release is named, and a stop the target does not reach is reported as not yet
    offered rather than as a step."""
    cons = doc["upgrade_constraints"]
    target = _padded(mappings.parse_numeric(target_up)) if target_up else None
    ins = _padded(mappings.parse_numeric(installed_up)) if installed_up else None
    reachable, beyond = _reachable_stops(cons["required_stops"], ins, target)
    path = _ordered_path(reachable, ins, target, target_up)
    return {
        "reasons": list(reasons),
        "target": target_up,
        "next_required_stop": next(
            (e["version"] for e in path if e["kind"] == "required_stop"), None
        ),
        "stop_beyond_target": beyond,
        "required_stops": reachable,
        "ordered_path": path,
        "reference": cons.get("reference"),
        "steps": _upgrade_steps(path),
    }


# -- the assessment ---------------------------------------------------------


def _guided_reasons(
    qualification: Optional[Dict[str, Any]],
    topo: Dict[str, Any],
    identity: Dict[str, Any],
) -> List[Dict[str, str]]:
    """Why an offered update cannot be taken as a pinned package update."""
    reasons: List[Dict[str, str]] = []
    if qualification is not None and not qualification.get("qualified"):
        reasons.append(
            {
                "code": qualification.get("code") or "not_qualified",
                "message": qualification.get("reason") or "not qualified",
            }
        )
    if topo["state"] != TOPOLOGY_SINGLE:
        reasons.append({"code": f"topology_{topo['state']}", "message": topo["detail"]})
    # Eligibility needs the offered release to be official. Provenance of the
    # installed package decides whether a vendor result is confirmed, not whether
    # an update may be offered; the shared installed-origin gate governs that.
    if identity["offered"]["status"] != "official":
        reasons.append(
            {
                "code": "repository_identity_unverified",
                "message": "the offered release is not verified as the official "
                "release of this edition: " + identity["offered"]["reason"],
            }
        )
    return reasons


def _update_route(
    upd: Optional[PackageUpdate],
    *,
    qualification: Optional[Dict[str, Any]],
    topo: Dict[str, Any],
    identity: Dict[str, Any],
    prerequisites: Sequence[Dict[str, Any]],
) -> Tuple[str, List[Dict[str, str]], List[Dict[str, str]]]:
    """``(route, guided reasons, blockers)`` for the offered update. Unmet free
    space blocks on its own; any guided reason makes it a guided upgrade."""
    terminal = qualification is not None and qualification.get("code") in (
        "same_version",
        "downgrade",
    )
    if upd is None or terminal:
        return ROUTE_NONE, [], []
    reasons = _guided_reasons(qualification, topo, identity)
    blockers = [
        {"code": CODE_NOT_QUALIFIED, "message": f"{p['label']}: {p['detail']}"}
        for p in prerequisites
        if p["status"] == UNMET and p["id"] == "free_space"
    ]
    blockers.extend(
        {
            "code": CODE_NOT_QUALIFIED,
            "message": f"guided upgrade required: {reason['message']}",
        }
        for reason in reasons
    )
    if reasons:
        return ROUTE_GUIDED, reasons, blockers
    return (ROUTE_BLOCKED if blockers else ROUTE_PACKAGE), reasons, blockers


def _fix_claim(vendor: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not vendor["claimed"]:
        return None
    return {
        "claimed": True,
        "basis": "vendor_cve_record",
        "fixed_version": vendor["required_fixed_version"],
        "cves": sorted({f["cve_id"] for f in vendor["findings"]}),
    }


def assess(
    db: Session,
    doc: Dict[str, Any],
    *,
    manager: str,
    pkg: Package,
    upd: Optional[PackageUpdate],
    system: Optional[System],
    qualification: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """The GitLab view of one installed server package and its candidate."""
    cfg = config(doc)
    if system is None:
        system = db.query(System).filter(System.id == pkg.system_id).first()
    found = mappings.find_mapping_for_package(manager, pkg.name)
    edition_id = found[1]["id"] if found is not None else None
    acquisition = None
    if pkg.install_origin_evidence == ACQUISITION_EVIDENCE:
        acquisition = acquisition_binding(
            db, pkg, cfg=cfg, edition_id=edition_id, manager=manager
        )
    identity = release_identity(
        cfg,
        edition_id=edition_id,
        manager=manager,
        pkg=pkg,
        upd=upd,
        acquisition=acquisition,
    )
    vendor = vendor_findings(
        db,
        doc,
        manager=manager,
        installed_version=pkg.installed_version,
        installed_epoch=pkg.epoch,
        offered_version=upd.available_version if upd is not None else None,
        offered_epoch=upd.available_epoch if upd is not None else None,
        edition_id=edition_id,
        identity=identity,
    )
    topo = topology(system, cfg)
    prerequisites = _prerequisites(db, system, topo, qualification, cfg)
    route, reasons, blockers = _update_route(
        upd,
        qualification=qualification,
        topo=topo,
        identity=identity,
        prerequisites=prerequisites,
    )
    return {
        "role": "server",
        "versions": {
            "installed": pkg.installed_version,
            "offered": upd.available_version if upd is not None else None,
            "fixed": vendor["required_fixed_version"],
        },
        "vendor": vendor,
        "topology": topo,
        "prerequisites": prerequisites,
        "route": route,
        "guided_upgrade": (
            guided_upgrade(
                doc,
                vendor["installed_upstream"],
                reasons,
                vendor["offered_upstream"],
            )
            if route == ROUTE_GUIDED
            else None
        ),
        "coverage": coverage(doc),
        "blockers": blockers,
        "fix_claim": _fix_claim(vendor),
    }


# -- read-only host checks ---------------------------------------------------


def _services_argv() -> List[str]:
    # The status command exits non-zero while any service is down, and that is
    # exactly the answer wanted, so its exit status is not the signal. A host
    # that cannot report prints no service lines at all.
    return governed.sh("gitlab-ctl status 2>&1; true")


def _ready_argv() -> List[str]:
    return governed.sh(
        "for s in https http; do "
        'c=$(curl -ksS -o /dev/null -w "%{http_code}" --max-time 15 '
        '"$s://127.0.0.1/-/readiness" 2>/dev/null); '
        'echo "PRAXIS_READY $s $c"; [ "$c" = 200 ] && break; done; true'
    )


def pre_install_argvs(
    cfg: Dict[str, Any],
    *,
    manager: Optional[str] = None,
    candidate: Optional[Dict[str, Any]] = None,
) -> List[List[str]]:
    """Read-only commands run immediately before the install: service states,
    the recovery archives, unfinished background migrations, free disk space and
    the instance's readiness. Each exits zero so that a negative answer is judged
    here instead of surfacing as a failure. The commands are the same for every
    package manager and candidate."""
    del manager, candidate
    spec = cfg.get("prerequisites") or {}
    data = shlex.quote(governed.safe_path(spec.get("backup_dir"), "backup_dir"))
    conf = shlex.quote(
        governed.safe_path(spec.get("config_backup_dir"), "config_backup_dir")
    )
    backups = governed.sh(
        f"echo PRAXIS_DATA; find {data} -maxdepth 1 -type f -size +0 "
        "-name '*_gitlab_backup.tar' -printf '%T@ %s %f\\n' 2>/dev/null; "
        f"echo PRAXIS_CONFIG; find {conf} -maxdepth 1 -type f -size +0 "
        "-name 'gitlab_config_*.tar' -printf '%T@ %s %f\\n' 2>/dev/null; "
        "echo PRAXIS_NOW; date +%s"
    )
    migrations = governed.sh(
        f'gitlab-psql -t -A -c "{_MIGRATION_SQL}" 2>&1 && echo {_QUERY_OK} '
        f"|| echo {_UNAVAILABLE}"
    )
    paths = [
        governed.safe_path(p, "free_space_paths")
        for p in spec.get("free_space_paths") or []
    ]
    disk = governed.sh(
        "".join(
            f"echo 'PRAXIS_DF {path}'; df -Pk {shlex.quote(path)} 2>/dev/null | tail -n 1; "
            for path in paths
        )
        + "true"
    )
    return [_services_argv(), backups, migrations, disk, _ready_argv()]


def parse_services(text: str) -> Dict[str, Dict[str, Any]]:
    """Service name to ``{"state", "uptime"}`` from ``gitlab-ctl status``."""
    services: Dict[str, Dict[str, Any]] = {}
    for line in (text or "").splitlines():
        match = _SERVICE_LINE.match(line)
        if not match or match.group("name") == "log":
            continue
        up = _UPTIME.search(match.group("rest"))
        services[match.group("name")] = {
            "state": match.group("state"),
            "uptime": int(up.group(1)) if up else None,
        }
    return services


def _service_blockers(cfg: Dict[str, Any], text: str) -> List[Dict[str, str]]:
    services = parse_services(text)
    if not services:
        return [
            governed.fail(
                CODE_PROBE_FAILED,
                "the host could not report GitLab service states; nothing was installed",
            )
        ]
    needed = (cfg.get("topology") or {}).get("local_services") or []
    absent = [n for n in needed if n not in services]
    down = [n for n in needed if n in services and services[n]["state"] != "run"]
    out = []
    if absent:
        out.append(
            governed.fail(
                CODE_NOT_QUALIFIED,
                "this host does not run every server role locally ("
                + ", ".join(absent)
                + " missing), so it is not a single-node installation; use a guided upgrade",
            )
        )
    if down:
        out.append(
            governed.fail(
                CODE_NOT_QUALIFIED,
                "services are not running before the update: " + ", ".join(down),
            )
        )
    return out


_DATA_BACKUP = re.compile(
    r"^(?P<ts>\d+)_\d{4}_\d{2}_\d{2}(?:_(?P<ver>\d+\.\d+\.\d+)(?P<ee>-ee)?)?"
    r"_gitlab_backup\.tar$"
)
_CONFIG_BACKUP = re.compile(r"^gitlab_config_(?P<ts>\d+)_\d{4}_\d{2}_\d{2}\.tar$")


def _taken_from(version: str, edition_id: Optional[str]):
    """A data archive belongs to the installation only when it names the
    installed release and edition."""

    def matches(found: "re.Match[str]") -> bool:
        return found.group("ver") == version and bool(found.group("ee")) == (
            edition_id == "ee"
        )

    return matches


def _ready_blockers(text: str) -> List[Dict[str, str]]:
    answered = _readiness_codes(text)[1]
    if "200" in answered:
        return []
    if answered:
        return [
            governed.fail(
                CODE_NOT_QUALIFIED,
                f"the instance is not healthy before the update (readiness answered {answered[-1]})",
            )
        ]
    return [
        governed.fail(
            CODE_PROBE_FAILED,
            "the host did not answer the readiness check; nothing was installed",
        )
    ]


def _readiness_codes(text: str) -> Tuple[List[str], List[str]]:
    """``(every code printed, the HTTP statuses the instance answered)``. A scheme
    the instance does not serve prints 000, which is not an answer."""
    codes = [
        ln.split()[-1]
        for ln in (text or "").splitlines()
        if ln.startswith("PRAXIS_READY")
    ]
    return codes, [c for c in codes if c.isdigit() and c != "000"]


def _recovery_blockers(
    cfg: Dict[str, Any],
    text: str,
    *,
    installed_version: Optional[str],
    manager: Optional[str],
    name: Optional[str],
) -> List[Dict[str, str]]:
    """Blockers unless both a data archive of the installed release and edition
    and a configuration archive are usable."""
    spec = cfg.get("prerequisites") or {}
    sec = governed.sections(text)
    now = governed.newest(sec.get("PRAXIS_NOW", []))
    max_age = float(spec.get("backup_max_age_hours") or 24) * 3600
    skew = float(spec.get("config_backup_max_clock_skew_seconds") or 300)
    found = (
        mappings.find_mapping_for_package(manager, name) if manager and name else None
    )
    installed_up = (
        mappings.upstream_version(found[0], installed_version)
        if found is not None and installed_version
        else None
    )
    edition_id = found[1]["id"] if found is not None else None
    if now is None:
        return [
            governed.fail(
                CODE_PROBE_FAILED, "the host did not report the time of its backups"
            )
        ]
    if installed_up is None:
        return [
            governed.fail(
                CODE_PROBE_FAILED,
                "the installed release is unknown, so a compatible backup cannot be confirmed",
            )
        ]
    blockers = []
    for label, key, pattern, version in (
        ("data backup", "PRAXIS_DATA", _DATA_BACKUP, installed_up),
        ("configuration backup", "PRAXIS_CONFIG", _CONFIG_BACKUP, None),
    ):
        problem = governed.recovery_problem(
            label,
            governed.archives(sec.get(key, [])),
            pattern,
            now=now,
            max_age=max_age,
            skew=skew,
            compatible=_taken_from(version, edition_id) if version else None,
            naming="the vendor's naming",
        )
        if problem:
            blockers.append(
                governed.fail(CODE_NOT_QUALIFIED, f"recovery is not ready: {problem}")
            )
    return blockers


def _migration_blockers(text: str) -> List[Dict[str, str]]:
    """Blockers unless the query answered and listed no unfinished migration."""
    lines = [
        ln.strip() for ln in text.splitlines() if ln.strip() and ln.strip() != _QUERY_OK
    ]
    if _QUERY_OK not in text or _UNAVAILABLE in text:
        return [
            governed.fail(
                CODE_PROBE_FAILED,
                "the host could not report background migration status; nothing was installed",
            )
        ]
    if lines:
        return [
            governed.fail(
                CODE_NOT_QUALIFIED,
                f"{len(lines)} background migration(s) are unfinished; wait for them to finish",
            )
        ]
    return []


def evaluate_pre_install(
    cfg: Dict[str, Any],
    outputs: Sequence[str],
    *,
    installed_version: Optional[str] = None,
    manager: Optional[str] = None,
    name: Optional[str] = None,
    offered_version: Optional[str] = None,
) -> List[Dict[str, str]]:
    """Blockers from the pre-install commands; empty only when the host confirms
    every role is running locally, a usable data and configuration backup exist,
    no background migration is unfinished, free space is sufficient and the
    instance answers its readiness check. Anything missing or ambiguous refuses."""
    del offered_version  # nothing the host reports depends on it
    if len(outputs) < 5:
        return [
            governed.fail(
                CODE_PROBE_FAILED, "the GitLab prerequisite checks did not run"
            )
        ]
    return (
        _service_blockers(cfg, outputs[0])
        + _recovery_blockers(
            cfg,
            outputs[1],
            installed_version=installed_version,
            manager=manager,
            name=name,
        )
        + _migration_blockers(outputs[2])
        + governed.disk_blockers(cfg, outputs[3])
        + _ready_blockers(outputs[4])
    )


# -- verification --------------------------------------------------------------


def verification_argvs(
    cfg: Dict[str, Any], *, manager: Optional[str] = None, name: Optional[str] = None
) -> List[List[str]]:
    """Read-only commands for the post-update check: service states, the
    installed code's version file and revision, readiness, what the running
    web process itself reports as its version and revision and, when the package
    is named, the state, exact revision and architecture the package manager
    reports for it."""
    spec = cfg.get("verification") or {}
    version_file = shlex.quote(
        governed.safe_path(spec.get("version_file"), "version_file")
    )
    runtime = spec.get("runtime") or {}
    revision_file = shlex.quote(
        governed.safe_path(runtime.get("revision_file"), "revision_file")
    )
    metrics_url = shlex.quote(governed.local_url(runtime.get("metrics_url")))
    files = governed.sh(
        # A file may lack a trailing newline, so each marker is preceded by one.
        # The inode change time is when the file reached this host; the
        # modification time is the vendor build date.
        f"cat {version_file} 2>/dev/null; echo; echo PRAXIS_REVISION; "
        f"cat {revision_file} 2>/dev/null; echo; echo PRAXIS_MTIME; "
        f"stat -c %Z {version_file} 2>/dev/null; echo PRAXIS_NOW; date +%s"
    )
    running = governed.sh(
        "echo PRAXIS_RUNTIME; "
        f"curl -s --max-time 30 {metrics_url} 2>/dev/null | grep '^deployments{{' "
        "| head -n 5; true"
    )
    argvs = [_services_argv(), files, _ready_argv(), running]
    if name:
        argvs.append(governed.revision_argv(manager or "apt", name))
    return argvs


def runtime_identity(text: str) -> List[Dict[str, str]]:
    """The version and revision the running web process reports about itself."""
    found = []
    for line in (text or "").splitlines():
        match = _RUNTIME_LINE.match(line.strip())
        if match:
            labels = dict(_LABEL.findall(match.group("labels")))
            if labels.get("version") and labels.get("revision"):
                found.append(
                    {"version": labels["version"], "revision": labels["revision"]}
                )
    return found


def _installed_code(text: str) -> Tuple[Optional[str], Optional[str]]:
    """``(version, revision)`` of the code installed on the host."""
    head = _VERSION_HEAD.match((text or "").split("PRAXIS_REVISION", 1)[0])
    revision_lines = governed.sections(text).get("PRAXIS_REVISION", [])
    return (
        head.group(1) if head else None,
        revision_lines[0] if revision_lines else None,
    )


def _installed_code_check(
    installed_code: Optional[str], expected: Optional[str]
) -> Tuple[str, str]:
    if installed_code is None or not expected:
        return "unknown", "the installed version file could not be read"
    if installed_code != expected:
        return (
            "fail",
            f"the installed code is {installed_code}, not the package version "
            f"{expected}",
        )
    return "pass", f"the installed code is {installed_code}"


def _running_identity_check(
    text: str, expected: Optional[str], code_revision: Optional[str]
) -> Tuple[str, str, Optional[str]]:
    """``(status, detail, running version)`` from what the web process reports
    about itself. The version is given only when it reports exactly one."""
    identities = runtime_identity(text)
    seen = {(i["version"], i["revision"]) for i in identities}
    if not identities:
        return (
            "unknown",
            "the running instance did not report its own version and revision",
            None,
        )
    if len(seen) != 1:
        return (
            "fail",
            "the running instance reports more than one version or revision",
            None,
        )
    running, revision = next(iter(seen))
    if expected and running != expected:
        return (
            "fail",
            f"the running instance reports version {running}, not the installed "
            f"{expected}",
            running,
        )
    if not code_revision or len(code_revision) < 7:
        return (
            "unknown",
            "the installed code revision could not be read to compare with the "
            "running instance",
            running,
        )
    if not (revision.startswith(code_revision) or code_revision.startswith(revision)):
        return (
            "fail",
            f"the running instance reports revision {revision}, not the installed "
            f"{code_revision}",
            running,
        )
    return (
        "pass",
        f"the running instance reports {running} at revision {revision}",
        running,
    )


def _services_check(
    cfg: Dict[str, Any], services: Dict[str, Dict[str, Any]]
) -> Tuple[str, str]:
    if not services:
        return "unknown", "the host did not report service states"
    needed = (cfg.get("topology") or {}).get("local_services") or []
    down = [n for n in needed if n not in services or services[n]["state"] != "run"]
    if down:
        return "fail", "not running: " + ", ".join(down)
    return "pass", "every server role is running"


def _restart_check(
    restarted: Sequence[str],
    services: Dict[str, Dict[str, Any]],
    arrived: Optional[float],
    now: Optional[float],
) -> Tuple[str, str]:
    """Whether the named services started after the installed code arrived."""
    if not services or arrived is None or now is None:
        return "unknown", "service start times could not be compared"
    age = now - arrived
    stale = [
        n
        for n in restarted
        if n not in services
        or services[n]["uptime"] is None
        or services[n]["uptime"] >= age
    ]
    if stale:
        return (
            "fail",
            "started before the installed code arrived on the host: "
            + ", ".join(stale),
        )
    return "pass", "the services restarted after the update"


def _readiness_check(text: str) -> Tuple[str, str]:
    codes, answered = _readiness_codes(text)
    if not codes:
        return "unknown", "the readiness endpoint could not be queried"
    if "200" in answered:
        return "pass", "the readiness endpoint answered 200"
    if answered:
        return "fail", f"the readiness endpoint answered {answered[-1]}"
    return "unknown", "the readiness endpoint did not answer"


def evaluate_verification(
    cfg: Dict[str, Any],
    installed_version_upstream: Optional[str],
    outputs: Sequence[str],
    *,
    expected_revision: Optional[str] = None,
    expected_epoch: Optional[int] = None,
    expected_architecture: Optional[str] = None,
    audited: Optional[Dict[str, Any]] = None,
    manager: Optional[str] = None,
) -> Dict[str, Any]:
    """Whether the running service is the expected package revision and healthy.

    Verified requires the exact package revision (the package manager's live
    answer, or when it cannot be had a fresh exact audited inventory), the running
    web process itself reporting the installed version and code revision, every
    server role running, the services restarted after the code arrived and the
    readiness endpoint answering. A file or a process age alone is never enough,
    and the upstream version alone does not identify a packaging revision. Any
    check that cannot be made is ``unknown`` and leaves the result pending; a
    check that is made and fails is ``fail``."""
    del manager  # the checks read the same on every package manager
    spec = cfg.get("verification") or {}
    checks: List[Dict[str, str]] = []

    def add(ident: str, status: str, detail: str) -> None:
        checks.append({"id": ident, "status": status, "detail": detail})

    outputs = list(outputs) + [""] * (5 - len(outputs))
    services = parse_services(outputs[0])
    sec = governed.sections(outputs[1])
    installed_code, code_revision = _installed_code(outputs[1])

    add(
        "installed_code_version",
        *_installed_code_check(installed_code, installed_version_upstream),
    )
    status, detail, revision_source = governed.package_revision_check(
        outputs[4],
        expected_revision=expected_revision,
        expected_epoch=expected_epoch,
        expected_architecture=expected_architecture,
        audited=audited,
    )
    add("package_revision", status, detail)
    status, detail, running = _running_identity_check(
        outputs[3], installed_version_upstream, code_revision
    )
    add("running_identity", status, detail)
    add("services_running", *_services_check(cfg, services))
    add(
        "restarted_after_install",
        *_restart_check(
            spec.get("restarted_services") or [],
            services,
            governed.newest(sec.get("PRAXIS_MTIME", [])),
            governed.newest(sec.get("PRAXIS_NOW", [])),
        ),
    )
    add("readiness", *_readiness_check(outputs[2]))

    return {
        "state": governed.verification_state(checks),
        "running_version": running,
        "checks": checks,
        "revision_source": revision_source,
    }


def _strict_source(
    snap: Dict[str, Any], manager: str
) -> Tuple[Optional[str], Optional[str]]:
    """``(repository, problem)``: the one known source that offered the approved
    revision on the strict repository path, or why there was none."""
    # POLICY_REPOSITORY of the shared candidate rules: the strict path, which
    # the dispatch re-validates against the host before every install.
    if snap.get("policy") != "repository" or snap.get("package_manager") != manager:
        return None, "that run did not use the strict repository path"
    instances = {
        (x.get("repo"), x.get("channel")) for x in snap.get("origin_sources") or []
    }
    repo = snap.get("origin_repo")
    if (
        snap.get("origin_sources_complete") is not True
        or len(instances) != 1
        or repo not in {r for r, _c in instances}
    ):
        return None, "the approved revision was not offered by exactly one known source"
    return repo, None


def _run_claim(
    cfg: Dict[str, Any],
    edition_id: Optional[str],
    manager: str,
    package: PatchUpdateExecutionHostPackage,
    snap: Dict[str, Any],
) -> Any:
    """What a governed run could vouch for, or why it never could: the
    ``(repository, identity)`` of the exact revision the plan approved on the
    strict repository path from one fully known official repository of the
    edition, with the edition marker on the revision; otherwise a reason string.
    Used both to decide a run is eligible to withdraw and to assess it."""
    spec = (cfg.get("editions") or {}).get(edition_id or "") or {}
    marker = spec.get("release_marker")
    bases = (spec.get("repositories") or {}).get(manager) or []
    if not marker or not bases:
        return "the mapping names no official repository for this edition"
    repo, problem = _strict_source(snap, manager)
    if problem:
        return problem
    if not any(governed.repo_matches(manager, repo, base) for base in bases):
        return f"{repo} is not the official repository of the {marker} edition"
    target = package.requested_version_snapshot
    problem = _release_marker_problem(target, marker, "installed")
    if problem:
        return problem
    want = origins.package_identity(
        "deb", snap.get("offered_epoch"), target, snap.get("package_architecture")
    )
    if want is None:
        return "the approved revision has no exact identity"
    return repo, want


# -- records -------------------------------------------------------------------


def latest_deployment(db: Session, system_id: int) -> Optional[Dict[str, Any]]:
    """The most recent successful deployment of a server package to the host."""
    return _APPLICATION.latest_deployment(db, system_id)


def _current_deployment(db: Session, system_id: int) -> Optional[Dict[str, Any]]:
    """Resolve ``latest_deployment`` at call time, so that replacing the public
    lookup also replaces what verification and host checks read."""
    return latest_deployment(db, system_id)


_APPLICATION = governed.GovernedApplication(
    MAPPING_ID, "GitLab", _run_claim, _current_deployment
)
revoke_changed_acquisitions = _APPLICATION.revoke_changed_acquisitions
acquisition_binding = _APPLICATION.acquisition_binding
record_acquisition = _APPLICATION.record_acquisition
verification_target = _APPLICATION.verification_target
verification_status = _APPLICATION.verification_status
record_verification = _APPLICATION.record_verification

# Names the shared module provides that this assessor's callers read here.
_latest_run = governed.latest_run
_run_moment = governed.run_moment
_sections = governed.sections
