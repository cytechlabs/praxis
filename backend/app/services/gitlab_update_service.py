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

import json
import re
import shlex
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..db.models import (
    AuditEvent,
    CveRecord,
    HostFacts,
    Package,
    PackageAcquisitionRevocation,
    PackageHistory,
    PackageUpdate,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionHostPackage,
    PatchUpdatePlanSelectedPackage,
    System,
)
from . import application_mapping_service as mappings
from . import cve_version_ranges as ranges
from . import update_origin_service as origins
from . import vendor_release_notice_service as notices
from .audit_event_service import emit

MAPPING_ID = "gitlab"

# Fix states.
# The installed origin of an APT package is recorded only through this path: a
# governed exact install whose own execution record, plan snapshot and a fresh
# live observation all agree. It is a separate kind from the package manager's
# own history (``dnf_from_repo``) and is not read as generic origin history.
ACQUISITION_EVIDENCE = "governed_install"
FIX_OFFERED = "fix_offered"
REPOSITORY_LAG = "repository_lag"
NO_BRANCH_FIX = "no_branch_fix"
NO_VENDOR_FINDING = "no_vendor_finding"
INSUFFICIENT = "insufficient_evidence"

# Routes.
ROUTE_PACKAGE = "package_update"
ROUTE_GUIDED = "guided_upgrade"
ROUTE_BLOCKED = "blocked"
ROUTE_NONE = "none"

# Topology states.
TOPOLOGY_SINGLE = "single_node_declared"
TOPOLOGY_MULTI = "multi_node_declared"
TOPOLOGY_CONFLICT = "conflicting_declarations"
TOPOLOGY_UNKNOWN = "unknown"

# Prerequisite statuses.
MET = "met"
UNMET = "unmet"
UNKNOWN = "unknown"
AT_DISPATCH = "checked_before_install"

# Blocker codes shared with the generic discovery vocabulary.
CODE_NOT_QUALIFIED = "not_qualified"
CODE_PROBE_FAILED = "probe_failed"

VERIFICATION_ACTION = "third_party_application.verification_recorded"

_INSTALLATION_LABELS = {
    "container": "Container image installations are not observed",
    "helm": "Helm chart installations are not observed",
    "source": "Source installations are not observed",
    "binary_archive": "Binary archive installations are not observed",
}

_SAFE_PATH = re.compile(r"^/[A-Za-z0-9_./-]{1,200}$")
_SERVICE_LINE = re.compile(
    r"^\s*(?P<state>run|down|finish):\s+(?P<name>[A-Za-z0-9_.-]+):\s*(?P<rest>.*)$"
)
_UPTIME = re.compile(r"\(pid\s+\d+\)\s+(\d+)s")
_LOCAL_URL = re.compile(r"^http://127\.0\.0\.1(:\d{1,5})?/[A-Za-z0-9_./-]{1,100}$")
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


def coverage(doc: Dict[str, Any]) -> Dict[str, Any]:
    """What the package inventory can and cannot see. An installation type that
    leaves no package behind is unknown, not absent."""
    types = doc["installation_types"]
    return {
        "observed": list(types["supported"]),
        "unknown": [
            {
                "type": kind,
                "status": "unknown",
                "reason": _INSTALLATION_LABELS.get(
                    kind, f"{kind} installations are not observed"
                ),
            }
            for kind in types["unsupported"]
        ],
    }


# -- release identity and vendor-authored CVE records --------------------------

_RELEASE_MARK = re.compile(r"^(?:\d+:)?\d+\.\d+\.\d+-([a-z]+)\.\d+")


def _repo_matches(manager: str, repo: Optional[str], base: str) -> bool:
    if not repo:
        return False
    text = repo.rstrip("/").lower()
    base = base.rstrip("/").lower()
    if manager == "apt":
        return text == base or text.startswith(base + "/")
    return text == base


def _sources(upd: PackageUpdate) -> List[str]:
    listed = [s.get("repo") for s in (upd.origin_sources or []) if s.get("repo")]
    return listed or ([upd.origin_repo] if upd.origin_repo else [])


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
    repo = pkg.install_origin_repo
    identity = origins.package_identity(
        pkg.package_type, pkg.epoch, pkg.installed_version, pkg.architecture
    )
    evidence = pkg.install_origin_evidence
    if evidence == ACQUISITION_EVIDENCE:
        # Praxis's own record of a governed install, not the package manager's
        # history, so it counts only while the execution it was made from still
        # stands and the installed observation is fresh.
        if acquisition is None or acquisition.get("status") != "ok":
            why = (acquisition or {}).get("reason") or "it was not re-checked"
            return {
                "status": "unknown",
                "repository": None,
                "evidence": None,
                "reason": "the record of the governed installation no longer "
                f"holds: {why}",
            }
        if acquisition.get("repository") != repo:
            return {
                "status": "unknown",
                "repository": None,
                "evidence": None,
                "reason": "the record of the governed installation names a "
                "different repository than the execution it came from",
            }
    elif evidence != "dnf_from_repo":
        repo = None
    if not repo or identity is None or pkg.install_origin_identity != identity:
        return {
            "status": "unknown",
            "repository": None,
            "evidence": None,
            "reason": "neither the package manager nor a governed installation "
            "recorded where the installed revision came from",
        }
    if not marker:
        return {
            "status": "unknown",
            "repository": repo,
            "reason": "the mapping names no release marker for this edition",
        }
    problem = _release_marker_problem(pkg.installed_version, marker, "installed")
    if problem:
        return {"status": "unofficial", "repository": repo, "reason": problem}
    if not any(_repo_matches(manager, repo, base) for base in bases):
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
    if upd is None:
        offered = {"status": "none", "reason": "no update is offered"}
    else:
        offered = {"status": "official", "reason": "offered by the official repository"}
        problem = _release_marker_problem(upd.available_version, marker, "offered")
        sources = _sources(upd)
        if problem:
            offered = {"status": "unofficial", "reason": problem}
        elif not sources or upd.origin_sources_complete is False:
            offered = {
                "status": "unofficial",
                "reason": "the repositories offering this version are not fully known",
            }
        else:
            for repo in sources:
                if not any(_repo_matches(manager, repo, base) for base in bases):
                    offered = {
                        "status": "unofficial",
                        "reason": f"{repo} is not the official repository of the "
                        f"{marker} edition",
                    }
                    break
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


def _vendor_findings(  # pylint: disable=too-many-locals,too-many-branches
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
        "notices": {"held": notices.summary(db)},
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

    scoped: List[Tuple[CveRecord, Dict[str, Any]]] = []
    findings: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, str]] = []
    offered_affected: List[str] = []
    offered_unresolved: List[Dict[str, str]] = []
    states: Dict[str, Tuple[str, str]] = {}
    for row, entry in entries:
        editions = record_editions(cfg, row)
        applies = editions is not None and edition_id in editions
        if applies:
            scoped.append((row, entry))
        have, why = _state_at(entry, installed_version, scheme, installed_epoch)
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
            findings.append(
                {
                    "cve_id": row.cve_id,
                    "title": row.title,
                    "affected_branch": _series_text(installed_up),
                    "fixed_in": None,
                    "fixed_branches": _branch_fixes(entry),
                    "published": (
                        row.date_published.isoformat() + "Z"
                        if row.date_published
                        else None
                    ),
                    "_entry": entry,
                }
            )
        if off == ranges.STATE_UNKNOWN:
            offered_unresolved.append({"cve_id": row.cve_id, "reason": off_why})
        elif off == ranges.STATE_IN_RANGE:
            offered_affected.append(row.cve_id)
    for item in findings:
        own = [(None, item.pop("_entry"))]
        item["fixed_in"] = _same_series(
            _first_clear_bound(own, installed_up), installed_up
        )
    out["findings"] = findings
    out["unresolved"] = unresolved + offered_unresolved
    out["offered_affected"] = sorted(set(offered_affected))
    if out["unresolved"]:
        out["reason"] = (
            f"{len(out['unresolved'])} vendor record(s) could not be settled for "
            "this release and edition: " + out["unresolved"][0]["reason"]
        )
        return out
    if findings:
        review = _notice_review(
            db,
            entries=entries,
            cfg=cfg,
            edition_id=edition_id,
            installed_up=installed_up,
            offered_up=offered_up,
            states=states,
            claim=False,
        )
        disputed = set(review["disputed"]) & {f["cve_id"] for f in findings}
        if disputed:
            # The record and the vendor's notice cannot both be right about where
            # the fix is, so neither is shown as the fixed version.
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
            return out
    if not findings:
        if out["offered_affected"]:
            out["reason"] = (
                f"the offered version {offered_up} is itself affected by "
                + ", ".join(out["offered_affected"][:5])
            )
            return out
        review = _notice_review(
            db,
            entries=entries,
            cfg=cfg,
            edition_id=edition_id,
            installed_up=installed_up,
            offered_up=offered_up,
            states=states,
            claim=False,
        )
        out["notices"] = review
        if review["problems"]:
            out["reason"] = (
                "the vendor records show no finding, but the official release "
                "notices do not agree: " + review["problems"][0]["reason"]
            )
            return out
        out["state"] = NO_VENDOR_FINDING
        out["reason"] = (
            "no imported vendor record places the installed release and edition in "
            "an affected range"
        )
        return out
    required = _same_series(_first_clear_bound(scoped, installed_up), installed_up)
    if required is None:
        out["state"] = NO_BRANCH_FIX
        out["reason"] = (
            "the vendor names no fixed version for this release branch in "
            + ", ".join(sorted(f["cve_id"] for f in findings)[:5])
            + "; the fix is in another series"
        )
        return out
    out["required_fixed_version"] = required
    if not offered_version:
        out["state"] = REPOSITORY_LAG
        out["reason"] = (
            f"the vendor fixed this branch in {required} but the repository offers "
            "no update"
        )
    elif out["offered_affected"]:
        # The offered release sits in a later range of the same series, so the
        # fix that matters is the next release clear of every range above it.
        later = _same_series(_first_clear_bound(scoped, offered_up), installed_up)
        required = later or required
        out["required_fixed_version"] = later
        out["state"] = REPOSITORY_LAG
        out["reason"] = (
            f"the offered version {offered_up} is still affected by "
            + ", ".join(out["offered_affected"][:5])
            + (f"; the vendor fix is {later}" if later else "")
        )
    elif _upstream_tuple(offered_up) is None:
        out["reason"] = "the offered version cannot be read as a GitLab release"
    elif _padded(_upstream_tuple(offered_up)) <= _padded(
        mappings.parse_numeric(installed_up)
    ):
        out["state"] = REPOSITORY_LAG
        out["reason"] = (
            f"the offered version {offered_up} is not newer than the installed "
            f"{installed_up}; the vendor fix is {required}"
        )
    elif _padded(_upstream_tuple(offered_up)) < _padded(
        mappings.parse_numeric(required)
    ):
        out["state"] = REPOSITORY_LAG
        out["reason"] = (
            f"the offered version {offered_up} is below the vendor fix {required}"
        )
    elif _series(offered_up) != _series(installed_up):
        out["state"] = REPOSITORY_LAG
        out["reason"] = (
            "the offered version is in another release series; the fix for "
            f"this branch is {required}, which the repository does not offer"
        )
    elif identity is None or not identity.get("verified"):
        out["reason"] = (
            "the offered release is outside every affected range, but it is not "
            "verified as the official release of this edition: "
            + str((identity or {}).get("reason") or "no identity evidence")
        )
    else:
        review = _notice_review(
            db,
            entries=entries,
            cfg=cfg,
            edition_id=edition_id,
            installed_up=installed_up,
            offered_up=offered_up,
            states=states,
            claim=True,
        )
        out["notices"] = review
        if review["problems"]:
            out["reason"] = (
                "the offered release is outside every affected range in the vendor "
                "records, but the official release notices do not confirm it: "
                + review["problems"][0]["reason"]
            )
            return out
        out["state"] = FIX_OFFERED
        out["claimed"] = True
        out["reason"] = (
            f"the offered version {offered_up} is outside every vendor affected "
            f"range for this edition; the vendor fix is {required}"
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
    for stmt in entry.get("versions") or []:
        start = stmt.get("version")
        if (
            str(stmt.get("status") or "").lower() == "affected"
            and start
            and re.match(r"^\d+(\.\d+)+$", start)
        ):
            found.add(start)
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


def _notice_review(  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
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
    review: Dict[str, Any] = {
        "held": notices.summary(db),
        "released": None,
        "corroborated": [],
        "problems": [],
        "disputed": [],
    }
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
        if offered_up and edition_id:
            review["released"] = notices.released_in(db, offered_up, edition_id)
        if review["released"] is None:
            problems.append(
                {
                    "cve_id": None,
                    "reason": f"no retrieved release notice announces {offered_up} "
                    "for this edition",
                }
            )
    held = notices.fixes_by_cve(db)
    known = set()
    for row, entry in entries:
        known.add(row.cve_id)
        have, off = states.get(row.cve_id, (ranges.STATE_UNKNOWN, ranges.STATE_UNKNOWN))
        record_eds = record_editions(cfg, row)
        applies = record_eds is not None and edition_id in record_eds
        note = held.get(row.cve_id)
        if note is None:
            if claim and applies and have == ranges.STATE_IN_RANGE:
                problems.append(
                    {
                        "cve_id": row.cve_id,
                        "reason": f"no retrieved release notice names {row.cve_id}",
                    }
                )
            continue
        note_eds = note.get("editions")
        if not (applies or (note_eds and edition_id in note_eds)):
            continue
        if note.get("ambiguous") or not note.get("ranges_complete") or not note_eds:
            if _record_is_elsewhere(
                entry, installed_up, offered_up
            ) and not _unreadable_notice_applies(
                note, edition_id, installed_up, offered_up
            ):
                # The notice cannot be read, but the record puts nothing of the
                # host's branch in range and the notice names no release in it:
                # the unreadable statement concerns other branches.
                continue
            problems.append(
                {
                    "cve_id": row.cve_id,
                    "reason": f"the release notice states the edition or ranges of "
                    f"{row.cve_id} ambiguously, so it neither confirms nor refutes "
                    "the record",
                }
            )
            continue
        if record_eds is None or set(note_eds) != set(record_eds):
            review["disputed"].append(row.cve_id)
            problems.append(
                {
                    "cve_id": row.cve_id,
                    "reason": f"the release notice and the record disagree on the "
                    f"editions {row.cve_id} affects",
                }
            )
            continue
        disagreement = None
        for version in _probes(entry, note["ranges"], (installed_up, offered_up)):
            record_state = _state_at(entry, version, "deb", None)[0]
            if record_state == ranges.STATE_UNKNOWN:
                continue
            if notices.in_ranges(note["ranges"], version) != (
                record_state == ranges.STATE_IN_RANGE
            ):
                disagreement = version
                break
        if disagreement is not None:
            review["disputed"].append(row.cve_id)
            problems.append(
                {
                    "cve_id": row.cve_id,
                    "reason": f"the release notice and the record disagree on "
                    f"whether {disagreement} is affected by {row.cve_id}, so no "
                    "fixed version is shown",
                }
            )
        else:
            review["corroborated"].append(row.cve_id)
    for cve, note in sorted(held.items()):
        if cve in known:
            continue
        note_eds = note.get("editions")
        if note_eds and edition_id not in note_eds:
            continue
        readable = (
            note.get("ranges")
            and note.get("ranges_complete")
            and not note.get("ambiguous")
        )
        if readable:
            bears = any(
                version and notices.in_ranges(note["ranges"], version)
                for version in (installed_up, offered_up)
            )
            why = f"a release notice names {cve} for this release, and no vendor record has been imported for it"
        else:
            bears = _unreadable_notice_applies(
                note, edition_id, installed_up, offered_up
            )
            why = (
                f"a release notice names {cve} for this branch in a statement that "
                "cannot be read as ranges, and no vendor record has been imported "
                "for it"
            )
        if bears:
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


def topology(system: Optional[System], cfg: Dict[str, Any]) -> Dict[str, Any]:
    """The operator's declaration of the installation's shape. Praxis sees
    packages, not roles, so a single-node installation is only ever declared;
    the host is then asked, before the install, whether it runs every role."""
    spec = cfg.get("topology") or {}
    names = {t.name for t in (system.tags if system is not None else [])}
    single = spec.get("single_node_tag") in names
    multi = spec.get("multi_node_tag") in names
    if single and multi:
        state, why = (
            TOPOLOGY_CONFLICT,
            "the host carries both the single-node and the multi-node declaration",
        )
    elif multi:
        state, why = (
            TOPOLOGY_MULTI,
            "the host is declared part of a multi-node installation",
        )
    elif single:
        state, why = TOPOLOGY_SINGLE, "the host is declared a single-node installation"
    else:
        state, why = (
            TOPOLOGY_UNKNOWN,
            "no declaration says whether this installation is single-node; "
            f"tag the host {spec.get('single_node_tag')!r} after confirming it",
        )
    return {"state": state, "detail": why}


def _free_space(db: Session, system_id: int, cfg: Dict[str, Any]) -> Dict[str, Any]:
    spec = cfg.get("prerequisites") or {}
    need = int(spec.get("min_free_bytes") or 0)
    facts = db.query(HostFacts).filter(HostFacts.system_id == system_id).first()
    disks = facts.disks if facts is not None else None
    base = {"id": "free_space", "label": "Free disk space"}
    if not disks:
        return {
            **base,
            "status": UNKNOWN,
            "detail": "no disk facts have been collected",
        }
    worst: Optional[int] = None
    for path in spec.get("free_space_paths") or []:
        best = None
        for disk in disks:
            mount = str(disk.get("mountpoint") or "")
            if (
                path == mount
                or path.startswith(mount.rstrip("/") + "/")
                or mount == "/"
            ):
                if best is None or len(mount) > len(str(best.get("mountpoint"))):
                    best = disk
        if best is None:
            return {
                **base,
                "status": UNKNOWN,
                "detail": f"no filesystem is known for {path}",
            }
        free = int(best.get("free_bytes") or 0)
        worst = free if worst is None else min(worst, free)
    if worst is None:
        return {**base, "status": UNKNOWN, "detail": "no paths are configured"}
    gib = need / 1024**3
    if worst < need:
        return {
            **base,
            "status": UNMET,
            "detail": f"{worst} bytes free, below the {gib:.0f} GiB Praxis requires",
        }
    return {**base, "status": MET, "detail": f"{worst} bytes free"}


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
    items.append(_free_space(db, system.id, cfg))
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


def guided_upgrade(  # pylint: disable=too-many-locals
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
    reachable: List[Dict[str, Any]] = []
    path: List[Dict[str, Any]] = []
    beyond: Optional[str] = None
    for stop in cons["required_stops"]:
        here = _stop_tuple(stop)
        passed = ins is not None and ins >= here
        if target is not None and here > target:
            if not passed and beyond is None:
                beyond = _stop_text(stop)
            continue
        reachable.append(dict(stop))
        if passed or ins is None:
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
        if target is not None and (ins is None or target > ins):
            path.append({"version": target_up, "kind": "target", "conditional": False})
    elif path and target_up:
        path[-1]["target"] = True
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
        "steps": steps,
    }


# -- the assessment ---------------------------------------------------------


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
    reasons: List[Dict[str, str]] = []
    blockers: List[Dict[str, str]] = []
    terminal = qualification is not None and qualification.get("code") in (
        "same_version",
        "downgrade",
    )
    if upd is None or terminal:
        route = ROUTE_NONE
    else:
        if qualification is not None and not qualification.get("qualified"):
            reasons.append(
                {
                    "code": qualification.get("code") or "not_qualified",
                    "message": qualification.get("reason") or "not qualified",
                }
            )
        if topo["state"] != TOPOLOGY_SINGLE:
            reasons.append(
                {"code": f"topology_{topo['state']}", "message": topo["detail"]}
            )
        # Eligibility needs the offered release to be official. Provenance of the
        # installed package decides whether a vendor result is confirmed, not
        # whether an update may be offered; the shared installed-origin gate
        # governs that.
        if identity["offered"]["status"] != "official":
            reasons.append(
                {
                    "code": "repository_identity_unverified",
                    "message": "the offered release is not verified as the official "
                    "release of this edition: " + identity["offered"]["reason"],
                }
            )
        unmet = [
            p for p in prerequisites if p["status"] == UNMET and p["id"] == "free_space"
        ]
        for item in unmet:
            blockers.append(
                {
                    "code": CODE_NOT_QUALIFIED,
                    "message": f"{item['label']}: {item['detail']}",
                }
            )
        if reasons:
            route = ROUTE_GUIDED
            for reason in reasons:
                blockers.append(
                    {
                        "code": CODE_NOT_QUALIFIED,
                        "message": f"guided upgrade required: {reason['message']}",
                    }
                )
        elif blockers:
            route = ROUTE_BLOCKED
        else:
            route = ROUTE_PACKAGE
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
        "fix_claim": (
            {
                "claimed": True,
                "basis": "vendor_cve_record",
                "fixed_version": vendor["required_fixed_version"],
                "cves": sorted({f["cve_id"] for f in vendor["findings"]}),
            }
            if vendor["claimed"]
            else None
        ),
    }


def snapshot(assessment: Dict[str, Any]) -> Dict[str, Any]:
    """The part of an assessment approval records, so dispatch can tell that the
    basis changed."""
    return {
        "route": assessment["route"],
        "topology": assessment["topology"]["state"],
        "fixed_version": assessment["versions"]["fixed"],
        "fix_state": assessment["vendor"]["state"],
    }


def changed_since(
    recorded: Optional[Dict[str, Any]], current: Dict[str, Any]
) -> List[Dict[str, str]]:
    """Blockers when what approval relied on no longer holds."""
    if not recorded:
        return []
    now = snapshot(current)
    out = []
    if recorded.get("topology") != now["topology"]:
        out.append(
            {
                "code": CODE_NOT_QUALIFIED,
                "message": "the declared topology changed since the update was approved",
            }
        )
    if current["route"] != ROUTE_PACKAGE:
        out.append(
            {
                "code": CODE_NOT_QUALIFIED,
                "message": "the update is no longer a package update for this installation",
            }
        )
    return out


# -- read-only host checks ---------------------------------------------------


def _path(value: Any, what: str) -> str:
    text = str(value or "")
    if not _SAFE_PATH.match(text):
        raise ValueError(f"{what} is not a safe absolute path")
    return text


def _sh(script: str) -> List[str]:
    return ["sh", "-c", script]


def _services_argv() -> List[str]:
    # The status command exits non-zero while any service is down, and that is
    # exactly the answer wanted, so its exit status is not the signal. A host
    # that cannot report prints no service lines at all.
    return _sh("gitlab-ctl status 2>&1; true")


def _ready_argv() -> List[str]:
    return _sh(
        "for s in https http; do "
        'c=$(curl -ksS -o /dev/null -w "%{http_code}" --max-time 15 '
        '"$s://127.0.0.1/-/readiness" 2>/dev/null); '
        'echo "PRAXIS_READY $s $c"; [ "$c" = 200 ] && break; done; true'
    )


def pre_install_argvs(cfg: Dict[str, Any]) -> List[List[str]]:
    """Read-only commands run immediately before the install: service states,
    the recovery archives, unfinished background migrations, free disk space and
    the instance's readiness. Each exits zero so that a negative answer is judged
    here instead of surfacing as a failure."""
    spec = cfg.get("prerequisites") or {}
    data = shlex.quote(_path(spec.get("backup_dir"), "backup_dir"))
    conf = shlex.quote(_path(spec.get("config_backup_dir"), "config_backup_dir"))
    backups = _sh(
        f"echo PRAXIS_DATA; find {data} -maxdepth 1 -type f -size +0 "
        "-name '*_gitlab_backup.tar' -printf '%T@ %s %f\\n' 2>/dev/null; "
        f"echo PRAXIS_CONFIG; find {conf} -maxdepth 1 -type f -size +0 "
        "-name 'gitlab_config_*.tar' -printf '%T@ %s %f\\n' 2>/dev/null; "
        "echo PRAXIS_NOW; date +%s"
    )
    migrations = _sh(
        f'gitlab-psql -t -A -c "{_MIGRATION_SQL}" 2>&1 && echo {_QUERY_OK} '
        f"|| echo {_UNAVAILABLE}"
    )
    paths = [_path(p, "free_space_paths") for p in spec.get("free_space_paths") or []]
    disk = _sh(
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


def _fail(code: str, message: str) -> Dict[str, str]:
    return {"code": code, "message": message}


def _service_blockers(cfg: Dict[str, Any], text: str) -> List[Dict[str, str]]:
    services = parse_services(text)
    if not services:
        return [
            _fail(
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
            _fail(
                CODE_NOT_QUALIFIED,
                "this host does not run every server role locally ("
                + ", ".join(absent)
                + " missing), so it is not a single-node installation; use a guided upgrade",
            )
        )
    if down:
        out.append(
            _fail(
                CODE_NOT_QUALIFIED,
                "services are not running before the update: " + ", ".join(down),
            )
        )
    return out


def _sections(text: str) -> Dict[str, List[str]]:
    sections: Dict[str, List[str]] = {}
    current = None
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("PRAXIS_"):
            current = line
            sections.setdefault(current, [])
        elif current and line:
            sections[current].append(line)
    return sections


def _newest(values: Sequence[str]) -> Optional[float]:
    nums = []
    for v in values:
        try:
            nums.append(float(v))
        except ValueError:
            continue
    return max(nums) if nums else None


_DATA_BACKUP = re.compile(
    r"^(?P<ts>\d+)_\d{4}_\d{2}_\d{2}(?:_(?P<ver>\d+\.\d+\.\d+)(?P<ee>-ee)?)?"
    r"_gitlab_backup\.tar$"
)
_CONFIG_BACKUP = re.compile(r"^gitlab_config_(?P<ts>\d+)_\d{4}_\d{2}_\d{2}\.tar$")
# A tar is written after the time in its name, never before it, and a backup of a
# large instance can take hours.
_MAX_WRITE_SECONDS = 12 * 3600


def _archives(lines: Sequence[str]) -> List[Tuple[float, int, str]]:
    found = []
    for line in lines:
        parts = line.split(None, 2)
        if len(parts) != 3:
            continue
        try:
            found.append((float(parts[0]), int(parts[1]), parts[2]))
        except ValueError:
            continue
    return found


def _recovery_problem(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    label: str,
    archives: Sequence[Tuple[float, int, str]],
    pattern: "re.Pattern[str]",
    *,
    now: float,
    max_age: float,
    skew: float,
    version: Optional[str] = None,
    edition_id: Optional[str] = None,
) -> Optional[str]:
    """Why no archive proves recovery readiness, or None when one does. An
    archive counts only if it is a nonempty regular file with the vendor's
    naming, written when its name says, not in the future, recent enough and
    (for data) taken from the version and edition now installed."""
    if not archives:
        return (
            f"no nonempty regular {label} archive was found in the default location; "
            "create one and keep a copy off the host"
        )
    seen = set()
    for mtime, size, name in archives:
        match = pattern.match(name)
        if size <= 0:
            seen.add("empty")
            continue
        if match is None:
            seen.add("name")
            continue
        stamp = int(match.group("ts"))
        if (
            mtime > now + skew
            or stamp > now + skew
            or not stamp - skew <= mtime <= stamp + _MAX_WRITE_SECONDS
        ):
            seen.add("time")
            continue
        if version is not None and (
            match.group("ver") != version
            or bool(match.group("ee")) != (edition_id == "ee")
        ):
            seen.add("version")
            continue
        if now - mtime > max_age:
            seen.add("old")
            continue
        return None
    for key, text in (
        ("version", f"no {label} archive was taken from the installed version"),
        (
            "old",
            f"the newest compatible {label} archive is older than {int(max_age // 3600)} hours",
        ),
        ("time", f"the {label} archives carry implausible times"),
        ("empty", f"the {label} archives are empty"),
        ("name", f"the {label} archives are not in the vendor's naming"),
    ):
        if key in seen:
            return text
    return f"no usable {label} archive was found"


def _disk_blockers(cfg: Dict[str, Any], text: str) -> List[Dict[str, str]]:
    spec = cfg.get("prerequisites") or {}
    need = int(spec.get("min_free_bytes") or 0)
    sec = _sections(text)
    blockers: List[Dict[str, str]] = []
    paths = spec.get("free_space_paths") or []
    if not paths:
        return [_fail(CODE_PROBE_FAILED, "no disk paths are configured to check")]
    for path in paths:
        rows = sec.get(f"PRAXIS_DF {path}", [])
        avail = None
        if rows:
            fields = rows[-1].split()
            if len(fields) >= 6 and fields[3].isdigit():
                avail = int(fields[3]) * 1024
        if avail is None:
            blockers.append(
                _fail(
                    CODE_PROBE_FAILED,
                    f"the host could not report free space for {path}; nothing was installed",
                )
            )
        elif avail < need:
            blockers.append(
                _fail(
                    CODE_NOT_QUALIFIED,
                    f"{path} has {avail} bytes free, below the {need / 1024**3:.0f} GiB "
                    "Praxis requires before an update",
                )
            )
    return blockers


def _ready_blockers(text: str) -> List[Dict[str, str]]:
    answered = _readiness_codes(text)[1]
    if "200" in answered:
        return []
    if answered:
        return [
            _fail(
                CODE_NOT_QUALIFIED,
                f"the instance is not healthy before the update (readiness answered {answered[-1]})",
            )
        ]
    return [
        _fail(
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


def evaluate_pre_install(  # pylint: disable=too-many-locals
    cfg: Dict[str, Any],
    outputs: Sequence[str],
    *,
    installed_version: Optional[str] = None,
    manager: Optional[str] = None,
    name: Optional[str] = None,
) -> List[Dict[str, str]]:
    """Blockers from the pre-install commands; empty only when the host confirms
    every role is running locally, a usable data and configuration backup exist,
    no background migration is unfinished, free space is sufficient and the
    instance answers its readiness check. Anything missing or ambiguous refuses."""
    if len(outputs) < 5:
        return [_fail(CODE_PROBE_FAILED, "the GitLab prerequisite checks did not run")]
    blockers = _service_blockers(cfg, outputs[0])
    spec = cfg.get("prerequisites") or {}
    sec = _sections(outputs[1])
    now = _newest(sec.get("PRAXIS_NOW", []))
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
        blockers.append(
            _fail(CODE_PROBE_FAILED, "the host did not report the time of its backups")
        )
    elif installed_up is None:
        blockers.append(
            _fail(
                CODE_PROBE_FAILED,
                "the installed release is unknown, so a compatible backup cannot be confirmed",
            )
        )
    else:
        for label, key, pattern, version in (
            ("data backup", "PRAXIS_DATA", _DATA_BACKUP, installed_up),
            ("configuration backup", "PRAXIS_CONFIG", _CONFIG_BACKUP, None),
        ):
            problem = _recovery_problem(
                label,
                _archives(sec.get(key, [])),
                pattern,
                now=now,
                max_age=max_age,
                skew=skew,
                version=version,
                edition_id=edition_id,
            )
            if problem:
                blockers.append(
                    _fail(CODE_NOT_QUALIFIED, f"recovery is not ready: {problem}")
                )
    migrations = outputs[2]
    lines = [
        ln.strip()
        for ln in migrations.splitlines()
        if ln.strip() and ln.strip() != _QUERY_OK
    ]
    if _QUERY_OK not in migrations or _UNAVAILABLE in migrations:
        blockers.append(
            _fail(
                CODE_PROBE_FAILED,
                "the host could not report background migration status; nothing was installed",
            )
        )
    elif lines:
        blockers.append(
            _fail(
                CODE_NOT_QUALIFIED,
                f"{len(lines)} background migration(s) are unfinished; wait for them to finish",
            )
        )
    return blockers + _disk_blockers(cfg, outputs[3]) + _ready_blockers(outputs[4])


# -- verification --------------------------------------------------------------


def _local_url(value: Any) -> str:
    text = str(value or "")
    if not _LOCAL_URL.match(text):
        raise ValueError("the runtime identity URL must be a local http address")
    return text


_PLAIN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")
_DPKG_STATES = (
    "installed",
    "config-files",
    "half-installed",
    "unpacked",
    "half-configured",
    "triggers-awaited",
    "triggers-pending",
    "not-installed",
)
_REVISION_LINE = re.compile(
    r"^(?P<state>" + "|".join(_DPKG_STATES) + r")\t(?P<version>\S+)\t(?P<arch>\S+)$"
)
_EPOCH = re.compile(r"^(?:(\d+)|\(none\)):")


def _revision_argv(manager: str, name: str) -> List[str]:
    """What the package manager itself reports for ``name``: its state, the exact
    revision with its epoch and its architecture, one tab-separated line per
    installed instance. dpkg also reports a package that was removed but left its
    configuration (``config-files``) or is half installed, which is why the state
    is part of the answer. Prints nothing when the package is unknown or the
    query fails; the answer is judged in Python."""
    if not _PLAIN_NAME.match(name or ""):
        raise ValueError("not a package name")
    quoted = shlex.quote(name)
    if manager == "rpm":
        return _sh(
            "rpm -q --qf "
            "'installed\\t%{EPOCH}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\n' "
            f"{quoted} 2>/dev/null; true"
        )
    return _sh(
        "dpkg-query -W -f="
        "'${db:Status-Status}\\t${Version}\\t${Architecture}\\n' "
        f"{quoted} 2>/dev/null; true"
    )


def verification_argvs(
    cfg: Dict[str, Any], *, manager: Optional[str] = None, name: Optional[str] = None
) -> List[List[str]]:
    """Read-only commands for the post-update check: service states, the
    installed code's version file and revision, readiness, what the running
    web process itself reports as its version and revision and, when the package
    is named, the state, exact revision and architecture the package manager
    reports for it."""
    spec = cfg.get("verification") or {}
    version_file = shlex.quote(_path(spec.get("version_file"), "version_file"))
    runtime = spec.get("runtime") or {}
    revision_file = shlex.quote(_path(runtime.get("revision_file"), "revision_file"))
    metrics_url = shlex.quote(_local_url(runtime.get("metrics_url")))
    files = _sh(
        # A file may lack a trailing newline, so each marker is preceded by one.
        # The inode change time is when the file reached this host; the
        # modification time is the vendor build date.
        f"cat {version_file} 2>/dev/null; echo; echo PRAXIS_REVISION; "
        f"cat {revision_file} 2>/dev/null; echo; echo PRAXIS_MTIME; "
        f"stat -c %Z {version_file} 2>/dev/null; echo PRAXIS_NOW; date +%s"
    )
    running = _sh(
        "echo PRAXIS_RUNTIME; "
        f"curl -s --max-time 30 {metrics_url} 2>/dev/null | grep '^deployments{{' "
        "| head -n 5; true"
    )
    argvs = [_services_argv(), files, _ready_argv(), running]
    if name:
        argvs.append(_revision_argv(manager or "apt", name))
    return argvs


def revision_key(version: Optional[str], epoch: Optional[int] = None) -> Optional[str]:
    """The exact revision as ``epoch:version``. An absent epoch and a zero epoch
    are the same revision; any other epoch is part of the identity and is never
    dropped. A version that carries its own epoch and is given a different one is
    not a usable identity."""
    text = (version or "").strip()
    if not text:
        return None
    found = _EPOCH.match(text)
    inline = None
    if found:
        inline = int(found.group(1)) if found.group(1) is not None else 0
        text = text[found.end() :]
    if not text:
        return None
    if inline is not None and epoch is not None and inline != epoch:
        return None
    return f"{inline if inline is not None else (epoch or 0)}:{text}"


def installed_revisions(text: str) -> List[Dict[str, str]]:
    """The package instances the package manager printed: state, exact revision
    (epoch included) and architecture."""
    found: List[Dict[str, str]] = []
    for line in (text or "").splitlines():
        match = _REVISION_LINE.match(line.rstrip("\r"))
        if not match:
            continue
        key = revision_key(match.group("version"))
        entry = {
            "state": match.group("state"),
            "revision": key or "",
            "arch": match.group("arch"),
        }
        if key and entry not in found:
            found.append(entry)
    return found


def audited_revision(  # pylint: disable=too-many-arguments,too-many-return-statements
    cfg: Dict[str, Any],
    *,
    installed_version: Optional[str],
    audited_at: Optional[datetime],
    expected: Optional[str],
    installed_epoch: Optional[int] = None,
    expected_epoch: Optional[int] = None,
    deployed_at: Optional[datetime] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Whether the inventory is fresh, exact evidence of the expected package
    revision. Freshness is the time the host's packages were last observed
    (``Package.last_audited``), never the row's update time, which any unrelated
    write moves. The observation must be strictly later than the latest
    deployment, not in the future and no older than the mapping's limit, and the
    audited revision, epoch included, must be exactly the expected one."""
    now = now or datetime.utcnow()
    limit = (cfg.get("verification") or {}).get("inventory_max_age_hours")
    if audited_at is None or not expected:
        return {
            "status": "unknown",
            "detail": "the inventory has no audit of this package",
        }
    have = revision_key(installed_version, installed_epoch)
    want = revision_key(expected, expected_epoch)
    if have is None or want is None or have != want:
        return {
            "status": "unknown",
            "detail": f"the audited inventory lists {have or installed_version}, not "
            f"the expected {want or expected}",
        }
    if audited_at > now:
        return {
            "status": "unknown",
            "detail": "the inventory audit time is in the future",
        }
    if deployed_at is not None and audited_at <= deployed_at:
        return {
            "status": "unknown",
            "detail": "the inventory was not audited after the latest deployment finished",
        }
    if not isinstance(limit, (int, float)) or limit <= 0:
        return {
            "status": "unknown",
            "detail": "the mapping sets no inventory age limit",
        }
    if (now - audited_at).total_seconds() > limit * 3600:
        return {
            "status": "unknown",
            "detail": f"the inventory was audited more than {limit} hours ago",
        }
    return {
        "status": "pass",
        "detail": f"the inventory audited at {audited_at.isoformat()}Z lists {want}",
    }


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


def evaluate_verification(  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
    cfg: Dict[str, Any],
    installed_version_upstream: Optional[str],
    outputs: Sequence[str],
    *,
    expected_revision: Optional[str] = None,
    expected_epoch: Optional[int] = None,
    expected_architecture: Optional[str] = None,
    audited: Optional[Dict[str, Any]] = None,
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
    spec = cfg.get("verification") or {}
    checks: List[Dict[str, str]] = []

    def add(ident: str, status: str, detail: str) -> None:
        checks.append({"id": ident, "status": status, "detail": detail})

    outputs = list(outputs) + [""] * (5 - len(outputs))
    services = parse_services(outputs[0])
    sec = _sections(outputs[1])
    file_text = (outputs[1] or "").split("PRAXIS_REVISION", 1)[0]
    head = _VERSION_HEAD.match(file_text)
    installed_code = head.group(1) if head else None
    revision_lines = sec.get("PRAXIS_REVISION", [])
    code_revision = revision_lines[0] if revision_lines else None
    running = None
    mtime = _newest(sec.get("PRAXIS_MTIME", []))
    now = _newest(sec.get("PRAXIS_NOW", []))

    if installed_code is None or not installed_version_upstream:
        add(
            "installed_code_version",
            "unknown",
            "the installed version file could not be read",
        )
    elif installed_code != installed_version_upstream:
        add(
            "installed_code_version",
            "fail",
            f"the installed code is {installed_code}, not the package version "
            f"{installed_version_upstream}",
        )
    else:
        add("installed_code_version", "pass", f"the installed code is {installed_code}")

    revision_source = None
    live = installed_revisions(outputs[4])
    want = revision_key(expected_revision, expected_epoch)
    if not want:
        add(
            "package_revision",
            "unknown",
            "the package revision that should be installed is not known",
        )
    else:
        relevant = [
            e
            for e in live
            if not expected_architecture or e["arch"] == expected_architecture
        ]
        installed = [e for e in relevant if e["state"] == "installed"]
        if live and not relevant:
            add(
                "package_revision",
                "fail",
                "the package manager reports the package only for architecture "
                + ", ".join(sorted({e["arch"] for e in live}))
                + f", not {expected_architecture}",
            )
        elif relevant and not installed:
            states = ", ".join(sorted({e["state"] for e in relevant}))
            add(
                "package_revision",
                "fail",
                f"the package manager reports the package as {states}, not installed",
            )
        elif len({e["revision"] for e in installed}) > 1:
            add(
                "package_revision",
                "unknown",
                "the package manager reports more than one installed revision: "
                + ", ".join(sorted({e["revision"] for e in installed})),
            )
        elif installed:
            if installed[0]["revision"] == want:
                revision_source = "live"
                add(
                    "package_revision",
                    "pass",
                    f"the package manager reports {want} installed",
                )
            else:
                add(
                    "package_revision",
                    "fail",
                    f"the package manager reports {installed[0]['revision']} "
                    f"installed, not the expected {want}",
                )
        elif audited and audited.get("status") == "pass":
            revision_source = "audited"
            add(
                "package_revision",
                "pass",
                audited["detail"] + " (the live check was not answered)",
            )
        else:
            why = (audited or {}).get("detail") or "no inventory evidence"
            add(
                "package_revision",
                "unknown",
                "the package manager did not report the installed revision and " + why,
            )

    identities = runtime_identity(outputs[3])
    seen = {(i["version"], i["revision"]) for i in identities}
    if not identities:
        add(
            "running_identity",
            "unknown",
            "the running instance did not report its own version and revision",
        )
    elif len(seen) != 1:
        add(
            "running_identity",
            "fail",
            "the running instance reports more than one version or revision",
        )
    else:
        running, revision = next(iter(seen))
        if installed_version_upstream and running != installed_version_upstream:
            add(
                "running_identity",
                "fail",
                f"the running instance reports version {running}, not the installed "
                f"{installed_version_upstream}",
            )
        elif not code_revision or len(code_revision) < 7:
            add(
                "running_identity",
                "unknown",
                "the installed code revision could not be read to compare with the "
                "running instance",
            )
        elif not (
            revision.startswith(code_revision) or code_revision.startswith(revision)
        ):
            add(
                "running_identity",
                "fail",
                f"the running instance reports revision {revision}, not the installed "
                f"{code_revision}",
            )
        else:
            add(
                "running_identity",
                "pass",
                f"the running instance reports {running} at revision {revision}",
            )

    if not services:
        add("services_running", "unknown", "the host did not report service states")
    else:
        needed = (cfg.get("topology") or {}).get("local_services") or []
        down = [n for n in needed if n not in services or services[n]["state"] != "run"]
        if down:
            add("services_running", "fail", "not running: " + ", ".join(down))
        else:
            add("services_running", "pass", "every server role is running")

    restarted = spec.get("restarted_services") or []
    if not services or mtime is None or now is None:
        add(
            "restarted_after_install",
            "unknown",
            "service start times could not be compared",
        )
    else:
        age = now - mtime
        stale = [
            n
            for n in restarted
            if n not in services
            or services[n]["uptime"] is None
            or services[n]["uptime"] >= age
        ]
        if stale:
            add(
                "restarted_after_install",
                "fail",
                "started before the installed code arrived on the host: "
                + ", ".join(stale),
            )
        else:
            add(
                "restarted_after_install",
                "pass",
                "the services restarted after the update",
            )

    codes, answered = _readiness_codes(outputs[2])
    if not codes:
        add("readiness", "unknown", "the readiness endpoint could not be queried")
    elif "200" in answered:
        add("readiness", "pass", "the readiness endpoint answered 200")
    elif answered:
        add("readiness", "fail", f"the readiness endpoint answered {answered[-1]}")
    else:
        add("readiness", "unknown", "the readiness endpoint did not answer")

    statuses = {c["status"] for c in checks}
    state = (
        "failed"
        if "fail" in statuses
        else ("pending" if "unknown" in statuses else "verified")
    )
    return {
        "state": state,
        "running_version": running,
        "checks": checks,
        "revision_source": revision_source,
    }


def _package_names(doc: Dict[str, Any]) -> List[str]:
    return sorted({p["name"] for ed in doc["editions"] for p in ed["packages"]})


def _approved_identity(
    db: Session, host: PatchUpdateExecutionHost, package: Any
) -> Dict[str, Any]:
    """The epoch and architecture of the candidate that was approved for this
    deployment, from the plan's selected package. Unknown when the plan row is
    gone or several approved candidates name the same version with different
    identities."""
    unknown: Dict[str, Any] = {"epoch": None, "architecture": None}
    row = (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter(
            PatchUpdatePlanSelectedPackage.plan_host_id == host.plan_host_id,
            PatchUpdatePlanSelectedPackage.package_name == package.package_name,
        )
        .first()
    )
    if row is None:
        return unknown
    matches = [
        c
        for c in ((row.details or {}).get("candidates") or [])
        if c.get("offered_version") == package.requested_version_snapshot
    ]
    epochs = {c.get("offered_epoch") for c in matches}
    arches = {c.get("package_architecture") for c in matches}
    return {
        "epoch": next(iter(epochs)) if len(epochs) == 1 else None,
        "architecture": next(iter(arches)) if len(arches) == 1 else None,
    }


def latest_deployment(db: Session, system_id: int) -> Optional[Dict[str, Any]]:
    """The most recent successful deployment of a server package to the host,
    from the execution records: the revision it requested with the approved epoch
    and architecture, and when it finished. Read only; the execution is recorded
    by the shared dispatch."""
    doc = mappings.get_mapping(MAPPING_ID)
    row = (
        db.query(PatchUpdateExecutionHostPackage, PatchUpdateExecutionHost)
        .join(
            PatchUpdateExecutionHost,
            PatchUpdateExecutionHost.id
            == PatchUpdateExecutionHostPackage.execution_host_id,
        )
        .filter(
            PatchUpdateExecutionHost.system_id_snapshot == system_id,
            PatchUpdateExecutionHostPackage.package_name.in_(_package_names(doc)),
            # PACKAGE_OUTCOME_SUCCEEDED of the dispatcher.
            PatchUpdateExecutionHostPackage.outcome == "succeeded",
        )
        .order_by(PatchUpdateExecutionHostPackage.id.desc())
        .first()
    )
    if row is None:
        return None
    package, host = row
    moments = [
        t for t in (host.completed_at, package.updated_at, package.created_at) if t
    ]
    approved = _approved_identity(db, host, package)
    return {
        "package": package.package_name,
        "target": package.requested_version_snapshot,
        "epoch": approved["epoch"],
        "architecture": approved["architecture"],
        "at": max(moments) if moments else None,
    }


def _latest_run(
    db: Session, system_id: int, name: str
) -> Optional[Tuple[PatchUpdateExecutionHostPackage, PatchUpdateExecutionHost]]:
    """The newest governed run of ``name`` on the host, whatever its outcome."""
    return (
        db.query(PatchUpdateExecutionHostPackage, PatchUpdateExecutionHost)
        .join(
            PatchUpdateExecutionHost,
            PatchUpdateExecutionHost.id
            == PatchUpdateExecutionHostPackage.execution_host_id,
        )
        .filter(
            PatchUpdateExecutionHost.system_id_snapshot == system_id,
            PatchUpdateExecutionHostPackage.package_name == name,
        )
        .order_by(PatchUpdateExecutionHostPackage.id.desc())
        .first()
    )


def _approved_candidate(
    db: Session, host: PatchUpdateExecutionHost, package: Any
) -> Optional[Dict[str, Any]]:
    """The one candidate snapshot that was approved for the exact revision this
    run installed, or None when none or several differing ones were."""
    row = (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter(
            PatchUpdatePlanSelectedPackage.plan_host_id == host.plan_host_id,
            PatchUpdatePlanSelectedPackage.package_name == package.package_name,
        )
        .first()
    )
    if row is None:
        return None
    matches = [
        c
        for c in ((row.details or {}).get("candidates") or [])
        if c.get("offered_version") == package.requested_version_snapshot
    ]
    keys = {
        (c.get("offered_epoch"), c.get("package_architecture"), c.get("origin_repo"))
        for c in matches
    }
    return matches[0] if matches and len(keys) == 1 else None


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
    # POLICY_REPOSITORY of the shared candidate rules: the strict path, which
    # the dispatch re-validates against the host before every install.
    if snap.get("policy") != "repository" or snap.get("package_manager") != manager:
        return "that run did not use the strict repository path"
    instances = {
        (x.get("repo"), x.get("channel")) for x in snap.get("origin_sources") or []
    }
    repo = snap.get("origin_repo")
    if (
        snap.get("origin_sources_complete") is not True
        or len(instances) != 1
        or repo not in {r for r, _c in instances}
    ):
        return "the approved revision was not offered by exactly one known source"
    if not any(_repo_matches(manager, repo, base) for base in bases):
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


def _run_moment(
    package: PatchUpdateExecutionHostPackage, host: PatchUpdateExecutionHost
) -> Optional[datetime]:
    """When the governed run was complete. An inventory observation counts, to
    confirm the installation or to withdraw it, only if it is strictly later."""
    moments = [
        t for t in (host.completed_at, package.updated_at, package.created_at) if t
    ]
    return max(moments) if moments else None


def _revocation(
    db: Session, package: PatchUpdateExecutionHostPackage
) -> Optional[PackageAcquisitionRevocation]:
    """The record that this governed run stopped vouching, if one was written."""
    return (
        db.query(PackageAcquisitionRevocation)
        .filter(PackageAcquisitionRevocation.execution_package_id == package.id)
        .first()
    )


def revoke_changed_acquisitions(  # pylint: disable=too-many-locals
    db: Session,
    system_id: int,
    inventory: Sequence[Dict[str, Any]],
    *,
    observed_at: datetime,
    complete: bool,
) -> List[PackageAcquisitionRevocation]:
    """Withdraw the authority of a governed installation the host has left.

    ``inventory`` is an APT package listing observed from ``observed_at`` (taken
    before the listing was read) and ``complete`` says it ran to its end: the
    producer exited zero, nothing was clipped and no diagnostic came with it.
    Only the mapping's configured APT server packages are considered, and only
    their newest governed run on the host, when it succeeded, was an eligible
    repository execution (the plan approved the exact revision on the strict
    repository path from the edition's one official repository) and completed
    before ``observed_at``. A listing that holds the package's architecture at
    any other revision writes one durable record against that run. A listing
    that lacks the package does so only when it is ``complete``: absence from a
    partial or incomplete listing proves nothing and withdraws nothing.

    The record is keyed by the run, not by the package row, so deleting and
    recreating the row does not clear it, and a later scan that finds the exact
    approved revision again does not either: only a newer successful governed
    installation, a different run, can restore it. Observations that cannot be
    shown to follow the run (taken at or before it completed) never withdraw
    anything, which keeps the rule symmetric with the one that lets an
    observation confirm it."""
    doc = mappings.get_mapping(MAPPING_ID)
    if doc is None:
        return []
    cfg = config(doc)
    editions = {
        entry["name"]: edition["id"]
        for edition in doc.get("editions") or []
        for entry in edition.get("packages") or []
        if entry.get("manager") == origins.MANAGER_APT
    }
    if not editions:
        return []
    newest = [
        row_id
        for (row_id,) in db.query(func.max(PatchUpdateExecutionHostPackage.id))
        .join(
            PatchUpdateExecutionHost,
            PatchUpdateExecutionHost.id
            == PatchUpdateExecutionHostPackage.execution_host_id,
        )
        .filter(
            PatchUpdateExecutionHost.system_id_snapshot == system_id,
            PatchUpdateExecutionHostPackage.package_name.in_(sorted(editions)),
        )
        .group_by(PatchUpdateExecutionHostPackage.package_name)
        .all()
    ]
    if not newest:
        return []
    runs = (
        db.query(PatchUpdateExecutionHostPackage, PatchUpdateExecutionHost)
        .join(
            PatchUpdateExecutionHost,
            PatchUpdateExecutionHost.id
            == PatchUpdateExecutionHostPackage.execution_host_id,
        )
        .filter(
            PatchUpdateExecutionHostPackage.id.in_(newest),
            PatchUpdateExecutionHostPackage.outcome == "succeeded",
        )
        .all()
    )
    listed: Dict[Tuple[str, str], Optional[str]] = {}
    for entry in inventory:
        listed[(entry.get("name") or "", entry.get("architecture") or "")] = (
            origins.package_identity(
                "deb",
                entry.get("epoch"),
                entry.get("version"),
                entry.get("architecture"),
            )
        )
    written: List[PackageAcquisitionRevocation] = []
    for package, host in runs:
        moment = _run_moment(package, host)
        if moment is None or observed_at <= moment or _revocation(db, package):
            continue
        snap = _approved_candidate(db, host, package)
        if snap is None:
            continue
        claim = _run_claim(
            cfg, editions[package.package_name], origins.MANAGER_APT, package, snap
        )
        if isinstance(claim, str):
            continue
        _repo, want = claim
        key = (package.package_name, snap.get("package_architecture") or "")
        present = key in listed
        if present and listed[key] == want:
            continue
        if not present and not complete:
            continue
        row = PackageAcquisitionRevocation(
            system_id=system_id,
            package_name=package.package_name,
            architecture=snap.get("package_architecture"),
            execution_package_id=package.id,
            reason="different_revision" if present else "removed",
            observed_identity=listed[key] if present else None,
            observed_at=observed_at,
        )
        db.add(row)
        written.append(row)
    if written:
        db.commit()
    return written


def acquisition_binding(  # pylint: disable=too-many-return-statements
    db: Session,
    pkg: Package,
    *,
    cfg: Dict[str, Any],
    edition_id: Optional[str],
    manager: str,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Whether the installed APT package is, on trustworthy evidence, the exact
    revision a governed installation put there from the edition's official
    repository.

    dpkg keeps no source and a repository listing cannot say how a package got
    onto the host, so the only evidence is Praxis's own run. All of this must
    hold: the newest governed run of this package on this host succeeded; the
    plan it ran under approved this exact revision on the strict repository
    path, offered by exactly one fully known repository that is the edition's
    official one (the shared dispatch re-checked that against the host
    immediately before installing, pinned to the exact version); the revision
    carries the edition marker; the installed epoch, version and architecture
    are exactly the approved ones; the newest observation of the package's
    inventory is strictly after that run, not in the future and no older than
    the mapping's age limit (every scan refreshes that observation, so the
    limit is on the latest observation, not on the time since the run or the
    verification); and no scan has since seen the package at another revision or
    gone (``revoke_changed_acquisitions``), which no later scan undoes. Anything
    less is reported as not holding, never as official."""
    now = now or datetime.utcnow()

    def no(reason: str) -> Dict[str, Any]:
        return {"status": "invalid", "reason": reason}

    if manager != origins.MANAGER_APT:
        return no("only APT hosts use governed installation evidence")
    spec = (cfg.get("editions") or {}).get(edition_id or "") or {}
    marker = spec.get("release_marker")
    bases = (spec.get("repositories") or {}).get(manager) or []
    if not marker or not bases:
        return no("the mapping names no official repository for this edition")
    run = _latest_run(db, pkg.system_id, pkg.name)
    if run is None:
        return no("no governed installation of this package is recorded for the host")
    package, host = run
    if package.outcome != "succeeded":
        return no("the newest governed run for this package did not succeed")
    revoked = _revocation(db, package)
    if revoked is not None:
        what = (
            "was no longer installed"
            if revoked.reason == "removed"
            else f"was installed as {revoked.observed_identity}"
        )
        return no(
            f"after that run the package {what} at a later scan, so the run no "
            "longer vouches for what is installed; only a newer successful "
            "governed installation restores it"
        )
    snap = _approved_candidate(db, host, package)
    if snap is None:
        return no("the approved candidate of that run is not recorded exactly")
    claim = _run_claim(cfg, edition_id, manager, package, snap)
    if isinstance(claim, str):
        return no(claim)
    repo, want = claim
    target = package.requested_version_snapshot
    have = origins.package_identity(
        pkg.package_type, pkg.epoch, pkg.installed_version, pkg.architecture
    )
    if want != have:
        return no(f"the installed revision {have} is not the revision {want} installed")
    deployed_at = _run_moment(package, host)
    if deployed_at is None:
        return no("the run has no recorded time")
    fresh = audited_revision(
        cfg,
        installed_version=pkg.installed_version,
        installed_epoch=pkg.epoch,
        audited_at=pkg.last_audited,
        expected=target,
        expected_epoch=snap.get("offered_epoch"),
        deployed_at=deployed_at,
        now=now,
    )
    if fresh["status"] != "pass":
        return no(fresh["detail"])
    later = (
        db.query(PackageHistory.id)
        .filter(
            PackageHistory.package_id == pkg.id,
            PackageHistory.performed_at > deployed_at,
        )
        .first()
    )
    if later is not None:
        return no("a package operation was recorded for this package after that run")
    return {
        "status": "ok",
        "repository": repo,
        "identity": have,
        "deployed_at": deployed_at,
        "edition": edition_id,
    }


def record_acquisition(  # pylint: disable=too-many-arguments
    db: Session,
    pkg: Package,
    *,
    cfg: Dict[str, Any],
    edition_id: Optional[str],
    manager: str,
    verdict: Dict[str, Any],
    target: Dict[str, Any],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Bind the installed origin of an APT package to the governed installation
    that put it there, at a verification that confirmed it.

    Recorded only when the operator-run verification passed on a live dpkg
    answer (not the inventory fallback) for the revision the inventory itself
    lists, and the governed run holds (``acquisition_binding``). The record is
    the package row's origin columns with their own evidence kind, so the scan
    that sees any other revision clears it, and the assessment checks the run
    again on every read. A verification that cannot establish it clears an
    earlier record of this kind and leaves everything else alone."""
    if manager != origins.MANAGER_APT:
        return {"state": "not_applicable", "reason": "only APT hosts need it"}
    binding = acquisition_binding(
        db, pkg, cfg=cfg, edition_id=edition_id, manager=manager, now=now
    )
    reason = None
    if binding["status"] != "ok":
        reason = binding["reason"]
    elif verdict.get("state") != "verified" or verdict.get("revision_source") != "live":
        reason = "the verification did not confirm the revision on a live answer"
    elif revision_key(target["version"], target["epoch"]) != revision_key(
        pkg.installed_version, pkg.epoch
    ):
        reason = "the inventory does not list the deployed revision yet"
    if reason is not None:
        if pkg.install_origin_evidence == ACQUISITION_EVIDENCE:
            pkg.install_origin_repo = None
            pkg.install_origin_evidence = None
            pkg.install_origin_identity = None
            db.flush()
        return {"state": "not_recorded", "reason": reason}
    pkg.install_origin_repo = binding["repository"]
    pkg.install_origin_evidence = ACQUISITION_EVIDENCE
    pkg.install_origin_identity = binding["identity"]
    db.flush()
    return {"state": "recorded", "repository": binding["repository"]}


def verification_target(  # pylint: disable=too-many-arguments
    db: Session,
    system_id: int,
    installed_version: str,
    inventory_audited_at: Optional[datetime] = None,
    *,
    installed_epoch: Optional[int] = None,
    architecture: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """The revision the host is now expected to run. Normally the installed
    revision in the inventory. After a successful deployment of a different
    revision (epoch included) the inventory is stale unless it was audited
    strictly after that deployment finished and not in the future
    (``Package.last_audited``; the row's update time moves on unrelated writes);
    then the deployed target is what a check must confirm."""
    now = now or datetime.utcnow()
    dep = latest_deployment(db, system_id)
    target = {
        "version": installed_version,
        "epoch": installed_epoch,
        "architecture": architecture,
        "deployment": dep,
    }
    if dep is None or not dep["target"] or dep["at"] is None:
        return target
    if revision_key(dep["target"], dep["epoch"]) == revision_key(
        installed_version, installed_epoch
    ):
        return target
    audited_after = (
        inventory_audited_at is not None
        and inventory_audited_at <= now
        and inventory_audited_at > dep["at"]
    )
    if audited_after:
        return target
    return {
        "version": dep["target"],
        "epoch": dep["epoch"],
        "architecture": dep["architecture"] or architecture,
        "deployment": dep,
    }


def verification_status(  # pylint: disable=too-many-arguments,too-many-return-statements
    db: Session,
    system_id: int,
    installed_version: Optional[str],
    inventory_audited_at: Optional[datetime] = None,
    *,
    installed_epoch: Optional[int] = None,
    architecture: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Verification state for the revision the host should now run. The package
    being installed is not evidence that the service runs it, so without a
    recorded check made for exactly that revision, after the latest successful
    deployment, the state is pending. A successful new deployment invalidates an
    earlier verified result until a check confirms the new target."""
    if not installed_version:
        return {
            "state": "not_applicable",
            "reason": "no GitLab server package is installed",
        }
    target = verification_target(
        db,
        system_id,
        installed_version,
        inventory_audited_at,
        installed_epoch=installed_epoch,
        architecture=architecture,
        now=now,
    )
    expected = revision_key(target["version"], target["epoch"])
    dep = target["deployment"]
    deployed = expected != revision_key(installed_version, installed_epoch)
    rows = (
        db.query(AuditEvent)
        .filter(
            AuditEvent.action == VERIFICATION_ACTION,
            AuditEvent.target_system_id == system_id,
        )
        .order_by(AuditEvent.id.desc())
        .limit(20)
        .all()
    )
    for row in rows:
        try:
            ctx = json.loads(row.context_json or "{}")
        except ValueError:
            continue
        if ctx.get("mapping_id") != MAPPING_ID:
            continue
        if revision_key(ctx.get("installed_version"), ctx.get("epoch")) != expected:
            return {
                "state": "pending",
                "reason": (
                    f"{target['version']} was deployed after the last check; the "
                    "running version and health of the new release are not confirmed"
                    if deployed
                    else "the installed package changed after the last check; "
                    "the running version and health are not confirmed"
                ),
            }
        if dep is not None and dep["at"] is not None and row.timestamp < dep["at"]:
            return {
                "state": "pending",
                "reason": "a deployment finished after the last check; the running "
                "version and health of the new release are not confirmed",
            }
        return {
            "state": ctx.get("state") or "pending",
            "checked_at": row.timestamp.isoformat() + "Z",
            "running_version": ctx.get("running_version"),
            "checks": ctx.get("checks") or [],
            "reason": None,
        }
    return {
        "state": "pending",
        "reason": (
            f"{target['version']} was deployed; the running version and health are "
            "not confirmed"
            if deployed
            else "the package is installed; the running version and health are not "
            "confirmed"
        ),
    }


def record_verification(  # pylint: disable=too-many-arguments
    db: Session,
    *,
    system: System,
    installed_version: str,
    result: Dict[str, Any],
    actor: Dict[str, Any],
    epoch: Optional[int] = None,
    architecture: Optional[str] = None,
) -> None:
    emit(
        db,
        action=VERIFICATION_ACTION,
        outcome="success" if result["state"] == "verified" else "failure",
        actor_user_id=actor.get("user_id"),
        actor_username=actor.get("username"),
        actor_ip=actor.get("ip"),
        target_system_id=system.id,
        target_kind="application",
        target_id=MAPPING_ID,
        context={
            "mapping_id": MAPPING_ID,
            "installed_version": installed_version,
            "epoch": epoch,
            "architecture": architecture,
            "state": result["state"],
            "running_version": result["running_version"],
            "checks": result["checks"],
            "revision_source": result.get("revision_source"),
            "acquisition": result.get("acquisition"),
        },
    )
