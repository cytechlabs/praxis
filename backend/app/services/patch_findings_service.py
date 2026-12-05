"""Per-host findings, ranked by explainable risk, with their next action.

This is a read model over evidence Praxis already stores: vendor applicability
rows, upstream CVE record matches, the CISA exploitation catalog, the host's
package inventory and repository listings, and patch plan and execution history.
It adds nothing to what decides a verdict and grants nothing to anyone:

* **Verdicts** keep vendor package evidence first. ``confirmed_affected``,
  ``fixed`` and ``not_applicable`` come from a vendor verdict for the installed
  build. ``potentially_vulnerable`` is an upstream CVE record match with a
  credible package identity that no vendor verdict covers; a keyword collision
  is never one, and a match contradicted by a distribution verdict for the exact
  installed build is suppressed. ``unknown`` carries the reason.
* **Fix availability is not a verdict.** A vendor backport leaves a host
  ``fixed``; ``next_action`` says what an operator can do about an affected one.
* **Ranking** uses ``patch_priority_scoring``. Only open findings are ranked.
  Missing intelligence is reported, never read as low risk.
* **Remediation progress** is derived from existing plans and executions and
  shown separately from the verdict. Nothing here selects a package, approves a
  plan or starts an execution.

All times shown as Praxis observations are when Praxis looked, not vendor dates.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import tuple_
from sqlalchemy.orm import Session

from ..db.models import (
    CisaKevEntry,
    CveHostMatch,
    CveRecord,
    HostFacts,
    Package,
    PackageUpdate,
    PatchAdvisory,
    PatchAdvisoryFeedSource,
    PatchAdvisoryFixedPackage,
    PatchAdvisoryHostApplicability,
    PatchAdvisoryHostAssessment,
    PatchAdvisoryRecomputeQueue,
    PatchFindingReview,
    PatchFindingReviewEvent,
    PatchFindingTimeline,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionHostPackage,
    PatchUpdateExecutionReboot,
    PatchUpdatePlan,
    PatchUpdatePlanHost,
    PatchUpdatePlanSelectedPackage,
    System,
    SystemMetadata,
)
from . import advisory_evidence, advisory_queue, patch_activation
from . import patch_cve_transitions as cve_transitions
from . import patch_priority_scoring as scoring
from .advisory_evidence import (
    APPLICABILITY_STATE_APPLICABLE,
    APPLICABILITY_STATE_FIXED,
    APPLICABILITY_STATE_NOT_APPLICABLE,
    APPLICABILITY_STATE_UNKNOWN,
    ELIGIBILITY_AWAITING_VENDOR_FIX,
    ELIGIBILITY_ELIGIBLE,
    ELIGIBILITY_PENDING_REASSESSMENT,
    ELIGIBILITY_REPOSITORY_BEHIND,
    ELIGIBILITY_REPOSITORY_UNKNOWN,
    REASON_NOT_INSTALLED,
)
from .advisory_feeds import freshness_state, kev
from .advisory_feeds.common import clean_cve_ids, normalize_cve_id

logger = logging.getLogger(__name__)

VERDICT_CONFIRMED = "confirmed_affected"
VERDICT_POTENTIAL = "potentially_vulnerable"
VERDICT_FIXED = "fixed"
VERDICT_NOT_APPLICABLE = "not_applicable"
VERDICT_UNKNOWN = "unknown"
VALID_VERDICTS = (
    VERDICT_CONFIRMED,
    VERDICT_POTENTIAL,
    VERDICT_FIXED,
    VERDICT_NOT_APPLICABLE,
    VERDICT_UNKNOWN,
)
OPEN_VERDICTS = (VERDICT_CONFIRMED, VERDICT_POTENTIAL)

ACTION_PENDING_VENDOR_FIX = "pending_vendor_fix"
ACTION_PENDING_REPOSITORY_UPDATE = "pending_repository_update"
ACTION_UPDATE_AVAILABLE = "update_available"
ACTION_FIXED = "fixed"
ACTION_STALE_EVIDENCE = "stale_evidence"
ACTION_UNASSESSED = "unassessed"
ACTION_POTENTIALLY_VULNERABLE = "potentially_vulnerable"
ACTION_PENDING_VERIFICATION = "pending_verification"
ACTION_NOT_APPLICABLE = "not_applicable"
VALID_NEXT_ACTIONS = (
    ACTION_PENDING_VENDOR_FIX,
    ACTION_PENDING_REPOSITORY_UPDATE,
    ACTION_UPDATE_AVAILABLE,
    ACTION_FIXED,
    ACTION_STALE_EVIDENCE,
    ACTION_UNASSESSED,
    ACTION_POTENTIALLY_VULNERABLE,
    ACTION_PENDING_VERIFICATION,
    ACTION_NOT_APPLICABLE,
)
ACTION_LABELS = {
    ACTION_PENDING_VENDOR_FIX: "Pending vendor fix",
    ACTION_PENDING_REPOSITORY_UPDATE: "Pending repository update",
    ACTION_UPDATE_AVAILABLE: "Update available",
    ACTION_FIXED: "Fixed",
    ACTION_STALE_EVIDENCE: "Stale evidence",
    ACTION_UNASSESSED: "Unassessed",
    ACTION_POTENTIALLY_VULNERABLE: "Potentially vulnerable",
    ACTION_PENDING_VERIFICATION: "Pending verification",
    ACTION_NOT_APPLICABLE: "Not applicable",
}

REMEDIATION_NONE = "none"
REMEDIATION_PLANNED = "planned"
REMEDIATION_AWAITING_APPROVAL = "awaiting_approval"
REMEDIATION_AWAITING_WINDOW = "awaiting_window"
REMEDIATION_IN_PROGRESS = "in_progress"
REMEDIATION_HELD = "held"
REMEDIATION_SKIPPED = "skipped"
REMEDIATION_FAILED = "failed"
REMEDIATION_VERIFICATION_PENDING = "verification_pending"
# The fixed package is installed while the vulnerable kernel is still running.
REMEDIATION_REBOOT_PENDING = "reboot_pending"
REMEDIATION_STILL_AFFECTED = "still_affected"
REMEDIATION_VERIFIED_FIXED = "verified_fixed"
# A finished run whose result Praxis cannot establish stays unknown.
REMEDIATION_UNKNOWN = "unknown"

# Installed-package evidence older than this cannot confirm that a package is
# still affected or has been fixed.
INVENTORY_MAX_AGE = timedelta(hours=72)

_OPEN_REBOOT_STATES = ("pending", "scheduled", "rebooting", "verifying")
_CHUNK = 1500
MAX_LIST_LIMIT = 500

_VENDOR_RANK = {
    APPLICABILITY_STATE_APPLICABLE: 4,
    APPLICABILITY_STATE_FIXED: 3,
    APPLICABILITY_STATE_NOT_APPLICABLE: 2,
    APPLICABILITY_STATE_UNKNOWN: 1,
}
_VENDOR_TO_VERDICT = {
    APPLICABILITY_STATE_APPLICABLE: VERDICT_CONFIRMED,
    APPLICABILITY_STATE_FIXED: VERDICT_FIXED,
    APPLICABILITY_STATE_NOT_APPLICABLE: VERDICT_NOT_APPLICABLE,
    APPLICABILITY_STATE_UNKNOWN: VERDICT_UNKNOWN,
}


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


def _elapsed(now: datetime, then: Optional[datetime]) -> Optional[int]:
    return max(0, int((now - then).total_seconds())) if then is not None else None


def _chunks(values: List[Any], size: int = _CHUNK) -> Iterable[List[Any]]:
    for start in range(0, len(values), size):
        yield values[start : start + size]


def advisory_marker(advisory: PatchAdvisory) -> str:
    """The finding key of an advisory that names no CVE."""
    return f"advisory:{advisory.source_kind}:{advisory.source_advisory_id}"[:160]


def finding_id(system_id: int, key: str, package: str, arch: str) -> str:
    return f"{system_id}|{key}|{package}|{arch}"


# -- host context ---------------------------------------------------------------


@dataclasses.dataclass
class _Host:
    system: System
    environment: Optional[str]
    facts: Optional[HostFacts]
    assessment: Optional[PatchAdvisoryHostAssessment]
    assessed: bool
    inventory_state: str
    repo_state: str
    repo_reason: Optional[str]
    repo_observed: Optional[datetime]
    # Why an assessed host's stored conclusions may be out of date, independent
    # of any finding: stale or missing inventory, a newer inventory than the
    # assessment saw, a changed distribution or release, and a queued or failed
    # recompute. Empty means the assessment is current.
    not_current: List[str] = dataclasses.field(default_factory=list)

    @property
    def distro(self) -> Optional[str]:
        return self.facts.distro_id_facts if self.facts else None

    @property
    def release(self) -> Optional[str]:
        return self.facts.distro_release if self.facts else None


def _inventory_state(system: System, now: datetime) -> str:
    if system.last_audited is None:
        return "missing"
    return "stale" if now - system.last_audited > INVENTORY_MAX_AGE else "fresh"


def _load_hosts(
    db: Session, system_ids: Optional[Set[int]], now: datetime
) -> Dict[int, _Host]:
    if system_ids is not None and not system_ids:
        return {}
    query = db.query(System).filter(System.status != "Decommissioned")
    if system_ids is not None:
        query = query.filter(System.id.in_(system_ids))
    systems = {s.id: s for s in query.all()}
    if not systems:
        return {}
    ids = sorted(systems)
    environments: Dict[int, Optional[str]] = {}
    facts: Dict[int, HostFacts] = {}
    assessments: Dict[int, PatchAdvisoryHostAssessment] = {}
    for chunk in _chunks(ids):
        environments.update(
            db.query(SystemMetadata.system_id, SystemMetadata.environment_type).filter(
                SystemMetadata.system_id.in_(chunk)
            )
        )
        facts.update(
            {
                f.system_id: f
                for f in db.query(HostFacts).filter(HostFacts.system_id.in_(chunk))
            }
        )
        assessments.update(
            {
                a.system_id: a
                for a in db.query(PatchAdvisoryHostAssessment).filter(
                    PatchAdvisoryHostAssessment.system_id.in_(chunk)
                )
            }
        )
    assessed = advisory_evidence.assessed_system_ids(db, set(ids))
    queued: Dict[int, List[PatchAdvisoryRecomputeQueue]] = defaultdict(list)
    for chunk in _chunks(ids):
        for item in db.query(PatchAdvisoryRecomputeQueue).filter(
            PatchAdvisoryRecomputeQueue.system_id.in_(chunk)
        ):
            queued[item.system_id].append(item)
    out: Dict[int, _Host] = {}
    for system_id, system in systems.items():
        repo_state, repo_reason, repo_observed = (
            advisory_evidence.repository_observation(system, now)
        )
        out[system_id] = _Host(
            system=system,
            environment=environments.get(system_id),
            facts=facts.get(system_id),
            assessment=assessments.get(system_id),
            assessed=system_id in assessed,
            inventory_state=_inventory_state(system, now),
            repo_state=repo_state,
            repo_reason=repo_reason,
            repo_observed=repo_observed,
        )
        out[system_id].not_current = _host_currency(
            out[system_id], queued.get(system_id, [])
        )
    return out


def _host_currency(host: _Host, queued: List[PatchAdvisoryRecomputeQueue]) -> List[str]:
    """Why the host's assessment cannot be called current. A queued or failed
    recompute counts whatever its reason and whether or not the host has any
    finding, because the recompute may be about to add one."""
    reasons: List[str] = []
    if host.inventory_state == "missing":
        reasons.append("installed packages have never been collected")
    elif host.inventory_state == "stale":
        reasons.append("installed packages were last collected too long ago")
    assessment = host.assessment
    if assessment is not None:
        seen, now_audited = assessment.inventory_at, host.system.last_audited
        if now_audited is not None and (seen is None or now_audited > seen):
            reasons.append("the inventory was collected again after this assessment")
        for stored, current in (
            (assessment.distro_id, host.distro),
            (assessment.release, host.release),
        ):
            if (stored or None) != (current or None):
                reasons.append("the distribution or release changed since assessment")
                break
    for item in queued:
        if item.attempts or item.last_error:
            reasons.append("a recompute for this host failed and has not completed")
        else:
            reasons.append("a recompute for this host is queued")
    return list(dict.fromkeys(reasons))


# -- potential matches ----------------------------------------------------------


def _deciding_entry(
    match: CveHostMatch, evidence: Dict[str, Any]
) -> Optional[Dict[str, Any]]:
    """The evidence entry with a credible package identity that the match's state
    rests on, or ``None`` when no entry has a credible identity."""
    entries = evidence.get("entries") or []
    credible = [e for e in entries if (e.get("identity") or {}).get("credible")]
    if not credible:
        return None
    return ([e for e in credible if e.get("state") == match.state] or credible)[0]


def _uncertainty(match: CveHostMatch, evidence: Dict[str, Any]) -> List[str]:
    """What keeps a potential match from being conclusive; never empty."""
    uncertainty: List[str] = []
    uncertainty.extend(evidence.get("missing_evidence") or [])
    uncertainty.extend(evidence.get("caveats") or [])
    if match.state == "unknown" and match.reason:
        uncertainty.insert(0, match.reason)
    if not uncertainty:
        uncertainty.append(
            "no vendor verdict covers this installed build; the upstream range "
            "was compared without the distribution's backports"
        )
    return list(dict.fromkeys(str(u) for u in uncertainty))[:8]


def _potential_basis(
    match: CveHostMatch, record: CveRecord
) -> Optional[Dict[str, Any]]:
    """Why an upstream match is a plausible but unconfirmed finding, or ``None``
    when it is not one.

    A match qualifies only through a credible installed-package identity (the
    record names the package or an application CPE product). A range comparison
    that says the version is inside an affected range qualifies outright. One
    that could not be completed still qualifies when the identity is credible,
    and says what is missing. A product-name collision, a match outside the
    ranges and one a distribution verdict superseded never qualify.
    """
    if record.state != "published":
        return None
    if match.state not in ("in_range", "unknown"):
        return None
    evidence = match.evidence or {}
    entry = _deciding_entry(match, evidence)
    if entry is None:
        return None
    identity = entry.get("identity") or {}
    comparison = entry.get("comparison") or {}
    ranges = [
        s
        for s in comparison.get("statements") or []
        if s.get("status") == "affected" or s.get("result") == "inside"
    ][:5]
    return {
        "matched_on": identity.get("matched_on"),
        "matched_value": identity.get("matched_value"),
        "identity_level": identity.get("level"),
        "vendor": identity.get("vendor"),
        "product": identity.get("product"),
        "package_name": identity.get("package_name"),
        "alias": identity.get("matched_value"),
        "affected_ranges": ranges,
        "default_status": comparison.get("default_status"),
        "range_result": match.state,
        "reason": match.reason,
        "uncertainty": _uncertainty(match, evidence),
        "record_revision": match.record_revision,
    }


# -- loading --------------------------------------------------------------------


@dataclasses.dataclass
class _Acc:
    system_id: int
    key: str
    cve_id: Optional[str]
    package: str
    arch: str
    vendor: List[Tuple[PatchAdvisoryHostApplicability, PatchAdvisory]] = (
        dataclasses.field(default_factory=list)
    )
    match: Optional[Tuple[CveHostMatch, CveRecord]] = None


@dataclasses.dataclass
class Snapshot:
    now: datetime
    hosts: Dict[int, _Host]
    findings: List[Dict[str, Any]]
    kev_catalog: Dict[str, Any]
    feeds: Dict[str, str]
    # Findings whose fix a fresh repository listing offers, for the timeline.
    fix_offers: Dict[Tuple[int, str, str, str], Dict[str, Any]]


def _vendor_rows(
    db: Session,
    system_ids: List[int],
    cve_id: Optional[str],
    include_absent: bool = False,
) -> List[Tuple[PatchAdvisoryHostApplicability, PatchAdvisory]]:
    rows: List[Tuple[PatchAdvisoryHostApplicability, PatchAdvisory]] = []
    for chunk in _chunks(system_ids):
        query = (
            db.query(PatchAdvisoryHostApplicability, PatchAdvisory)
            .join(
                PatchAdvisory,
                PatchAdvisory.id == PatchAdvisoryHostApplicability.advisory_id,
            )
            .filter(
                PatchAdvisoryHostApplicability.system_id.in_(chunk),
                PatchAdvisory.withdrawn_at.is_(None),
            )
        )
        if cve_id is not None:
            query = query.filter(kev.advisory_names([cve_id], "finding_cve"))
        rows.extend(query.all())
    # A package that is not installed is not a finding on the fleet lists. For
    # one CVE it is the host's not-applicable answer, and the lookup shows it.
    return [
        (r, a) for r, a in rows if include_absent or r.reason != REASON_NOT_INSTALLED
    ]


def _match_rows(
    db: Session, system_ids: List[int], cve_id: Optional[str]
) -> List[Tuple[CveHostMatch, CveRecord]]:
    rows: List[Tuple[CveHostMatch, CveRecord]] = []
    for chunk in _chunks(system_ids):
        query = (
            db.query(CveHostMatch, CveRecord)
            .join(CveRecord, CveRecord.id == CveHostMatch.record_id)
            .filter(
                CveHostMatch.system_id.in_(chunk),
                CveHostMatch.state.in_(("in_range", "unknown")),
                CveRecord.state == "published",
            )
        )
        if cve_id is not None:
            query = query.filter(CveRecord.cve_id == cve_id)
        rows.extend(query.all())
    return rows


def _accumulate(
    vendor: List[Tuple[PatchAdvisoryHostApplicability, PatchAdvisory]],
    matches: List[Tuple[CveHostMatch, CveRecord]],
    cve_id: Optional[str],
) -> Dict[Tuple[int, str, str, str], _Acc]:
    accs: Dict[Tuple[int, str, str, str], _Acc] = {}

    def acc(system_id: int, key: str, cve: Optional[str], pkg: str, arch: str) -> _Acc:
        slot = (system_id, key, pkg, arch)
        if slot not in accs:
            accs[slot] = _Acc(system_id, key, cve, pkg, arch)
        return accs[slot]

    for row, advisory in vendor:
        cves = clean_cve_ids(advisory.cve_ids)
        keys = [(c, c) for c in cves] or [(advisory_marker(advisory), None)]
        for key, cve in keys:
            if cve_id is not None and cve != cve_id:
                continue
            acc(row.system_id, key, cve, row.package_name, row.package_arch or "")
            accs[
                (row.system_id, key, row.package_name, row.package_arch or "")
            ].vendor.append((row, advisory))
    for match, record in matches:
        if _potential_basis(match, record) is None:
            continue
        slot = acc(
            match.system_id,
            record.cve_id,
            record.cve_id,
            match.package_name,
            match.package_arch or "",
        )
        slot.match = (match, record)
    return accs


def _primary_vendor(
    rows: List[Tuple[PatchAdvisoryHostApplicability, PatchAdvisory]],
) -> Tuple[PatchAdvisoryHostApplicability, PatchAdvisory]:
    return max(
        rows,
        key=lambda ra: (
            _VENDOR_RANK.get(ra[0].state, 0),
            scoring.SEVERITY_RANK[scoring.normalize_severity(ra[1].severity)],
            -ra[1].id,
        ),
    )


def _verdict(acc: _Acc) -> Tuple[str, Optional[Tuple[Any, Any]]]:
    """The verdict for one (host, finding, package) and the vendor row behind it.

    A vendor verdict that settles the build (affected, fixed, not applicable)
    wins over an upstream match. An upstream potential match stands only where
    the vendor said nothing or could not decide."""
    primary = _primary_vendor(acc.vendor) if acc.vendor else None
    if primary is not None and primary[0].state != APPLICABILITY_STATE_UNKNOWN:
        return _VENDOR_TO_VERDICT[primary[0].state], primary
    if acc.match is not None:
        return VERDICT_POTENTIAL, primary
    if primary is not None:
        return VERDICT_UNKNOWN, primary
    return VERDICT_UNKNOWN, None


def _context_packages(
    db: Session, pairs: List[Tuple[int, str]]
) -> Dict[Tuple[int, str, str], Package]:
    packages: Dict[Tuple[int, str, str], Package] = {}
    for chunk in _chunks(pairs):
        for package in db.query(Package).filter(
            tuple_(Package.system_id, Package.name).in_(chunk)
        ):
            packages[(package.system_id, package.name, package.architecture or "")] = (
                package
            )
    return packages


def _package_updates(db: Session, package_ids: List[int]) -> Dict[int, PackageUpdate]:
    updates: Dict[int, PackageUpdate] = {}
    for chunk in _chunks(package_ids):
        for update in db.query(PackageUpdate).filter(
            PackageUpdate.package_id.in_(chunk)
        ):
            updates[update.package_id] = update
    return updates


def _target_rows(
    db: Session, advisory_ids: Set[int]
) -> Dict[int, PatchAdvisoryFixedPackage]:
    target_rows: Dict[int, PatchAdvisoryFixedPackage] = {}
    for chunk in _chunks(sorted(advisory_ids)):
        for target in db.query(PatchAdvisoryFixedPackage).filter(
            PatchAdvisoryFixedPackage.advisory_id.in_(chunk)
        ):
            target_rows[target.id] = target
    return target_rows


def _queued_by_system(
    db: Session, system_ids: List[int]
) -> Dict[int, List[PatchAdvisoryRecomputeQueue]]:
    queued: Dict[int, List[PatchAdvisoryRecomputeQueue]] = defaultdict(list)
    for chunk in _chunks(system_ids):
        for item in db.query(PatchAdvisoryRecomputeQueue).filter(
            PatchAdvisoryRecomputeQueue.system_id.in_(chunk)
        ):
            queued[item.system_id].append(item)
    return queued


def _kev_rows(db: Session, cves: List[str]) -> Dict[str, CisaKevEntry]:
    rows: Dict[str, CisaKevEntry] = {}
    for chunk in _chunks(cves):
        rows.update(
            {
                r.cve_id: r
                for r in db.query(CisaKevEntry).filter(CisaKevEntry.cve_id.in_(chunk))
            }
        )
    return rows


def _load_context(
    db: Session, accs: Dict[Tuple[int, str, str, str], _Acc]
) -> Dict[str, Any]:
    pairs = sorted({(a.system_id, a.package) for a in accs.values()})
    packages = _context_packages(db, pairs)
    updates = _package_updates(db, sorted(p.id for p in packages.values()))
    advisory_ids = {adv.id for a in accs.values() for _, adv in a.vendor}
    target_rows = _target_rows(db, advisory_ids)
    targets = {tid: t.fixed_version for tid, t in target_rows.items()}
    queued = _queued_by_system(db, sorted({a.system_id for a in accs.values()}))
    kev_rows = _kev_rows(db, sorted({a.cve_id for a in accs.values() if a.cve_id}))
    return {
        "packages": packages,
        "updates": updates,
        "targets": targets,
        "target_rows": target_rows,
        "queued": queued,
        "kev": kev_rows,
        "vendor_seen": advisory_evidence.vendor_observation_times(db, advisory_ids),
        "cve_severity": _cve_severities(
            db,
            {a.cve_id for a in accs.values() if a.cve_id and a.match and not a.vendor},
        ),
    }


def _cve_severities(db: Session, cves: Set[str]) -> Dict[str, str]:
    """The highest vendor severity any active advisory gives each CVE.

    A potential match has no advisory of its own on the host, but the vendor may
    already have rated the same CVE for other hosts or releases; that rating is
    real intelligence about the CVE and is used before treating it as missing."""
    out: Dict[str, str] = {}
    for chunk in _chunks(sorted(cves), 200):
        for severity, cve_ids in db.query(
            PatchAdvisory.severity, PatchAdvisory.cve_ids
        ).filter(
            PatchAdvisory.withdrawn_at.is_(None),
            kev.advisory_names(chunk, "severity_cves"),
        ):
            for cve in clean_cve_ids(cve_ids):
                if cve not in chunk:
                    continue
                known = out.get(cve)
                if (
                    known is None
                    or scoring.SEVERITY_RANK[scoring.normalize_severity(severity)]
                    > scoring.SEVERITY_RANK[scoring.normalize_severity(known)]
                ):
                    out[cve] = severity
    return {c: s for c, s in out.items() if scoring.normalize_severity(s) != "unknown"}


def _fixed_target_backport(
    db: Session, rows: Iterable[PatchAdvisoryHostApplicability]
) -> Dict[int, str]:
    ids = sorted({r.fixed_package_id for r in rows if r.fixed_package_id})
    out: Dict[int, str] = {}
    for chunk in _chunks(ids):
        out.update(
            {
                tid: backport
                for tid, backport in db.query(
                    PatchAdvisoryFixedPackage.id, PatchAdvisoryFixedPackage.backport
                ).filter(PatchAdvisoryFixedPackage.id.in_(chunk))
                if backport
            }
        )
    return out


# -- evaluation currency --------------------------------------------------------


def _changed(then: Any, now: Any) -> str:
    before = then if then not in (None, "") else "unknown"
    after = now if now not in (None, "") else "unknown"
    return f"changed from {before} to {after}"


def _queue_reasons(
    items: List[PatchAdvisoryRecomputeQueue], *, enrichment: bool
) -> List[str]:
    """Why a queued or failed recompute means stored evidence may be out of date."""
    out: List[str] = []
    for item in items:
        if item.attempts or item.last_error:
            out.append("a recompute for this host failed and has not completed")
        elif item.reason not in advisory_queue.PARTIAL_REASONS:
            out.append("a recompute for this host is queued")
        elif enrichment and item.reason == advisory_queue.ENRICHMENT_QUEUE_REASON:
            out.append("an evidence recompute for this host is queued")
    return list(dict.fromkeys(out))


def _installed_changes(
    row: PatchAdvisoryHostApplicability,
    package: Optional[Package],
    stored: Dict[str, Any],
) -> List[str]:
    """How the installed package differs from the one a vendor verdict judged."""
    if row.reason == REASON_NOT_INSTALLED:
        if package is None:
            return []
        return ["the package is now installed; it was not when this was evaluated"]
    if package is None:
        return ["the package is no longer in the installed inventory"]
    if (package.installed_version or None) != (row.installed_version or None):
        return [
            "the installed version "
            + _changed(row.installed_version, package.installed_version)
        ]
    reasons: List[str] = []
    if "epoch" in stored and _epoch_key(stored["epoch"]) != _epoch_key(package.epoch):
        reasons.append("the installed package epoch changed since this was evaluated")
    for key, current in (
        ("source_name", package.source_name),
        ("source_version", package.source_version),
        ("architecture", package.architecture),
    ):
        if key in stored and (stored[key] or None) != (current or None):
            reasons.append(
                f"the installed package {key.replace('_', ' ')} changed "
                "since this was evaluated"
            )
    return reasons


def _recorded_value_differs(
    stored: Dict[str, Any], current: Tuple[Tuple[str, Any], ...]
) -> bool:
    """Whether any value the evaluation recorded no longer matches. A value it did
    not record is not compared."""
    return any(
        key in stored and (stored[key] or None) != (value or None)
        for key, value in current
    )


def _target_changes(
    row: PatchAdvisoryHostApplicability,
    target_rows: Dict[int, PatchAdvisoryFixedPackage],
) -> List[str]:
    """How the vendor target differs from the one a verdict was made against."""
    stored_vendor = (row.evidence or {}).get("vendor") or {}
    if not stored_vendor:
        return []
    target = target_rows.get(row.fixed_package_id) if row.fixed_package_id else None
    if target is None:
        return ["the vendor target this was evaluated against no longer exists"]
    reasons: List[str] = []
    if (target.fixed_version or None) != (row.required_version or None):
        reasons.append(
            f"the vendor fix changed to {target.fixed_version or 'no published fix'}"
        )
    identity = (
        ("state", target.vendor_state),
        ("package_kind", target.package_kind),
        ("package_name", target.package_name),
        ("arch", target.arch),
        ("release", target.distro_release),
        ("distro_id", target.distro_id),
        ("backport", target.backport),
        ("module", target.module),
    )
    if _recorded_value_differs(stored_vendor, identity):
        reasons.append("the vendor target's identity or state changed")
    return reasons


def _vendor_currency(
    row: PatchAdvisoryHostApplicability,
    advisory: PatchAdvisory,
    package: Optional[Package],
    host: "_Host",
    target_rows: Dict[int, PatchAdvisoryFixedPackage],
) -> List[str]:
    """What differs between a stored vendor evaluation and the evidence held now.

    The evaluation is compared on the installed package (version, epoch, source
    and architecture), the host's distribution, the advisory revision and the
    vendor target (existence, fix version, state, identity and backport). Any
    difference means the stored verdict describes something else: it is shown as
    history and never asserted."""
    stored = dict((row.evidence or {}).get("installed") or {})
    reasons = _installed_changes(row, package, stored)
    if _recorded_value_differs(
        stored, (("distro_id", host.distro), ("release", host.release))
    ):
        reasons.append(
            "the host's distribution or release changed since this was evaluated"
        )
    if advisory.origin == "feed" and (row.advisory_revision or None) != (
        advisory.source_revision or None
    ):
        reasons.append("the advisory was revised after this was evaluated")
    reasons.extend(_target_changes(row, target_rows))
    return reasons


def _epoch_key(value: Any) -> Optional[int]:
    """An epoch as a comparable value. Zero is a real epoch and is never the same
    as an epoch that was not recorded (``None``)."""
    return None if value is None or value == "" else int(value)


_MATCH_IDENTITY = (
    ("version", "installed version", lambda p: p.installed_version),
    ("epoch", "package epoch", lambda p: p.epoch),
    ("source_name", "source package", lambda p: p.source_name),
    ("source_version", "source package version", lambda p: p.source_version),
    ("arch", "architecture", lambda p: p.architecture),
    ("package_type", "package type", lambda p: p.package_type),
)


def _match_identity_changes(
    match: CveHostMatch, package: Package, stored: Dict[str, Any]
) -> List[str]:
    reasons: List[str] = []
    if (package.installed_version or None) != (match.installed_version or None):
        reasons.append(
            "the installed version "
            + _changed(match.installed_version, package.installed_version)
        )
    for key, label, read in _MATCH_IDENTITY[1:]:
        if key == "epoch":
            changed = _epoch_key(stored.get(key)) != _epoch_key(read(package))
        else:
            changed = (stored.get(key) or None) != (read(package) or None)
        if changed:
            reasons.append(f"the {label} changed since this was evaluated")
    return reasons


def _match_currency(
    match: CveHostMatch,
    record: CveRecord,
    package: Optional[Package],
    host: "_Host",
) -> List[str]:
    """Why a stored CVE match no longer describes the evidence held now.

    The match persists the installed identity it was evaluated against (binary
    and source version, epoch, architecture, package type, and the host's
    distribution and release). Each is compared again, so a change in any of them
    makes the conclusion stale even when the binary version and the record
    revision are unchanged. A match that did not persist its identity cannot
    prove it is current and is stale until the host is reassessed."""
    reasons: List[str] = []
    if (match.record_revision or None) != (record.record_revision or None):
        reasons.append("the CVE record was revised after this was evaluated")
    if package is None:
        reasons.append("the package is no longer in the installed inventory")
        return reasons
    stored = (match.evidence or {}).get("installed")
    if not isinstance(stored, dict) or "epoch" not in stored:
        reasons.append(
            "the installed package identity this was evaluated against was not "
            "recorded; reassess the host"
        )
        return reasons
    reasons.extend(_match_identity_changes(match, package, stored))
    if any(
        (stored.get(key) or None) != (current or None)
        for key, current in (("distro_id", host.distro), ("release", host.release))
    ):
        reasons.append(
            "the host's distribution or release changed since this was evaluated"
        )
    return reasons


def _evaluation_reasons(
    acc: "_Acc",
    host: "_Host",
    package: Optional[Package],
    ctx: Dict[str, Any],
) -> List[str]:
    """Every reason the stored evaluation of this finding is not current."""
    reasons: List[str] = []
    queued = ctx["queued"].get(acc.system_id, [])
    for row, advisory in acc.vendor:
        reasons.extend(
            _vendor_currency(row, advisory, package, host, ctx["target_rows"])
        )
    if acc.vendor:
        reasons.extend(_queue_reasons(queued, enrichment=False))
    if acc.match is not None:
        reasons.extend(_match_currency(acc.match[0], acc.match[1], package, host))
        reasons.extend(_queue_reasons(queued, enrichment=True))
    return list(dict.fromkeys(reasons))


# -- remediation ----------------------------------------------------------------


def _scope_allows(members: Set[int], scope: Optional[Set[int]]) -> bool:
    """The plan and execution visibility rule: a scoped viewer sees one only when
    its resolvable target hosts are non-empty and all inside the viewer's fleet
    scope. A mixed, hidden-only or empty-target plan does not exist for them."""
    if scope is None:
        return True
    return bool(members) and members <= scope


def _plan_rows(
    db: Session, pairs: List[Tuple[int, str]], exact_rows: Optional[Set[int]]
) -> Dict[Tuple[int, str], List[Tuple[Any, Any, Any]]]:
    """Live ``(selected package, plan host, plan)`` rows per (host, package),
    newest first, limited to ``exact_rows`` when given."""
    raw: Dict[Tuple[int, str], List[Tuple[Any, Any, Any]]] = defaultdict(list)
    for chunk in _chunks(pairs):
        rows = (
            db.query(
                PatchUpdatePlanSelectedPackage, PatchUpdatePlanHost, PatchUpdatePlan
            )
            .join(
                PatchUpdatePlanHost,
                PatchUpdatePlanHost.id == PatchUpdatePlanSelectedPackage.plan_host_id,
            )
            .join(PatchUpdatePlan, PatchUpdatePlan.id == PatchUpdatePlanHost.plan_id)
            .filter(
                tuple_(
                    PatchUpdatePlanHost.system_id,
                    PatchUpdatePlanSelectedPackage.package_name,
                ).in_(chunk),
                PatchUpdatePlan.archived_at.is_(None),
                PatchUpdatePlan.state.notin_(("superseded", "canceled")),
            )
            .order_by(
                PatchUpdatePlan.id.desc(), PatchUpdatePlanSelectedPackage.id.desc()
            )
            .all()
        )
        for selected, plan_host, plan in rows:
            if exact_rows is not None and selected.id not in exact_rows:
                continue
            raw[(plan_host.system_id, selected.package_name)].append(
                (selected, plan_host, plan)
            )
    return raw


def _plan_members(db: Session, plan_ids: List[int]) -> Dict[int, Set[int]]:
    """Every resolvable target host of each plan."""
    members: Dict[int, Set[int]] = defaultdict(set)
    for chunk in _chunks(plan_ids):
        for plan_id, system_id in db.query(
            PatchUpdatePlanHost.plan_id, PatchUpdatePlanHost.system_id
        ).filter(
            PatchUpdatePlanHost.plan_id.in_(chunk),
            PatchUpdatePlanHost.system_id.isnot(None),
        ):
            members[plan_id].add(system_id)
    return members


def _execution_hosts(
    db: Session, plan_host_ids: List[int]
) -> Dict[int, PatchUpdateExecutionHost]:
    """The newest execution host row of each plan host."""
    executions: Dict[int, PatchUpdateExecutionHost] = {}
    for chunk in _chunks(plan_host_ids):
        for row in (
            db.query(PatchUpdateExecutionHost)
            .filter(PatchUpdateExecutionHost.plan_host_id.in_(chunk))
            .order_by(PatchUpdateExecutionHost.id.asc())
        ):
            executions[row.plan_host_id] = row
    return executions


@dataclasses.dataclass
class _Runs:
    """Execution evidence behind a set of plan rows."""

    hosts: Dict[int, PatchUpdateExecutionHost]
    executions: Dict[int, PatchUpdateExecution]
    members: Dict[int, Set[int]]
    outcomes: Dict[Tuple[int, str], List[PatchUpdateExecutionHostPackage]]
    reboots: Dict[int, PatchUpdateExecutionReboot]


def _load_runs(db: Session, plan_host_ids: List[int], with_members: bool) -> _Runs:
    runs = _Runs(
        _execution_hosts(db, plan_host_ids),
        {},
        defaultdict(set),
        defaultdict(list),
        {},
    )
    execution_ids = sorted({e.execution_id for e in runs.hosts.values()})
    for chunk in _chunks(execution_ids):
        for row in db.query(PatchUpdateExecution).filter(
            PatchUpdateExecution.id.in_(chunk)
        ):
            runs.executions[row.id] = row
        if with_members:
            for execution_id, system_id in db.query(
                PatchUpdateExecutionHost.execution_id,
                PatchUpdateExecutionHost.system_id_snapshot,
            ).filter(
                PatchUpdateExecutionHost.execution_id.in_(chunk),
                PatchUpdateExecutionHost.system_id_snapshot.isnot(None),
            ):
                runs.members[execution_id].add(system_id)
    for chunk in _chunks(sorted(e.id for e in runs.hosts.values())):
        for row in db.query(PatchUpdateExecutionHostPackage).filter(
            PatchUpdateExecutionHostPackage.execution_host_id.in_(chunk)
        ):
            runs.outcomes[(row.execution_host_id, row.package_name)].append(row)
        for reboot in db.query(PatchUpdateExecutionReboot).filter(
            PatchUpdateExecutionReboot.execution_host_id.in_(chunk)
        ):
            runs.reboots[reboot.execution_host_id] = reboot
    return runs


def _visible_records(
    package_name: str,
    rows: List[Tuple[Any, Any, Any]],
    runs: _Runs,
    members: Dict[int, Set[int]],
    scope: Optional[Set[int]],
    redact_scope: Optional[Set[int]],
) -> List[Dict[str, Any]]:
    """The records of one (host, package): a run outside ``scope`` is dropped
    whole, and one reaching outside ``redact_scope`` is marked opaque."""
    records: List[Dict[str, Any]] = []
    for selected, plan_host, plan in rows:
        host_run = runs.hosts.get(plan_host.id)
        if host_run is not None and not _scope_allows(
            runs.members[host_run.execution_id], scope
        ):
            continue
        opaque = redact_scope is not None and (
            not _scope_allows(members[plan.id], redact_scope)
            or (
                host_run is not None
                and not _scope_allows(runs.members[host_run.execution_id], redact_scope)
            )
        )
        records.append(
            {
                "opaque": opaque,
                "selected": selected,
                "plan_host": plan_host,
                "plan": plan,
                "execution_host": host_run,
                "execution": (
                    runs.executions.get(host_run.execution_id) if host_run else None
                ),
                "outcomes": (
                    runs.outcomes.get((host_run.id, package_name), [])
                    if host_run
                    else []
                ),
                "reboot": runs.reboots.get(host_run.id) if host_run else None,
            }
        )
    return records


def _load_remediation(
    db: Session,
    accs: Dict[Tuple[int, str, str, str], _Acc],
    scope: Optional[Set[int]],
    exact_rows: Optional[Set[int]] = None,
    redact_scope: Optional[Set[int]] = None,
) -> Dict[Tuple[int, str], List[Dict[str, Any]]]:
    """Candidate plan and execution records for each (host, package), newest
    first. Only records the viewer may see are returned: a plan or execution that
    touches a host outside the viewer's fleet scope is omitted whole, so none of
    its metadata (identity, state, reasons) reaches a scoped viewer through a
    host they can see.

    ``redact_scope`` is the alternative for a caller that reports each host's own
    result: records are kept, and one that spans hosts outside ``redact_scope``
    is marked ``opaque`` so its identity and free text are withheld while the
    host's own status survives."""
    pairs = sorted({(a.system_id, a.package) for a in accs.values()})
    raw = _plan_rows(db, pairs, exact_rows)
    judged = scope if scope is not None else redact_scope
    members: Dict[int, Set[int]] = defaultdict(set)
    if judged is not None:
        members = _plan_members(
            db, sorted({plan.id for rows in raw.values() for _, _, plan in rows})
        )
    if scope is not None:
        raw = {
            key: [r for r in rows if _scope_allows(members[r[2].id], scope)]
            for key, rows in raw.items()
        }
    runs = _load_runs(
        db,
        sorted({r[1].id for rows in raw.values() for r in rows}),
        judged is not None,
    )
    out: Dict[Tuple[int, str], List[Dict[str, Any]]] = {}
    for key, rows in raw.items():
        records = _visible_records(key[1], rows, runs, members, scope, redact_scope)
        if records:
            out[key] = records
    return out


def reason_text(items: Any) -> str:
    """A short operator-facing reason from structured hold or skip reasons.

    Only the reason codes are used. The structured details of a plan or
    execution can name other hosts, so they never reach a finding."""
    parts: List[str] = []
    for item in items or []:
        code = item.get("code") if isinstance(item, dict) else item
        text = str(code or "").replace("_", " ").strip()
        if text:
            parts.append(text)
    return "; ".join(dict.fromkeys(parts))[:255]


# The former name, kept for callers that have not moved to ``reason_text``.
_reason_text = reason_text


def _selection_mismatch(
    selected: PatchUpdatePlanSelectedPackage,
    details: Dict[str, Any],
    advisory_ids: Set[int],
    fixed_version: Optional[str],
) -> Optional[str]:
    """Why a selected row was not chosen for this finding's advisory and fix."""
    grouped = (details.get("remediation") or {}).get("cves")
    if grouped is None:
        if selected.advisory_id_snapshot not in advisory_ids:
            return "it was selected for a different advisory"
        return None
    # A grouped package change names every CVE it expects to fix, each with its
    # own advisories and fixed version.
    match = [
        c
        for c in grouped
        if c.get("expected") == "fixed"
        and advisory_ids & set(c.get("advisory_ids") or [])
    ]
    if not match:
        return "it was selected for a different advisory"
    if fixed_version is not None and all(
        c.get("fixed_version") != fixed_version for c in match
    ):
        return "it was approved for a different fix version"
    return None


def _correlate(
    rec: Dict[str, Any],
    *,
    advisory_ids: Set[int],
    arch: str,
    fixed_version: Optional[str],
    installed_version: Optional[str],
) -> Optional[str]:
    """Why a plan record is not the approved remediation of this exact finding,
    or ``None`` when it is. A plan is matched on the advisory it was selected
    for, the architecture, the fix it targets and the installed build it was
    prepared for; a different package, advisory, architecture, fix or build never
    stands in for this finding."""
    selected = rec["selected"]
    details = selected.details or {}
    mismatch = _selection_mismatch(selected, details, advisory_ids, fixed_version)
    if mismatch is not None:
        return mismatch
    archs = details.get("architectures") or []
    if archs and arch not in archs:
        return "it was selected for other architectures"
    required = details.get("required_version")
    if required is not None and fixed_version is not None and required != fixed_version:
        return "it was approved for a different fix version"
    if (
        rec["execution_host"] is None
        and selected.installed_version_snapshot
        and installed_version
        and selected.installed_version_snapshot != installed_version
    ):
        return "it was prepared for a different installed build"
    return None


# Remediation states that describe a plan or an execution, not a host's own
# result, and so are never shown for a run that spans hosts outside the viewer's
# fleet scope.
_PRE_RUN_STATUSES = frozenset(
    {
        REMEDIATION_PLANNED,
        REMEDIATION_AWAITING_APPROVAL,
        REMEDIATION_AWAITING_WINDOW,
        REMEDIATION_IN_PROGRESS,
        REMEDIATION_HELD,
    }
)


_Status = Tuple[str, Optional[str]]


def _choose_record(
    records: List[Dict[str, Any]], **finding: Any
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """The first record that remediates this exact finding, and the visible
    plans passed over before it with why each does not."""
    unrelated: List[Dict[str, Any]] = []
    for rec in records:
        why_not = _correlate(rec, **finding)
        if why_not is None:
            return rec, unrelated
        if not rec.get("opaque"):
            unrelated.append({"plan_id": rec["plan"].id, "why": why_not})
    return None, unrelated


def _no_remediation() -> Dict[str, Any]:
    return {"status": REMEDIATION_NONE, "reason": None, "plan_id": None}


def _status_before_run(chosen: Dict[str, Any]) -> Optional[_Status]:
    """The status the plan itself decides, or ``None`` once a run decides it."""
    selected, plan_host, plan = (
        chosen["selected"],
        chosen["plan_host"],
        chosen["plan"],
    )
    if selected.state in ("excluded", "unresolvable"):
        message = (selected.details or {}).get("message")
        return REMEDIATION_HELD, (
            (message if isinstance(message, str) else None)
            or f"the package was {selected.state} from the plan"
        )
    if plan_host.state == "blocked":
        return REMEDIATION_HELD, reason_text(plan_host.block_reasons) or "blocked"
    if chosen["execution_host"] is not None:
        return None
    status = {
        "draft": REMEDIATION_PLANNED,
        "awaiting_approval": REMEDIATION_AWAITING_APPROVAL,
        "approved": REMEDIATION_AWAITING_WINDOW,
        "scheduled": REMEDIATION_AWAITING_WINDOW,
        "blocked": REMEDIATION_HELD,
    }.get(plan.state, REMEDIATION_PLANNED)
    return status, "the plan is blocked" if status == REMEDIATION_HELD else None


def _status_without_result(chosen: Dict[str, Any]) -> Optional[_Status]:
    """The status of a run that has not produced a result for this host, or
    ``None`` when its outcome has to be read."""
    host_run, execution = chosen["execution_host"], chosen["execution"]
    state = host_run.state
    if state in ("pending", "running"):
        return REMEDIATION_IN_PROGRESS, None
    if state in ("paused", "canceled"):
        text = None
        if execution is not None:
            text = (
                execution.pause_reason if state == "paused" else execution.cancel_reason
            )
        return REMEDIATION_HELD, text or f"the execution is {state} on this host"
    if state == "skipped":
        return REMEDIATION_SKIPPED, reason_text(host_run.skip_reasons) or "skipped"
    return None


def _unsuccessful_outcome(host_run: Any, outcome: Any) -> Optional[_Status]:
    """The status of a finished run that did not report success for the package."""
    if host_run.state == "failed" or (
        outcome is not None and outcome.outcome == "failed"
    ):
        code = (outcome.error_code if outcome is not None else None) or str(
            (host_run.error_details or {}).get("code") or "failed"
        )
        return REMEDIATION_FAILED, str(code)[:255]
    if outcome is None:
        return (
            REMEDIATION_UNKNOWN,
            "the run finished but recorded no outcome for this package",
        )
    if outcome.outcome == "skipped":
        return REMEDIATION_SKIPPED, "the package was skipped on this host"
    if outcome.outcome != "succeeded":
        return REMEDIATION_UNKNOWN, "the run could not establish this result"
    return None


def _status_after_run(
    chosen: Dict[str, Any],
    *,
    package: Optional[Package],
    verdict: str,
    evaluation_current: bool,
    inventory_state: str,
) -> _Status:
    host_run, execution = chosen["execution_host"], chosen["execution"]
    outcome = chosen["outcomes"][0] if chosen["outcomes"] else None
    unsuccessful = _unsuccessful_outcome(host_run, outcome)
    if unsuccessful is not None:
        return unsuccessful
    completed = host_run.completed_at or (execution.completed_at if execution else None)
    collected = package.last_audited if package is not None else None
    if completed is None or collected is None or collected <= completed:
        return (
            REMEDIATION_VERIFICATION_PENDING,
            "this package has not been collected again since the run finished",
        )
    if inventory_state != "fresh" or not evaluation_current:
        return (
            REMEDIATION_UNKNOWN,
            "the post-run inventory has not been evaluated against current evidence",
        )
    if verdict == VERDICT_FIXED:
        return REMEDIATION_VERIFIED_FIXED, None
    if verdict == VERDICT_CONFIRMED:
        return REMEDIATION_STILL_AFFECTED, None
    return REMEDIATION_UNKNOWN, "the post-run evidence does not decide it"


def _present_remediation(
    chosen: Dict[str, Any], status: str, reason: Optional[str]
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """The viewer's view of a chosen record's status.

    A run that spans hosts the viewer cannot see describes only what happened to
    this host: its own outcome once it ran. Everything before that (a draft, an
    approval, a window, a hold, a pause, a host not yet started) is the plan's or
    the execution's own state, so it reads as no remediation. Free text is
    withheld too, since it can name those hosts."""
    plan, host_run = chosen["plan"], chosen["execution_host"]
    if chosen.get("opaque"):
        if status in _PRE_RUN_STATUSES or (
            host_run is not None and host_run.state == "pending"
        ):
            return _no_remediation(), None
        withheld = dict.fromkeys(
            (
                "plan_id",
                "plan_name",
                "plan_state",
                "execution_id",
                "scheduled_start_at",
            )
        )
        return {**withheld, "status": status, "reason": None}, chosen
    return {
        "plan_id": plan.id,
        "plan_name": plan.name,
        "plan_state": plan.state,
        "execution_id": host_run.execution_id if host_run else None,
        "scheduled_start_at": _iso(plan.scheduled_start_at),
        "status": status,
        "reason": reason,
    }, chosen


def _remediation(
    records: Optional[List[Dict[str, Any]]],
    *,
    advisory_ids: Set[int],
    arch: str,
    fixed_version: Optional[str],
    package: Optional[Package],
    verdict: str,
    evaluation_current: bool,
    inventory_state: str,
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """Remediation progress for one exact finding, separate from the verdict.

    Only a plan that was selected for this finding's advisory, architecture, fix
    and installed build counts. ``verified_fixed`` and ``still_affected`` need
    installed-package evidence for this very package collected after the run
    finished and a current evaluation of it; a run that is still pending or
    running is in progress, and a finished run whose result cannot be
    established stays unknown."""
    chosen, unrelated = _choose_record(
        records or [],
        advisory_ids=advisory_ids,
        arch=arch,
        fixed_version=fixed_version,
        installed_version=package.installed_version if package is not None else None,
    )
    if chosen is None:
        out = _no_remediation()
        if unrelated:
            out["unrelated_plans"] = unrelated[:3]
        return out, None
    status, reason = (
        _status_before_run(chosen)
        or _status_without_result(chosen)
        or _status_after_run(
            chosen,
            package=package,
            verdict=verdict,
            evaluation_current=evaluation_current,
            inventory_state=inventory_state,
        )
    )
    return _present_remediation(chosen, status, reason)


# -- kernel activation -----------------------------------------------------------


def _evidence_floor(
    record: Optional[Dict[str, Any]], reboot: Optional[PatchUpdateExecutionReboot]
) -> Tuple[Optional[datetime], bool]:
    """The time running-kernel evidence must postdate, and whether a healthy
    reboot after the run set it."""
    host_run = record["execution_host"] if record else None
    not_before = host_run.completed_at if host_run is not None else None
    if reboot is not None and reboot.state == "healthy":
        done = reboot.verified_at or reboot.completed_at
        if done is not None and (not_before is None or done > not_before):
            return done, True
    return not_before, False


def _kernel_images(db: Session, host: _Host) -> List[Package]:
    """The installed image packages of the kernel the host reports running."""
    version = host.facts.kernel_version if host.facts else None
    if not version:
        return []
    names = {f"linux-image-{version}", f"linux-image-unsigned-{version}"}
    return list(
        db.query(Package).filter(
            Package.system_id == host.system.id, Package.name.in_(names)
        )
    )


def _running_kernel(
    db: Session,
    *,
    host: _Host,
    package: Optional[Package],
    scheme: Optional[str],
    fixed_version: Optional[str],
    record: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Whether the kernel the host runs is the fixed one, from collected evidence.

    The evidence must postdate the update run, and the reboot that followed it
    when one was needed, so facts gathered before either cannot vouch for what is
    running now."""
    reboot = record["reboot"] if record else None
    facts = host.facts
    if reboot is not None and reboot.state in _OPEN_REBOOT_STATES:
        return {
            "state": patch_activation.REBOOT_PENDING,
            "running": facts.kernel_version if facts else None,
            "observed_at": None,
            "reason": "a reboot of this host is queued and has not completed",
        }
    not_before, rebooted = _evidence_floor(record, reboot)
    installed = _kernel_images(db, host)
    return patch_activation.evaluate(
        package_name=package.name if package is not None else "",
        fixed_version=fixed_version,
        scheme=scheme,
        kernel_version=facts.kernel_version if facts else None,
        kernel_observed_at=facts.collected_at if facts else None,
        reboot_required=facts.reboot_required if facts else None,
        installed_packages=installed,
        compare=advisory_evidence.compare_native,
        not_before=not_before,
        rebooted_since_install=rebooted,
    )


def _apply_kernel(remed: Dict[str, Any], kernel: Dict[str, Any]) -> Dict[str, Any]:
    """A kernel fix counts as verified only once the running kernel is the fixed
    one. Until then the package is installed but the host is still exposed, or
    the result is pending verification because running-version evidence is
    missing."""
    if remed["status"] != REMEDIATION_VERIFIED_FIXED:
        return remed
    if kernel["state"] == patch_activation.ACTIVE:
        return remed
    if kernel["state"] == patch_activation.REBOOT_PENDING:
        return {
            **remed,
            "status": REMEDIATION_REBOOT_PENDING,
            "reason": "Fixed package installed - reboot pending",
        }
    return {
        **remed,
        "status": REMEDIATION_VERIFICATION_PENDING,
        "reason": "the running kernel could not be shown to be the fixed one: "
        + str(kernel.get("reason") or "no evidence"),
    }


# -- building -------------------------------------------------------------------


def _inventory_evidence(host: _Host, package: Optional[Package]) -> Dict[str, Any]:
    observed = package.last_audited if package is not None else None
    observed = observed or host.system.last_audited
    state = host.inventory_state
    return {
        "source": "package_inventory",
        "observed_at": _iso(observed),
        "state": state if observed is not None else "missing",
    }


def _threshold_proof(
    scheme: Optional[str],
    package: Optional[Package],
    target: Optional[PatchAdvisoryFixedPackage],
) -> Optional[bool]:
    """Whether the installed package, as collected now, meets the vendor's fixed
    version: ``True`` or ``False`` when both sides are comparable, ``None`` when
    the target, the installed revision or the comparison is unavailable. A
    dispatch result is never an input here."""
    if package is None or target is None or not target.fixed_version:
        return None
    revision, why = advisory_evidence.installed_revision(scheme, package, target)
    if revision is None or why is not None:
        return None
    order = advisory_evidence.compare_native(scheme, revision, target.fixed_version)
    return None if order is None else order >= 0


def _undecided_action(
    *,
    host: _Host,
    verdict: str,
    pending: bool,
    pending_reason: Optional[str],
    reason: Optional[str],
) -> Optional[Tuple[str, str]]:
    """The step when the verdict itself settles it, before inventory age and
    repository eligibility are considered."""
    if verdict == VERDICT_POTENTIAL:
        # Plausible evidence stays visible on a host the vendor catalog does not
        # cover; the missing assessment is listed with the finding's evidence.
        return ACTION_POTENTIALLY_VULNERABLE, (
            "a CVE record plausibly matches this package but no vendor verdict "
            "confirms it; review the evidence or recheck the inventory"
        )
    if not host.assessed:
        return ACTION_UNASSESSED, (
            "this host has no completed assessment against a covered "
            "distribution release"
        )
    if pending:
        return ACTION_PENDING_VERIFICATION, (
            (
                pending_reason
                or "the stored evaluation no longer matches current evidence"
            )
            + "; the host has not been reassessed"
        )
    if verdict == VERDICT_UNKNOWN:
        return ACTION_UNASSESSED, reason or "the evidence does not decide this finding"
    if verdict == VERDICT_NOT_APPLICABLE:
        return ACTION_NOT_APPLICABLE, reason or "the vendor reports it does not apply"
    return None


def _affected_action(
    eligibility: Optional[str], required_version: Optional[str]
) -> Tuple[str, str]:
    if eligibility == ELIGIBILITY_AWAITING_VENDOR_FIX or required_version is None:
        return ACTION_PENDING_VENDOR_FIX, (
            "the host is affected and the vendor has published no fix"
        )
    if eligibility == ELIGIBILITY_ELIGIBLE:
        return ACTION_UPDATE_AVAILABLE, (
            "a fresh listing of this host's repositories offers a qualifying "
            "candidate"
        )
    if eligibility == ELIGIBILITY_REPOSITORY_BEHIND:
        return ACTION_PENDING_REPOSITORY_UPDATE, (
            "the vendor has a fix but this host's enabled repositories do not "
            "offer a qualifying candidate yet"
        )
    if eligibility == ELIGIBILITY_REPOSITORY_UNKNOWN:
        return ACTION_STALE_EVIDENCE, (
            "this host's repository listing is not fresh enough to say whether "
            "a fix is offered"
        )
    return ACTION_STALE_EVIDENCE, "the evidence does not establish the next step"


def _next_action(
    *,
    host: _Host,
    verdict: str,
    eligibility: Optional[str],
    pending: bool,
    pending_reason: Optional[str],
    required_version: Optional[str],
    inventory_state: str,
    reason: Optional[str],
) -> Tuple[str, str]:
    """``(state, why)`` for the operator's next step on this host."""
    settled = _undecided_action(
        host=host,
        verdict=verdict,
        pending=pending,
        pending_reason=pending_reason,
        reason=reason,
    )
    if settled is not None:
        return settled
    if inventory_state != "fresh":
        return ACTION_STALE_EVIDENCE, (
            "installed packages were last collected too long ago to confirm "
            "this finding"
            if inventory_state == "stale"
            else "installed packages have never been collected for this host"
        )
    if verdict == VERDICT_FIXED:
        return ACTION_FIXED, (
            "fresh installed inventory meets the vendor's fixed version"
        )
    return _affected_action(eligibility, required_version)


def _links(cve_id: Optional[str], advisories: List[PatchAdvisory]) -> Dict[str, Any]:
    refs: List[str] = []
    for advisory in advisories:
        for ref in advisory.external_refs or []:
            if isinstance(ref, str) and ref.startswith("https://") and ref not in refs:
                refs.append(ref)
    return {
        "cve": (f"https://www.cve.org/CVERecord?id={cve_id}" if cve_id else None),
        "advisories": refs[:8],
    }


def _moment(
    at: Optional[datetime], now: datetime, missing: str, **extra: Any
) -> Dict[str, Any]:
    if at is None:
        return {"at": None, "elapsed_seconds": None, "missing": missing}
    return {"at": _iso(at), "elapsed_seconds": _elapsed(now, at), **extra}


_NO_FIX = "no fresh listing of this host's repositories has offered a qualifying fix"


def _timeline_view(
    row: Optional[PatchFindingTimeline],
    host_cve: Optional[Dict[str, Any]],
    now: datetime,
    *,
    offered_now: bool,
) -> Dict[str, Any]:
    """The Praxis observations for one finding on one host, at three scopes.

    ``first_detected`` and ``fix_first_available`` are for the host and CVE: the
    earliest across every package and architecture and every episode, never moved
    later by a second package or a recurrence. ``package`` is this package and
    architecture alone, and ``episode`` is the current run of the finding, which
    restarts when a resolved finding returns."""
    host_cve = host_cve or {}
    package = package_fix = None
    episode_fix = None
    if row is not None:
        package = row.first_detected_at
        package_fix = row.fix_first_available_at
        episode_fix = row.episode_fix_first_available_at
    detected = host_cve.get("detected") or package
    fix_at = host_cve.get("fix_at") or package_fix
    return {
        "source": "praxis_observation",
        "scope": "host_and_cve",
        "first_detected": _moment(detected, now, "not yet observed"),
        "fix_first_available": _moment(
            fix_at,
            now,
            _NO_FIX,
            version=(
                host_cve.get("fix_version")
                if host_cve.get("fix_at")
                else (row.fix_available_version if row is not None else None)
            ),
            package=host_cve.get("fix_package"),
            offered_now=offered_now,
        ),
        "package": {
            "first_detected": _moment(package, now, "not yet observed"),
            "fix_first_available": _moment(
                package_fix,
                now,
                _NO_FIX,
                version=row.fix_available_version if row is not None else None,
            ),
        },
        "episode": row.episode if row is not None else None,
        "episode_started_at": (
            _iso(row.episode_started_at or row.first_detected_at)
            if row is not None
            else None
        ),
        "episode_detail": {
            "number": row.episode if row is not None else None,
            "started": _moment(
                (
                    (row.episode_started_at or row.first_detected_at)
                    if row is not None
                    else None
                ),
                now,
                "not yet observed",
            ),
            "fix_first_available": _moment(
                episode_fix,
                now,
                _NO_FIX,
                version=row.episode_fix_available_version if row is not None else None,
            ),
        },
    }


def review_fingerprint(
    host: _Host,
    package: Optional[Package],
    acc: _Acc,
) -> Dict[str, Any]:
    """The evidence a review is scoped to."""
    return {
        "package": {
            "name": acc.package,
            "arch": acc.arch,
            "version": package.installed_version if package else None,
            "epoch": package.epoch if package else None,
            "package_type": package.package_type if package else None,
            "source_name": package.source_name if package else None,
            "source_version": package.source_version if package else None,
        },
        "records": (
            {acc.match[1].cve_id: acc.match[1].record_revision}
            if acc.match is not None
            else {}
        ),
        "advisories": {
            f"{adv.source_kind}:{adv.source_advisory_id}": adv.source_revision
            for _, adv in acc.vendor
        },
        "configuration": {"distro_id": host.distro, "release": host.release},
    }


def review_changes(stored: Dict[str, Any], current: Dict[str, Any]) -> List[str]:
    """Which parts of the evidence a review was written against have changed."""
    names = {
        "package": "the installed package",
        "records": "the CVE record",
        "advisories": "a vendor advisory",
        "configuration": "the host's distribution or release",
    }
    return [names[k] for k in names if (stored or {}).get(k) != current.get(k)]


def review_basis(fingerprint: Dict[str, Any]) -> str:
    """A stable digest of the evidence a review is written against. The operator
    is shown it with the finding and must send it back with the review, so a
    review can only be recorded against the evidence that was shown."""
    text = json.dumps(fingerprint, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _review_view(
    row: Optional[PatchFindingReview],
    current: Dict[str, Any],
    events: List[PatchFindingReviewEvent],
) -> Dict[str, Any]:
    """The current review and its history, newest first. Each historical entry
    keeps its own decision, reason and the evidence it was bound to, and says
    whether that evidence still holds."""
    history = [
        {
            "id": e.id,
            "decision": e.decision,
            "reason": e.reason,
            "reviewed_by": e.reviewer_username,
            "reviewed_at": _iso(e.reviewed_at),
            "evidence_basis": e.evidence_basis,
            "applies_now": not review_changes(e.evidence_fingerprint or {}, current),
        }
        for e in events[:10]
    ]
    latest_event = events[0].id if events else None
    if row is None:
        return {"status": "none", "event_id": latest_event, "history": history}
    changed = review_changes(row.evidence_fingerprint or {}, current)
    base = {
        "decision": row.decision,
        "reason": row.reason,
        "reviewed_by": row.reviewer_username,
        "reviewed_at": _iso(row.reviewed_at),
        "event_id": latest_event,
        "history": history,
    }
    if changed:
        return {
            **base,
            "status": "reopened",
            "reopened_because": changed,
            "note": "The evidence changed after this review. It is shown for "
            "history and no longer applies.",
        }
    return {**base, "status": "current"}


_SAME = object()


def _host_cve_times(rows: Iterable[PatchFindingTimeline]) -> Dict[str, Any]:
    """The earliest detection and earliest fix across a host's rows for one CVE."""
    out: Dict[str, Any] = {}
    for row in rows:
        if "detected" not in out or row.first_detected_at < out["detected"]:
            out["detected"] = row.first_detected_at
        if row.fix_first_available_at is not None and (
            "fix_at" not in out or row.fix_first_available_at < out["fix_at"]
        ):
            out["fix_at"] = row.fix_first_available_at
            out["fix_version"] = row.fix_available_version
            out["fix_package"] = row.package_name
    return out


def _load_timelines(db: Session, ids: List[int]) -> Tuple[
    Dict[Tuple[int, str, str, str], PatchFindingTimeline],
    Dict[Tuple[int, str], Dict[str, Any]],
]:
    """Timeline rows by slot, and the earliest detection and fix per (host,
    finding) across every package, architecture and episode."""
    rows: Dict[Tuple[int, str, str, str], PatchFindingTimeline] = {}
    grouped: Dict[Tuple[int, str], List[PatchFindingTimeline]] = defaultdict(list)
    for chunk in _chunks(ids):
        for row in db.query(PatchFindingTimeline).filter(
            PatchFindingTimeline.system_id.in_(chunk)
        ):
            rows[
                (
                    row.system_id,
                    row.finding_key,
                    row.package_name,
                    row.package_arch or "",
                )
            ] = row
            grouped[(row.system_id, row.finding_key)].append(row)
    return rows, {key: _host_cve_times(group) for key, group in grouped.items()}


def _load_reviews(db: Session, ids: List[int]) -> Tuple[
    Dict[Tuple[int, str, str, str], PatchFindingReview],
    Dict[Tuple[int, str, str, str], List[PatchFindingReviewEvent]],
]:
    reviews: Dict[Tuple[int, str, str, str], PatchFindingReview] = {}
    for chunk in _chunks(ids):
        for review in db.query(PatchFindingReview).filter(
            PatchFindingReview.system_id.in_(chunk)
        ):
            reviews[
                (
                    review.system_id,
                    review.finding_key,
                    review.package_name,
                    review.package_arch or "",
                )
            ] = review
    events: Dict[Tuple[int, str, str, str], List[PatchFindingReviewEvent]] = (
        defaultdict(list)
    )
    for chunk in _chunks(sorted(reviews)):
        for event in (
            db.query(PatchFindingReviewEvent)
            .filter(
                tuple_(
                    PatchFindingReviewEvent.system_id,
                    PatchFindingReviewEvent.finding_key,
                    PatchFindingReviewEvent.package_name,
                    PatchFindingReviewEvent.package_arch,
                ).in_(chunk)
            )
            .order_by(PatchFindingReviewEvent.id.desc())
        ):
            events[
                (
                    event.system_id,
                    event.finding_key,
                    event.package_name,
                    event.package_arch or "",
                )
            ].append(event)
    return reviews, events


_DECIDED_VERDICTS = (
    VERDICT_CONFIRMED,
    VERDICT_FIXED,
    VERDICT_NOT_APPLICABLE,
    VERDICT_POTENTIAL,
)


@dataclasses.dataclass
class _Sources:
    """The stored evidence one snapshot is assembled from."""

    now: datetime
    ctx: Dict[str, Any]
    catalog: Dict[str, Any]
    feeds: Dict[str, str]
    remediation: Dict[Tuple[int, str], List[Dict[str, Any]]]
    backports: Dict[int, str]
    timelines: Dict[Tuple[int, str, str, str], PatchFindingTimeline]
    earliest: Dict[Tuple[int, str], Dict[str, Any]]
    reviews: Dict[Tuple[int, str, str, str], PatchFindingReview]
    review_events: Dict[Tuple[int, str, str, str], List[PatchFindingReviewEvent]]


@dataclasses.dataclass
class _Judgement:
    """What one finding's evidence says now: the verdict that may be asserted,
    why the stored evaluation is not current, and the operator's next step."""

    acc: _Acc
    host: _Host
    row: Optional[PatchAdvisoryHostApplicability]
    advisory: Optional[PatchAdvisory]
    package: Optional[Package]
    update: Optional[PackageUpdate]
    repo: Dict[str, Any]
    scheme: Optional[str]
    verdict: str
    evaluated_verdict: str
    reasons: List[str]
    threshold: Optional[bool]
    eligibility: Optional[str]
    inventory: Dict[str, Any]
    action: str = ""
    why: str = ""

    @property
    def fixed_version(self) -> Optional[str]:
        return self.row.required_version if self.row is not None else None

    @property
    def pending_reason(self) -> Optional[str]:
        return "; ".join(self.reasons) if self.reasons else None

    @property
    def candidate(self) -> Optional[str]:
        if self.repo.get("state") != "candidate":
            return None
        return self.repo.get("candidate_version")


def _asserted_verdict(verdict: str, reasons: List[str], assessed: bool) -> str:
    """A verdict is asserted only from an evaluation that still describes the
    evidence, on a host that has a completed assessment. Otherwise it is unknown,
    and the verdict it last had is kept as history. A potential match needs only
    the current evaluation."""
    if (
        verdict in _DECIDED_VERDICTS
        and (reasons or not assessed)
        and (verdict != VERDICT_POTENTIAL or reasons)
    ):
        return VERDICT_UNKNOWN
    return verdict


def _fixed_target(
    row: Optional[PatchAdvisoryHostApplicability], ctx: Dict[str, Any]
) -> Optional[PatchAdvisoryFixedPackage]:
    if row is None or row.fixed_package_id is None:
        return None
    return ctx["target_rows"].get(row.fixed_package_id)


def _judge(acc: _Acc, host: _Host, sources: _Sources) -> _Judgement:
    ctx = sources.ctx
    verdict, primary = _verdict(acc)
    evaluated_verdict = verdict
    row, advisory = primary if primary else (None, None)
    package = ctx["packages"].get((acc.system_id, acc.package, acc.arch))
    update = ctx["updates"].get(package.id) if package is not None else None
    repo = advisory_evidence.candidate_evidence(
        host.repo_state, host.repo_reason, host.repo_observed, update
    )
    scheme = advisory_evidence.scheme_for(
        host.distro or "", package.package_type if package else None
    )
    reasons = _evaluation_reasons(acc, host, package, ctx)
    verdict = _asserted_verdict(verdict, reasons, host.assessed)
    threshold = _threshold_proof(scheme, package, _fixed_target(row, ctx))
    if verdict == VERDICT_FIXED and not reasons and threshold is not True:
        # A stored "fixed" is asserted only while the installed revision
        # collected now is shown to meet the fixed version.
        reasons = [
            *reasons,
            "the installed version could not be shown to meet the fixed version",
        ]
        verdict = VERDICT_UNKNOWN
    eligibility = None
    if row is not None:
        eligibility = (
            ELIGIBILITY_PENDING_REASSESSMENT
            if reasons
            else advisory_evidence.eligibility(row, scheme, repo)
        )
    judged = _Judgement(
        acc=acc,
        host=host,
        row=row,
        advisory=advisory,
        package=package,
        update=update,
        repo=repo,
        scheme=scheme,
        verdict=verdict,
        evaluated_verdict=evaluated_verdict,
        reasons=reasons,
        threshold=threshold,
        eligibility=eligibility,
        inventory=_inventory_evidence(host, package),
    )
    judged.action, judged.why = _next_action(
        host=host,
        verdict=verdict,
        eligibility=eligibility,
        pending=bool(reasons),
        pending_reason=judged.pending_reason,
        required_version=judged.fixed_version,
        inventory_state=judged.inventory["state"],
        reason=row.reason if row is not None else None,
    )
    return judged


def _backport_released(judged: _Judgement, sources: _Sources) -> Optional[bool]:
    row = judged.row
    if row is None or row.fixed_package_id is None:
        return None
    target = sources.ctx["target_rows"].get(row.fixed_package_id)
    released = sources.backports.get(row.fixed_package_id) == "vendor_backport" or (
        target is not None and target.backport == "vendor_backport"
    )
    stored_vendor = (row.evidence or {}).get("vendor") or None
    if not released and stored_vendor is not None:
        released = stored_vendor.get("backport") == "vendor_backport"
    return released


def _vendor_view(
    judged: _Judgement, backport_released: Optional[bool], sources: _Sources
) -> Optional[Dict[str, Any]]:
    row, advisory = judged.row, judged.advisory
    if row is None or advisory is None:
        return None
    return {
        "advisory_id": advisory.id,
        "source_kind": advisory.source_kind,
        "source_advisory_id": advisory.source_advisory_id,
        "title": advisory.title,
        "severity": advisory.severity,
        "origin": advisory.origin,
        "source_revision": advisory.source_revision,
        "evaluated_revision": row.advisory_revision,
        "state": row.state,
        "fixed_version": row.required_version,
        "backport_released": backport_released,
        "superseded": bool(judged.reasons),
        "pending_reason": judged.pending_reason,
        "observed_at": _iso(sources.ctx["vendor_seen"].get(advisory.id)),
        "freshness": (
            sources.feeds.get(advisory.source_kind)
            if advisory.origin == "feed"
            else None
        ),
        "evaluated_at": _iso(row.evaluated_at),
    }


_Gaps = Tuple[List[str], List[str]]


def _host_evidence_gaps(judged: _Judgement) -> _Gaps:
    """``(missing, stale)`` from the host's inventory and repository listing."""
    missing: List[str] = []
    stale: List[str] = []
    state = judged.inventory["state"]
    if state != "fresh":
        stale.append("installed package inventory")
        missing.append(
            "installed package inventory is "
            + ("never collected" if state == "missing" else "stale")
        )
    if (
        judged.verdict == VERDICT_CONFIRMED
        and judged.fixed_version is not None
        and judged.repo.get("state") not in ("candidate", "none")
    ):
        stale.append("repository listing")
        missing.append(
            judged.repo.get("reason") or "no fresh repository listing for this host"
        )
    return missing, stale


def _feed_gaps(
    judged: _Judgement, vendor_view: Optional[Dict[str, Any]], sources: _Sources
) -> _Gaps:
    """``(missing, stale)`` from the publisher feeds behind this finding."""
    missing: List[str] = []
    stale: List[str] = []
    catalog = sources.catalog
    if vendor_view and vendor_view["freshness"] in ("stale", "never"):
        stale.append("vendor advisory feed")
        missing.append("the vendor advisory feed is not fresh")
    if (
        judged.acc.cve_id is not None
        and bool(catalog.get("known"))
        and catalog.get("freshness") == "stale"
    ):
        stale.append("known-exploitation catalog")
        missing.append("the known-exploitation catalog is stale")
    if judged.acc.match is not None and sources.feeds.get("cve_list_v5") in (
        "stale",
        "never",
    ):
        stale.append("CVE record feed")
        missing.append("the CVE record feed is not fresh")
    return missing, stale


def _evidence_gaps(
    judged: _Judgement,
    vendor_view: Optional[Dict[str, Any]],
    potential: Optional[Dict[str, Any]],
    sources: _Sources,
) -> _Gaps:
    """What the finding is missing and which of its sources are stale, in the
    order they are shown."""
    missing, stale = _host_evidence_gaps(judged)
    feed_missing, feed_stale = _feed_gaps(judged, vendor_view, sources)
    missing.extend(feed_missing)
    stale.extend(feed_stale)
    if judged.verdict == VERDICT_POTENTIAL and potential:
        missing.extend(potential["uncertainty"][:4])
    if (
        judged.verdict == VERDICT_UNKNOWN
        and judged.row is not None
        and judged.row.reason
    ):
        missing.append(judged.row.reason)
    missing.extend(f"superseded evidence: {r}" for r in judged.reasons)
    if not judged.host.assessed:
        missing.append("no completed assessment for this host")
    return missing, stale


def _kev_standing(
    cve_id: Optional[str], kev_row: Optional[CisaKevEntry], catalog: Dict[str, Any]
) -> str:
    if cve_id is None:
        return kev.KEV_NO_CVE
    if kev_row is not None:
        return kev.KEV_LISTED if kev_row.removed_at is None else kev.KEV_REMOVED
    return kev.KEV_NOT_LISTED if catalog.get("known") else kev.KEV_UNKNOWN


def _exploitation(
    standing: str, kev_row: Optional[CisaKevEntry], catalog: Dict[str, Any]
) -> Dict[str, Any]:
    return {
        "status": standing,
        "entry": kev.entry_to_dict(kev_row) if kev_row is not None else None,
        "catalog_freshness": catalog.get("freshness"),
        "catalog_revision": catalog.get("revision"),
        "catalog_last_success_at": catalog.get("last_success_at"),
        "source": "cisa_kev",
    }


def _installed_fixed(judged: _Judgement, status: str) -> Optional[bool]:
    """Installed only on affirmative proof: a current evaluation, fresh
    inventory and an installed revision at or above the fixed version. A dispatch
    that reported success, a pending verification or a stored verdict alone
    proves nothing about what is installed or active."""
    if status in (REMEDIATION_IN_PROGRESS, REMEDIATION_VERIFICATION_PENDING):
        # The inventory predates a run that is under way or just finished, so
        # what was collected says nothing yet about what is installed now.
        return None
    proven = (
        not judged.reasons
        and judged.inventory["state"] == "fresh"
        and judged.host.assessed
        and judged.threshold is not None
    )
    return judged.threshold if proven else None


def _active(
    installed: Optional[bool],
    kernel: Optional[Dict[str, Any]],
    restart: Optional[bool],
) -> Optional[bool]:
    if installed is not True:
        return None
    if kernel is not None:
        return {
            patch_activation.ACTIVE: True,
            patch_activation.REBOOT_PENDING: False,
        }.get(kernel["state"])
    if restart is True:
        return False
    return True if restart is False else None


def _activation_note(
    installed: Optional[bool],
    kernel: Optional[Dict[str, Any]],
    restart: Optional[bool],
    status: str,
) -> Optional[str]:
    if kernel is not None and kernel["state"] == patch_activation.REBOOT_PENDING:
        return (
            "Fixed package installed - reboot pending. The vulnerable kernel "
            "is still running."
        )
    if kernel is not None and kernel["state"] == patch_activation.UNKNOWN:
        return "The running kernel could not be shown to be the fixed one: " + str(
            kernel.get("reason") or "no evidence"
        )
    if installed is True and restart is True:
        return (
            "The fixed package is installed but is not active until the host "
            "restarts or reboots."
        )
    if status == REMEDIATION_VERIFICATION_PENDING:
        return (
            "A completed update run does not show the fixed package is "
            "installed; collect this package again."
        )
    return None


def _progress(
    db: Session, judged: _Judgement, sources: _Sources
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """The finding's remediation progress and whether the fix is installed and
    active, each separate from its verdict."""
    acc, host = judged.acc, judged.host
    restart = host.facts.reboot_required if host.facts else None
    remed, record = _remediation(
        sources.remediation.get((acc.system_id, acc.package)),
        advisory_ids={adv.id for _, adv in acc.vendor},
        arch=acc.arch,
        fixed_version=judged.fixed_version,
        package=judged.package,
        verdict=judged.verdict,
        evaluation_current=not judged.reasons,
        inventory_state=judged.inventory["state"],
    )
    reboot = record["reboot"] if record else None
    if reboot is not None and reboot.state in _OPEN_REBOOT_STATES:
        restart = True
    installed = _installed_fixed(judged, remed["status"])
    kernel = None
    if installed is True and patch_activation.is_kernel_package(acc.package):
        kernel = _running_kernel(
            db,
            host=host,
            package=judged.package,
            scheme=judged.scheme,
            fixed_version=judged.fixed_version,
            record=record,
        )
        remed = _apply_kernel(remed, kernel)
    activation = {
        "installed": installed,
        "active": _active(installed, kernel, restart),
        "kernel": kernel,
        "restart_outstanding": restart,
        "note": _activation_note(installed, kernel, restart, remed["status"]),
    }
    return remed, activation


def _rankable(judged: _Judgement) -> bool:
    """An evaluation that no longer matches current evidence on an assessed host
    stays in the ranking: an unproven finding is not a clear one."""
    if judged.verdict in OPEN_VERDICTS:
        return True
    return (
        judged.verdict == VERDICT_UNKNOWN
        and bool(judged.reasons)
        and judged.host.assessed
        and judged.evaluated_verdict
        in (VERDICT_CONFIRMED, VERDICT_FIXED, VERDICT_POTENTIAL)
    )


@dataclasses.dataclass
class _Ranking:
    """The inputs of a finding's priority that are not part of its judgement."""

    severity: Optional[str]
    standing: str
    kev_row: Optional[CisaKevEntry]
    restart: Optional[bool]
    missing: List[str]
    stale: List[str]


def _first_detected(judged: _Judgement, slot: Any, sources: _Sources) -> Any:
    acc = judged.acc
    earliest = sources.earliest.get((acc.system_id, acc.key))
    timeline = sources.timelines.get(slot)
    return (earliest or {}).get("detected") or (
        timeline.first_detected_at if timeline else None
    )


def _priority(
    judged: _Judgement, slot: Any, ranking: _Ranking, sources: _Sources
) -> Optional[Dict[str, Any]]:
    if not _rankable(judged):
        return None
    kev_row, advisory = ranking.kev_row, judged.advisory
    listed = kev_row is not None and kev_row.removed_at is None
    return scoring.score_finding(
        scoring.ScoreInputs(
            verdict=judged.verdict,
            severity=ranking.severity,
            kev_status=ranking.standing,
            kev_ransomware=bool(listed and kev_row.known_ransomware_use == "Known"),
            kev_due_date=(
                _iso(kev_row.due_date)[:10]
                if kev_row is not None and kev_row.due_date
                else None
            ),
            environment=judged.host.environment,
            first_detected_at=_first_detected(judged, slot, sources),
            advisory_published_at=advisory.published_at if advisory else None,
            restart_outstanding=ranking.restart,
            stale_evidence=tuple(dict.fromkeys(ranking.stale)),
            superseded_evidence=tuple(dict.fromkeys(judged.reasons)),
            # Superseded evidence is reported on its own line.
            missing_evidence=tuple(
                dict.fromkeys(
                    m
                    for m in ranking.missing
                    if not m.startswith("superseded evidence:")
                )
            ),
        ),
        now=sources.now,
    )


def _offered(judged: _Judgement) -> bool:
    return judged.eligibility == ELIGIBILITY_ELIGIBLE and judged.candidate is not None


def _fix_offer(judged: _Judgement) -> Optional[Dict[str, Any]]:
    """The qualifying fix a fresh repository listing offers an affected host."""
    if judged.verdict != VERDICT_CONFIRMED or not _offered(judged):
        return None
    update = judged.update
    return {
        "version": judged.candidate,
        "observed_at": (
            judged.host.repo_observed
            if update is None or update.observed_at is None
            else update.observed_at
        ),
    }


def _evaluated(judged: _Judgement) -> Dict[str, Any]:
    """What the stored evaluation itself saw and concluded."""
    row = judged.row
    match = judged.acc.match[0] if judged.acc.match is not None else None
    installed = match.installed_version if match is not None else None
    times = (
        row.evaluated_at if row is not None else None,
        match.evaluated_at if match is not None else None,
    )
    return {
        "verdict": judged.evaluated_verdict,
        "installed_version": row.installed_version if row is not None else installed,
        "fixed_version": judged.fixed_version,
        "advisory_revision": row.advisory_revision if row is not None else None,
        "record_revision": match.record_revision if match is not None else None,
        "evaluated_at": _iso(max((t for t in times if t is not None), default=None)),
    }


def _current_evidence(
    judged: _Judgement, record: Optional[CveRecord], sources: _Sources
) -> Dict[str, Any]:
    row, package, advisory = judged.row, judged.package, judged.advisory
    targets = sources.ctx["target_rows"]
    return {
        "installed_version": package.installed_version if package else None,
        "installed_observed_at": judged.inventory["observed_at"],
        "advisory_revision": advisory.source_revision if advisory else None,
        "fixed_version": (
            targets[row.fixed_package_id].fixed_version
            if row is not None and row.fixed_package_id in targets
            else None
        ),
        "record_revision": record.record_revision if record is not None else None,
    }


def _evaluation_view(
    judged: _Judgement, record: Optional[CveRecord], sources: _Sources
) -> Dict[str, Any]:
    assessed = judged.host.assessed
    unassessed = (
        ["the host has no completed assessment"]
        if not assessed and judged.evaluated_verdict != VERDICT_POTENTIAL
        else []
    )
    return {
        "current": not judged.reasons
        and (assessed or judged.verdict == VERDICT_POTENTIAL),
        "reasons": judged.reasons + unassessed,
        "evaluated": _evaluated(judged),
        "current_evidence": _current_evidence(judged, record, sources),
    }


def _package_view(judged: _Judgement) -> Dict[str, Any]:
    package = judged.package
    return {
        "name": judged.acc.package,
        "arch": judged.acc.arch or None,
        "installed_version": (
            package.installed_version if package is not None else None
        ),
        "installed_epoch": package.epoch if package is not None else None,
        "candidate_version": judged.candidate,
        "fixed_version": judged.fixed_version,
    }


def _advisory_summaries(advisories: List[PatchAdvisory]) -> List[Dict[str, Any]]:
    return [
        {
            "id": adv.id,
            "source_kind": adv.source_kind,
            "source_advisory_id": adv.source_advisory_id,
            "severity": adv.severity,
            "title": adv.title,
        }
        for adv in dict.fromkeys(advisories)
    ]


def _record_view(record: Optional[CveRecord]) -> Optional[Dict[str, Any]]:
    if record is None:
        return None
    return {
        "cve_id": record.cve_id,
        "title": record.title,
        "revision": record.record_revision,
        "observed_at": _iso(record.observed_at),
        "assigner": record.assigner,
    }


def _evidence_view(
    judged: _Judgement, vendor_view: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    repo, match = judged.repo, judged.acc.match
    return {
        "installed": judged.inventory,
        "repository": {
            "state": repo.get("state"),
            "reason": repo.get("reason"),
            "observed_at": repo.get("observed_at"),
            "candidate_version": judged.candidate,
            "source": repo.get("source"),
        },
        "vendor_observed_at": vendor_view["observed_at"] if vendor_view else None,
        "match_evaluated_at": (
            _iso(match[0].evaluated_at) if match is not None else None
        ),
    }


def _identity_view(judged: _Judgement) -> Dict[str, Any]:
    acc, host = judged.acc, judged.host
    return {
        "id": finding_id(acc.system_id, acc.key, acc.package, acc.arch),
        "system_id": acc.system_id,
        "hostname": host.system.hostname,
        "environment": host.environment,
        "distro_id": host.distro,
        "release": host.release,
        "finding_key": acc.key,
        "cve_id": acc.cve_id,
    }


def _assemble_finding(
    db: Session, slot: Any, judged: _Judgement, sources: _Sources
) -> Dict[str, Any]:
    acc, host, row, advisory = judged.acc, judged.host, judged.row, judged.advisory
    backport_released = _backport_released(judged, sources)
    vendor_view = _vendor_view(judged, backport_released, sources)
    potential, record = None, None
    if acc.match is not None:
        potential = _potential_basis(*acc.match)
        record = acc.match[1]
    missing, stale = _evidence_gaps(judged, vendor_view, potential, sources)
    kev_row = sources.ctx["kev"].get(acc.cve_id) if acc.cve_id else None
    standing = _kev_standing(acc.cve_id, kev_row, sources.catalog)
    exploitation = _exploitation(standing, kev_row, sources.catalog)
    severity = (
        advisory.severity
        if advisory is not None
        else sources.ctx["cve_severity"].get(acc.cve_id or "")
    )
    remed, activation = _progress(db, judged, sources)
    priority = _priority(
        judged,
        slot,
        _Ranking(
            severity,
            standing,
            kev_row,
            activation["restart_outstanding"],
            missing,
            stale,
        ),
        sources,
    )
    advisory_list = [adv for _, adv in acc.vendor]
    fingerprint = review_fingerprint(host, judged.package, acc)
    evaluation = _evaluation_view(judged, record, sources)
    review = (
        _review_view(
            sources.reviews.get(slot), fingerprint, sources.review_events.get(slot, [])
        )
        if judged.verdict == VERDICT_POTENTIAL
        else {"status": "none"}
    )
    finding = {
        **_identity_view(judged),
        "verdict": judged.verdict,
        "evaluated_verdict": judged.evaluated_verdict,
        "evaluation": evaluation,
        "verdict_reason": (
            row.reason
            if row is not None and judged.verdict != VERDICT_POTENTIAL
            else (potential or {}).get("reason")
        ),
        "next_action": {
            "state": judged.action,
            "label": ACTION_LABELS[judged.action],
            "why": judged.why,
        },
        "package": _package_view(judged),
        "advisories": _advisory_summaries(advisory_list),
        "vendor": vendor_view,
        "backport_released": backport_released,
        "potential": potential,
        "record": _record_view(record),
        "exploitation": exploitation,
        "evidence": _evidence_view(judged, vendor_view),
        "timeline": _timeline_view(
            sources.timelines.get(slot),
            sources.earliest.get((acc.system_id, acc.key)),
            sources.now,
            offered_now=_offered(judged),
        ),
        "remediation": remed,
        "activation": activation,
        "review": review,
        "review_basis": review_basis(fingerprint),
        "priority": priority,
        "missing_evidence": list(dict.fromkeys(missing)),
        "last_change_at": evaluation["evaluated"]["evaluated_at"],
        "links": _links(acc.cve_id, advisory_list),
        "_fingerprint": fingerprint,
    }
    if priority is not None:
        finding["_order"] = scoring.ordering_key(
            score=priority["score"],
            kev_listed=standing == kev.KEV_LISTED,
            severity=severity,
            finding_key=acc.key,
            hostname=host.system.hostname,
            system_id=acc.system_id,
            package_name=acc.package,
            package_arch=acc.arch,
        )
    return finding


def _load_sources(
    db: Session,
    accs: Dict[Tuple[int, str, str, str], _Acc],
    ids: List[int],
    *,
    now: datetime,
    catalog: Dict[str, Any],
    feeds: Dict[str, str],
    scope: Optional[Set[int]],
    observing: bool,
    exact_rows: Optional[Set[int]],
    redact_scope: Optional[Set[int]],
) -> _Sources:
    ctx = _load_context(db, accs)
    if observing:
        # Observation runs right after a recompute has refreshed the evidence,
        # while that recompute's queue entry may not be cleared yet.
        ctx["queued"] = {}
    remediation = _load_remediation(db, accs, scope, exact_rows, redact_scope)
    backports = _fixed_target_backport(
        db, (row for acc in accs.values() for row, _ in acc.vendor)
    )
    timelines, earliest = _load_timelines(db, ids)
    reviews, review_events = _load_reviews(db, ids)
    return _Sources(
        now=now,
        ctx=ctx,
        catalog=catalog,
        feeds=feeds,
        remediation=remediation,
        backports=backports,
        timelines=timelines,
        earliest=earliest,
        reviews=reviews,
        review_events=review_events,
    )


def build_snapshot(
    db: Session,
    system_ids: Optional[Set[int]],
    *,
    cve_id: Optional[str] = None,
    now: Optional[datetime] = None,
    viewer_scope: Any = _SAME,
    observing: bool = False,
    exact_rows: Optional[Set[int]] = None,
    redact_scope: Optional[Set[int]] = None,
) -> Snapshot:
    """Every finding of the hosts in ``system_ids`` (``None`` is tenant-wide).

    ``viewer_scope`` is the viewer's own fleet scope, used to decide which plans
    and executions may be described; it defaults to ``system_ids`` and must be
    passed explicitly whenever ``system_ids`` is narrower than what the viewer
    may see.

    Each stored evaluation is compared with the evidence held now (installed
    package, host distribution, advisory and CVE record revisions, the vendor
    target, and any queued or failed recompute). A finding whose evaluation no
    longer describes the evidence is reported unknown with its reasons and the
    verdict it last had, never asserted as fixed or affected. ``observing`` is
    for the timeline writer, which runs right after a recompute and so ignores
    queued recomputes. ``exact_rows`` limits remediation correlation to those
    selected-package rows (and so to their exact runs), for internal callers that
    must judge one specific run rather than whichever plan matches best.
    ``redact_scope`` (with ``viewer_scope=None``) reports each host's own
    remediation status from the exact run while withholding the identity and free
    text of any plan or execution that spans hosts outside that scope."""
    now = now or datetime.utcnow()
    scope = system_ids if viewer_scope is _SAME else viewer_scope
    hosts = _load_hosts(db, system_ids, now)
    catalog = kev.catalog_state(db, now=now)
    feeds = {
        s.source_kind: freshness_state.derive_freshness(s, now)
        for s in db.query(PatchAdvisoryFeedSource).all()
    }
    if not hosts:
        return Snapshot(now, hosts, [], catalog, feeds, {})
    ids = sorted(hosts)
    accs = _accumulate(
        _vendor_rows(db, ids, cve_id, include_absent=cve_id is not None),
        _match_rows(db, ids, cve_id),
        cve_id,
    )
    sources = _load_sources(
        db,
        accs,
        ids,
        now=now,
        catalog=catalog,
        feeds=feeds,
        scope=scope,
        observing=observing,
        exact_rows=exact_rows,
        redact_scope=redact_scope,
    )
    findings: List[Dict[str, Any]] = []
    fix_offers: Dict[Tuple[int, str, str, str], Dict[str, Any]] = {}
    for slot, acc in sorted(accs.items()):
        host = hosts.get(acc.system_id)
        if host is None:
            continue
        judged = _judge(acc, host, sources)
        findings.append(_assemble_finding(db, slot, judged, sources))
        offer = _fix_offer(judged)
        if offer is not None:
            fix_offers[slot] = offer
    return Snapshot(now, hosts, findings, catalog, feeds, fix_offers)


def public(finding: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in finding.items() if not k.startswith("_")}


def ranked(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Open findings in the stable priority order."""
    return sorted((f for f in findings if "_order" in f), key=lambda f: f["_order"])


# -- timeline -------------------------------------------------------------------


def _new_timeline(system_id: int, slot: Any, now: datetime) -> PatchFindingTimeline:
    # The row is this package's own first detection; the host and CVE earliest is
    # read across rows, so it cannot move later.
    return PatchFindingTimeline(
        system_id=system_id,
        finding_key=slot[1],
        package_name=slot[2],
        package_arch=slot[3],
        first_detected_at=now,
        episode_started_at=now,
        episode=1,
    )


def _start_episode(row: PatchFindingTimeline, now: datetime) -> None:
    """A new episode of the same finding. The first detection and the earliest fix
    are history and stay; only the episode's own fields are taken again."""
    row.episode = (row.episode or 1) + 1
    row.episode_started_at = now
    row.episode_fix_first_available_at = None
    row.episode_fix_available_version = None
    row.resolved_at = None


def _record_offer(
    row: PatchFindingTimeline, offer: Dict[str, Any], now: datetime
) -> int:
    observed = offer["observed_at"] or now
    written = 0
    if row.fix_first_available_at is None:
        row.fix_first_available_at = observed
        row.fix_available_version = offer["version"]
        written += 1
    if row.episode_fix_first_available_at is None:
        row.episode_fix_first_available_at = observed
        row.episode_fix_available_version = offer["version"]
        written += 1
    if row.fix_last_observed_at is None or observed > row.fix_last_observed_at:
        row.fix_last_observed_at = observed
        written += 1
    return written


def _observe_open(
    db: Session,
    system_id: int,
    slot: Any,
    existing: Dict[Any, PatchFindingTimeline],
    carried: Set[Any],
    offer: Optional[Dict[str, Any]],
    now: datetime,
) -> int:
    """Open or reopen the timeline of an open finding and note an offered fix."""
    row = existing.get(slot)
    written = 0
    if row is None:
        row = _new_timeline(system_id, slot, now)
        db.add(row)
        existing[slot] = row
        written = 1
    elif row.resolved_at is not None:
        carried.discard(slot)
        _start_episode(row, now)
        written = 1
    if offer is not None:
        written += _record_offer(row, offer, now)
    return written


def observe_host(db: Session, system_id: int, *, now: Optional[datetime] = None) -> int:
    """Record what Praxis now observes about the host's findings.

    Writes only when something changed, so a rescan that finds the same thing
    leaves every timestamp as it was. The earliest detection of a CVE on a host
    is kept across packages, architectures and reappearance: a second package
    for the same CVE, or a finding that returns after being resolved, starts a
    new episode but never moves the first detection later. Returns the number of
    rows written."""
    now = now or datetime.utcnow()
    # Judged from the exact internal context: a plan or execution that spans
    # hosts of several fleets would otherwise be hidden from a one-host view and
    # leave the host's update run unrecorded.
    snap = build_snapshot(db, {system_id}, now=now, observing=True, viewer_scope=None)
    existing = {
        (r.system_id, r.finding_key, r.package_name, r.package_arch or ""): r
        for r in db.query(PatchFindingTimeline).filter(
            PatchFindingTimeline.system_id == system_id
        )
    }
    written = 0
    # Findings the host already had a timeline for before this observation. A
    # finding that starts a new episode below is new, whatever came before.
    carried = set(existing)
    for finding in snap.findings:
        slot = (
            system_id,
            finding["finding_key"],
            finding["package"]["name"],
            finding["package"]["arch"] or "",
        )
        verdict = finding["verdict"]
        if verdict in OPEN_VERDICTS:
            written += _observe_open(
                db,
                system_id,
                slot,
                existing,
                carried,
                snap.fix_offers.get(slot),
                now,
            )
        elif verdict in (VERDICT_FIXED, VERDICT_NOT_APPLICABLE):
            row = existing.get(slot)
            if row is not None and row.resolved_at is None:
                row.resolved_at = now
                written += 1
    written += cve_transitions.record_host(
        db, system_id, snap.findings, snap.fix_offers, existing, carried, now
    )
    if written:
        db.commit()
    return written


# -- queries --------------------------------------------------------------------


def _severity_of(finding: Dict[str, Any]) -> str:
    sev = (finding["vendor"] or {}).get("severity") or (
        (finding["advisories"] or [{}])[0].get("severity")
    )
    return scoring.normalize_severity(sev)


def _matches(
    finding: Dict[str, Any],
    *,
    verdict: Optional[str] = None,
    next_action: Optional[str] = None,
    kev_only: Optional[bool] = None,
    severity: Optional[str] = None,
    band: Optional[str] = None,
    cve_id: Optional[str] = None,
    system_id: Optional[int] = None,
    review_status: Optional[str] = None,
    remediation: Optional[str] = None,
) -> bool:
    """Whether a finding satisfies every filter that is given."""
    filters = (
        (verdict, lambda f: f["verdict"]),
        (next_action, lambda f: f["next_action"]["state"]),
        (kev_only, lambda f: f["exploitation"]["status"] == kev.KEV_LISTED),
        (severity, _severity_of),
        (band, lambda f: (f["priority"] or {}).get("band")),
        (cve_id, lambda f: f["cve_id"]),
        (system_id, lambda f: f["system_id"]),
        (review_status, lambda f: f["review"]["status"]),
        (remediation, lambda f: f["remediation"]["status"]),
    )
    return all(wanted is None or read(finding) == wanted for wanted, read in filters)


def _counts(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Findings and hosts per verdict. A host counts once per CVE per verdict:
    the host totals are distinct (host, finding) pairs, so one host holding
    several packages for the same CVE is one host."""
    per_verdict_findings: Dict[str, Set[Tuple[int, str, str, str]]] = defaultdict(set)
    per_verdict_hosts: Dict[str, Set[int]] = defaultdict(set)
    pairs: Dict[str, Set[Tuple[int, str]]] = defaultdict(set)
    for f in findings:
        per_verdict_findings[f["verdict"]].add(
            (
                f["system_id"],
                f["finding_key"],
                f["package"]["name"],
                f["package"]["arch"] or "",
            )
        )
        per_verdict_hosts[f["verdict"]].add(f["system_id"])
        pairs[f["verdict"]].add((f["system_id"], f["finding_key"]))
    return {
        "findings": {v: len(per_verdict_findings.get(v, ())) for v in VALID_VERDICTS},
        "hosts": {v: len(per_verdict_hosts.get(v, ())) for v in VALID_VERDICTS},
        "host_findings": {v: len(pairs.get(v, ())) for v in VALID_VERDICTS},
    }


def narrow_scope(
    scope: Optional[Set[int]], system_id: Optional[int]
) -> Optional[Set[int]]:
    """The viewer's scope narrowed to one host. A host outside the scope yields
    an empty selection, which reads as nothing and never as the whole fleet."""
    if system_id is None:
        return scope
    if scope is None:
        return {system_id}
    return {system_id} & scope


def list_ranked(
    db: Session,
    scope: Optional[Set[int]],
    *,
    offset: int = 0,
    limit: int = 100,
    include_closed: bool = False,
    **filters: Any,
) -> Dict[str, Any]:
    """``scope`` is the viewer's fleet scope (``None`` is a tenant admin). A host
    filter narrows which hosts are read, never which plans the viewer may see.

    Closed findings (fixed, not applicable, unknown and unranked) follow the open
    ones when asked for by ``include_closed`` or when a filter names an outcome,
    so every outcome group counted by ``outcome_groups`` lists the findings it
    counts."""
    snap = build_snapshot(
        db,
        narrow_scope(scope, filters.get("system_id")),
        cve_id=filters.get("cve_id"),
        viewer_scope=scope,
    )
    selected = [f for f in snap.findings if _matches(f, **filters)]
    open_findings = ranked(selected)
    closed = [f for f in selected if "_order" not in f]
    ordered = open_findings + (
        sorted(
            closed,
            key=lambda f: (f["finding_key"], f["hostname"], f["package"]["name"]),
        )
        if include_closed
        or filters.get("verdict")
        in (
            VERDICT_FIXED,
            VERDICT_NOT_APPLICABLE,
            VERDICT_UNKNOWN,
        )
        or filters.get("next_action") is not None
        or filters.get("remediation") is not None
        else []
    )
    page = ordered[offset : offset + limit]
    return {
        "total": len(ordered),
        "offset": offset,
        "limit": limit,
        "counts": _counts(selected),
        "items": [public(f) for f in page],
        "generated_at": _iso(snap.now),
        "order": "priority score descending; ties by known exploitation, "
        "severity, CVE, host, package",
    }


def _host_rollup(snap: Snapshot) -> Dict[int, Dict[str, Any]]:
    by_host: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    for f in snap.findings:
        by_host[f["system_id"]].append(f)
    out: Dict[int, Dict[str, Any]] = {}
    for system_id, host in snap.hosts.items():
        items = by_host.get(system_id, [])
        open_items = ranked(items)
        top = open_items[0] if open_items else None
        counts = _counts(items)
        actions: Dict[str, int] = defaultdict(int)
        for f in open_items:
            actions[f["next_action"]["state"]] += 1
        out[system_id] = {
            "system_id": system_id,
            "hostname": host.system.hostname,
            "environment": host.environment,
            "distro_id": host.distro,
            "release": host.release,
            "assessed": host.assessed,
            "inventory_state": host.inventory_state,
            "inventory_observed_at": _iso(host.system.last_audited),
            "repository_state": host.repo_state,
            "repository_observed_at": _iso(host.repo_observed),
            "assessed_at": (
                _iso(host.assessment.assessed_at) if host.assessment else None
            ),
            "top_score": top["priority"]["score"] if top else None,
            "top_band": top["priority"]["band"] if top else None,
            "top_finding": (
                {
                    "id": top["id"],
                    "cve_id": top["cve_id"],
                    "finding_key": top["finding_key"],
                    "package": top["package"]["name"],
                }
                if top
                else None
            ),
            "kev_findings": sum(
                1 for f in open_items if f["exploitation"]["status"] == kev.KEV_LISTED
            ),
            "counts": counts,
            "next_actions": dict(actions),
            "_order": (
                (0, -top["priority"]["score"], host.system.hostname, system_id)
                if top
                else (1 if host.assessed else 2, 0, host.system.hostname, system_id)
            ),
        }
    return out


def list_ranked_hosts(
    db: Session, scope: Optional[Set[int]], *, offset: int = 0, limit: int = 100
) -> Dict[str, Any]:
    """Hosts by their highest-ranked open finding, then assessed hosts with none,
    then hosts that are not assessed. A host with no open finding has no score: an
    assessed one is clear on the evidence held, an unassessed one is unknown, and
    it is listed last as unassessed rather than as low risk."""
    snap = build_snapshot(db, scope)
    rollup = _host_rollup(snap)
    ordered = sorted(rollup.values(), key=lambda h: h["_order"])
    page = ordered[offset : offset + limit]
    return {
        "total": len(ordered),
        "assessed": sum(1 for h in ordered if h["assessed"]),
        "unassessed": sum(1 for h in ordered if not h["assessed"]),
        "offset": offset,
        "limit": limit,
        "items": [{k: v for k, v in h.items() if not k.startswith("_")} for h in page],
        "generated_at": _iso(snap.now),
    }


def host_view(
    db: Session, system_id: int, *, viewer_scope: Optional[Set[int]]
) -> Dict[str, Any]:
    """One host's findings. ``viewer_scope`` is the caller's fleet scope
    (``None`` is a tenant admin) and decides which plans and executions may be
    described; it is required so a caller cannot forget it."""
    snap = build_snapshot(db, {system_id}, viewer_scope=viewer_scope)
    host = snap.hosts.get(system_id)
    if host is None:
        return {"host": None, "items": [], "counts": _counts([])}
    rollup = _host_rollup(snap)[system_id]
    open_items = ranked(snap.findings)
    closed = sorted(
        (f for f in snap.findings if "_order" not in f),
        key=lambda f: (f["finding_key"], f["package"]["name"]),
    )
    return {
        "host": {k: v for k, v in rollup.items() if not k.startswith("_")},
        "items": [public(f) for f in open_items + closed],
        "counts": rollup["counts"],
        "generated_at": _iso(snap.now),
    }


def outcome_groups(db: Session, scope: Optional[Set[int]]) -> Dict[str, Any]:
    """Findings grouped by next action with counts, and the CVEs whose hosts do
    not share one outcome, so a mixed fleet can be drilled into."""
    snap = build_snapshot(db, scope)
    groups: Dict[str, Dict[str, Set[Any]]] = {
        a: {"findings": set(), "hosts": set(), "cves": set()}
        for a in VALID_NEXT_ACTIONS
    }
    per_cve: Dict[str, Dict[str, Set[int]]] = defaultdict(lambda: defaultdict(set))
    for f in snap.findings:
        state = f["next_action"]["state"]
        slot = (
            f["system_id"],
            f["finding_key"],
            f["package"]["name"],
            f["package"]["arch"],
        )
        groups[state]["findings"].add(slot)
        groups[state]["hosts"].add(f["system_id"])
        if f["cve_id"]:
            groups[state]["cves"].add(f["cve_id"])
            per_cve[f["cve_id"]][state].add(f["system_id"])
    mixed = []
    for cve, outcomes in per_cve.items():
        actionable = {
            s: hosts for s, hosts in outcomes.items() if s != ACTION_NOT_APPLICABLE
        }
        if len(actionable) < 2:
            continue
        mixed.append(
            {
                "cve_id": cve,
                "outcomes": {s: len(h) for s, h in sorted(actionable.items())},
                "hosts": len({h for hosts in actionable.values() for h in hosts}),
            }
        )
    mixed.sort(key=lambda m: (-m["hosts"], m["cve_id"]))
    return {
        "groups": [
            {
                "state": state,
                "label": ACTION_LABELS[state],
                "findings": len(data["findings"]),
                "hosts": len(data["hosts"]),
                "cves": len(data["cves"]),
            }
            for state, data in groups.items()
        ],
        "mixed_cves": mixed[:100],
        "generated_at": _iso(snap.now),
    }


def _supported_distributions(db: Session) -> List[Dict[str, str]]:
    supported = sorted(
        {
            (row[0], row[1])
            for row in db.query(
                PatchAdvisoryFixedPackage.distro_id,
                PatchAdvisoryFixedPackage.distro_release,
            )
            .join(
                PatchAdvisory, PatchAdvisory.id == PatchAdvisoryFixedPackage.advisory_id
            )
            .filter(PatchAdvisory.withdrawn_at.is_(None))
            .distinct()
        }
    )
    return [{"distro_id": d, "release": r} for d, r in supported]


def _hosts_by_distribution(hosts: Iterable[_Host]) -> List[Dict[str, Any]]:
    by_distro: Dict[str, Dict[str, int]] = {}
    for h in hosts:
        label = f"{h.distro or 'unknown'} {h.release or ''}".strip()
        slot = by_distro.setdefault(label, {"hosts": 0, "assessed": 0})
        slot["hosts"] += 1
        slot["assessed"] += 1 if h.assessed else 0
    return [{"distribution": k, **v} for k, v in sorted(by_distro.items())]


def _feed_coverage(
    sources: List[PatchAdvisoryFeedSource], now: datetime
) -> Dict[str, Any]:
    refreshed = [s.last_success_at for s in sources if s.enabled and s.last_success_at]
    return {
        "last_feed_refresh_at": _iso(max(refreshed)) if refreshed else None,
        "feeds": [
            {
                "source_kind": s.source_kind,
                "enabled": s.enabled,
                "freshness": freshness_state.derive_freshness(s, now),
                "last_success_at": _iso(s.last_success_at),
            }
            for s in sorted(sources, key=lambda s: s.source_kind)
        ],
    }


def _inventory_coverage(hosts: Iterable[_Host]) -> Dict[str, int]:
    counts: Dict[str, int] = defaultdict(int)
    for h in hosts:
        counts[h.inventory_state] += 1
    return {
        "fresh": counts.get("fresh", 0),
        "stale": counts.get("stale", 0),
        "missing": counts.get("missing", 0),
        "max_age_hours": int(INVENTORY_MAX_AGE.total_seconds() // 3600),
    }


def _assessment_span(assessed: List[_Host]) -> Dict[str, Optional[str]]:
    times = [h.assessment.assessed_at for h in assessed if h.assessment is not None]
    return {
        "oldest_assessment_at": _iso(min(times)) if times else None,
        "newest_assessment_at": _iso(max(times)) if times else None,
    }


def _coverage_complete(
    total: int, assessed: List[_Host], inventory: Dict[str, int]
) -> bool:
    """Every host in scope assessed and current on a fresh inventory."""
    return (
        bool(total)
        and len(assessed) == total
        and not inventory["stale"]
        and not inventory["missing"]
        and not any(h.not_current for h in assessed)
    )


def coverage(db: Session, scope: Optional[Set[int]]) -> Dict[str, Any]:
    """What the assessment can and cannot see, within the caller's scope."""
    now = datetime.utcnow()
    hosts = _load_hosts(db, scope, now)
    total = len(hosts)
    assessed = [h for h in hosts.values() if h.assessed]
    inventory = _inventory_coverage(hosts.values())
    supported = _supported_distributions(db)
    by_distribution = _hosts_by_distribution(hosts.values())
    feeds = _feed_coverage(db.query(PatchAdvisoryFeedSource).all(), now)
    observed = sum(1 for h in hosts.values() if h.repo_state == "observed")
    return {
        "hosts_total": total,
        "hosts_assessed": len(assessed),
        "hosts_unassessed": total - len(assessed),
        "hosts_not_current": sum(1 for h in assessed if h.not_current),
        "inventory": inventory,
        "repository": {"observed": observed, "unknown": total - observed},
        "supported_distributions": supported,
        "hosts_by_distribution": by_distribution,
        **feeds,
        **_assessment_span(assessed),
        "complete": _coverage_complete(total, assessed, inventory),
        "generated_at": _iso(now),
    }


def _catalog_presence(db: Session, cve_id: str) -> Dict[str, Any]:
    sources: List[str] = []
    if db.query(CveRecord.id).filter(CveRecord.cve_id == cve_id).first() is not None:
        sources.append("cve_record")
    if (
        db.query(CisaKevEntry.id).filter(CisaKevEntry.cve_id == cve_id).first()
        is not None
    ):
        sources.append("cisa_kev")
    if (
        db.query(PatchAdvisory.id)
        .filter(
            PatchAdvisory.withdrawn_at.is_(None),
            kev.advisory_names([cve_id], "presence_cve"),
        )
        .first()
        is not None
    ):
        sources.append("advisory")
    return {"present": bool(sources), "sources": sources}


LOOKUP_HOST_GROUPS = (
    "with_finding",
    "assessed_no_finding",
    "not_current",
    "unassessed",
)


def _host_item(host: _Host) -> Dict[str, Any]:
    """A host that has no finding for the CVE, for the lookup drill-down."""
    return {
        "kind": "host",
        "system_id": host.system.id,
        "hostname": host.system.hostname,
        "environment": host.environment,
        "distro_id": host.distro,
        "release": host.release,
        "assessed": host.assessed,
        "inventory_state": host.inventory_state,
        "inventory_observed_at": _iso(host.system.last_audited),
        "assessed_at": _iso(host.assessment.assessed_at) if host.assessment else None,
        "not_current_reasons": host.not_current if host.assessed else [],
        "outcome": (
            ACTION_UNASSESSED
            if not host.assessed
            else (
                "assessment_not_current" if host.not_current else "no_finding_assessed"
            )
        ),
        "note": (
            "not assessed, so this CVE is unknown for this host"
            if not host.assessed
            else (
                "assessed, but the assessment is not current ("
                + "; ".join(host.not_current)
                + "), so this CVE is not cleared for this host"
                if host.not_current
                else "assessed with no finding for this CVE on current evidence"
            )
        ),
    }


@dataclasses.dataclass
class _LookupHosts:
    """The hosts of one CVE lookup, grouped by what is known about them."""

    snap: Snapshot
    assessed: Set[int]
    unassessed: Set[int]
    not_current: Set[int]
    without_finding: Set[int]
    stale_feeds: List[str]
    verdicts: Dict[str, int]

    @property
    def clean(self) -> Set[int]:
        return self.without_finding - self.not_current

    @property
    def complete(self) -> bool:
        """One definition of "current and complete" for the status, the coverage
        block and the drill-down groups: every host in scope assessed and
        current, no undecided finding, and no stale evidence feed."""
        return (
            bool(self.snap.hosts)
            and not self.unassessed
            and not self.not_current
            and not self.verdicts[VERDICT_UNKNOWN]
            and not self.stale_feeds
        )


def _lookup_hosts(snap: Snapshot, verdicts: Dict[str, int]) -> _LookupHosts:
    in_scope = snap.hosts
    assessed = {i for i, h in in_scope.items() if h.assessed}
    return _LookupHosts(
        snap=snap,
        assessed=assessed,
        unassessed=set(in_scope) - assessed,
        not_current={i for i in assessed if in_scope[i].not_current},
        without_finding=assessed - {f["system_id"] for f in snap.findings},
        stale_feeds=sorted(k for k, v in snap.feeds.items() if v in ("stale", "never")),
        verdicts=verdicts,
    )


def _lookup_status(present: bool, hosts: _LookupHosts) -> str:
    if not present:
        return "not_in_catalog"
    if hosts.verdicts[VERDICT_CONFIRMED] + hosts.verdicts[VERDICT_POTENTIAL]:
        return "affected_hosts"
    if not hosts.snap.hosts:
        return "no_hosts_in_scope"
    if not hosts.complete:
        return "incomplete_assessment"
    return "assessed_no_affected_hosts"


def _host_group_items(hosts: _LookupHosts, host_group: str) -> List[Dict[str, Any]]:
    wanted = {
        "unassessed": hosts.unassessed,
        "not_current": hosts.without_finding & hosts.not_current,
        "assessed_no_finding": hosts.clean,
    }[host_group]
    in_scope = hosts.snap.hosts
    return [
        _host_item(in_scope[i])
        for i in sorted(wanted, key=lambda i: (in_scope[i].system.hostname, i))
    ]


def _known_exploited(
    kev_row: Optional[CisaKevEntry], catalog: Dict[str, Any]
) -> Dict[str, Any]:
    if kev_row is None:
        return {
            "status": kev.KEV_NOT_LISTED if catalog.get("known") else kev.KEV_UNKNOWN,
            "entry": None,
        }
    return {
        "status": kev.KEV_LISTED if kev_row.removed_at is None else kev.KEV_REMOVED,
        "entry": kev.entry_to_dict(kev_row),
    }


def _lookup_coverage(hosts: _LookupHosts) -> Dict[str, Any]:
    in_scope = hosts.snap.hosts
    oldest = min(
        (
            h.assessment.assessed_at
            for h in in_scope.values()
            if h.assessed and h.assessment is not None
        ),
        default=None,
    )
    return {
        "hosts_in_scope": len(in_scope),
        "hosts_assessed": len(hosts.assessed),
        "hosts_unassessed": len(hosts.unassessed),
        "hosts_with_stale_or_missing_inventory": sum(
            1 for h in in_scope.values() if h.inventory_state != "fresh"
        ),
        "hosts_not_current": len(hosts.not_current),
        "stale_feeds": hosts.stale_feeds,
        "complete": hosts.complete,
        "oldest_assessment_at": _iso(oldest),
        "kev_catalog": hosts.snap.kev_catalog,
        "feeds": hosts.snap.feeds,
    }


def _hosts_by_outcome(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    outcomes: Dict[str, Set[int]] = defaultdict(set)
    for f in findings:
        outcomes[f["next_action"]["state"]].add(f["system_id"])
    return {s: len(h) for s, h in sorted(outcomes.items())}


def cve_lookup(
    db: Session,
    scope: Optional[Set[int]],
    cve_id: str,
    *,
    verdict: Optional[str] = None,
    outcome: Optional[str] = None,
    host_group: Optional[str] = None,
    remediation: Optional[str] = None,
    fix: Optional[str] = None,
    offset: int = 0,
    limit: int = 100,
) -> Dict[str, Any]:
    """One CVE across every distribution in the caller's scope.

    A CVE no stored advisory, record or catalog names is reported as absent from
    the catalog. One that is known but touches no host in scope is clear only
    when every host in scope has been assessed; with hosts that are not assessed,
    or findings the evidence cannot decide, the answer is incomplete, never clear.
    The drill-down pages over any verdict, next action or host group, including
    not-applicable and fixed findings and the hosts that have no finding."""
    normalized = normalize_cve_id(cve_id)
    if normalized is None:
        raise ValueError("not a CVE identifier")
    presence = _catalog_presence(db, normalized)
    # Each host's own remediation result is reported from the exact runs, so the
    # drill-down agrees with the counts the changes view gives for the same hosts;
    # a run that spans hosts outside the scope is described without its identity.
    snap = build_snapshot(
        db, scope, cve_id=normalized, viewer_scope=None, redact_scope=scope
    )
    found = snap.findings
    counts = _counts(found)
    hosts = _lookup_hosts(snap, {v: counts["hosts"][v] for v in VALID_VERDICTS})
    if host_group is None or host_group == "with_finding":
        drill = _drill_findings(found, verdict, outcome, remediation, fix)
        kind = "finding"
    else:
        drill = _host_group_items(hosts, host_group)
        kind = "host"
    kev_row = (
        db.query(CisaKevEntry).filter(CisaKevEntry.cve_id == normalized).one_or_none()
    )
    record = db.query(CveRecord).filter(CveRecord.cve_id == normalized).one_or_none()
    page = drill[offset : offset + limit]
    return {
        "cve_id": normalized,
        "status": _lookup_status(presence["present"], hosts),
        "catalog": presence,
        "links": {"cve": f"https://www.cve.org/CVERecord?id={normalized}"},
        "title": record.title if record is not None else None,
        "known_exploited": _known_exploited(kev_row, snap.kev_catalog),
        "counts": {
            "hosts": hosts.verdicts,
            "findings": counts["findings"],
            "unassessed_hosts": len(hosts.unassessed),
            "assessed_hosts_without_finding": len(hosts.clean),
            "not_current_hosts_without_finding": len(
                hosts.without_finding & hosts.not_current
            ),
            "hosts_by_outcome": _hosts_by_outcome(found),
        },
        "coverage": _lookup_coverage(hosts),
        "by_distribution": _by_distribution(found),
        "filter": {
            "verdict": verdict,
            "outcome": outcome,
            "host_group": host_group,
            "remediation": remediation,
            "fix": fix,
        },
        "item_kind": kind,
        "total": len(drill),
        "offset": offset,
        "limit": limit,
        "items": [public(f) if kind == "finding" else f for f in page],
        "generated_at": _iso(snap.now),
    }


VALID_FIX_FILTERS = ("published",)


def _fix_matches(finding: Dict[str, Any], fix: str) -> bool:
    """``published``: an affected finding for which the vendor names a fixed
    version, the exact set a vendor-fix announcement is about."""
    if fix == "published":
        return finding["verdict"] == VERDICT_CONFIRMED and bool(
            (finding.get("vendor") or {}).get("fixed_version")
        )
    return False


def _drill_findings(
    found: List[Dict[str, Any]],
    verdict: Optional[str],
    outcome: Optional[str],
    remediation: Optional[str] = None,
    fix: Optional[str] = None,
) -> List[Dict[str, Any]]:
    drill = [
        f
        for f in found
        if (verdict is None or f["verdict"] == verdict)
        and (outcome is None or f["next_action"]["state"] == outcome)
        and (remediation is None or f["remediation"]["status"] == remediation)
        and (fix is None or _fix_matches(f, fix))
    ]
    order = {v: i for i, v in enumerate(VALID_VERDICTS)}
    drill.sort(
        key=lambda f: (
            order[f["verdict"]],
            -(f["priority"]["score"] if f["priority"] else -1),
            f["hostname"],
            f["package"]["name"],
            f["package"]["arch"] or "",
        )
    )
    return drill


def _by_distribution(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Set[int]]] = defaultdict(lambda: defaultdict(set))
    for f in findings:
        label = f"{f['distro_id'] or 'unknown'} {f['release'] or ''}".strip()
        grouped[label][f["verdict"]].add(f["system_id"])
    return [
        {
            "distribution": label,
            "hosts": {v: len(verdicts.get(v, ())) for v in VALID_VERDICTS},
        }
        for label, verdicts in sorted(grouped.items())
    ]


def find_finding(
    db: Session,
    system_id: int,
    key: str,
    package: str,
    arch: str,
    *,
    viewer_scope: Optional[Set[int]],
) -> Optional[Dict[str, Any]]:
    """One finding as the caller may see it; ``viewer_scope`` is required, as
    for :func:`host_view`."""
    snap = build_snapshot(db, {system_id}, viewer_scope=viewer_scope)
    wanted = finding_id(system_id, key, package, arch or "")
    for f in snap.findings:
        if f["id"] == wanted:
            return f
    return None


def count_by_host(db: Session, scope: Optional[Set[int]]) -> Dict[str, int]:
    """Distinct (host, finding) pairs per verdict, for tiles."""
    return _counts(build_snapshot(db, scope).findings)["host_findings"]
