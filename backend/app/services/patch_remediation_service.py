"""Governed remediation of applicable host CVEs.

An operator, or an operator-enabled rule, turns confirmed findings that a host's
own repositories can fix into a reviewable package change, and the existing
patch plan, approval, ring, maintenance window, failure limit and reboot
machinery carries it out. Nothing here has a path of its own to a host:

* **Eligibility** is derived, never trusted from a caller. A finding is
  addressed by an update only when the finding is a current, confirmed
  vendor-backed verdict, the package is not held, and the candidate offered by
  the host's own recently verified repository listing meets that finding's own
  fixed-version threshold under the distribution's native ordering. A newer
  package alone is not a fix. Potentially vulnerable findings are review-only
  and never select a package.
* **One package change per host and package.** The CVEs one proposed update
  addresses on a host are grouped into a single change, each with its expected
  outcome (``fixed`` or ``remains``). Findings the update does not address stay
  visible with the reason.
* **Frozen scope.** The change becomes rows of an ordinary patch plan. After
  approval the plan is not rebuilt; dispatch revalidates each row against
  current evidence and refuses a row that no longer qualifies.
* **Deduplication.** A partial unique index allows one active item per host and
  package, so overlapping rules, repeated evaluations, retries and restarts
  converge on the same work.
* **Truthful verification.** After a run, an item is ``verified_fixed`` only when
  the host's package evidence collected after the run meets each CVE's own
  threshold (and, for a kernel, the running kernel is the fixed one).
  Otherwise it is still affected, failed, or pending verification, and each CVE
  says which.

Authorization decisions stay in the routes and the plan, approval and dispatch
services this module calls; the read model never grants anything.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db.models import (
    REMEDIATION_ACTIVE_STATUSES,
    MaintenanceWindow,
    Package,
    PatchAdvisory,
    PatchApproval,
    PatchRemediationItem,
    PatchRemediationRule,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdatePlan,
    PatchUpdatePlanApproval,
    PatchUpdatePlanHost,
    PatchUpdatePlanSelectedPackage,
    System,
    SystemMetadata,
)
from . import package_version_compare as native
from . import patch_activation
from . import patch_findings_service as findings
from . import patch_policy_service, patch_scope
from . import third_party_update_service as candidates
from . import update_origin_service as origins
from .audit_event_service import safe_emit

logger = logging.getLogger(__name__)

# Item statuses.
ITEM_STAGED = "staged"
ITEM_AWAITING_APPROVAL = "awaiting_approval"
ITEM_APPROVED = "approved"
ITEM_IN_PROGRESS = "in_progress"
ITEM_VERIFYING = "verifying"
ITEM_HELD = "held"
ITEM_VERIFIED_FIXED = "verified_fixed"
ITEM_STILL_AFFECTED = "still_affected"
ITEM_FAILED = "failed"
ITEM_CANCELED = "canceled"
ITEM_SUPERSEDED = "superseded"

# Why a finding is not addressed by an update.
BLOCK_HELD_PACKAGE = "held_package"
BLOCK_INSUFFICIENT_CANDIDATE = "insufficient_candidate"
BLOCK_FIX_UNAVAILABLE = "fix_unavailable"
BLOCK_STALE_EVIDENCE = "stale_evidence"
BLOCK_PENDING_REASSESSMENT = "pending_reassessment"
BLOCK_UNASSESSED = "unassessed"
BLOCK_REVIEW_ONLY = "review_only"
BLOCK_NOT_CONFIRMED = "not_confirmed"
BLOCK_ARCHITECTURES_DIFFER = "architectures_differ"
BLOCK_NO_POLICY = "no_effective_policy"
BLOCK_POLICY_DISABLED = "policy_disabled"
BLOCK_POLICY_SCOPE = "package_outside_policy_scope"
BLOCK_IN_PROGRESS = "already_in_progress"
BLOCK_EVIDENCE_AFTER_FAILURE = "awaiting_fresh_evidence"

# Proposal states.
PROPOSAL_PROPOSABLE = "proposable"
PROPOSAL_BLOCKED = "blocked"
PROPOSAL_REVIEW_ONLY = "review_only"
PROPOSAL_IN_PROGRESS = "in_progress"

EXPECT_FIXED = "fixed"
EXPECT_REMAINS = "remains"

OUTCOME_VERIFIED_FIXED = "verified_fixed"
OUTCOME_STILL_AFFECTED = "still_affected"
OUTCOME_FAILED = "failed"
OUTCOME_PENDING = "pending_verification"
OUTCOME_REBOOT_PENDING = "reboot_pending"

AUDIT_STAGED = "patch_remediation.staged"
AUDIT_DEDUPLICATED = "patch_remediation.deduplicated"
AUDIT_STATUS = "patch_remediation.status_changed"

_BLOCK_FOR_ACTION = {
    findings.ACTION_PENDING_REPOSITORY_UPDATE: BLOCK_INSUFFICIENT_CANDIDATE,
    findings.ACTION_PENDING_VENDOR_FIX: BLOCK_FIX_UNAVAILABLE,
    findings.ACTION_STALE_EVIDENCE: BLOCK_STALE_EVIDENCE,
    findings.ACTION_PENDING_VERIFICATION: BLOCK_PENDING_REASSESSMENT,
    findings.ACTION_UNASSESSED: BLOCK_UNASSESSED,
    findings.ACTION_POTENTIALLY_VULNERABLE: BLOCK_REVIEW_ONLY,
}


class RemediationError(ValueError):
    """A request that cannot be honored, with a stable ``code``."""

    def __init__(self, message: str, code: str = "invalid") -> None:
        super().__init__(message)
        self.code = code


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


# -- proposals ------------------------------------------------------------------


def _block(finding: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """Why an open finding is not addressed by an update, or ``None`` when it is.

    The next action already folds in the current evaluation, installed-inventory
    freshness, repository-listing freshness and the native-ordering comparison of
    the repository candidate with the vendor's fixed version."""
    if finding["verdict"] == findings.VERDICT_POTENTIAL:
        return {
            "code": BLOCK_REVIEW_ONLY,
            "message": "a potentially vulnerable finding is review-only and never "
            "selects a package",
        }
    if finding["verdict"] != findings.VERDICT_CONFIRMED:
        # An evaluation that no longer describes current evidence is not a
        # confirmed verdict until the host is reassessed.
        return {
            "code": (
                BLOCK_PENDING_REASSESSMENT
                if finding["next_action"]["state"]
                == findings.ACTION_PENDING_VERIFICATION
                else BLOCK_NOT_CONFIRMED
            ),
            "message": finding["next_action"]["why"],
        }
    state = finding["next_action"]["state"]
    if state == findings.ACTION_UPDATE_AVAILABLE:
        return None
    package = finding["package"]
    if state == findings.ACTION_PENDING_REPOSITORY_UPDATE:
        have = package.get("candidate_version")
        return {
            "code": BLOCK_INSUFFICIENT_CANDIDATE,
            "message": (
                f"the host's repositories offer {have}, which does not meet the "
                f"vendor fixed version {package.get('fixed_version')}"
                if have
                else "the host's repositories offer no update that meets the vendor "
                f"fixed version {package.get('fixed_version')}"
            ),
        }
    return {
        "code": _BLOCK_FOR_ACTION.get(state, BLOCK_NOT_CONFIRMED),
        "message": finding["next_action"]["why"],
    }


def _held_packages(db: Session, pairs: Set[Tuple[int, str]]) -> Set[Tuple[int, str]]:
    if not pairs:
        return set()
    held: Set[Tuple[int, str]] = set()
    ids = sorted({p[0] for p in pairs})
    for system_id, name in db.query(Package.system_id, Package.name).filter(
        Package.system_id.in_(ids), Package.is_held.is_(True)
    ):
        if (system_id, name) in pairs:
            held.add((system_id, name))
    return held


def _active_items(
    db: Session, pairs: Set[Tuple[int, str]]
) -> Dict[Tuple[int, str], PatchRemediationItem]:
    if not pairs:
        return {}
    out: Dict[Tuple[int, str], PatchRemediationItem] = {}
    ids = sorted({p[0] for p in pairs})
    for item in db.query(PatchRemediationItem).filter(
        PatchRemediationItem.system_id.in_(ids),
        PatchRemediationItem.status.in_(REMEDIATION_ACTIVE_STATUSES),
    ):
        if (item.system_id, item.package_name) in pairs:
            out[(item.system_id, item.package_name)] = item
    return out


def _latest_closed(
    db: Session, pairs: Set[Tuple[int, str]]
) -> Dict[Tuple[int, str], PatchRemediationItem]:
    """The most recent unsuccessful, finished item for each host and package."""
    if not pairs:
        return {}
    out: Dict[Tuple[int, str], PatchRemediationItem] = {}
    ids = sorted({p[0] for p in pairs})
    for item in (
        db.query(PatchRemediationItem)
        .filter(
            PatchRemediationItem.system_id.in_(ids),
            PatchRemediationItem.status.in_((ITEM_FAILED, ITEM_STILL_AFFECTED)),
        )
        .order_by(PatchRemediationItem.id.asc())
    ):
        if (item.system_id, item.package_name) in pairs:
            out[(item.system_id, item.package_name)] = item
    return out


def _policy_view(db: Session, system_id: int) -> Dict[str, Any]:
    try:
        policy, kind = patch_policy_service.resolve_effective_policy(db, system_id)
    except patch_policy_service.EffectivePolicyConflict:
        return {"id": None, "error": "conflict"}
    except patch_policy_service.PatchPolicyError:
        return {"id": None, "error": "host_not_found"}
    if policy is None:
        return {"id": None, "error": "none"}
    return {
        "id": policy.id,
        "slug": policy.slug,
        "name": policy.name,
        "resolution": kind,
        "enabled": bool(policy.enabled),
        "requires_approval": bool(policy.requires_approval),
        "required_approvals": policy.required_approvals,
        "rollout_cadence": policy.rollout_cadence,
        "reboot_policy": policy.reboot_policy,
        "maintenance_window_id": policy.maintenance_window_id,
        "reboot_window_id": policy.reboot_window_id,
        "failure_policy": policy.failure_policy,
        "scope_kind": policy.scope_kind,
        "scope_packages": sorted(policy.scope_packages or []),
    }


def policy_scope_problem(
    scope_kind: Optional[str], scope_packages: Optional[Iterable[str]], package: str
) -> Optional[str]:
    """Why a patch policy's package allow or deny list excludes ``package``, or
    ``None``. A policy that lists no packages (security only, full) allows it."""
    listed = set(scope_packages or [])
    if scope_kind == "package_allowlist" and package not in listed:
        return (
            "the effective patch policy allows only listed packages, and "
            f"{package!r} is not listed"
        )
    if scope_kind == "package_denylist" and package in listed:
        return f"the effective patch policy denies {package!r}"
    return None


def _cve_entry(
    group: List[Dict[str, Any]], blocked_by_package: Optional[Dict[str, str]]
) -> Dict[str, Any]:
    """One CVE of a package change from its findings (one per architecture)."""
    first = group[0]
    blocks = [] if blocked_by_package else [b for b in map(_block, group) if b]
    addressed = not blocks and blocked_by_package is None
    best = max(
        group,
        key=lambda f: (f.get("priority") or {}).get("score") or 0,
    )
    return {
        "cve_id": first["cve_id"],
        "finding_key": first["finding_key"],
        "finding_ids": [f["id"] for f in group],
        "advisory_ids": sorted({a["id"] for f in group for a in f["advisories"]}),
        "severity": next(
            (a["severity"] for f in group for a in f["advisories"] if a["severity"]),
            None,
        ),
        "fixed_version": first["package"].get("fixed_version"),
        "known_exploited": first["exploitation"]["status"] == "listed",
        "priority": (best.get("priority") or {}).get("score"),
        "expected": EXPECT_FIXED if addressed else EXPECT_REMAINS,
        "reason": (
            None
            if addressed
            else (
                blocked_by_package["message"]
                if blocked_by_package
                else blocks[0]["message"]
            )
        ),
        "block_code": (
            None
            if addressed
            else (
                blocked_by_package["code"] if blocked_by_package else blocks[0]["code"]
            )
        ),
    }


def _build_group(
    db: Session,
    key: Tuple[int, str],
    group: List[Dict[str, Any]],
    *,
    held: Set[Tuple[int, str]],
    items: Dict[Tuple[int, str], PatchRemediationItem],
    closed: Dict[Tuple[int, str], PatchRemediationItem],
    policy_cache: Dict[int, Dict[str, Any]],
    ignore_items: bool,
    viewer_scope: Any = None,
) -> Dict[str, Any]:
    system_id, package_name = key
    # Findings with vendor lineage: confirmed now, or confirmed when last
    # evaluated and waiting for reassessment. Neither a potential match nor an
    # unrelated unknown is ever a basis for selecting a package.
    confirmed = [
        f for f in group if f["evaluated_verdict"] == findings.VERDICT_CONFIRMED
    ]
    package_block: Optional[Dict[str, str]] = None
    if key in held:
        package_block = {
            "code": BLOCK_HELD_PACKAGE,
            "message": "the package is held on this host",
        }
    by_cve: Dict[str, List[Dict[str, Any]]] = {}
    for f in group:
        by_cve.setdefault(f["cve_id"] or f["finding_key"], []).append(f)
    cves = [
        _cve_entry(
            members,
            (
                package_block
                if members[0]["evaluated_verdict"] == findings.VERDICT_CONFIRMED
                else None
            ),
        )
        for members in by_cve.values()
    ]
    # Several architectures of one package must be offered the same revision: a
    # package is updated by name and the plan row carries one version.
    offered_versions = {
        f["package"].get("candidate_version")
        for f in confirmed
        if _block(f) is None and f["package"].get("candidate_version")
    }
    if len(offered_versions) > 1:
        for entry in cves:
            if entry["expected"] == EXPECT_FIXED:
                entry.update(
                    expected=EXPECT_REMAINS,
                    block_code=BLOCK_ARCHITECTURES_DIFFER,
                    reason="the architectures are offered different revisions",
                )
    addressed = [c for c in cves if c["expected"] == EXPECT_FIXED]
    first = group[0]
    host_policy = policy_cache.get(system_id)
    if host_policy is None:
        host_policy = policy_cache[system_id] = _policy_view(db, system_id)
    item = None if ignore_items else items.get(key)
    state = PROPOSAL_PROPOSABLE
    blocking: List[Dict[str, str]] = []
    if not confirmed:
        state = PROPOSAL_REVIEW_ONLY
        blocking.append(
            {
                "code": BLOCK_REVIEW_ONLY,
                "message": "a potentially vulnerable finding is review-only and "
                "never selects a package",
            }
        )
    elif item is not None:
        state = PROPOSAL_IN_PROGRESS
        blocking.append(
            {
                "code": BLOCK_IN_PROGRESS,
                "message": f"remediation item {item.id} already covers this "
                f"package ({item.status})",
            }
        )
    elif not addressed:
        state = PROPOSAL_BLOCKED
        seen: Set[str] = set()
        for entry in cves:
            if entry["block_code"] and entry["block_code"] not in seen:
                seen.add(entry["block_code"])
                blocking.append(
                    {"code": entry["block_code"], "message": entry["reason"] or ""}
                )
    elif host_policy.get("id") is None:
        state = PROPOSAL_BLOCKED
        blocking.append(
            {
                "code": BLOCK_NO_POLICY,
                "message": (
                    "no effective patch policy applies to this host"
                    if host_policy.get("error") != "conflict"
                    else "more than one patch policy applies to this host at the "
                    "same tier"
                ),
            }
        )
    elif not host_policy.get("enabled"):
        state = PROPOSAL_BLOCKED
        blocking.append(
            {
                "code": BLOCK_POLICY_DISABLED,
                "message": "the effective patch policy is disabled",
            }
        )
    else:
        scope_problem = policy_scope_problem(
            host_policy.get("scope_kind"),
            host_policy.get("scope_packages"),
            package_name,
        )
        if scope_problem is not None:
            state = PROPOSAL_BLOCKED
            blocking.append({"code": BLOCK_POLICY_SCOPE, "message": scope_problem})
    if state == PROPOSAL_PROPOSABLE:
        prior = closed.get(key)
        fresh_after = prior.completed_at if prior is not None else None
        if fresh_after is not None:
            inv = first["evidence"]["installed"].get("observed_at")
            observed = datetime.fromisoformat(inv.rstrip("Z")) if inv else None
            if observed is None or observed <= fresh_after:
                state = PROPOSAL_BLOCKED
                blocking.append(
                    {
                        "code": BLOCK_EVIDENCE_AFTER_FAILURE,
                        "message": "the previous attempt did not fix this package; "
                        "the host's packages have not been collected since",
                    }
                )
    candidate = sorted(offered_versions)[0] if len(offered_versions) == 1 else None
    return {
        "system_id": system_id,
        "hostname": first["hostname"],
        "environment": first["environment"],
        "package_name": package_name,
        "installed_version": first["package"].get("installed_version"),
        "candidate_version": candidate,
        "state": state,
        "blocking": blocking,
        "architectures": _architectures(group),
        "cves": sorted(cves, key=lambda c: (-(c["priority"] or 0), c["cve_id"] or "")),
        "addressed_count": len(addressed),
        "remaining_count": len(cves) - len(addressed),
        "policy": host_policy,
        "item": _item_ref(db, item, viewer_scope),
        "evidence": {
            "installed_observed_at": first["evidence"]["installed"].get("observed_at"),
            "repository_observed_at": first["evidence"]["repository"].get(
                "observed_at"
            ),
            "inventory_state": first["evidence"]["installed"].get("state"),
        },
    }


def _architectures(group: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The installed and offered revision of the package for each architecture
    the findings cover, as the host reports them."""
    seen: Dict[str, Dict[str, Any]] = {}
    for f in group:
        pkg = f["package"]
        arch = pkg.get("arch") or ""
        seen.setdefault(
            arch,
            {
                "arch": arch or None,
                "installed_epoch": pkg.get("installed_epoch"),
                "installed_version": pkg.get("installed_version"),
                "candidate_version": pkg.get("candidate_version"),
            },
        )
    return [seen[a] for a in sorted(seen)]


_PLAN_DETAIL_KEYS = ("approval_id", "detail")


def scoped_rule_ids(
    db: Session, rule_ids: Optional[List[int]], scope: Optional[Set[int]]
) -> List[int]:
    """The rules behind an item that the viewer may see: a rule that reaches a
    host outside the viewer's scope is not disclosed, not even by its number."""
    from . import patch_remediation_rules_service as rules

    ids = list(rule_ids or [])
    if scope is None or not ids:
        return ids
    visible = []
    for rule in (
        db.query(PatchRemediationRule).filter(PatchRemediationRule.id.in_(ids)).all()
    ):
        if rules.rule_within_scope(db, rule, scope):
            visible.append(rule.id)
    return sorted(visible)


def scoped_waiting(
    waiting: Optional[Dict[str, Any]], *, plan_visible: bool
) -> Optional[Dict[str, Any]]:
    """A recorded waiting reason without the identifiers of a plan the viewer
    may not see."""
    if waiting is None or plan_visible:
        return waiting
    return {k: v for k, v in waiting.items() if k not in _PLAN_DETAIL_KEYS}


def scoped_verification(
    verification: Optional[Dict[str, Any]], *, plan_visible: bool
) -> Optional[Dict[str, Any]]:
    """A verification record without the execution, execution-host and plan-row
    numbers nested in it, unless the whole plan is inside the viewer's scope. The
    numbers identify runs that may also have covered hosts the viewer cannot
    see."""
    if verification is None or plan_visible:
        return verification
    return {k: v for k, v in verification.items() if k != "run"}


def scoped_rationale(
    item: PatchRemediationItem,
    visible_rules: List[int],
    *,
    plan_visible: bool,
    scope: Optional[Set[int]],
) -> Dict[str, Any]:
    """The item's recorded rationale as one viewer may see it. The rule that
    raised the work is shown only to a viewer who can see the whole rule, and the
    CVEs the work matched are limited to the item's own, never the rule-wide set
    across hosts the viewer may not see."""
    rationale = dict(item.rationale or {})
    if scope is None:
        return rationale
    if not plan_visible:
        rationale = {k: v for k, v in rationale.items() if k not in _PLAN_DETAIL_KEYS}
    rule = rationale.get("rule")
    if isinstance(rule, dict) and rule.get("id") not in visible_rules:
        rationale.pop("rule", None)
    if "rule_ids" in rationale:
        rationale["rule_ids"] = [r for r in rationale["rule_ids"] if r in visible_rules]
    if "matched_cves" in rationale:
        own = {c.get("cve_id") for c in item.cves or []}
        rationale["matched_cves"] = [c for c in rationale["matched_cves"] if c in own]
    return rationale


def plan_ids_visible(
    db: Session, item: PatchRemediationItem, scope: Optional[Set[int]]
) -> bool:
    """Whether the whole plan behind an item lies in the viewer's fleet scope.
    A plan that also covers hosts outside it is not described at all, not even by
    its number; ``scope`` ``None`` is a tenant-wide viewer."""
    return item.plan_id is not None and patch_scope.plan_visible_to_scope(
        db, item.plan_id, scope
    )


def _item_ref(
    db: Session, item: Optional[PatchRemediationItem], scope: Optional[Set[int]]
) -> Optional[Dict[str, Any]]:
    if item is None:
        return None
    visible = plan_ids_visible(db, item, scope)
    return {
        "id": item.id,
        "status": item.status,
        "origin": item.origin,
        "plan_id": item.plan_id if visible else None,
        "execution_id": item.execution_id if visible else None,
    }


def build_proposals(
    db: Session,
    system_ids: Optional[Set[int]],
    *,
    cve_ids: Optional[Iterable[str]] = None,
    viewer_scope: Any = None,
    ignore_items: bool = False,
    now: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Package changes for the open findings of ``system_ids`` (``None`` is
    tenant-wide), grouped by host and package.

    ``cve_ids`` narrows to the packages that carry one of those CVEs, but each
    returned change still lists every CVE the same update addresses and every
    finding on that package that stays open. ``viewer_scope`` is the viewer's own
    fleet scope for deciding which plans may be described."""
    snap = findings.build_snapshot(
        db,
        system_ids,
        now=now,
        viewer_scope=system_ids if viewer_scope is None else viewer_scope,
    )
    wanted = {c.upper() for c in cve_ids} if cve_ids is not None else None
    groups: Dict[Tuple[int, str], List[Dict[str, Any]]] = {}
    for f in snap.findings:
        reassessing = (
            f["verdict"] == findings.VERDICT_UNKNOWN
            and f["evaluated_verdict"] == findings.VERDICT_CONFIRMED
            and bool(f["evaluation"]["reasons"])
        )
        if f["verdict"] not in findings.OPEN_VERDICTS and not reassessing:
            continue
        groups.setdefault((f["system_id"], f["package"]["name"]), []).append(f)
    if wanted is not None:
        groups = {
            k: v
            for k, v in groups.items()
            if any((f["cve_id"] or "").upper() in wanted for f in v)
        }
    pairs = set(groups)
    held = _held_packages(db, pairs)
    items = _active_items(db, pairs)
    closed = _latest_closed(db, pairs)
    policy_cache: Dict[int, Dict[str, Any]] = {}
    out = [
        _build_group(
            db,
            key,
            group,
            held=held,
            items=items,
            closed=closed,
            policy_cache=policy_cache,
            ignore_items=ignore_items,
            viewer_scope=viewer_scope,
        )
        for key, group in sorted(groups.items())
    ]
    return out


# -- frozen plan rows -------------------------------------------------------------


def selection_rows(
    db: Session,
    system_id: int,
    entry: Dict[str, Any],
    *,
    remediation: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Plan selection rows for one host of a remediation plan.

    Rows are rebuilt from current evidence for exactly the packages the request
    named, so a refresh replays the same request but never admits a package that
    no longer qualifies: that row is kept as ``unresolvable`` with the reason."""
    from . import patch_update_plan_service as plans

    proposals = {
        p["package_name"]: p
        for p in build_proposals(db, {system_id}, ignore_items=True)
    }
    rows: List[Dict[str, Any]] = []
    for name in sorted(entry.get("packages") or {}):
        wanted = set((entry["packages"][name] or {}).get("cves") or [])
        proposal = proposals.get(name)
        addressed = (
            [c for c in proposal["cves"] if c["expected"] == EXPECT_FIXED]
            if proposal is not None
            else []
        )
        installed = proposal["installed_version"] if proposal else None
        details: Dict[str, Any] = {
            "scope_kind": "remediation",
            "remediation": {
                "origin": remediation.get("origin"),
                "rule_ids": remediation.get("rule_ids") or [],
                "requested_cves": sorted(wanted),
            },
        }
        usable = (
            proposal is not None
            and proposal["state"] in (PROPOSAL_PROPOSABLE, PROPOSAL_IN_PROGRESS)
            and bool(addressed)
            and (not wanted or any(c["cve_id"] in wanted for c in addressed))
        )
        if not usable:
            reasons = (
                "; ".join(b["message"] for b in proposal["blocking"])
                if proposal is not None and proposal["blocking"]
                else "no confirmed finding on this package is addressed by an update"
            )
            details["message"] = f"{name!r} is not selected: {reasons}"
            rows.append(
                {
                    "package_name": name,
                    "installed_version_snapshot": installed,
                    "available_version_snapshot": None,
                    "selection_reason": plans.SELECTION_REASON_NO_AVAILABLE_UPDATE,
                    "state": plans.SELECTION_STATE_UNRESOLVABLE,
                    "details": details,
                    **plans._advisory_snapshot(None),
                }
            )
            continue
        advisory_ids = sorted({a for c in addressed for a in c["advisory_ids"]})
        primary = (
            db.query(PatchAdvisory)
            .filter(PatchAdvisory.id.in_(advisory_ids))
            .order_by(PatchAdvisory.id.asc())
            .first()
        )
        details["advisory_origin"] = primary.origin if primary else None
        details["advisory"] = (
            {
                "id": primary.id,
                "source_kind": primary.source_kind,
                "source_advisory_id": primary.source_advisory_id,
                "advisory_class": primary.advisory_class,
                "severity": primary.severity,
            }
            if primary
            else None
        )
        details["remediation"]["cves"] = [
            {
                "cve_id": c["cve_id"],
                "finding_key": c["finding_key"],
                "advisory_ids": c["advisory_ids"],
                "fixed_version": c["fixed_version"],
                "expected": c["expected"],
                "reason": c["reason"],
            }
            for c in proposal["cves"]
        ]
        rows.append(
            {
                "package_name": name,
                "installed_version_snapshot": installed,
                "available_version_snapshot": proposal["candidate_version"],
                "selection_reason": plans.SELECTION_REASON_POLICY_SECURITY_ADVISORY,
                "state": plans.SELECTION_STATE_SELECTED,
                "details": details,
                **plans._advisory_snapshot(primary),
            }
        )
    return rows


def revalidate_row(
    db: Session, system: System, selected: PatchUpdatePlanSelectedPackage
) -> List[Dict[str, str]]:
    """Blockers for a frozen remediation row, from evidence as it is now.

    Called immediately before dispatch. The approved candidate must still be the
    one the host's repositories offer, the package must not be held, and every
    CVE the row expects to fix must still be a current confirmed finding that
    the candidate addresses under its own threshold."""
    approved = (selected.details or {}).get("remediation") or {}
    expected = {
        c["cve_id"] for c in approved.get("cves", []) if c["expected"] == EXPECT_FIXED
    }
    proposals = {
        p["package_name"]: p
        for p in build_proposals(db, {system.id}, ignore_items=True)
    }
    proposal = proposals.get(selected.package_name)
    blockers: List[Dict[str, str]] = []
    if proposal is None:
        return [
            {
                "code": "no_open_finding",
                "message": "no open finding on this package remains, so there is "
                "nothing left to remediate",
            }
        ]
    current = {
        c["cve_id"]: c for c in proposal["cves"] if c["expected"] == EXPECT_FIXED
    }
    for cve in sorted(expected - set(current)):
        entry = next((c for c in proposal["cves"] if c["cve_id"] == cve), None)
        blockers.append(
            {
                "code": (entry or {}).get("block_code") or "no_longer_addressed",
                "message": (
                    f"{cve} is no longer addressed by the update: "
                    + ((entry or {}).get("reason") or "the finding is gone")
                ),
            }
        )
    if (
        not blockers
        and selected.available_version_snapshot
        and proposal["candidate_version"] != selected.available_version_snapshot
    ):
        blockers.append(
            {
                "code": "candidate_changed",
                "message": "the candidate the host's repositories offer is "
                f"{proposal['candidate_version']}, not the approved "
                f"{selected.available_version_snapshot}",
            }
        )
    if not blockers and not expected:
        blockers.append({"code": "nothing_expected", "message": "the row fixes no CVE"})
    blockers.extend(_policy_blockers(db, system, selected, proposal))
    return blockers


def _identity_blocker(code: str, message: str) -> Dict[str, str]:
    return {"code": code, "message": message}


def revalidate_identities(
    db: Session, system: System, selected: PatchUpdatePlanSelectedPackage
) -> Tuple[List[Dict[str, str]], List[Tuple[str, str]]]:
    """Prove the approved native identities against the inventory as it is now.

    ``(blockers, specs)``. Every architecture the approval recorded must still be
    installed at the recorded revision and epoch, offered the recorded candidate
    revision, epoch and architecture from a fresh listing, not held, and newer
    than the installed revision under the package manager's own ordering; no
    architecture may have appeared or gone. The specs name exactly those
    identities (``name:arch=version`` or ``name-epoch:version.arch``), so the
    package manager is never asked for anything the approval did not name."""
    details = selected.details or {}
    version = selected.available_version_snapshot
    approved = details.get("candidates") or []
    blockers: List[Dict[str, str]] = []
    if not approved or not version:
        return (
            [
                _identity_blocker(
                    candidates.BLOCK_NOT_APPROVED,
                    "no approved candidate identity is recorded for this package",
                )
            ],
            [],
        )
    _governed, views = candidates.current_governance(
        db, system.id, selected.package_name
    )
    current = {v["architecture"]: v for v in views}
    by_arch = {a.get("package_architecture"): a for a in approved}
    for arch in sorted(set(current) - set(by_arch), key=str):
        blockers.append(
            _identity_blocker(
                candidates.BLOCK_IDENTITY_ADDED,
                f"the inventory now offers an update for {arch or 'an unnamed architecture'} that was not approved",
            )
        )
    for arch in sorted(set(by_arch) - set(current), key=str):
        blockers.append(
            _identity_blocker(
                candidates.BLOCK_IDENTITY_MISSING,
                f"the approved update for {arch or 'an unnamed architecture'} is no longer offered",
            )
        )
    held = (
        db.query(Package.id)
        .filter(
            Package.system_id == system.id,
            Package.name == selected.package_name,
            Package.is_held.is_(True),
        )
        .first()
    )
    if held is not None:
        blockers.append(
            _identity_blocker(candidates.BLOCK_HELD, "the package is held on this host")
        )
    specs: List[Tuple[str, str]] = []
    for arch, snapshot in sorted(by_arch.items(), key=lambda kv: str(kv[0])):
        view = current.get(arch)
        if view is None:
            continue
        label = arch or "unnamed"
        if view["held"] and held is None:
            blockers.append(
                _identity_blocker(candidates.BLOCK_HELD, f"{label} is held")
            )
        if view["metadata"]["state"] != candidates.METADATA_FRESH:
            blockers.append(
                _identity_blocker(
                    {
                        candidates.METADATA_UNVERIFIED: candidates.BLOCK_UNVERIFIED,
                        candidates.METADATA_MISSING: candidates.BLOCK_MISSING,
                    }.get(view["metadata"]["state"], candidates.BLOCK_STALE),
                    f"the listing for {label} is not current: "
                    f"{view['metadata']['detail'] or view['metadata']['state']}",
                )
            )
        if view["installed_version"] != snapshot.get("installed_version") or view[
            "installed_epoch"
        ] != snapshot.get("installed_epoch"):
            blockers.append(
                _identity_blocker(
                    candidates.BLOCK_INSTALLED_CHANGED,
                    f"the installed revision or epoch of {label} changed since approval",
                )
            )
        if (
            view["offered_version"] != version
            or snapshot.get("offered_version") != version
            or view["offered_epoch"] != snapshot.get("offered_epoch")
            or view["offered_architecture"] != snapshot.get("offered_architecture")
        ):
            blockers.append(
                _identity_blocker(
                    candidates.BLOCK_CHANGED,
                    f"the candidate offered for {label} is not the approved "
                    f"revision {version}",
                )
            )
        order = candidates.native_order_blocker(
            view["package_manager"],
            view["installed_version"],
            view["installed_epoch"],
            view["offered_version"],
            view["offered_epoch"],
        )
        if order is not None:
            blockers.append(order)
        spec = candidates.install_spec(
            snapshot.get("package_manager") or view["package_manager"] or "",
            selected.package_name,
            version,
            snapshot,
        )
        if spec is None:
            blockers.append(
                _identity_blocker(
                    candidates.BLOCK_IDENTITY,
                    f"the architecture or epoch of {label} is not recorded; "
                    "scan the host again",
                )
            )
        else:
            specs.append(spec)
    unique: List[Dict[str, str]] = []
    for blocker in blockers:
        if blocker not in unique:
            unique.append(blocker)
    return unique, ([] if unique else specs)


def policy_problem(
    db: Session, plan: PatchUpdatePlan, system_id: int, package_name: str
) -> Optional[str]:
    """Why the host's effective patch policy no longer allows this work, or
    ``None``: it must exist, be enabled, be the policy the plan was made under,
    and still allow the package. A disabled or replaced policy blocks."""
    view = _policy_view(db, system_id)
    if view.get("id") is None:
        return (
            "more than one patch policy applies to this host at the same tier"
            if view.get("error") == "conflict"
            else "no effective patch policy applies to this host"
        )
    if not view.get("enabled"):
        return "the effective patch policy is disabled"
    if view["id"] != plan.policy_id:
        return "the effective patch policy is no longer the one the plan was made under"
    return policy_scope_problem(
        view.get("scope_kind"), view.get("scope_packages"), package_name
    )


STUCK_HOST_AFTER = timedelta(minutes=30)

# Waiting codes the unattended gate records. They describe a condition that is
# re-evaluated on every pass, so a pass that finds it gone clears them.
GATE_WAIT_CODES = (
    "rule_not_dispatching",
    "rule_authority",
    "rule_scope",
    "policy_blocked",
    "approval_scope",
    "host_offline",
    "window_closed",
    "window_unusable",
    "window_disabled",
    "window_missing",
)

_POLICY_BLOCK_CODES = (
    BLOCK_NO_POLICY,
    BLOCK_POLICY_DISABLED,
    BLOCK_POLICY_SCOPE,
    BLOCK_HELD_PACKAGE,
)


def _policy_blockers(
    db: Session,
    system: System,
    selected: PatchUpdatePlanSelectedPackage,
    proposal: Dict[str, Any],
) -> List[Dict[str, str]]:
    """The effective policy as it is now: it must still exist, be enabled, be the
    policy the plan was made under, and still allow the package."""
    out = [
        {"code": b["code"], "message": b["message"]}
        for b in proposal.get("blocking") or []
        if b["code"] in _POLICY_BLOCK_CODES
    ]
    plan_policy_id = (
        db.query(PatchUpdatePlan.policy_id)
        .join(
            PatchUpdatePlanHost,
            PatchUpdatePlanHost.plan_id == PatchUpdatePlan.id,
        )
        .filter(PatchUpdatePlanHost.id == selected.plan_host_id)
        .scalar()
    )
    current = (proposal.get("policy") or {}).get("id")
    if (
        plan_policy_id is not None
        and current is not None
        and current != plan_policy_id
        and not any(b["code"] == BLOCK_NO_POLICY for b in out)
    ):
        out.append(
            {
                "code": "policy_changed",
                "message": "the effective patch policy is no longer the one the "
                "plan was made under",
            }
        )
    return out


# -- items ------------------------------------------------------------------------


def actor_ref(actor: Optional[Any]) -> Dict[str, Any]:
    return {
        "actor_user_id": getattr(actor, "id", None),
        "actor_username": getattr(actor, "username", None),
    }


def _cve_rows(proposal: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {
            "cve_id": c["cve_id"],
            "finding_key": c["finding_key"],
            "advisory_ids": c["advisory_ids"],
            "fixed_version": c["fixed_version"],
            "known_exploited": c["known_exploited"],
            "severity": c["severity"],
            "expected": c["expected"],
            "reason": c["reason"],
            "trigger": c.get("triggers"),
            "outcome": OUTCOME_PENDING if c["expected"] == EXPECT_FIXED else None,
        }
        for c in proposal["cves"]
    ]


def _emit(
    action: str,
    item: Optional[PatchRemediationItem],
    *,
    actor_user_id: Optional[int],
    actor_username: Optional[str],
    actor_ip: Optional[str] = None,
    context: Optional[Dict[str, Any]] = None,
    system_id: Optional[int] = None,
    outcome: str = "success",
) -> None:
    """Audit one remediation event with every link needed to follow it: the CVEs
    and advisories, host, actor or rules, rationale, plan, approval, execution
    and verification."""
    base: Dict[str, Any] = {}
    if item is not None:
        base = {
            "item_id": item.id,
            "origin": item.origin,
            "rule_ids": item.rule_ids,
            "status": item.status,
            "package": item.package_name,
            "installed_version": item.installed_version,
            "candidate_version": item.candidate_version,
            "cves": [
                {
                    "cve_id": c.get("cve_id"),
                    "advisory_ids": c.get("advisory_ids"),
                    "expected": c.get("expected"),
                    "outcome": c.get("outcome"),
                }
                for c in item.cves or []
            ],
            "rationale": item.rationale,
            "plan_id": item.plan_id,
            "execution_id": item.execution_id,
            "approval_id": _approval_id(item),
            "verification": item.verification,
        }
    base.update(context or {})
    safe_emit(
        action=action,
        outcome=outcome,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        target_system_id=(
            system_id
            if system_id is not None
            else (item.system_id if item is not None else None)
        ),
        target_kind="patch_remediation_item" if item is not None else "system",
        target_id=str(item.id) if item is not None else None,
        context=base,
    )


def _approval_id(item: PatchRemediationItem) -> Optional[int]:
    return (item.waiting or {}).get("approval_id") or (item.rationale or {}).get(
        "approval_id"
    )


def active_item(
    db: Session, system_id: int, package_name: str
) -> Optional[PatchRemediationItem]:
    return (
        db.query(PatchRemediationItem)
        .filter(
            PatchRemediationItem.system_id == system_id,
            PatchRemediationItem.package_name == package_name,
            PatchRemediationItem.status.in_(REMEDIATION_ACTIVE_STATUSES),
        )
        .first()
    )


def item_rules(db: Session, item: PatchRemediationItem) -> List[PatchRemediationRule]:
    if not item.rule_ids:
        return []
    return (
        db.query(PatchRemediationRule)
        .filter(PatchRemediationRule.id.in_(item.rule_ids))
        .order_by(PatchRemediationRule.id.asc())
        .all()
    )


def item_is_automatic(db: Session, item: PatchRemediationItem) -> bool:
    """Whether the rules behind an item currently allow unattended dispatch.

    Every rule that raised the item must still exist, be enabled, and be in
    ``dispatch`` mode. One staging-only or disabled rule among them keeps the
    item for an operator, so overlapping rules can never loosen each other."""
    if item.origin != "rule":
        return False
    rules = item_rules(db, item)
    return (
        bool(rules)
        and len(rules) == len(set(item.rule_ids or []))
        and all(r.enabled and r.mode == "dispatch" for r in rules)
    )


def attach_rule(
    db: Session, item: PatchRemediationItem, rule_id: int, *, commit: bool = True
) -> PatchRemediationItem:
    """Record another rule behind an existing item; the work is not repeated.

    The row is locked and re-read first, so two writers attaching different
    rules at once both keep their association instead of the later write
    replacing the earlier one with a stale list."""
    locked = (
        db.query(PatchRemediationItem)
        .filter(PatchRemediationItem.id == item.id)
        .with_for_update()
        .populate_existing()
        .first()
    )
    if locked is None:
        return item
    if rule_id not in (locked.rule_ids or []):
        locked.rule_ids = sorted({*(locked.rule_ids or []), rule_id})
    if commit:
        db.commit()
    return locked


def _skip(proposal: Dict[str, Any], code: str, item_id: Optional[int] = None):
    return {
        "system_id": proposal["system_id"],
        "package_name": proposal["package_name"],
        "code": code,
        **({"item_id": item_id} if item_id is not None else {}),
    }


def stage_proposals(
    db: Session,
    proposals: List[Dict[str, Any]],
    *,
    origin: str,
    actor: Optional[Any],
    actor_ip: Optional[str] = None,
    rule: Optional[Any] = None,
    rationale: Optional[Dict[str, Any]] = None,
    name: Optional[str] = None,
    description: Optional[str] = None,
    maintenance_window_id: Optional[int] = None,
    reboot_window_id: Optional[int] = None,
    scheduled_start_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Turn proposable package changes into governed plans and tracked items.

    One plan is created per effective patch policy, because a plan applies one
    policy. Work is reserved before it is planned: each item claims its host and
    package through the active-item unique index first, and only the claimed
    changes are frozen into the plan. The reservations, the plan, its frozen
    rows and the binding of each item to its plan and host are one transaction,
    so a repeated call, an overlapping rule or a concurrent writer reuses the
    existing item, and a failure leaves neither an unbound item nor a plan no
    item covers. Returns the plans created, the items, and what was skipped with
    the reason."""
    result: Dict[str, Any] = {"plans": [], "items": [], "skipped": []}
    by_policy: Dict[int, List[Dict[str, Any]]] = {}
    for proposal in proposals:
        existing = active_item(db, proposal["system_id"], proposal["package_name"])
        if existing is not None:
            if rule is not None:
                attach_rule(db, existing, rule.id)
            _emit(
                AUDIT_DEDUPLICATED,
                existing,
                actor_user_id=getattr(actor, "id", None),
                actor_username=getattr(actor, "username", None),
                actor_ip=actor_ip,
                context={"requested_by_rule": getattr(rule, "id", None)},
            )
            result["skipped"].append(_skip(proposal, BLOCK_IN_PROGRESS, existing.id))
            continue
        if proposal["state"] != PROPOSAL_PROPOSABLE:
            result["skipped"].append(
                _skip(
                    proposal,
                    (proposal["blocking"] or [{"code": "not_proposable"}])[0]["code"],
                )
            )
            continue
        by_policy.setdefault(proposal["policy"]["id"], []).append(proposal)
    for policy_id, group in sorted(by_policy.items()):
        staged = _stage_policy_group(
            db,
            policy_id,
            group,
            origin=origin,
            actor=actor,
            actor_ip=actor_ip,
            rule=rule,
            rationale=rationale,
            name=name,
            description=description,
            maintenance_window_id=maintenance_window_id,
            reboot_window_id=reboot_window_id,
            scheduled_start_at=scheduled_start_at,
        )
        if staged["plan"] is not None:
            result["plans"].append(staged["plan"])
        result["items"].extend(staged["items"])
        result["skipped"].extend(staged["skipped"])
    return result


def _stage_policy_group(
    db: Session,
    policy_id: int,
    group: List[Dict[str, Any]],
    *,
    origin: str,
    actor: Optional[Any],
    actor_ip: Optional[str],
    rule: Optional[Any],
    rationale: Optional[Dict[str, Any]],
    name: Optional[str],
    description: Optional[str],
    maintenance_window_id: Optional[int],
    reboot_window_id: Optional[int],
    scheduled_start_at: Optional[datetime],
) -> Dict[str, Any]:
    from . import patch_update_plan_service as plans

    rule_ids = [rule.id] if rule is not None else []
    actor_id = getattr(actor, "id", None)
    out: Dict[str, Any] = {"plan": None, "items": [], "skipped": []}
    lost: List[Tuple[Dict[str, Any], Optional[PatchRemediationItem]]] = []
    reserved: List[Tuple[Dict[str, Any], PatchRemediationItem]] = []
    emits: List[Any] = []
    try:
        for p in group:
            item = PatchRemediationItem(
                system_id=p["system_id"],
                package_name=p["package_name"],
                status=ITEM_STAGED,
                origin=origin,
                rule_ids=rule_ids,
                actor_user_id=actor_id,
                actor_username=getattr(actor, "username", None),
                installed_version=p["installed_version"],
                candidate_version=p["candidate_version"],
                cves=_cve_rows(p),
                rationale={
                    **(rationale or {}),
                    # Only this host's own triggering CVEs, never the rule-wide
                    # set across hosts.
                    **(
                        {"matched_cves": sorted(p["triggers"])}
                        if rule is not None and p.get("triggers") is not None
                        else {}
                    ),
                    "origin": origin,
                    "rule_ids": rule_ids,
                    "policy_id": policy_id,
                    "candidate_version": p["candidate_version"],
                    "evidence": p["evidence"],
                },
                last_evaluated_at=datetime.utcnow(),
            )
            try:
                with db.begin_nested():
                    db.add(item)
                    db.flush()
            except IntegrityError:
                lost.append((p, active_item(db, p["system_id"], p["package_name"])))
                continue
            reserved.append((p, item))
        plan = None
        if reserved:
            label = f"rule {rule.name}" if rule is not None else "operator selection"
            hosts: Dict[str, Any] = {}
            for p, _item in reserved:
                hosts.setdefault(str(p["system_id"]), {"packages": {}})["packages"][
                    p["package_name"]
                ] = {
                    "cves": [
                        c["cve_id"] for c in p["cves"] if c["expected"] == EXPECT_FIXED
                    ]
                }
            plan = plans.create_plan(
                db,
                actor_user_id=actor_id,
                actor_username=getattr(actor, "username", None),
                actor_ip=actor_ip,
                policy_id=policy_id,
                name=(name or f"CVE remediation from {label}")[:128],
                description=description,
                target_system_ids=sorted({p["system_id"] for p, _ in reserved}),
                scheduled_start_at=scheduled_start_at,
                maintenance_window_id=maintenance_window_id,
                reboot_window_id=reboot_window_id,
                remediation={
                    "origin": origin,
                    "rule_ids": rule_ids,
                    "actor_user_id": actor_id,
                    "hosts": hosts,
                },
                after_commit=emits,
            )
            plan_hosts = {
                h.system_id: h
                for h in db.query(PatchUpdatePlanHost).filter(
                    PatchUpdatePlanHost.plan_id == plan.id
                )
            }
            for p, item in reserved:
                _bind_item(db, item, plan, plan_hosts.get(p["system_id"]))
        db.commit()
    except Exception:
        db.rollback()
        raise
    for emit in emits:
        emit()
    for p, existing in lost:
        if existing is not None and rule is not None:
            attach_rule(db, existing, rule.id)
        out["skipped"].append(
            _skip(p, BLOCK_IN_PROGRESS, existing.id if existing else None)
        )
    out["plan"] = plan if reserved else None
    for _p, item in reserved:
        out["items"].append(item)
        _emit(
            AUDIT_STAGED,
            item,
            actor_user_id=actor_id,
            actor_username=getattr(actor, "username", None),
            actor_ip=actor_ip,
            context={"plan_state": plan.state if plan is not None else None},
        )
    return out


def _bind_item(
    db: Session,
    item: PatchRemediationItem,
    plan: PatchUpdatePlan,
    host: Optional[PatchUpdatePlanHost],
) -> None:
    """Bind a reserved item to the plan, host and frozen row that carry it. An
    item whose row was not frozen as selected, or whose plan is blocked, is held
    with the reason instead of waiting for work that cannot run."""
    item.plan_id = plan.id
    item.plan_host_id = host.id if host is not None else None
    selected = (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter(
            PatchUpdatePlanSelectedPackage.plan_host_id == host.id,
            PatchUpdatePlanSelectedPackage.package_name == item.package_name,
        )
        .first()
        if host is not None
        else None
    )
    if selected is None or selected.state != "selected":
        item.status = ITEM_HELD
        item.waiting = {
            "code": "not_selected",
            "message": ((selected.details or {}) if selected else {}).get("message")
            or "the package was not selected into the plan",
            "resume": "operator",
        }
    elif plan.state == "blocked":
        item.status = ITEM_HELD
        item.waiting = {
            "code": "plan_blocked",
            "message": "the plan is blocked: "
            + ", ".join(str(r.get("code")) for r in (plan.block_reasons or [])),
            "resume": "operator",
        }


def rebind_after_refresh(db: Session, plan: PatchUpdatePlan) -> None:
    """Carry work items across a draft refresh that recreated host and selection
    rows under new ids.

    Each item follows its host by system and its row by package, and takes the
    identities the refreshed row froze. An item whose host or row did not come
    back is held with the reason; nothing is left pointing at a row that no
    longer exists. The caller commits with the refresh."""
    hosts = {
        h.system_id: h
        for h in db.query(PatchUpdatePlanHost).filter(
            PatchUpdatePlanHost.plan_id == plan.id
        )
    }
    items = (
        db.query(PatchRemediationItem)
        .filter(
            PatchRemediationItem.plan_id == plan.id,
            PatchRemediationItem.status.in_(REMEDIATION_ACTIVE_STATUSES),
        )
        .populate_existing()
        .all()
    )
    for item in items:
        host = hosts.get(item.system_id)
        item.plan_host_id = host.id if host is not None else None
        selected = (
            db.query(PatchUpdatePlanSelectedPackage)
            .filter(
                PatchUpdatePlanSelectedPackage.plan_host_id == host.id,
                PatchUpdatePlanSelectedPackage.package_name == item.package_name,
            )
            .first()
            if host is not None
            else None
        )
        if selected is None or selected.state != "selected":
            item.status = ITEM_HELD
            item.waiting = {
                "code": "binding_lost",
                "message": "the refreshed plan no longer selects this package"
                + (
                    ": " + str((selected.details or {}).get("message"))
                    if selected is not None and (selected.details or {}).get("message")
                    else ""
                ),
                "resume": "operator",
            }
            continue
        item.installed_version = selected.installed_version_snapshot
        item.candidate_version = selected.available_version_snapshot
        frozen = ((selected.details or {}).get("remediation") or {}).get("cves")
        if frozen:
            earlier = {c.get("cve_id"): c for c in item.cves or []}
            item.cves = [
                {
                    **earlier.get(c["cve_id"], {}),
                    **c,
                    "outcome": (
                        OUTCOME_PENDING if c.get("expected") == EXPECT_FIXED else None
                    ),
                }
                for c in frozen
            ]
        if (item.waiting or {}).get("code") == "binding_lost":
            item.waiting = None
        if item.status == ITEM_HELD:
            item.status = ITEM_STAGED
    db.flush()


# -- status ------------------------------------------------------------------------


def _plan_status(
    plan: PatchUpdatePlan, host: Optional[PatchUpdatePlanHost]
) -> Tuple[str, Optional[str]]:
    if plan.archived_at is not None or plan.state == "canceled":
        return ITEM_CANCELED, "the plan was canceled or archived"
    if plan.state == "superseded":
        return ITEM_SUPERSEDED, "the plan was superseded"
    if plan.state == "blocked" or (host is not None and host.state == "blocked"):
        return ITEM_HELD, "the plan or host is blocked"
    return {
        "draft": ITEM_STAGED,
        "awaiting_approval": ITEM_AWAITING_APPROVAL,
        "approved": ITEM_APPROVED,
        "scheduled": ITEM_APPROVED,
    }.get(plan.state, ITEM_STAGED), None


EVIDENCE_MET = "met"
EVIDENCE_UNMET = "unmet"
EVIDENCE_UNKNOWN = "unknown"


def _scheme_for_manager(manager: Optional[str]) -> Optional[str]:
    return {
        origins.MANAGER_APT: native.SCHEME_DEB,
        origins.MANAGER_RPM: native.SCHEME_RPM,
    }.get(manager or "")


def _native_order(
    scheme: str,
    manager: Optional[str],
    installed: str,
    installed_epoch: Optional[int],
    required: str,
    required_epoch: Optional[int],
) -> Tuple[Optional[int], Optional[str]]:
    """``(order, reason)`` of the installed revision against a required one under
    the package manager's own ordering. An RPM comparison needs both epochs; a
    required version that carries its own ``epoch:`` is used as written."""
    left, right = installed, required
    if manager == origins.MANAGER_RPM:
        if installed_epoch is None:
            return None, "the epoch is not recorded, so the order is unknown"
        left = f"{installed_epoch}:{installed}"
        if ":" not in required:
            if required_epoch is None:
                return None, "the epoch is not recorded, so the order is unknown"
            right = f"{required_epoch}:{required}"
    if not left or not right:
        return None, "the epoch is not recorded, so the order is unknown"
    try:
        return native.compare_versions(scheme, left, right), None
    except native.InvalidPackageVersion:
        return None, "a version cannot be read by the package manager"


def identity_evidence(
    db: Session,
    system_id: int,
    package_name: str,
    identities: List[Dict[str, Any]],
    *,
    since: Optional[datetime],
) -> Dict[str, Any]:
    """What the host's own package inventory, collected after ``since``, says
    about each approved identity.

    Per architecture the installed revision (with its epoch) is read from the row
    for that exact architecture and compared with the approved candidate under
    the package manager's native ordering. ``met`` only when every approved
    architecture is installed at or above its candidate; ``unmet`` only when
    every one was collected after ``since`` and at least one is still below;
    anything missing, older than ``since``, unordered (an RPM epoch that was never
    recorded) or unrecorded is ``unknown``, which never verifies and never fails
    a fix. Each architecture also carries what was installed, so a CVE's own
    threshold can be judged against it (:func:`threshold_evidence`)."""
    result: Dict[str, Any] = {
        "state": EVIDENCE_UNKNOWN,
        "reason": None,
        "architectures": [],
    }
    if not identities or since is None:
        result["reason"] = "no approved identity or run time to compare against"
        return result
    states: List[str] = []
    for ident in identities:
        arch = ident.get("package_architecture")
        manager = ident.get("package_manager")
        scheme = _scheme_for_manager(manager)
        query = db.query(Package).filter(
            Package.system_id == system_id, Package.name == package_name
        )
        query = query.filter(
            Package.architecture == arch
            if arch is not None
            else Package.architecture.is_(None)
        )
        package = query.first()
        entry: Dict[str, Any] = {
            "architecture": arch,
            "state": EVIDENCE_UNKNOWN,
            "manager": manager,
            "required": {
                "version": ident.get("offered_version"),
                "epoch": ident.get("offered_epoch"),
            },
        }
        if package is None:
            entry["reason"] = "the package is not in the host's inventory"
        elif package.last_audited is None or package.last_audited <= since:
            entry["reason"] = (
                "the host's packages have not been collected since the run"
            )
        elif scheme is None:
            entry["reason"] = "the package manager has no native ordering here"
        else:
            entry["installed"] = {
                "version": package.installed_version,
                "epoch": package.epoch,
            }
            order, why = _native_order(
                scheme,
                manager,
                package.installed_version,
                package.epoch,
                ident.get("offered_version"),
                ident.get("offered_epoch"),
            )
            if order is None:
                entry["reason"] = why
            else:
                entry["state"] = EVIDENCE_MET if order >= 0 else EVIDENCE_UNMET
        states.append(entry["state"])
        result["architectures"].append(entry)
    if states and all(x == EVIDENCE_MET for x in states):
        result["state"] = EVIDENCE_MET
    elif states and EVIDENCE_UNKNOWN not in states:
        result["state"] = EVIDENCE_UNMET
    else:
        result["reason"] = next(
            (
                a["reason"]
                for a in result["architectures"]
                if a.get("state") == EVIDENCE_UNKNOWN
            ),
            None,
        )
    return result


def threshold_evidence(
    evidence: Dict[str, Any], fixed_version: Optional[str]
) -> Dict[str, Any]:
    """Whether the installed identities in ``evidence`` meet one CVE's own frozen
    fixed version, architecture by architecture under the native ordering.

    A CVE the candidate fixes is judged against its own threshold, not the
    candidate: installing less than the candidate can still fix an earlier CVE
    while leaving a later one open. ``unknown`` for anything that cannot be
    ordered or was not collected after the run."""
    out: Dict[str, Any] = {"state": EVIDENCE_UNKNOWN, "reason": None}
    if not fixed_version:
        out["reason"] = "no fixed version was recorded for this CVE"
        return out
    entries = evidence.get("architectures") or []
    if not entries:
        out["reason"] = evidence.get("reason") or "no installed identity to compare"
        return out
    states: List[str] = []
    for entry in entries:
        installed = entry.get("installed")
        scheme = _scheme_for_manager(entry.get("manager"))
        if installed is None or scheme is None:
            states.append(EVIDENCE_UNKNOWN)
            out["reason"] = out["reason"] or entry.get("reason")
            continue
        order, why = _native_order(
            scheme,
            entry.get("manager"),
            installed["version"],
            installed.get("epoch"),
            fixed_version,
            (entry.get("required") or {}).get("epoch"),
        )
        if order is None:
            states.append(EVIDENCE_UNKNOWN)
            out["reason"] = out["reason"] or why
        else:
            states.append(EVIDENCE_MET if order >= 0 else EVIDENCE_UNMET)
    if states and all(x == EVIDENCE_MET for x in states):
        out["state"] = EVIDENCE_MET
    elif states and EVIDENCE_UNKNOWN not in states:
        out["state"] = EVIDENCE_UNMET
    return out


def _per_cve_outcomes(
    item: PatchRemediationItem,
    by_key: Dict[str, Dict[str, Any]],
    evidence: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Each CVE's own result from its frozen fixed version, the host's installed
    identities and the current finding, never from the run's exit code. A finding
    that is gone, or evidence that is missing, older than the run or unordered, is
    pending: absence of evidence is not a fix. A CVE whose threshold the install
    reached is judged apart from one it did not, so a partial fix reports each
    truthfully."""
    rows: List[Dict[str, Any]] = []
    tally: Dict[str, int] = {}
    for c in item.cves or []:
        row = dict(c)
        if c.get("expected") != EXPECT_FIXED:
            row["outcome"] = None
            rows.append(row)
            continue
        found = by_key.get(c.get("finding_key") or "")
        own = threshold_evidence(evidence or {}, c.get("fixed_version"))
        row["threshold"] = own["state"]
        if found is None:
            row["outcome"] = OUTCOME_PENDING
            row["pending_reason"] = (
                "no current finding for this CVE, so a fix cannot be shown"
            )
        elif own["state"] == EVIDENCE_UNKNOWN:
            row["outcome"] = OUTCOME_PENDING
            row["pending_reason"] = (
                own["reason"]
                or (evidence or {}).get("reason")
                or "the installed identities have not been confirmed after the run"
            )
        elif own["state"] == EVIDENCE_UNMET:
            if found["verdict"] == findings.VERDICT_FIXED:
                row["outcome"] = OUTCOME_PENDING
                row["pending_reason"] = (
                    "the finding reads fixed but an installed identity is below "
                    "this CVE's fixed version"
                )
            else:
                row["outcome"] = OUTCOME_STILL_AFFECTED
        else:
            status = found["remediation"]["status"]
            if found["verdict"] == findings.VERDICT_FIXED:
                if status == findings.REMEDIATION_REBOOT_PENDING:
                    row["outcome"] = OUTCOME_REBOOT_PENDING
                elif status == findings.REMEDIATION_VERIFIED_FIXED:
                    row["outcome"] = OUTCOME_VERIFIED_FIXED
                elif status == findings.REMEDIATION_FAILED:
                    # The run reported failure, but inventory collected after it
                    # shows this CVE's own fixed version installed on every
                    # approved architecture: a partial install reached it. A
                    # kernel is fixed only once the running kernel is shown to be
                    # the fixed one, from evidence collected after the run.
                    kernel = (found.get("activation") or {}).get("kernel")
                    if patch_activation.is_kernel_package(item.package_name) and (
                        kernel is None or kernel.get("state") != patch_activation.ACTIVE
                    ):
                        pending = (
                            kernel is not None
                            and kernel.get("state") == patch_activation.REBOOT_PENDING
                        )
                        row["outcome"] = (
                            OUTCOME_REBOOT_PENDING if pending else OUTCOME_PENDING
                        )
                        row["pending_reason"] = (
                            "the fixed kernel is installed but an older one is "
                            "still running; a reboot is pending"
                            if pending
                            else "the fixed kernel is installed but the running "
                            "kernel could not be shown to be it: "
                            + str((kernel or {}).get("reason") or "no evidence")
                        )
                    else:
                        row["outcome"] = OUTCOME_VERIFIED_FIXED
                        row["note"] = (
                            "installed by an attempt that did not complete; the "
                            "installed revision meets this CVE's fixed version"
                        )
                else:
                    row["outcome"] = OUTCOME_PENDING
                    row["pending_reason"] = (
                        found["remediation"].get("reason")
                        or "the run could not be tied to this finding yet"
                    )
            elif status == findings.REMEDIATION_STILL_AFFECTED:
                row["outcome"] = OUTCOME_STILL_AFFECTED
            elif status == findings.REMEDIATION_FAILED:
                row["outcome"] = OUTCOME_FAILED
            else:
                row["outcome"] = OUTCOME_PENDING
                row["pending_reason"] = (
                    "the installed revision meets this CVE's fixed version but the "
                    "current evaluation does not yet agree"
                )
        tally[row["outcome"]] = tally.get(row["outcome"], 0) + 1
        rows.append(row)
    return rows, tally


def verify_item(
    db: Session,
    item: PatchRemediationItem,
    *,
    now: Optional[datetime] = None,
    identities: Optional[List[Dict[str, Any]]] = None,
    since: Optional[datetime] = None,
    selected_id: Optional[int] = None,
    run: Optional[PatchUpdateExecutionHost] = None,
) -> Dict[str, Any]:
    """Recompute each CVE's outcome for a finished run from fresh evidence.

    The run is the item's own: its selected-package row and execution host fix
    which plan the findings are correlated with, and the findings are read
    tenant-wide because the plan may cover other hosts, so a multi-host run is
    verified like any other. Evidence is the evaluated findings and the host's
    installed identities (per architecture, with epoch) judged against each CVE's
    own frozen threshold under the package manager's native ordering."""
    snap = findings.build_snapshot(
        db,
        {item.system_id},
        now=now,
        viewer_scope=None,
        exact_rows={selected_id} if selected_id is not None else None,
    )
    since = since if since is not None else item.completed_at
    evidence = identity_evidence(
        db,
        item.system_id,
        item.package_name,
        identities or [],
        since=since,
    )
    by_key: Dict[str, Dict[str, Any]] = {}
    for f in snap.findings:
        if f["package"]["name"] != item.package_name:
            continue
        key = f["finding_key"]
        keep = by_key.get(key)
        # An architecture that is still open outranks one that is fixed.
        if keep is None or (
            keep["verdict"] == findings.VERDICT_FIXED
            and f["verdict"] != findings.VERDICT_FIXED
        ):
            by_key[key] = f
    rows, tally = _per_cve_outcomes(item, by_key, evidence)
    item.cves = rows
    expected = sum(tally.values())
    item.verification = {
        "evaluated_at": _iso(snap.now),
        "outcomes": tally,
        "expected_cves": expected,
        "identities": evidence,
        "run": {
            "execution_id": run.execution_id if run is not None else None,
            "execution_host_id": run.id if run is not None else None,
            "completed_at": _iso(run.completed_at) if run is not None else None,
            "selected_package_id": selected_id,
        },
    }
    return item.verification


def evidence_is_stale(db: Session, item: PatchRemediationItem) -> bool:
    """Whether any architecture the run was approved for has not been collected
    since the run finished, judged on that exact architecture's own row."""
    run = (
        db.query(PatchUpdateExecutionHost)
        .filter(PatchUpdateExecutionHost.plan_host_id == item.plan_host_id)
        .order_by(PatchUpdateExecutionHost.id.desc())
        .first()
        if item.plan_host_id
        else None
    )
    selected = (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter(
            PatchUpdatePlanSelectedPackage.plan_host_id == item.plan_host_id,
            PatchUpdatePlanSelectedPackage.package_name == item.package_name,
        )
        .first()
        if item.plan_host_id
        else None
    )
    since = (run.completed_at if run is not None else None) or item.completed_at
    if selected is None or since is None:
        return False
    for ident in (selected.details or {}).get("candidates") or []:
        arch = ident.get("package_architecture")
        query = db.query(Package).filter(
            Package.system_id == item.system_id,
            Package.name == item.package_name,
        )
        query = query.filter(
            Package.architecture == arch
            if arch is not None
            else Package.architecture.is_(None)
        )
        package = query.first()
        if (
            package is None
            or package.last_audited is None
            or package.last_audited <= since
        ):
            return True
    return False


def attempt_needs_evidence(
    db: Session, item: PatchRemediationItem
) -> Optional[Tuple[PatchUpdatePlanSelectedPackage, PatchUpdateExecutionHost]]:
    """The selected row and run of a failed item whose install was attempted but
    whose outcome on the host has not been reconciled from fresh inventory, or
    ``None``. A run that failed before the host was touched has nothing to
    reconcile; one that was submitted may have installed some or all of it."""
    if item.status != ITEM_FAILED or item.plan_host_id is None:
        return None
    if (item.verification or {}).get("reconciled"):
        return None
    run = (
        db.query(PatchUpdateExecutionHost)
        .filter(PatchUpdateExecutionHost.plan_host_id == item.plan_host_id)
        .order_by(PatchUpdateExecutionHost.id.desc())
        .first()
    )
    if run is None or run.state != "failed" or not run.mutation_intent:
        return None
    selected = (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter(
            PatchUpdatePlanSelectedPackage.plan_host_id == item.plan_host_id,
            PatchUpdatePlanSelectedPackage.package_name == item.package_name,
        )
        .first()
    )
    return (selected, run) if selected is not None else None


def reconcile_attempt(
    db: Session, item: PatchRemediationItem, *, now: Optional[datetime] = None
) -> bool:
    """Settle what a failed or partial install attempt left on the host, from
    inventory collected after the attempt. Each CVE is judged against its own
    threshold, so a partly installed fix reports the CVEs it reached and the ones
    it did not. Returns whether the evidence was fresh enough to decide; an item
    without it stays unreconciled, and a retry stays blocked."""
    pair = attempt_needs_evidence(db, item)
    if pair is None:
        return False
    selected, run = pair
    since = run.completed_at or item.completed_at
    verification = verify_item(
        db,
        item,
        now=now,
        identities=(selected.details or {}).get("candidates") or [],
        since=since,
        selected_id=selected.id,
        run=run,
    )
    state = (verification.get("identities") or {}).get("state")
    open_outcomes = {OUTCOME_PENDING, OUTCOME_REBOOT_PENDING}
    # Settled only when the installed state is known and no CVE is still waiting
    # on evidence, such as a kernel whose activation has not been shown. An
    # unsettled attempt is looked at again by every pass.
    verification["reconciled"] = state != EVIDENCE_UNKNOWN and not any(
        c.get("outcome") in open_outcomes for c in item.cves or []
    )
    verification["attempt"] = {
        "error": str((run.error_details or {}).get("code") or "failed"),
        "installed_state": state,
    }
    item.verification = verification
    return bool(verification["reconciled"])


def _run_wait(
    db: Session, run: PatchUpdateExecutionHost, now: datetime
) -> Optional[Dict[str, Any]]:
    """The real reason a host of a live execution is not progressing, if any.

    A host claimed long ago and never finished was interrupted: it is settled
    from package evidence, never dispatched again. A pending host in a later
    wave waits for the canary and earlier waves to finish."""
    if run.state == "running":
        if run.started_at is not None and run.started_at < now - STUCK_HOST_AFTER:
            return {
                "code": "interrupted",
                "message": "dispatch was interrupted; the host is settled from "
                "package evidence collected after it, and is not dispatched again",
                "resume": "automatic",
            }
        return None
    if run.wave_index and run.wave_index > 0:
        earlier = (
            db.query(PatchUpdateExecutionHost)
            .filter(
                PatchUpdateExecutionHost.execution_id == run.execution_id,
                PatchUpdateExecutionHost.wave_index < run.wave_index,
                PatchUpdateExecutionHost.state.in_(("pending", "running")),
            )
            .count()
        )
        if earlier:
            return {
                "code": "awaiting_canary",
                "message": f"this host is in wave {run.wave_index}; {earlier} host(s) "
                "in the canary and earlier waves have not finished",
                "resume": "automatic",
            }
    return None


def refresh_item(
    db: Session,
    item: PatchRemediationItem,
    *,
    now: Optional[datetime] = None,
    actor_ip: Optional[str] = None,
) -> PatchRemediationItem:
    """Bring an active item in line with its plan and execution and the evidence.

    The item records progress; the verdicts stay with the evaluated findings. A
    transition is audited with the links needed to follow it."""
    now = now or datetime.utcnow()
    previous = item.status
    plan = (
        db.query(PatchUpdatePlan).filter(PatchUpdatePlan.id == item.plan_id).first()
        if item.plan_id
        else None
    )
    host = (
        db.query(PatchUpdatePlanHost)
        .filter(PatchUpdatePlanHost.id == item.plan_host_id)
        .first()
        if item.plan_host_id
        else None
    )
    status, why = (
        _plan_status(plan, host)
        if plan is not None
        else (ITEM_CANCELED, "the plan no longer exists")
    )
    waiting = item.waiting
    run_wait: Optional[Dict[str, Any]] = None
    selected = (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter(
            PatchUpdatePlanSelectedPackage.plan_host_id == item.plan_host_id,
            PatchUpdatePlanSelectedPackage.package_name == item.package_name,
        )
        .first()
        if item.plan_host_id
        else None
    )
    if status not in (ITEM_CANCELED, ITEM_SUPERSEDED) and (
        selected is None or selected.state != "selected"
    ):
        status, why = ITEM_HELD, "the package is not selected in the plan"
    run = None
    # A plan or host that is on hold never reports a finished run as a fix.
    if host is not None and status not in (ITEM_CANCELED, ITEM_SUPERSEDED, ITEM_HELD):
        run = (
            db.query(PatchUpdateExecutionHost)
            .filter(PatchUpdateExecutionHost.plan_host_id == host.id)
            .order_by(PatchUpdateExecutionHost.id.desc())
            .first()
        )
    if run is not None:
        item.execution_id = run.execution_id
        execution = (
            db.query(PatchUpdateExecution)
            .filter(PatchUpdateExecution.id == run.execution_id)
            .first()
        )
        if run.state in ("pending", "running"):
            status, why = ITEM_IN_PROGRESS, None
            run_wait = _run_wait(db, run, now)
        elif run.state in ("paused", "canceled"):
            status = ITEM_HELD
            why = (
                (execution.pause_reason if execution else None)
                if run.state == "paused"
                else (execution.cancel_reason if execution else None)
            ) or f"the execution is {run.state} on this host"
        elif run.state == "skipped":
            status, why = ITEM_HELD, findings._reason_text(run.skip_reasons) or (
                "skipped by the execution"
            )
        elif run.state == "failed":
            status = ITEM_FAILED
            why = str((run.error_details or {}).get("code") or "failed")
            item.completed_at = run.completed_at or now
        else:
            item.completed_at = run.completed_at or now
            verification = verify_item(
                db,
                item,
                now=now,
                identities=(selected.details or {}).get("candidates") or [],
                since=run.completed_at,
                selected_id=selected.id,
                run=run,
            )
            tally = verification["outcomes"]
            if tally and set(tally) == {OUTCOME_VERIFIED_FIXED}:
                status, why = ITEM_VERIFIED_FIXED, None
            elif tally.get(OUTCOME_STILL_AFFECTED):
                status = ITEM_STILL_AFFECTED
                why = "the package is still affected after the update"
            else:
                status = ITEM_VERIFYING
                why = (
                    "Fixed package installed - reboot pending"
                    if tally.get(OUTCOME_REBOOT_PENDING)
                    else "waiting for fresh package evidence collected after the run"
                )
    if status == ITEM_HELD and why:
        waiting = {
            **(waiting or {}),
            "code": (waiting or {}).get("code") or "held",
            "message": why,
            "resume": "operator",
        }
    elif status in (ITEM_VERIFYING, ITEM_IN_PROGRESS):
        waiting = run_wait or (
            item.waiting
            if status == ITEM_IN_PROGRESS
            and (item.waiting or {}).get("code") in GATE_WAIT_CODES
            else {
                "code": status,
                "message": why or "the run is in progress",
                "resume": "automatic",
            }
        )
    elif status in (ITEM_STAGED, ITEM_AWAITING_APPROVAL, ITEM_APPROVED):
        waiting = item.waiting
    else:
        waiting = {"code": status, "message": why, "resume": "none"} if why else None
    item.waiting = waiting
    item.status = status
    item.last_evaluated_at = now
    if status not in REMEDIATION_ACTIVE_STATUSES and item.completed_at is None:
        item.completed_at = now
    db.commit()
    if status != previous:
        _emit(
            AUDIT_STATUS,
            item,
            actor_user_id=item.actor_user_id,
            actor_username=item.actor_username,
            actor_ip=actor_ip,
            context={"previous_status": previous, "reason": why},
        )
    return item


def refresh_items(
    db: Session, *, system_ids: Optional[Set[int]] = None
) -> List[PatchRemediationItem]:
    query = db.query(PatchRemediationItem).filter(
        PatchRemediationItem.status.in_(REMEDIATION_ACTIVE_STATUSES)
    )
    if system_ids is not None:
        query = query.filter(PatchRemediationItem.system_id.in_(system_ids))
    return [refresh_item(db, item) for item in query.order_by(PatchRemediationItem.id)]


# -- windows ------------------------------------------------------------------------

WINDOW_TZ = "UTC"


def _open_now(schedule: Dict[str, Any], now: datetime) -> Optional[datetime]:
    """When the window that is open at ``now`` closes, or ``None`` when closed."""
    days = schedule.get("day_of_week") or []
    try:
        sh, sm = map(int, str(schedule.get("start_time", "00:00")).split(":"))
        eh, em = map(int, str(schedule.get("end_time", "00:00")).split(":"))
    except ValueError:
        return None
    start = sh * 60 + sm
    end = eh * 60 + em
    minutes = now.hour * 60 + now.minute
    if start <= end:
        if now.weekday() in days and start <= minutes < end:
            return now.replace(hour=eh, minute=em, second=0, microsecond=0)
        return None
    if now.weekday() in days and minutes >= start:
        return (now + timedelta(days=1)).replace(
            hour=eh, minute=em, second=0, microsecond=0
        )
    if (now - timedelta(days=1)).weekday() in days and minutes < end:
        return now.replace(hour=eh, minute=em, second=0, microsecond=0)
    return None


def window_decision(
    db: Session, window_id: Optional[int], *, now: Optional[datetime] = None
) -> Dict[str, Any]:
    """State of the maintenance window that gates unattended dispatch.

    ``absent`` (none configured: dispatch is not window restricted), ``open``,
    ``closed`` (with the next opening), or ``unusable``/``disabled``/``missing``
    (never treated as open). Windows are evaluated in UTC; a schedule that
    declares another timezone is unusable rather than silently shifted."""
    from . import patch_reboot_service

    now = now or datetime.utcnow()
    base: Dict[str, Any] = {"window_id": window_id, "timezone": WINDOW_TZ}
    if window_id is None:
        return {
            **base,
            "state": "absent",
            "usable": True,
            "message": "no maintenance window is configured, so dispatch is not "
            "restricted to a window",
        }
    window = (
        db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window_id).first()
    )
    if window is None:
        return {
            **base,
            "state": "missing",
            "usable": False,
            "message": "the configured maintenance window no longer exists",
        }
    base["name"] = window.name
    if not window.enabled:
        return {
            **base,
            "state": "disabled",
            "usable": False,
            "message": "the maintenance window is disabled",
        }
    schedule = patch_reboot_service._parse_window_schedule(window.schedule)
    declared = (schedule or {}).get("timezone") if schedule else None
    if declared and str(declared).upper() not in ("UTC", "Z", "ETC/UTC"):
        return {
            **base,
            "state": "unusable",
            "usable": False,
            "message": f"the schedule declares timezone {declared}, but windows "
            "are evaluated in UTC",
        }
    next_start = (
        patch_reboot_service.next_window_start(window, now=now) if schedule else None
    )
    if not schedule or next_start is None:
        return {
            **base,
            "state": "unusable",
            "usable": False,
            "message": "the schedule cannot be evaluated or has no opening in the "
            "next 14 days",
        }
    closes = _open_now(schedule, now)
    if closes is not None:
        return {
            **base,
            "state": "open",
            "usable": True,
            "closes_at": _iso(closes),
            "message": "the maintenance window is open",
        }
    return {
        **base,
        "state": "closed",
        "usable": True,
        "next_open_at": _iso(next_start),
        "message": "the maintenance window is closed",
    }


def host_online(db: Session, system: System) -> Tuple[bool, str]:
    meta = (
        db.query(SystemMetadata).filter(SystemMetadata.system_id == system.id).first()
    )
    if system.status != "Active":
        return False, f"the host is {system.status}"
    state = (meta.connection_status if meta else None) or ""
    if state.lower() != "connected":
        return False, f"the host's last connection state is {state or 'unknown'}"
    return True, "connected"


# -- why is this waiting ---------------------------------------------------------------


def _approval_view(
    db: Session, plan: PatchUpdatePlan, can_see_plan: bool
) -> Optional[Dict[str, Any]]:
    link = (
        db.query(PatchUpdatePlanApproval)
        .filter(PatchUpdatePlanApproval.plan_id == plan.id)
        .order_by(PatchUpdatePlanApproval.id.desc())
        .first()
    )
    if link is None:
        return None
    approval = (
        db.query(PatchApproval).filter(PatchApproval.id == link.approval_id).first()
    )
    return {
        "approval_id": link.approval_id,
        "status": approval.status if approval else None,
        "required_approvals": approval.required_approvals if approval else None,
        "link": f"/patch-update-plans/{plan.id}" if can_see_plan else None,
    }


def _wave_dependency(
    db: Session, plan: PatchUpdatePlan, host: PatchUpdatePlanHost
) -> Optional[Dict[str, Any]]:
    if host.wave_index <= 0:
        return None
    earlier = (
        db.query(PatchUpdatePlanHost)
        .filter(
            PatchUpdatePlanHost.plan_id == plan.id,
            PatchUpdatePlanHost.wave_index < host.wave_index,
        )
        .count()
    )
    return {
        "wave_index": host.wave_index,
        "earlier_wave_hosts": earlier,
        "message": f"this host is in wave {host.wave_index}; earlier waves "
        "(canary and earlier rings) run first and must finish within the "
        "failure limit",
    }


def why_waiting(
    db: Session,
    finding: Dict[str, Any],
    *,
    scope: Optional[Set[int]],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """The blocking condition, rollout position and next permitted action for one
    host finding, from the backend's current policy and execution decision.

    Plan and approval links are given only when the whole plan is inside the
    viewer's fleet scope. Eligibility (a window the policy allows) is kept apart
    from a scheduled execution time, which is shown only when work is actually
    scheduled."""
    now = now or datetime.utcnow()
    system_id = finding["system_id"]
    name = finding["package"]["name"]
    item = active_item(db, system_id, name) or (
        db.query(PatchRemediationItem)
        .filter(
            PatchRemediationItem.system_id == system_id,
            PatchRemediationItem.package_name == name,
        )
        .order_by(PatchRemediationItem.id.desc())
        .first()
    )
    out: Dict[str, Any] = {
        "finding_id": finding["id"],
        "system_id": system_id,
        "package": name,
        "evaluated_at": _iso(now),
        "item": None,
        "plan": None,
        "approval": None,
        "ring": None,
        "canary": None,
        "window": None,
        "scheduled_execution": None,
        "policy": _policy_view(db, system_id),
    }
    blocked = _block(finding)
    if item is None or item.status not in REMEDIATION_ACTIVE_STATUSES:
        if finding["verdict"] == findings.VERDICT_FIXED:
            return {
                **out,
                "state": "not_waiting",
                "blocking_condition": "the finding is fixed",
                "resume": "none",
                "next_action": {"code": "none", "label": "Nothing to do"},
            }
        if blocked is not None:
            return {
                **out,
                "state": blocked["code"],
                "blocking_condition": blocked["message"],
                "resume": (
                    "automatic"
                    if blocked["code"]
                    in (
                        BLOCK_INSUFFICIENT_CANDIDATE,
                        BLOCK_FIX_UNAVAILABLE,
                        BLOCK_STALE_EVIDENCE,
                        BLOCK_PENDING_REASSESSMENT,
                    )
                    else "operator"
                ),
                "next_action": {
                    BLOCK_REVIEW_ONLY: {
                        "code": "review_finding",
                        "label": "Review the evidence",
                    },
                    BLOCK_STALE_EVIDENCE: {
                        "code": "recheck_inventory",
                        "label": "Recheck the host inventory",
                    },
                    BLOCK_UNASSESSED: {
                        "code": "assess_host",
                        "label": "Assess the host",
                    },
                }.get(
                    blocked["code"],
                    {
                        "code": "wait_for_evidence",
                        "label": "Wait for a vendor fix or repository update",
                    },
                ),
            }
        held = _held_packages(db, {(system_id, name)})
        if held:
            return {
                **out,
                "state": BLOCK_HELD_PACKAGE,
                "blocking_condition": "the package is held on this host",
                "resume": "operator",
                "next_action": {
                    "code": "release_hold",
                    "label": "Release the package hold",
                },
            }
        return {
            **out,
            "state": "ready",
            "blocking_condition": "an update is available and no remediation is "
            "planned yet",
            "resume": "operator",
            "next_action": {
                "code": "create_plan",
                "label": "Create a governed update plan",
            },
        }
    plan = db.query(PatchUpdatePlan).filter(PatchUpdatePlan.id == item.plan_id).first()
    can_see = plan is not None and patch_scope.plan_visible_to_scope(db, plan.id, scope)
    out["item"] = {
        "id": item.id,
        "status": item.status,
        "origin": item.origin,
        "rule_ids": scoped_rule_ids(db, item.rule_ids, scope),
    }
    host = (
        db.query(PatchUpdatePlanHost)
        .filter(PatchUpdatePlanHost.id == item.plan_host_id)
        .first()
        if item.plan_host_id
        else None
    )
    if plan is not None and can_see:
        out["plan"] = {
            "id": plan.id,
            "name": plan.name,
            "state": plan.state,
            "link": f"/patch-update-plans/{plan.id}",
        }
        out["approval"] = _approval_view(db, plan, can_see)
    if host is not None and can_see:
        out["ring"] = {
            "ring": host.ring_name_snapshot,
            "resolution": host.ring_resolution_status,
            "wave_index": host.wave_index,
        }
        out["canary"] = _wave_dependency(db, plan, host)
    policy = out["policy"]
    window_id = (plan.maintenance_window_id if plan else None) or policy.get(
        "maintenance_window_id"
    )
    window = window_decision(db, window_id, now=now)
    out["window"] = window
    if plan is not None and plan.state == "scheduled" and plan.scheduled_start_at:
        out["scheduled_execution"] = {
            "scheduled_start_at": _iso(plan.scheduled_start_at),
            "timezone": WINDOW_TZ,
        }
    automatic = item_is_automatic(db, item)
    status = item.status
    state = status
    condition = (item.waiting or {}).get("message") or status.replace("_", " ")
    resume = (item.waiting or {}).get("resume") or "operator"
    next_action = {"code": "wait", "label": "Wait"}
    if status == ITEM_STAGED:
        condition = "the plan is a draft awaiting review"
        resume = "operator"
        next_action = {
            "code": (
                "request_approval" if policy.get("requires_approval") else "approve"
            ),
            "label": (
                "Request approval"
                if policy.get("requires_approval")
                else "Approve the plan"
            ),
        }
    elif status == ITEM_AWAITING_APPROVAL:
        condition = "the frozen plan is waiting for the required approvals"
        resume = "automatic" if automatic else "operator"
        next_action = {"code": "approve", "label": "Approve or reject the plan"}
    elif status == ITEM_APPROVED:
        win = window
        if not win["usable"]:
            condition = win["message"]
            resume = "operator"
            next_action = {
                "code": "fix_window",
                "label": "Repair or replace the maintenance window",
            }
            state = "window_unusable"
        elif win["state"] == "closed":
            condition = (
                "waiting for the maintenance window to open at "
                f"{win['next_open_at']} ({win['timezone']})"
            )
            resume = "automatic" if automatic else "operator"
            next_action = {
                "code": "start_execution" if not automatic else "wait",
                "label": (
                    "Start the execution" if not automatic else "Wait for the window"
                ),
            }
            state = "awaiting_window"
        else:
            condition = (
                "approved; dispatch starts automatically"
                if automatic
                else "approved and ready for an operator to start"
            )
            resume = "automatic" if automatic else "operator"
            next_action = {
                "code": "wait" if automatic else "start_execution",
                "label": "Wait for dispatch" if automatic else "Start the execution",
            }
            state = "ready_to_dispatch"
        if (
            plan is not None
            and plan.scheduled_start_at
            and (plan.scheduled_start_at > now)
        ):
            condition = (
                "scheduled to start at "
                f"{_iso(plan.scheduled_start_at)} ({WINDOW_TZ})"
            )
            state = "scheduled"
    elif status == ITEM_IN_PROGRESS:
        condition = "the update is running"
        resume = "automatic"
        next_action = {"code": "wait", "label": "Wait for the run to finish"}
    elif status == ITEM_VERIFYING:
        resume = "automatic"
        next_action = {
            "code": "recheck_inventory",
            "label": "Recheck the host inventory",
        }
    elif status == ITEM_HELD:
        resume = "operator"
        next_action = {"code": "resolve_hold", "label": "Resolve the hold"}
    real = _real_wait(db, item, plan, automatic=automatic, can_see=can_see)
    if real is not None and status in (ITEM_APPROVED, ITEM_IN_PROGRESS):
        state = real["code"]
        condition = real["message"]
        resume = real["resume"]
        next_action = real["next_action"]
    return {
        **out,
        "state": state,
        "blocking_condition": condition,
        "resume": resume,
        "next_action": next_action,
    }


_WAIT_ACTIONS = {
    "host_offline": ("wait_for_host", "Wait for the host to reconnect"),
    "rule_authority": (
        "restore_authority",
        "Restore the enabling operator's access, or enable the rule again",
    ),
    "rule_not_dispatching": ("review_rule", "Review the rule behind this work"),
    "rule_scope": ("review_rule", "Review the rule behind this work"),
    "policy_blocked": ("review_policy", "Review the effective patch policy"),
    "approval_scope": ("review_plan", "Review the plan; it selects extra work"),
    "interrupted": ("recheck_inventory", "Recheck the host inventory"),
    "awaiting_canary": ("wait", "Wait for the canary and earlier waves"),
}
_PERSISTED_WAITS = (
    "rule_not_dispatching",
    "rule_scope",
    "policy_blocked",
    "approval_scope",
)


def _real_wait(
    db: Session,
    item: PatchRemediationItem,
    plan: Optional[PatchUpdatePlan],
    *,
    automatic: bool,
    can_see: bool,
) -> Optional[Dict[str, Any]]:
    """The condition actually holding the work back now, if it is one of: the
    host is offline, the rule's operator lost authority, a rule or policy no
    longer allows the work, the canary has not finished, or the dispatch was
    interrupted. Authority and connectivity are read live; the rest are what the
    last backend pass recorded. Counts of other hosts are shown only to a viewer
    who may see the whole plan."""
    waiting = item.waiting or {}
    code = waiting.get("code")

    def build(code: str, message: str, resume: str) -> Dict[str, Any]:
        action = _WAIT_ACTIONS.get(code, ("wait", "Wait"))
        return {
            "code": code,
            "message": message,
            "resume": resume,
            "next_action": {"code": action[0], "label": action[1]},
        }

    if item.status == ITEM_IN_PROGRESS:
        if code == "interrupted":
            return build(code, waiting.get("message") or "", "automatic")
        if code == "awaiting_canary":
            message = (
                waiting.get("message")
                if can_see
                else "this host waits for earlier waves to finish"
            )
            return build(code, message or "", "automatic")
        if code in GATE_WAIT_CODES:
            return build(
                code, waiting.get("message") or "", waiting.get("resume") or "operator"
            )
        return None
    if item.status != ITEM_APPROVED or not automatic:
        return None
    from . import patch_remediation_rules_service as rules

    for rule in item_rules(db, item):
        problem = rules.authority_problem(db, rule)
        if problem is not None:
            return build("rule_authority", problem, "operator")
    system = db.query(System).filter(System.id == item.system_id).first()
    online, why = host_online(db, system) if system else (False, "the host is gone")
    if not online:
        return build("host_offline", why, "automatic")
    if code in _PERSISTED_WAITS:
        message = waiting.get("message") or ""
        return build(code, message, "operator")
    return None
