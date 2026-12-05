"""Reasoned review of a potential match, and the inventory recheck.

A review annotates a potentially vulnerable finding with an operator's decision
and reason. It is written against the evidence the operator was shown: the
request carries that evidence's basis digest and the id of the review the
operator saw, and a request whose evidence has since changed, or that would
overwrite a review someone else recorded meanwhile, is rejected as stale and
changes nothing. Every accepted review is appended to a history that keeps the
decision, reason and evidence of the ones it replaces. A review reopens when the
installed package, the CVE record, a vendor advisory or the host's distribution
changes. It never changes a verdict: only vendor package evidence marks a
package fixed, and only the patch plan, approval and execution policy authorize
remediation. Nothing here selects a package or starts an execution.

The recheck asks for a fresh package inventory through the normal scan entry
point. The scan recomputes applicability, CVE evidence and the finding timeline
as it always does; this module adds the audit record of who asked.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional, Set, Tuple

from sqlalchemy.orm import Session

from ..db.models import PatchFindingReview, PatchFindingReviewEvent, System
from . import patch_findings_service as findings
from .audit_event_service import emit

AUDIT_PATCH_FINDING_REVIEWED = "patch_finding.reviewed"
AUDIT_PATCH_FINDING_RECHECKED = "patch_finding.recheck_requested"

VALID_DECISIONS = ("likely_affected", "likely_not_affected", "needs_investigation")
MIN_REASON_CHARS = 10
MAX_REASON_CHARS = 1000


class FindingReviewError(ValueError):
    """A review or recheck request that cannot be honoured. ``code`` is
    ``invalid``, ``not_found``, ``not_reviewable`` or ``stale``."""

    def __init__(self, message: str, code: str = "invalid") -> None:
        super().__init__(message)
        self.code = code


def _review_text(decision: str, reason: str) -> str:
    """The trimmed reason of a well-formed review request."""
    if decision not in VALID_DECISIONS:
        raise FindingReviewError(f"decision must be one of {list(VALID_DECISIONS)}")
    text = (reason or "").strip()
    if not MIN_REASON_CHARS <= len(text) <= MAX_REASON_CHARS:
        raise FindingReviewError(
            f"a reason of {MIN_REASON_CHARS} to {MAX_REASON_CHARS} characters "
            "is required"
        )
    return text


def _require_reviewable(finding: Dict[str, Any], evidence_basis: str) -> None:
    """Refuse a finding that is stale, not a potential match, or no longer
    rests on the evidence the operator was shown."""
    if (
        finding["verdict"] == findings.VERDICT_UNKNOWN
        and finding["evaluated_verdict"] == findings.VERDICT_POTENTIAL
        and not finding["evaluation"]["current"]
    ):
        raise FindingReviewError(
            "this conclusion is stale: the evidence it rests on has changed since "
            "it was evaluated; reassess the host before reviewing it",
            "stale",
        )
    if finding["verdict"] != findings.VERDICT_POTENTIAL:
        raise FindingReviewError(
            "only a potentially vulnerable finding can be reviewed; this one is "
            f"{finding['verdict']}",
            "not_reviewable",
        )
    if evidence_basis != finding["review_basis"]:
        raise FindingReviewError(
            "the evidence changed after it was shown to you; reload the finding "
            "and review it again",
            "stale",
        )


def _slot_filters(
    model: Any, system_id: int, finding_key: str, package_name: str, arch: str
) -> Tuple[Any, ...]:
    """The criteria naming one finding of one package on one host."""
    return (
        model.system_id == system_id,
        model.finding_key == finding_key,
        model.package_name == package_name,
        model.package_arch == arch,
    )


def _current_review_row(
    db: Session, system_id: int, finding_key: str, package_name: str, arch: str
) -> PatchFindingReview:
    """The slot's current review row, added to the session when there is none."""
    row = (
        db.query(PatchFindingReview)
        .filter(
            *_slot_filters(
                PatchFindingReview, system_id, finding_key, package_name, arch
            )
        )
        .one_or_none()
    )
    if row is None:
        row = PatchFindingReview(
            system_id=system_id,
            finding_key=finding_key,
            package_name=package_name,
            package_arch=arch,
        )
        db.add(row)
    return row


def record_review(
    db: Session,
    *,
    system_id: int,
    finding_key: str,
    package_name: str,
    package_arch: str,
    decision: str,
    reason: str,
    evidence_basis: str,
    previous_event_id: Optional[int],
    viewer_scope: Optional[Set[int]],
    actor_user_id: Optional[int],
    actor_username: Optional[str],
    actor_ip: Optional[str] = None,
) -> Dict[str, Any]:
    """Append a review of one potential match and make it the current one.

    ``evidence_basis`` is the digest the operator was shown with the finding and
    ``previous_event_id`` the review they saw (``None`` when there was none).
    Either one no longer being current is a ``stale`` error and nothing is
    written."""
    text = _review_text(decision, reason)
    arch = package_arch or ""
    # Reviews of one host are serialized, so the staleness checks below and the
    # write that follows cannot interleave with another reviewer's.
    locked = (
        db.query(System.id).filter(System.id == system_id).with_for_update().first()
    )
    if locked is None:
        raise FindingReviewError("finding not found", "not_found")
    finding = findings.find_finding(
        db, system_id, finding_key, package_name, arch, viewer_scope=viewer_scope
    )
    if finding is None:
        raise FindingReviewError("finding not found", "not_found")
    _require_reviewable(finding, evidence_basis)
    latest = (
        db.query(PatchFindingReviewEvent)
        .filter(
            *_slot_filters(
                PatchFindingReviewEvent, system_id, finding_key, package_name, arch
            )
        )
        .order_by(PatchFindingReviewEvent.id.desc())
        .first()
    )
    latest_id = latest.id if latest is not None else None
    if previous_event_id != latest_id:
        raise FindingReviewError(
            "this finding was reviewed after you loaded it; reload it to see "
            "the current review",
            "stale",
        )
    now = datetime.utcnow()
    event = PatchFindingReviewEvent(
        system_id=system_id,
        finding_key=finding_key,
        package_name=package_name,
        package_arch=arch,
        decision=decision,
        reason=text,
        evidence_fingerprint=finding["_fingerprint"],
        evidence_basis=evidence_basis,
        supersedes_event_id=latest_id,
        reviewed_by=actor_user_id,
        reviewer_username=actor_username,
        reviewed_at=now,
    )
    db.add(event)
    row = _current_review_row(db, system_id, finding_key, package_name, arch)
    row.decision = decision
    row.reason = text
    row.evidence_fingerprint = finding["_fingerprint"]
    row.reviewed_by = actor_user_id
    row.reviewer_username = actor_username
    row.reviewed_at = now
    db.flush()
    # The review, its history entry and its audit event commit together or not
    # at all.
    emit(
        db,
        action=AUDIT_PATCH_FINDING_REVIEWED,
        outcome="success",
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        target_system_id=system_id,
        target_kind="system",
        target_id=str(system_id),
        context={
            "finding_key": finding_key,
            "package": package_name,
            "arch": arch or None,
            "decision": decision,
            "replaced_review": latest_id is not None,
            "previous_decision": latest.decision if latest is not None else None,
            "supersedes_event_id": latest_id,
            "event_id": event.id,
            "review_id": row.id,
            "evidence_basis": evidence_basis,
            "verdict": finding["verdict"],
        },
    )
    refreshed = findings.find_finding(
        db, system_id, finding_key, package_name, arch, viewer_scope=viewer_scope
    )
    return (
        findings.public(refreshed)
        if refreshed is not None
        else findings.public(finding)
    )


def record_recheck(
    db: Session,
    *,
    system_id: int,
    scan_status: str,
    actor_user_id: Optional[int],
    actor_username: Optional[str],
    actor_ip: Optional[str] = None,
) -> None:
    """Audit that an operator asked for the host's inventory to be rechecked."""
    emit(
        db,
        action=AUDIT_PATCH_FINDING_RECHECKED,
        outcome="success" if scan_status == "success" else "failure",
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        target_system_id=system_id,
        target_kind="system",
        target_id=str(system_id),
        context={"scan_status": scan_status},
    )
