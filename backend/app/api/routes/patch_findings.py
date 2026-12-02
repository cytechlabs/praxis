"""Fleet patch priorities: findings ranked by explainable risk.

* ``GET ""`` - open findings in stable priority order, with separate confirmed
  and potential counts. Filter by verdict, next action, known exploitation,
  severity, band, CVE, host, review status and remediation status.
* ``GET "/hosts"`` - hosts by their highest-ranked finding; hosts that are not
  assessed are listed after the scored ones and carry no score.
* ``GET "/outcomes"`` - findings grouped by next action, and the CVEs whose hosts
  do not share one outcome.
* ``GET "/changes"`` - recent CVE status changes grouped by CVE: exposure
  confirmed, vendor fix published, qualifying update available and post-update
  verification, with in-scope host counts, the time of each original transition
  and the latest state of the hosts involved.
* ``GET "/coverage"`` - assessed and unassessed hosts, stale or missing
  inventory, supported distributions and the last feed refresh.
* ``GET "/cve/{cve_id}"`` - one CVE across every distribution in the caller's
  fleet scope, with counts and a paginated drill-down by verdict, next action or
  host group (hosts with a finding, assessed hosts with none, assessed hosts
  whose assessment is not current, unassessed hosts).

Mounted at ``/patch/findings``. Every route reads the caller's fleet scope on
each request, so a link someone shares shows the recipient only what the
recipient may see. Responses are never cached across users. Nothing here
changes a verdict or authorizes remediation.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.db.session import get_db
from app.services import patch_cve_changes_service as cve_changes
from app.services import patch_findings_service as findings
from app.services import patch_priority_scoring as scoring
from app.services.access_authorization_service import scoped_system_ids
from app.services.advisory_feeds.common import normalize_cve_id

router = APIRouter(tags=["patch-findings"], redirect_slashes=False)

_REVIEW_STATUSES = ("none", "current", "reopened")
_BANDS = ("urgent", "high", "medium", "low")
_REMEDIATION = (
    findings.REMEDIATION_NONE,
    findings.REMEDIATION_PLANNED,
    findings.REMEDIATION_AWAITING_APPROVAL,
    findings.REMEDIATION_AWAITING_WINDOW,
    findings.REMEDIATION_IN_PROGRESS,
    findings.REMEDIATION_HELD,
    findings.REMEDIATION_SKIPPED,
    findings.REMEDIATION_FAILED,
    findings.REMEDIATION_VERIFICATION_PENDING,
    findings.REMEDIATION_REBOOT_PENDING,
    findings.REMEDIATION_STILL_AFFECTED,
    findings.REMEDIATION_VERIFIED_FIXED,
    findings.REMEDIATION_UNKNOWN,
)


def _unprocessable(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=detail
    )


def _paging(offset: int, limit: int) -> None:
    if offset < 0:
        raise _unprocessable("offset must be >= 0")
    if not 1 <= limit <= findings.MAX_LIST_LIMIT:
        raise _unprocessable(f"limit must be 1..{findings.MAX_LIST_LIMIT}")


def _choice(name: str, value: Optional[str], allowed: Any) -> None:
    if value is not None and value not in allowed:
        raise _unprocessable(f"{name} must be one of {sorted(allowed)}")


def _private(response: Response) -> None:
    response.headers["Cache-Control"] = "private, no-store"


@router.get("", response_model=Dict[str, Any])
def list_priorities(
    response: Response,
    verdict: Optional[str] = None,
    next_action: Optional[str] = None,
    kev: Optional[bool] = Query(
        None, description="true: only findings whose CVE the CISA catalog lists."
    ),
    severity: Optional[str] = None,
    band: Optional[str] = None,
    cve_id: Optional[str] = None,
    system_id: Optional[int] = None,
    review_status: Optional[str] = None,
    remediation: Optional[str] = None,
    include_closed: bool = False,
    offset: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    _paging(offset, limit)
    _choice("verdict", verdict, findings.VALID_VERDICTS)
    _choice("next_action", next_action, findings.VALID_NEXT_ACTIONS)
    _choice("severity", severity, tuple(scoring.SEVERITY_RANK))
    _choice("band", band, _BANDS)
    _choice("review_status", review_status, _REVIEW_STATUSES)
    _choice("remediation", remediation, _REMEDIATION)
    cve = None
    if cve_id is not None:
        cve = normalize_cve_id(cve_id)
        if cve is None:
            raise _unprocessable("cve_id is not a CVE identifier")
    _private(response)
    return findings.list_ranked(
        db,
        scoped_system_ids(db, current_user),
        offset=offset,
        limit=limit,
        include_closed=include_closed,
        verdict=verdict,
        next_action=next_action,
        kev_only=kev,
        severity=severity,
        band=band,
        cve_id=cve,
        system_id=system_id,
        review_status=review_status,
        remediation=remediation,
    )


@router.get("/hosts", response_model=Dict[str, Any])
def list_host_priorities(
    response: Response,
    offset: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    _paging(offset, limit)
    _private(response)
    return findings.list_ranked_hosts(
        db, scoped_system_ids(db, current_user), offset=offset, limit=limit
    )


@router.get("/outcomes", response_model=Dict[str, Any])
def get_outcomes(
    response: Response,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    _private(response)
    return findings.outcome_groups(db, scoped_system_ids(db, current_user))


@router.get("/changes", response_model=Dict[str, Any])
def get_changes(
    response: Response,
    cve_id: Optional[str] = None,
    limit: int = cve_changes.DEFAULT_CVES,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    if not 1 <= limit <= cve_changes.MAX_CVES:
        raise _unprocessable(f"limit must be 1..{cve_changes.MAX_CVES}")
    cve = None
    if cve_id is not None:
        cve = normalize_cve_id(cve_id)
        if cve is None:
            raise _unprocessable("cve_id is not a CVE identifier")
    _private(response)
    return cve_changes.changes(
        db, scoped_system_ids(db, current_user), limit=limit, cve_id=cve
    )


@router.get("/coverage", response_model=Dict[str, Any])
def get_coverage(
    response: Response,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    _private(response)
    return findings.coverage(db, scoped_system_ids(db, current_user))


@router.get("/cve/{cve_id}", response_model=Dict[str, Any])
def lookup_cve(
    cve_id: str,
    response: Response,
    verdict: Optional[str] = None,
    outcome: Optional[str] = None,
    host_group: Optional[str] = None,
    remediation: Optional[str] = None,
    fix: Optional[str] = None,
    offset: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    _paging(offset, limit)
    _choice("verdict", verdict, findings.VALID_VERDICTS)
    _choice("outcome", outcome, findings.VALID_NEXT_ACTIONS)
    _choice("host_group", host_group, findings.LOOKUP_HOST_GROUPS)
    _choice("remediation", remediation, _REMEDIATION)
    _choice("fix", fix, findings.VALID_FIX_FILTERS)
    if host_group in ("unassessed", "not_current", "assessed_no_finding") and (
        verdict is not None
        or outcome is not None
        or remediation is not None
        or fix is not None
    ):
        raise _unprocessable(
            "verdict and outcome describe findings; a host group without "
            "findings has none"
        )
    if normalize_cve_id(cve_id) is None:
        raise _unprocessable("not a CVE identifier")
    _private(response)
    return findings.cve_lookup(
        db,
        scoped_system_ids(db, current_user),
        cve_id,
        verdict=verdict,
        outcome=outcome,
        host_group=host_group,
        remediation=remediation,
        fix=fix,
        offset=offset,
        limit=limit,
    )
