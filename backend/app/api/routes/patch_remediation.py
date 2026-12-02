"""Governed CVE remediation: proposals, plans, rules and why-waiting detail.

* ``GET "/proposals"`` - package changes the caller's fleet scope may see, with
  the CVEs each addresses, what remains, and why anything is blocked.
* ``POST "/preview"`` - the same for chosen CVEs and hosts; changes nothing.
* ``POST "/plans"`` - stage the chosen package changes as ordinary patch plans.
  Only host and package identity is accepted; eligibility, the candidate and the
  CVE mapping are derived here from current evidence.
* ``GET "/items"`` - the tracked package changes and where each stands.
* ``GET "/waiting"`` - why a host finding is waiting, from current policy and
  execution decisions.
* ``/rules`` - operator-enabled rules (preview, enable, disable, evaluate).

Mounted at ``/patch/remediation``. Every read applies the caller's fleet scope,
and every write needs the admin or maintainer role plus scope over each host a
request or rule names. A target outside scope is reported as not found. Nothing
here approves, schedules or starts a plan except an enabled rule in dispatch mode
acting through the same approval, window and dispatch checks as an operator.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.api.schemas.patch_remediation import (
    CreatePlansRequest,
    PreviewRequest,
    RuleCreate,
    RuleEnable,
    RuleUpdate,
)
from app.core.auth import get_current_user, require_role
from app.db.models import PatchRemediationItem, PatchRemediationRule
from app.db.session import get_db
from app.services import patch_findings_service as findings
from app.services import patch_remediation_rules_service as rules
from app.services import patch_remediation_service as rem
from app.services.access_authorization_service import scoped_system_ids
from app.services.advisory_feeds.common import normalize_cve_id
from app.services.patch_update_plan_service import PatchUpdatePlanError

router = APIRouter(tags=["patch-remediation"], redirect_slashes=False)

_NOT_FOUND = HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")


def _private(response: Response) -> None:
    response.headers["Cache-Control"] = "private, no-store"


def _actor_ip(request: Request) -> Optional[str]:
    return request.client.host if request.client else None


def _in_scope(system_ids: Set[int], scope: Optional[Set[int]]) -> None:
    if scope is not None and not system_ids <= scope:
        # Non-disclosing: a host outside scope is indistinguishable from a
        # host that does not exist.
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")


def _cves(values: Optional[List[str]]) -> Optional[List[str]]:
    if values is None:
        return None
    out = []
    for value in values:
        cve = normalize_cve_id(value)
        if cve is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"{value!r} is not a CVE identifier",
            )
        out.append(cve)
    return out


def _rule_view(
    db: Session, rule: PatchRemediationRule, *, with_ids: bool = True
) -> Dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.name,
        "description": rule.description,
        "enabled": rule.enabled,
        "mode": rule.mode,
        "scope_kind": rule.scope_kind,
        "scope_id": rule.scope_id,
        "criteria": rule.criteria,
        "created_by": rule.created_by,
        "enabled_by": rule.enabled_by,
        "enabled_at": rule.enabled_at.isoformat() + "Z" if rule.enabled_at else None,
        "last_evaluated_at": (
            rule.last_evaluated_at.isoformat() + "Z" if rule.last_evaluated_at else None
        ),
        "last_evaluation": rule.last_evaluation,
        "updated_at": rule.updated_at.isoformat() + "Z" if rule.updated_at else None,
    }


def _rule_or_404(
    db: Session, rule_id: int, scope: Optional[Set[int]]
) -> PatchRemediationRule:
    rule = (
        db.query(PatchRemediationRule)
        .filter(PatchRemediationRule.id == rule_id)
        .first()
    )
    if rule is None or not rules.rule_within_scope(db, rule, scope):
        raise _NOT_FOUND
    return rule


def _rule_error(exc: rules.RuleError) -> HTTPException:
    code = {
        "scope": status.HTTP_404_NOT_FOUND,
        "conflict": status.HTTP_409_CONFLICT,
        "preview_required": status.HTTP_409_CONFLICT,
    }.get(exc.code, status.HTTP_422_UNPROCESSABLE_ENTITY)
    return HTTPException(status_code=code, detail=str(exc))


# -- proposals --------------------------------------------------------------------


@router.get("/proposals", response_model=Dict[str, Any])
def list_proposals(
    response: Response,
    cve_id: Optional[str] = None,
    system_id: Optional[int] = Query(None, ge=1),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    if cve_id is None and system_id is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="name a CVE or a host",
        )
    scope = scoped_system_ids(db, current_user)
    ids = scope if system_id is None else {system_id}
    if system_id is not None:
        _in_scope(ids, scope)
    _private(response)
    cves = _cves([cve_id]) if cve_id is not None else None
    items = rem.build_proposals(db, ids, cve_ids=cves, viewer_scope=scope)
    return {"items": items, "total": len(items)}


@router.post("/preview", response_model=Dict[str, Any])
def preview_changes(
    body: PreviewRequest,
    response: Response,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    scope = scoped_system_ids(db, current_user)
    if body.cve_ids is None and not body.system_ids:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="name CVEs, hosts, or both",
        )
    ids = set(body.system_ids) if body.system_ids else scope
    if body.system_ids:
        _in_scope(ids, scope)
    _private(response)
    items = rem.build_proposals(
        db, ids, cve_ids=_cves(body.cve_ids), viewer_scope=scope
    )
    return {"items": items, "total": len(items)}


@router.post("/plans", response_model=Dict[str, Any], status_code=201)
def create_plans(
    body: CreatePlansRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Any:
    scope = scoped_system_ids(db, current_user)
    wanted = {(s.system_id, s.package_name) for s in body.selections}
    _in_scope({w[0] for w in wanted}, scope)
    current = {
        (p["system_id"], p["package_name"]): p
        for p in rem.build_proposals(db, {w[0] for w in wanted}, viewer_scope=scope)
    }
    chosen = []
    refused = []
    for key in sorted(wanted):
        proposal = current.get(key)
        if proposal is None or proposal["state"] != rem.PROPOSAL_PROPOSABLE:
            refused.append(
                {
                    "system_id": key[0],
                    "package_name": key[1],
                    "reasons": (proposal or {}).get("blocking")
                    or [{"code": "no_open_finding", "message": "no open finding"}],
                    "existing_item": (proposal or {}).get("item"),
                }
            )
        else:
            chosen.append(proposal)
    if refused:
        # Nothing is created from a partly valid request: the operator sees the
        # blocked changes and chooses again.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "message": "some selected package changes cannot be staged",
                "refused": refused,
            },
        )
    try:
        result = rem.stage_proposals(
            db,
            chosen,
            origin="manual",
            actor=current_user,
            actor_ip=_actor_ip(request),
            name=body.name,
            description=body.description,
            maintenance_window_id=body.maintenance_window_id,
            reboot_window_id=body.reboot_window_id,
            scheduled_start_at=body.scheduled_start_at,
        )
    except PatchUpdatePlanError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    _private(response)
    return {
        "plans": [
            {"id": p.id, "name": p.name, "state": p.state} for p in result["plans"]
        ],
        "items": [_item_view(db, i, scope) for i in result["items"]],
        "skipped": result["skipped"],
    }


# -- items and waiting ----------------------------------------------------------------


def _item_view(
    db: Session, item: PatchRemediationItem, scope: Optional[Set[int]]
) -> Dict[str, Any]:
    plan_visible = rem.plan_ids_visible(db, item, scope)
    visible_rules = rem.scoped_rule_ids(db, item.rule_ids, scope)
    return {
        "id": item.id,
        "system_id": item.system_id,
        "package_name": item.package_name,
        "status": item.status,
        "origin": item.origin,
        "rule_ids": visible_rules,
        "actor_username": item.actor_username,
        "plan_id": item.plan_id if plan_visible else None,
        "execution_id": item.execution_id if plan_visible else None,
        "installed_version": item.installed_version,
        "candidate_version": item.candidate_version,
        "cves": item.cves,
        "rationale": rem.scoped_rationale(
            item, visible_rules, plan_visible=plan_visible, scope=scope
        ),
        "waiting": rem.scoped_waiting(item.waiting, plan_visible=plan_visible),
        "verification": rem.scoped_verification(
            item.verification, plan_visible=plan_visible
        ),
        "attempts": item.attempts,
        "last_evaluated_at": (
            item.last_evaluated_at.isoformat() + "Z" if item.last_evaluated_at else None
        ),
    }


@router.get("/items", response_model=Dict[str, Any])
def list_items(
    response: Response,
    system_id: Optional[int] = Query(None, ge=1),
    item_status: Optional[str] = Query(None, alias="status"),
    offset: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    scope = scoped_system_ids(db, current_user)
    query = db.query(PatchRemediationItem)
    if scope is not None:
        query = query.filter(PatchRemediationItem.system_id.in_(scope or {0}))
    if system_id is not None:
        query = query.filter(PatchRemediationItem.system_id == system_id)
    if item_status is not None:
        query = query.filter(PatchRemediationItem.status == item_status)
    total = query.count()
    rows = (
        query.order_by(PatchRemediationItem.id.desc()).offset(offset).limit(limit).all()
    )
    _private(response)
    return {"items": [_item_view(db, r, scope) for r in rows], "total": total}


@router.get("/waiting", response_model=Dict[str, Any])
def get_waiting(
    response: Response,
    system_id: int = Query(..., ge=1),
    finding_key: str = Query(..., min_length=1, max_length=160),
    package: str = Query(..., min_length=1, max_length=255),
    arch: str = Query("", max_length=32),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    scope = scoped_system_ids(db, current_user)
    _in_scope({system_id}, scope)
    finding = findings.find_finding(
        db, system_id, finding_key, package, arch, viewer_scope=scope
    )
    if finding is None:
        raise _NOT_FOUND
    _private(response)
    return rem.why_waiting(db, finding, scope=scope)


# -- rules ---------------------------------------------------------------------------------


@router.get("/rules", response_model=Dict[str, Any])
def list_rules(
    response: Response,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    scope = scoped_system_ids(db, current_user)
    visible = [
        r
        for r in db.query(PatchRemediationRule).order_by(PatchRemediationRule.id)
        if rules.rule_within_scope(db, r, scope)
    ]
    _private(response)
    return {"items": [_rule_view(db, r) for r in visible], "total": len(visible)}


@router.post("/rules/draft-preview", response_model=Dict[str, Any])
def preview_draft_rule(
    body: RuleCreate,
    response: Response,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Any:
    scope = scoped_system_ids(db, current_user)
    try:
        if body.mode not in rules.MODES:
            raise rules.RuleError(f"mode must be one of {list(rules.MODES)}")
        rules.validate_scope(db, body.scope_kind, body.scope_id)
        draft = PatchRemediationRule(
            name=body.name,
            mode=body.mode,
            scope_kind=body.scope_kind,
            scope_id=body.scope_id,
            criteria=rules.clean_criteria(body.criteria.model_dump()),
        )
        if not rules.rule_within_scope(db, draft, scope):
            raise rules.RuleError("outside your fleet scope", "scope")
    except rules.RuleError as exc:
        raise _rule_error(exc) from exc
    _private(response)
    return rules.preview(db, draft, scope=scope)


@router.post("/rules", response_model=Dict[str, Any], status_code=201)
def create_rule(
    body: RuleCreate,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Any:
    try:
        rule = rules.create_rule(
            db,
            actor=current_user,
            caller_scope=scoped_system_ids(db, current_user),
            name=body.name,
            description=body.description,
            mode=body.mode,
            scope_kind=body.scope_kind,
            scope_id=body.scope_id,
            criteria=body.criteria.model_dump(),
        )
    except rules.RuleError as exc:
        raise _rule_error(exc) from exc
    return _rule_view(db, rule)


@router.get("/rules/{rule_id}", response_model=Dict[str, Any])
def get_rule(
    rule_id: int,
    response: Response,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    _private(response)
    return _rule_view(
        db, _rule_or_404(db, rule_id, scoped_system_ids(db, current_user))
    )


@router.patch("/rules/{rule_id}", response_model=Dict[str, Any])
def update_rule(
    rule_id: int,
    body: RuleUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Any:
    scope = scoped_system_ids(db, current_user)
    rule = _rule_or_404(db, rule_id, scope)
    fields = body.model_dump(exclude_unset=True)
    if "criteria" in fields and fields["criteria"] is not None:
        fields["criteria"] = body.criteria.model_dump()
    try:
        rule = rules.update_rule(
            db, rule, actor=current_user, caller_scope=scope, fields=fields
        )
    except rules.RuleError as exc:
        raise _rule_error(exc) from exc
    return _rule_view(db, rule)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Response:
    rule = _rule_or_404(db, rule_id, scoped_system_ids(db, current_user))
    try:
        rules.delete_rule(
            db,
            rule,
            actor=current_user,
            caller_scope=scoped_system_ids(db, current_user),
        )
    except rules.RuleError as exc:
        raise _rule_error(exc) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/rules/{rule_id}/preview", response_model=Dict[str, Any])
def preview_rule(
    rule_id: int,
    response: Response,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
) -> Any:
    scope = scoped_system_ids(db, current_user)
    rule = _rule_or_404(db, rule_id, scope)
    _private(response)
    return rules.preview(db, rule, scope=scope, actor=current_user)


@router.post("/rules/{rule_id}/enable", response_model=Dict[str, Any])
def enable_rule(
    rule_id: int,
    body: RuleEnable,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Any:
    rule = _rule_or_404(db, rule_id, scoped_system_ids(db, current_user))
    try:
        rule = rules.set_enabled(
            db,
            rule,
            actor=current_user,
            enabled=True,
            confirmation=body.confirmation,
            caller_scope=scoped_system_ids(db, current_user),
        )
    except rules.RuleError as exc:
        raise _rule_error(exc) from exc
    return _rule_view(db, rule)


@router.post("/rules/{rule_id}/disable", response_model=Dict[str, Any])
def disable_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Any:
    rule = _rule_or_404(db, rule_id, scoped_system_ids(db, current_user))
    try:
        rule = rules.set_enabled(
            db,
            rule,
            actor=current_user,
            enabled=False,
            caller_scope=scoped_system_ids(db, current_user),
        )
    except rules.RuleError as exc:
        raise _rule_error(exc) from exc
    return _rule_view(db, rule)


@router.post("/rules/{rule_id}/evaluate", response_model=Dict[str, Any])
def evaluate_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_role("admin", "maintainer")),
) -> Any:
    rule = _rule_or_404(db, rule_id, scoped_system_ids(db, current_user))
    if not rule.enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="the rule is disabled"
        )
    return rules.evaluate_rule(db, rule, trigger="manual")
