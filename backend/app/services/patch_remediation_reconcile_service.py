"""Unattended progress of remediation plans raised by enabled rules.

One idempotent pass advances plans to the approval the patch policy requires,
starts approved plans, continues running executions in bounded batches,
resolves hosts an interruption left unresolved from fresh evidence, completes
the executions those hosts belong to, and asks for fresh evidence to verify
finished runs.

Immediately before each start the pass re-checks that the operator who enabled
the rule still holds an operator role and fleet scope over the hosts, that every
rule behind the work is still enabled and in dispatch mode, that the plan
selects only work the remediation items cover, that the maintenance window is
usable and open, that every host is online, and that the execution start gate
accepts the plan. Anything else leaves a visible reason and, where it can
resolve by itself, resumes on a later pass.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Set

from sqlalchemy import DateTime, cast, or_
from sqlalchemy.orm import Session

from ..db.models import (
    REMEDIATION_ACTIVE_STATUSES,
    PatchRemediationItem,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdatePlan,
    PatchUpdatePlanHost,
    PatchUpdatePlanSelectedPackage,
    System,
    User,
)
from . import patch_execution_dispatch_service as dispatch
from . import patch_execution_service as executions
from . import patch_remediation_rules_service as rules
from . import patch_remediation_service as rem
from . import patch_update_plan_service as plans
from .audit_event_service import safe_emit
from .package_service import PackageService

logger = logging.getLogger(__name__)

MAX_BATCHES_PER_PASS = 25

_OTHER_HOST = "a condition on another host of this plan does not hold"
# Requests for fresh evidence one pass may make for each kind of scan, and the
# most items one scan examines. Items are taken least recently examined first, so
# neither limit lets the same few items hold the front of the line.
MAX_RECHECKS_PER_PASS = 10
MAX_EXAMINED_PER_PASS = 100

AUDIT_DISPATCH_DEFERRED = "patch_remediation.dispatch_deferred"
AUDIT_RECONCILED = "patch_remediation.host_reconciled"


def _waiting(
    db: Session,
    items: List[PatchRemediationItem],
    code: str,
    message: str,
    *,
    resume: str,
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    for item in items:
        previous = (item.waiting or {}).get("code")
        item.waiting = {
            "code": code,
            "message": message,
            "resume": resume,
            "evaluated_at": datetime.utcnow().isoformat() + "Z",
            **(extra or {}),
        }
        if previous != code:
            safe_emit(
                action=AUDIT_DISPATCH_DEFERRED,
                outcome="success",
                actor_user_id=item.actor_user_id,
                actor_username=item.actor_username,
                target_system_id=item.system_id,
                target_kind="patch_remediation_item",
                target_id=str(item.id),
                context={
                    "item_id": item.id,
                    "plan_id": item.plan_id,
                    "rule_ids": item.rule_ids,
                    "code": code,
                    "message": message,
                },
            )
    db.commit()


def advance_plan(
    db: Session, plan: PatchUpdatePlan, items: List[PatchRemediationItem]
) -> Optional[Dict[str, Any]]:
    """Move an automatic plan from draft to the approval the policy requires.

    A policy that requires approval gets an approval request, which operators
    decide; the plan is never approved on their behalf. A policy that does not
    is approved directly, by the operator who enabled the rules. Returns the
    waiting reason when the plan cannot advance now, otherwise ``None``."""
    behind = [r for i in items for r in rem.item_rules(db, i)]
    actor = rules.actor_for(db, behind[0]) if behind else None
    if actor is None:
        return {
            "code": "rule_authority",
            "message": "no operator is available to act for the rule",
            "resume": "operator",
        }
    blocked = gate(
        db,
        plan,
        items,
        now=datetime.utcnow(),
        require_online=False,
        window_must_be_open=False,
    )
    if blocked is not None:
        return blocked
    try:
        if (plan.policy_snapshot or {}).get("requires_approval"):
            plans.request_approval(
                db,
                plan.id,
                actor_user_id=actor.id,
                actor_username=actor.username,
                comment="requested by an enabled remediation rule",
            )
        else:
            plans.approve_directly(
                db,
                plan.id,
                actor_user_id=actor.id,
                actor_username=actor.username,
                comment="approved by an enabled remediation rule",
            )
    except plans.PatchUpdatePlanError as exc:
        return {"code": "advance_failed", "message": str(exc), "resume": "operator"}
    return None


def plan_items(db: Session, plan: PatchUpdatePlan) -> List[PatchRemediationItem]:
    """Every durable reservation bound to the plan, whatever its status: a canary
    host that has finished is still part of what was approved."""
    return (
        db.query(PatchRemediationItem)
        .filter(PatchRemediationItem.plan_id == plan.id)
        .order_by(PatchRemediationItem.id)
        .all()
    )


def _unexpected_work(
    db: Session, plan: PatchUpdatePlan, items: List[PatchRemediationItem]
) -> Optional[str]:
    """Approval covers the plan exactly as frozen: every selected row must be one
    a durable reservation of this module covers, terminal ones included, so
    nothing was added after approval and nothing finished stands in the way."""
    covered = {(i.plan_host_id, i.package_name) for i in items}
    rows = (
        db.query(
            PatchUpdatePlanSelectedPackage.plan_host_id,
            PatchUpdatePlanSelectedPackage.package_name,
        )
        .join(
            PatchUpdatePlanHost,
            PatchUpdatePlanHost.id == PatchUpdatePlanSelectedPackage.plan_host_id,
        )
        .filter(
            PatchUpdatePlanHost.plan_id == plan.id,
            PatchUpdatePlanSelectedPackage.state == "selected",
        )
        .all()
    )
    extra = [r for r in rows if (r[0], r[1]) not in covered]
    if extra:
        return "the plan selects work that no remediation item covers"
    return None


def gate(
    db: Session,
    plan: PatchUpdatePlan,
    items: List[PatchRemediationItem],
    *,
    now: datetime,
    require_online: bool = True,
    all_items: Optional[List[PatchRemediationItem]] = None,
    window_must_be_open: bool = True,
) -> Optional[Dict[str, Any]]:
    """Whether unattended dispatch is still allowed for ``items``, from the
    rules, the operator's authority and the policy as they are now.

    Evaluated before a plan starts and again before every batch, never once for
    the life of an approval. For each frozen host and package: every rule behind
    the work exists, is enabled and dispatches, still selects the package, and
    still names the host; the enabling operator still holds an operator role
    and fleet scope over the host; the effective patch policy is present,
    enabled, the one the plan was made under, and allows the package; the plan
    selects nothing the items do not cover; the maintenance window is usable and
    open; and the host is online. Returns ``None`` to proceed, otherwise the
    waiting reason to record. Fails closed on anything it cannot establish."""
    if not items or not all(rem.item_is_automatic(db, i) for i in items):
        return {
            "code": "rule_not_dispatching",
            "message": "a rule behind this work was disabled, changed to staging "
            "only or removed; an operator decides",
            "resume": "operator",
        }
    blocked = _rule_authority_block(db, items)
    if blocked is not None:
        return blocked
    for item in items:
        blocked = _item_block(db, plan, item)
        if blocked is not None:
            return blocked
    problem = _unexpected_work(
        db, plan, all_items if all_items is not None else plan_items(db, plan)
    )
    if problem is not None:
        return {"code": "approval_scope", "message": problem, "resume": "operator"}
    blocked = _window_block(db, plan, now=now, window_must_be_open=window_must_be_open)
    if blocked is not None:
        return blocked
    if require_online:
        return _offline_block(db, items)
    return None


def _rule_authority_block(
    db: Session, items: List[PatchRemediationItem]
) -> Optional[Dict[str, Any]]:
    """Whether the operator behind every rule of this work still has authority."""
    rule_map = {r.id: r for i in items for r in rem.item_rules(db, i)}
    for rule in rule_map.values():
        problem = rules.operator_problem(db, rule)
        if problem is not None:
            return {"code": "rule_authority", "message": problem, "resume": "operator"}
    return None


def _item_block(
    db: Session, plan: PatchUpdatePlan, item: PatchRemediationItem
) -> Optional[Dict[str, Any]]:
    """Whether the item's rules still reach its host and package, and the
    effective policy still allows it."""
    for rule in rem.item_rules(db, item):
        problem = rules.host_membership_problem(
            db, rule, item.system_id
        ) or rules.criteria_problem(db, rule, item.system_id, item.package_name)
        if problem is not None:
            return {
                "code": "rule_scope",
                "message": _OTHER_HOST,
                "per_item": {item.id: f"{item.package_name}: {problem}"},
                "resume": "operator",
            }
    problem = rem.policy_problem(db, plan, item.system_id, item.package_name)
    if problem is not None:
        return {
            "code": "policy_blocked",
            "message": _OTHER_HOST,
            "per_item": {item.id: f"{item.package_name}: {problem}"},
            "resume": "operator",
        }
    return None


def _window_block(
    db: Session,
    plan: PatchUpdatePlan,
    *,
    now: datetime,
    window_must_be_open: bool,
) -> Optional[Dict[str, Any]]:
    """Whether the plan's maintenance window is unusable, or closed when it has
    to be open."""
    window_id = plan.maintenance_window_id or (plan.policy_snapshot or {}).get(
        "maintenance_window_id"
    )
    window = rem.window_decision(db, window_id, now=now)
    if not window["usable"] or (window_must_be_open and window["state"] == "closed"):
        return {
            "code": "window_" + window["state"],
            "message": window["message"],
            "resume": "automatic" if window["usable"] else "operator",
            "window": window,
        }
    return None


def _offline_block(
    db: Session, items: List[PatchRemediationItem]
) -> Optional[Dict[str, Any]]:
    """Whether any host of this work cannot be shown to be online."""
    offline: Dict[int, str] = {}
    for system_id in sorted({i.system_id for i in items}):
        system = db.query(System).filter(System.id == system_id).first()
        online, why = (
            rem.host_online(db, system) if system else (False, "the host is gone")
        )
        if not online:
            offline[system_id] = why
    if offline:
        return {
            "code": "host_offline",
            "message": "other hosts of this plan are not online",
            "per_item": {
                i.id: f"the host is not online: {offline[i.system_id]}"
                for i in items
                if i.system_id in offline
            },
            "resume": "automatic",
        }
    return None


def _recheck(
    db: Session,
    plan: PatchUpdatePlan,
    items: List[PatchRemediationItem],
    system_ids: Set[int],
    *,
    actor_user_id: Optional[int],
    now: datetime,
    window_must_be_open: bool,
    require_online: bool,
    automatic: bool = False,
) -> Optional[Dict[str, Any]]:
    """The conditions that must hold right now for ``actor_user_id`` to change
    these hosts, read from current state: the person's role and fleet scope; for
    work raised by an enabled rule, the rule, its membership and its operator;
    the effective policy for each package; and the maintenance window.
    ``None`` means proceed."""
    problem = rules.user_authority_problem(db, actor_user_id, system_ids)
    if problem is not None:
        return {"code": "actor_authority", "message": problem, "resume": "operator"}
    if automatic or (items and all(rem.item_is_automatic(db, i) for i in items)):
        # Unattended provenance never falls back to the operator checks: the
        # gate refuses work whose rule was disabled, deleted or set to staging.
        return gate(
            db,
            plan,
            items,
            now=now,
            require_online=require_online,
            window_must_be_open=window_must_be_open,
        )
    for item in items:
        problem = rem.policy_problem(db, plan, item.system_id, item.package_name)
        if problem is not None:
            return {
                "code": "policy_blocked",
                "message": f"{item.package_name} on host {item.system_id}: {problem}",
                "resume": "operator",
            }
    return _window_block(db, plan, now=now, window_must_be_open=window_must_be_open)


def state_change_problem(
    db: Session,
    plan: PatchUpdatePlan,
    *,
    actor_user_id: Optional[int],
    now: Optional[datetime] = None,
) -> Optional[str]:
    """Why a person may not approve, request approval for or schedule this plan
    right now, or ``None``. Only plans that carry remediation work are judged;
    any other plan is outside this module's authority and returns ``None``.

    Checked against current state at the moment of the change, so an approval
    never rests on an earlier reading of the person's grants, the rule, the
    policy or the window. A window that is merely closed does not block an
    approval; one that is missing, disabled or unusable does."""
    items = (
        db.query(PatchRemediationItem)
        .filter(
            PatchRemediationItem.plan_id == plan.id,
            PatchRemediationItem.status.in_(REMEDIATION_ACTIVE_STATUSES),
        )
        .all()
    )
    if not items:
        return None
    blocked = _recheck(
        db,
        plan,
        items,
        {i.system_id for i in items},
        actor_user_id=actor_user_id,
        now=now or datetime.utcnow(),
        window_must_be_open=False,
        require_online=False,
    )
    if blocked is None:
        return None
    # The caller holds scope over every host of the plan, so the specific
    # reason may be named.
    return next(iter((blocked.get("per_item") or {}).values()), blocked["message"])


def _read_current(db: Session) -> None:
    """Drop what this session cached earlier in the pass, so the rules, the
    policy, the window and the grants about to be judged are read as committed
    now, not as they were when the pass began. Pending changes are written first
    and stay in the transaction."""
    db.flush()
    db.expire_all()


def host_recheck(
    db: Session,
    *,
    execution: PatchUpdateExecution,
    execution_host: PatchUpdateExecutionHost,
    selected: List[PatchUpdatePlanSelectedPackage],
    actor_user_id: Optional[int],
    now: Optional[datetime] = None,
    automatic: bool = False,
) -> Optional[Dict[str, Any]]:
    """The last check before a host is changed: everything that could have moved
    since the batch was chosen, evaluated against current state. Returns the
    waiting reason, or ``None`` to proceed; it records nothing and commits
    nothing, because the caller still holds an uncommitted claim on the host.
    The tracked work must cover every remediation row of the host; anything else
    is refused. ``automatic`` is the provenance of the dispatch: unattended work
    is held to the unattended gate and is never judged as an operator's."""
    now = now or datetime.utcnow()
    _read_current(db)
    plan = (
        db.query(PatchUpdatePlan)
        .filter(PatchUpdatePlan.id == execution.plan_id)
        .first()
    )
    if plan is None:
        return {
            "code": "plan_gone",
            "message": "the plan no longer exists",
            "resume": "operator",
        }
    names = {sp.package_name for sp in selected}
    items = (
        db.query(PatchRemediationItem)
        .filter(
            PatchRemediationItem.plan_host_id == execution_host.plan_host_id,
            PatchRemediationItem.package_name.in_(names),
            PatchRemediationItem.status.in_(REMEDIATION_ACTIVE_STATUSES),
        )
        .all()
    )
    if {i.package_name for i in items} != names:
        blocked: Optional[Dict[str, Any]] = {
            "code": "approval_scope",
            "message": "the plan selects work that no remediation item covers",
            "resume": "operator",
        }
    else:
        blocked = _recheck(
            db,
            plan,
            items,
            {execution_host.system_id_snapshot} - {None},
            actor_user_id=actor_user_id,
            now=now,
            window_must_be_open=True,
            require_online=True,
            automatic=automatic,
        )
    return blocked


def record_host_deferral(
    db: Session, plan_host_id: int, package_names: List[str], blocked: Dict[str, Any]
) -> None:
    """Record why a host's work was not started, in its own transaction, after
    the claim that was never committed has been rolled back."""
    items = (
        db.query(PatchRemediationItem)
        .filter(
            PatchRemediationItem.plan_host_id == plan_host_id,
            PatchRemediationItem.package_name.in_(package_names),
            PatchRemediationItem.status.in_(REMEDIATION_ACTIVE_STATUSES),
        )
        .all()
    )
    if items:
        _defer(db, items, blocked)


def _defer(
    db: Session, items: List[PatchRemediationItem], blocked: Dict[str, Any]
) -> Dict[str, Any]:
    """Record why ``items`` are waiting. A reason that is about one host is
    recorded only on that host's items; the others get the neutral wording, so a
    stored reason never names or counts a host the item's viewer may not see."""
    extra = {
        k: v
        for k, v in blocked.items()
        if k not in ("code", "message", "resume", "per_item")
    }
    per_item = blocked.get("per_item") or {}
    groups: Dict[str, List[PatchRemediationItem]] = {}
    for item in items:
        groups.setdefault(per_item.get(item.id, blocked["message"]), []).append(item)
    for message, group in groups.items():
        _waiting(
            db,
            group,
            blocked["code"],
            message,
            resume=blocked["resume"],
            extra=extra or None,
        )
    return {"started": False, "code": blocked["code"]}


_START_MESSAGES = {
    executions.START_REFUSAL_FUTURE_SCHEDULE: "the plan is scheduled for a later time",
    executions.START_REFUSAL_ACTIVE_EXECUTION_EXISTS: "an execution of this plan is already active",
    executions.START_REFUSAL_APPROVAL_REQUIRED: "the plan has not been approved as its policy requires",
    executions.START_REFUSAL_PLAN_BLOCKED: "the plan is blocked",
}


def try_dispatch(
    db: Session,
    plan: PatchUpdatePlan,
    items: List[PatchRemediationItem],
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Start an approved automatic plan if every condition holds now."""
    now = now or datetime.utcnow()
    blocked = gate(db, plan, items, now=now)
    if blocked is not None:
        return _defer(db, items, blocked)
    rule_map = {r.id: r for i in items for r in rem.item_rules(db, i)}
    actor = rules.actor_for(db, next(iter(rule_map.values())))
    try:
        execution = executions.start_execution(
            db,
            plan_id=plan.id,
            actor_user_id=actor.id,
            actor_username=actor.username,
        )
    except executions.PatchUpdateExecutionError as exc:
        # The start gate refuses with "cannot start execution: <code>: <why>".
        parts = str(exc).split(": ", 2)
        code = parts[1] if len(parts) > 2 else "start_refused"
        _waiting(
            db,
            items,
            code,
            _START_MESSAGES.get(code, "the execution start gate refused this plan"),
            resume=(
                "automatic"
                if code
                in (
                    executions.START_REFUSAL_FUTURE_SCHEDULE,
                    executions.START_REFUSAL_ACTIVE_EXECUTION_EXISTS,
                )
                else "operator"
            ),
            extra={"detail": str(exc)},
        )
        return {"started": False, "code": code}
    for item in items:
        item.execution_id = execution.id
        item.attempts = (item.attempts or 0) + 1
        item.waiting = None
    db.commit()
    return {"started": True, "execution_id": execution.id}


def _clear_gate_waits(db: Session, items: List[PatchRemediationItem]) -> None:
    """A pass that finds the gate open again removes the reasons it recorded."""
    changed = False
    for item in items:
        if (item.waiting or {}).get("code") in rem.GATE_WAIT_CODES:
            item.waiting = None
            changed = True
    if changed:
        db.commit()


def _pending_items(
    db: Session, execution: PatchUpdateExecution, items: List[PatchRemediationItem]
) -> List[PatchRemediationItem]:
    """Items whose host has not been claimed yet: the work a next batch could
    still send, and so the work the gate must still cover."""
    pending = {
        h.plan_host_id
        for h in db.query(PatchUpdateExecutionHost).filter(
            PatchUpdateExecutionHost.execution_id == execution.id,
            PatchUpdateExecutionHost.state == "pending",
        )
    }
    return [i for i in items if i.plan_host_id in pending]


def drive_execution(
    db: Session,
    execution: PatchUpdateExecution,
    actor: rules.RuleActor,
    *,
    plan: Optional[PatchUpdatePlan] = None,
    items: Optional[List[PatchRemediationItem]] = None,
    now: Optional[datetime] = None,
    clock: Optional[Callable[[], datetime]] = None,
) -> Dict[str, Any]:
    """Dispatch batches of a running automatic execution, bounded per pass.

    Before every batch the gate is evaluated again for the hosts that batch could
    claim, so a rule disabled, an operator who lost authority, a host that left
    scope, a withdrawn policy, a closed window or an offline host stops the next
    batch rather than only the first. The next pass continues where this one
    stopped, so a restart loses nothing and repeats nothing: claimed hosts are
    never claimed twice."""
    clock = clock or datetime.utcnow
    batches = 0
    last = None
    blocked = None
    while batches < MAX_BATCHES_PER_PASS:
        now = clock()
        _read_current(db)
        db.refresh(execution)
        if execution.state != executions.EXECUTION_STATE_RUNNING:
            break
        if plan is not None and items is not None:
            pending = _pending_items(db, execution, items)
            if pending:
                blocked = gate(db, plan, pending, now=now)
                if blocked is not None:
                    _defer(db, pending, blocked)
                    break
                _clear_gate_waits(db, pending)
        summary = dispatch.dispatch_next_batch(
            db,
            execution.id,
            actor_user_id=actor.id,
            actor_username=actor.username,
            clock=clock,
            automatic=True,
        )
        batches += 1
        last = summary
        if summary.no_pending or summary.finalized_state or summary.pause_reason:
            if summary.pause_reason in dispatch.DEFERRED_PAUSE_REASONS:
                blocked = {"code": summary.pause_reason}
            break
    return {"batches": batches, "last": last, "blocked": blocked}


def _fresh_evidence(
    db: Session, host: PatchUpdateExecutionHost, selected: List[Any]
) -> Optional[bool]:
    """Whether packages collected after the interrupted dispatch show every
    approved identity installed: ``True``, ``False``, or ``None`` when that
    cannot be established.

    Only the installed package, architecture and epoch against the approved
    revision under the package manager's native ordering decide it. A finding
    that is gone, a package that is no longer proposed or a host with nothing
    left to do is never read as success, and evidence older than the dispatch,
    unordered or incomplete leaves the host unresolved."""
    since = host.started_at
    intent = host.mutation_intent or {}
    if intent.get("recorded_at"):
        since = max(since, datetime.fromisoformat(intent["recorded_at"].rstrip("Z")))
    if not selected or since is None:
        return None
    verdicts = []
    for sp in selected:
        evidence = rem.identity_evidence(
            db,
            host.system_id_snapshot,
            sp.package_name,
            (sp.details or {}).get("candidates") or [],
            since=since,
        )
        if evidence["state"] == rem.EVIDENCE_UNKNOWN:
            return None
        verdicts.append(evidence["state"] == rem.EVIDENCE_MET)
    return all(verdicts)


def reconcile_interrupted(
    db: Session,
    execution: PatchUpdateExecution,
    *,
    now: datetime,
    items: Optional[List[PatchRemediationItem]] = None,
) -> List[Dict[str, Any]]:
    """Resolve hosts left ``running`` by a crash or restart from fresh evidence.

    A host is never dispatched again on a guess, and it is resolved whoever or
    whatever started it: an operator's manual run, a rule that has since been
    disabled and an unattended run are all settled the same way. If its packages
    were collected after the mutation intent was recorded and every approved
    identity is installed at or above its revision, the host is recorded as
    succeeded. If they were collected after and one is still below, it is
    recorded as failed with the reason. Otherwise it stays unresolved with a
    visible reason until evidence arrives."""
    decisions: List[Dict[str, Any]] = []
    stuck = (
        db.query(PatchUpdateExecutionHost)
        .filter(
            PatchUpdateExecutionHost.execution_id == execution.id,
            PatchUpdateExecutionHost.state == "running",
            PatchUpdateExecutionHost.started_at < now - rem.STUCK_HOST_AFTER,
        )
        .all()
    )
    for host in stuck:
        selected = dispatch.selected_packages_for_host(db, host.plan_host_id)
        satisfied = _fresh_evidence(db, host, selected)
        if satisfied is None:
            # Never collect with unsaved work pending: a failed scan rolls back.
            db.commit()
        if satisfied is None and request_evidence(db, host.system_id_snapshot):
            satisfied = _fresh_evidence(db, host, selected)
        decision: Dict[str, Any] = {
            "execution_host_id": host.id,
            "system_id": host.system_id_snapshot,
        }
        if satisfied is None:
            decision["state"] = "unresolved"
            decision["reason"] = (
                "dispatch was interrupted and the host's packages have not been "
                "collected since; waiting for fresh evidence"
            )
            _waiting(
                db,
                [i for i in items or [] if i.plan_host_id == host.plan_host_id],
                "interrupted",
                decision["reason"],
                resume="automatic",
            )
        else:
            # Settled as the host is committed now, with the failure threshold
            # decided in the same transaction: a host a concurrent pass settled
            # first leaves nothing to record here.
            try:
                claimed = dispatch.settle_reconciled_host(
                    db,
                    host,
                    selected,
                    succeeded=satisfied,
                    now=now,
                    actor_user_id=execution.started_by,
                    actor_username=_starter(db, execution),
                )
            except Exception as exc:  # pylint: disable=broad-except
                # Nothing was recorded; the host stays for a later pass.
                db.rollback()
                logger.warning(
                    "interrupted host %s was not settled: %s",
                    host.id,
                    type(exc).__name__,
                )
                continue
            if claimed is None:
                continue
            decision["state"] = claimed.state
            decision["reason"] = (
                "reconciled from package evidence collected after the "
                "interrupted dispatch"
            )
        safe_emit(
            action=AUDIT_RECONCILED,
            outcome="success",
            target_system_id=host.system_id_snapshot,
            target_kind="patch_update_execution_host",
            target_id=str(host.id),
            context={"execution_id": execution.id, **decision},
        )
        decisions.append(decision)
    try:
        complete_settled(db, execution)
    except Exception as exc:  # pylint: disable=broad-except
        # Nothing of the completion was recorded; a later pass completes it.
        db.rollback()
        logger.warning(
            "execution %s completion failed: %s", execution.id, type(exc).__name__
        )
    return decisions


def _starter(db: Session, execution: PatchUpdateExecution) -> Optional[str]:
    return db.query(User.username).filter(User.id == execution.started_by).scalar()


def _no_host_command(_system: System, _argv: List[str]) -> Dict[str, Any]:
    """Reboot-required probe runner for completion done by reconciliation, which
    never sends a command to a host. The observation is then inconclusive, so
    under ``if_required`` the reboot stays queued as unknown, as for a host that
    could not be reached; a later dispatcher pass may observe it."""
    raise RuntimeError("reconciliation does not run commands on the host")


def complete_settled(
    db: Session, execution: PatchUpdateExecution, *, followup: bool = False
) -> None:
    """Record what settled hosts completed in a running execution: each wave now
    complete and, once every host is terminal, the execution's own completion,
    each exactly once, through the dispatcher's lifecycle bookkeeping. It also
    completes what an earlier pass settled without completing. With
    ``followup``, for the sweep, a completed execution's outstanding follow-up
    steps are tried again instead. Nothing is dispatched, no host is claimed and
    no command reaches a host. It is recorded for the operator who started the
    execution, as a batch dispatched for that run would be."""
    actor = {
        "actor_user_id": execution.started_by,
        "actor_username": _starter(db, execution),
        "evidence_runner": _no_host_command,
    }
    if execution.state == executions.EXECUTION_STATE_RUNNING:
        dispatch.complete_settled_hosts(db, execution.id, **actor)
    elif followup and dispatch.completion_followup_steps(execution):
        dispatch.retry_completion_followup(db, execution.id, **actor)


# Where the last sweep of drained executions stopped, so the next one starts
# after it and one that keeps failing or is busy elsewhere never holds the
# front of the line. Per process; a restart starts from the beginning again.
_DRAINED_SWEEP = {"after": 0}


def _followup_attempted_since(execution: PatchUpdateExecution, begun: datetime) -> bool:
    marker = (execution.progress_summary or {}).get(dispatch.COMPLETION_FOLLOWUP_KEY)
    last = marker.get("last_attempt_at") if isinstance(marker, dict) else None
    try:
        return last is not None and datetime.fromisoformat(last) >= begun
    except (TypeError, ValueError):
        return False


def _complete_drained(db: Session, begun: Optional[datetime] = None) -> None:
    """Complete running remediation executions whose every host is terminal,
    and retry the follow-up steps completed executions still owe.

    A plan whose items all settled is no longer visited by the plan pass, so an
    execution whose last hosts were reconciled before it was completed would
    otherwise stay running for good. A completed execution lists the follow-up
    steps it still owes on itself until they are done, and is retried here
    once its marker's ``next_attempt_at`` is due (every pass at first, then
    with a growing delay); one already attempted since the pass ``begun``
    (completed by it) waits for the next. Each pass examines at
    most ``MAX_EXAMINED_PER_PASS`` of them in id order, starting after the last
    one the previous pass examined and wrapping around. A failure on one is
    logged and leaves it for a later pass."""
    unsettled = db.query(PatchUpdateExecutionHost.id).filter(
        PatchUpdateExecutionHost.execution_id == PatchUpdateExecution.id,
        PatchUpdateExecutionHost.state.notin_(dispatch.TERMINAL_HOST_STATES),
    )
    linked = db.query(PatchRemediationItem.execution_id).filter(
        PatchRemediationItem.execution_id.isnot(None)
    )
    due = cast(
        PatchUpdateExecution.progress_summary[dispatch.COMPLETION_FOLLOWUP_KEY][
            "next_attempt_at"
        ].astext,
        DateTime,
    )
    candidates = db.query(PatchUpdateExecution).filter(
        or_(
            (PatchUpdateExecution.state == executions.EXECUTION_STATE_RUNNING)
            & PatchUpdateExecution.id.in_(linked)
            & ~unsettled.exists(),
            PatchUpdateExecution.state.in_(
                (
                    executions.EXECUTION_STATE_SUCCEEDED,
                    executions.EXECUTION_STATE_FAILED,
                )
            )
            & PatchUpdateExecution.progress_summary.has_key(
                dispatch.COMPLETION_FOLLOWUP_KEY
            )
            & (due.is_(None) | (due <= datetime.utcnow())),
        )
    )
    after = _DRAINED_SWEEP["after"]
    drained = (
        candidates.filter(PatchUpdateExecution.id > after)
        .order_by(PatchUpdateExecution.id)
        .limit(MAX_EXAMINED_PER_PASS)
        .all()
    )
    if len(drained) < MAX_EXAMINED_PER_PASS:
        drained += (
            candidates.filter(PatchUpdateExecution.id <= after)
            .order_by(PatchUpdateExecution.id)
            .limit(MAX_EXAMINED_PER_PASS - len(drained))
            .all()
        )
    for execution in drained:
        _DRAINED_SWEEP["after"] = execution.id
        if begun is not None and _followup_attempted_since(execution, begun):
            continue
        try:
            complete_settled(db, execution, followup=True)
        except Exception as exc:  # pylint: disable=broad-except
            db.rollback()
            logger.warning(
                "remediation execution %s completion failed: %s",
                execution.id,
                type(exc).__name__,
            )


def request_evidence(db: Session, system_id: int) -> bool:
    """Collect the host's packages again through the normal scan. Returns whether
    a scan completed; a failure leaves earlier evidence as it was."""
    try:
        PackageService(db).scan_packages(system_id, refresh=True)
        return True
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.info(
            "package recheck for system %s did not complete: %s", system_id, exc
        )
        return False


def _running_execution(
    db: Session, plan: PatchUpdatePlan
) -> Optional[PatchUpdateExecution]:
    return (
        db.query(PatchUpdateExecution)
        .filter(
            PatchUpdateExecution.plan_id == plan.id,
            PatchUpdateExecution.state.in_(executions.NON_TERMINAL_EXECUTION_STATES),
        )
        .first()
    )


def _least_recently_examined(db: Session, status: str):
    """Items of one status, never-examined first and then oldest examination
    first, so a scan that is cut short resumes where the last one stopped."""
    return (
        db.query(PatchRemediationItem)
        .filter(PatchRemediationItem.status == status)
        .order_by(
            PatchRemediationItem.reconcile_checked_at.asc().nulls_first(),
            PatchRemediationItem.id,
        )
        .limit(MAX_EXAMINED_PER_PASS)
        .all()
    )


def _scan_verifying(db: Session, report: Dict[str, Any]) -> None:
    """Ask for fresh evidence for finished runs. Only an item that actually needs
    a request counts against the pass's limit; one the limit leaves out is not
    marked, so it is the first in line next pass. An item that could not be asked
    (offline host, nothing stale) is marked and goes to the back."""
    requests = 0
    for item in _least_recently_examined(db, rem.ITEM_VERIFYING):
        system = db.query(System).filter(System.id == item.system_id).first()
        wanted = (
            system is not None
            and rem.evidence_is_stale(db, item)
            and rem.host_online(db, system)[0]
        )
        if wanted:
            if requests >= MAX_RECHECKS_PER_PASS:
                continue
            requests += 1
            report["rechecked"] += 1
            if request_evidence(db, item.system_id):
                rem.refresh_item(db, item)
        item.reconcile_checked_at = datetime.utcnow()
    db.commit()


def _scan_failed(db: Session, report: Dict[str, Any], *, now: datetime) -> None:
    """Settle a failed or partial install attempt from inventory collected after
    it, before it is reported as final or retried. An item whose host is offline,
    or whose evidence is fresh but does not yet prove the fix (a kernel waiting
    for its reboot), costs no request and is marked so it goes to the back; only
    an item that needs a request counts against the limit, and one the limit
    leaves out stays first in line."""
    requests = 0
    for item in _least_recently_examined(db, rem.ITEM_FAILED):
        if rem.attempt_needs_evidence(db, item) is None:
            item.reconcile_checked_at = datetime.utcnow()
            continue
        system = db.query(System).filter(System.id == item.system_id).first()
        wanted = (
            system is not None
            and rem.evidence_is_stale(db, item)
            and rem.host_online(db, system)[0]
        )
        if wanted:
            if requests >= MAX_RECHECKS_PER_PASS:
                continue
            requests += 1
            report["rechecked"] += 1
            request_evidence(db, item.system_id)
        try:
            if rem.reconcile_attempt(db, item, now=now):
                report["reconciled_attempts"] = report.get("reconciled_attempts", 0) + 1
            item.reconcile_checked_at = datetime.utcnow()
            db.commit()
        except Exception as exc:  # pylint: disable=broad-except
            db.rollback()
            logger.warning(
                "remediation item %s attempt recheck failed: %s", item.id, exc
            )
            # A failing item is still marked, or it would hold the front forever.
            item.reconcile_checked_at = datetime.utcnow()
            db.commit()
    db.commit()


def reconcile(
    db: Session,
    *,
    now: Optional[datetime] = None,
    clock: Optional[Callable[[], datetime]] = None,
) -> Dict[str, Any]:
    """One idempotent pass over every active item.

    Safe to run from any number of workers and after any restart: advancing a
    plan, starting an execution and claiming a host each refuse a second
    attempt. The pass records why each unfinished item is waiting. ``clock``
    supplies the time sampled again for every batch and for every host just
    before it changes; it defaults to the real clock, and ``now`` only fixes the
    time of the pass-level decisions."""
    clock = clock or datetime.utcnow
    now = now or clock()
    begun = datetime.utcnow()
    report: Dict[str, Any] = {
        "advanced": 0,
        "started": 0,
        "dispatched_batches": 0,
        "reconciled_hosts": 0,
        "rechecked": 0,
    }
    rem.refresh_items(db)
    active = (
        db.query(PatchRemediationItem)
        .filter(PatchRemediationItem.status.in_(REMEDIATION_ACTIVE_STATUSES))
        .order_by(PatchRemediationItem.id)
        .all()
    )
    by_plan: Dict[int, List[PatchRemediationItem]] = {}
    for item in active:
        if item.plan_id is not None:
            by_plan.setdefault(item.plan_id, []).append(item)
    for plan_id, items in sorted(by_plan.items()):
        plan = db.query(PatchUpdatePlan).filter(PatchUpdatePlan.id == plan_id).first()
        if plan is None:
            continue
        try:
            _pass_over_plan(db, plan, items, report, now=now, clock=clock)
        except Exception as exc:  # pylint: disable=broad-except
            db.rollback()
            logger.warning("remediation plan %s pass failed: %s", plan_id, exc)
    _complete_drained(db, begun)
    rem.refresh_items(db)
    _scan_verifying(db, report)
    _scan_failed(db, report, now=now)
    return report


def _pass_over_plan(
    db: Session,
    plan: PatchUpdatePlan,
    items: List[PatchRemediationItem],
    report: Dict[str, Any],
    *,
    now: datetime,
    clock: Callable[[], datetime],
) -> None:
    """Take one plan as far as this pass may, counting what was done in
    ``report``."""
    running = _running_execution(db, plan)
    if running is not None:
        # Interrupted hosts are resolved for every plan, manual runs
        # and disabled rules included: evidence, not who started it,
        # decides what happened.
        report["reconciled_hosts"] += len(
            reconcile_interrupted(db, running, now=now, items=items)
        )
    if not all(rem.item_is_automatic(db, i) for i in items):
        # A rule behind this work was disabled or no longer dispatches:
        # nothing starts unattended, and the reason stays visible.
        if any(i.origin == "rule" for i in items):
            _waiting(
                db,
                [i for i in items if i.execution_id is None],
                "rule_not_dispatching",
                "a rule behind this work was disabled, changed to "
                "staging only or removed; an operator decides",
                resume="operator",
            )
        return
    _start_plan(db, plan, items, report, now=now)
    _continue_execution(db, plan, items, report, clock=clock)


def _start_plan(
    db: Session,
    plan: PatchUpdatePlan,
    items: List[PatchRemediationItem],
    report: Dict[str, Any],
    *,
    now: datetime,
) -> None:
    """Advance a draft plan of staged work, then start an approved plan that has
    no execution."""
    if plan.state == "draft" and all(i.status == rem.ITEM_STAGED for i in items):
        problem = advance_plan(db, plan, items)
        if problem:
            _defer(db, items, problem)
        else:
            report["advanced"] += 1
            db.refresh(plan)
    if (
        plan.state in ("approved", "scheduled")
        and not any(i.execution_id for i in items)
        and try_dispatch(db, plan, items, now=now).get("started")
    ):
        report["started"] += 1


def _continue_execution(
    db: Session,
    plan: PatchUpdatePlan,
    items: List[PatchRemediationItem],
    report: Dict[str, Any],
    *,
    clock: Callable[[], datetime],
) -> None:
    """Dispatch further batches of the plan's running execution."""
    running = _running_execution(db, plan)
    if running is None or running.state != executions.EXECUTION_STATE_RUNNING:
        return
    actor = rules.actor_for(db, rem.item_rules(db, items[0])[0])
    if actor is not None:
        result = drive_execution(
            db, running, actor, plan=plan, items=items, clock=clock
        )
        report["dispatched_batches"] += result["batches"]
