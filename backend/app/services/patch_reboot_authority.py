"""Whether a queued reboot may be sent now.

A queued reboot carries the authority of the approved plan it came from, for the
host, the policy and the reboot window that plan covered. Nothing here grants a
new one. Every send, whether the background worker or an operator asks for it,
passes the same checks against current state:

* the batch is neither paused nor canceled;
* the plan was not withdrawn, and its approval still stands where one is
  required;
* the host finished its package work, the queue row records a known need for
  the reboot, and no other work on the host is under way;
* the person the send acts for is still an operator with scope over the host;
* the policy that applies to the host is still the plan's, with the same reboot
  behavior and window;
* the reboot window is the one the approval of the plan covers, defined as it
  was then, enabled and open. A direct update's approval is its confirmation.

The background worker is held to more: it sends nothing for a canceled or paused
run, for a queue whose last reconcile failed, or for a rule whose operator
withdrew it.

There is no override. A reboot outside these bounds, or whose coverage cannot be
established from what was recorded at approval, needs a new approved plan.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Callable, Dict, Optional

from sqlalchemy.orm import Session

from ..db.models import (
    PatchRemediationItem,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionReboot,
    PatchUpdatePlan,
    System,
)
from . import patch_reboot_batch, patch_reboot_service
from .patch_reboot_service import (
    REBOOT_DECISION_HOST_FACT_REBOOT_REQUIRED,
    REBOOT_DECISION_POLICY_ALWAYS,
    REBOOT_POLICY_ALWAYS,
    REBOOT_POLICY_IF_REQUIRED,
    REBOOT_STATE_REBOOTING,
    REBOOT_STATE_VERIFYING,
)

# The decisions that establish a reboot is wanted, by reboot policy.
_SENDABLE_DECISIONS = {
    REBOOT_POLICY_ALWAYS: REBOOT_DECISION_POLICY_ALWAYS,
    REBOOT_POLICY_IF_REQUIRED: REBOOT_DECISION_HOST_FACT_REBOOT_REQUIRED,
}


def _hold(code: str, message: str) -> Dict[str, Any]:
    return {"code": code, "message": message}


def _plan(db: Session, execution: PatchUpdateExecution) -> Optional[PatchUpdatePlan]:
    return (
        db.query(PatchUpdatePlan)
        .filter(PatchUpdatePlan.id == execution.plan_id)
        .populate_existing()
        .first()
    )


def window_to_approve(db: Session, plan: PatchUpdatePlan) -> Optional[Dict[str, Any]]:
    """The reboot window, by id and definition, that approving ``plan`` now would
    cover, or ``None`` when the plan has none."""
    from . import direct_update_service

    window_id = (plan.policy_snapshot or {}).get("reboot_window_id")
    if plan.reboot_window_id is not None and not direct_update_service.is_direct_plan(
        plan
    ):
        window_id = plan.reboot_window_id
    if isinstance(window_id, bool) or not isinstance(window_id, int):
        return None
    return direct_update_service.window_definition(db, window_id)


def approved_window(plan: Optional[PatchUpdatePlan]) -> Optional[Dict[str, Any]]:
    """The reboot window the approval of ``plan`` covers, or ``None`` when no
    complete record of it exists."""
    from . import direct_update_service

    if plan is None:
        return None
    if direct_update_service.is_direct_plan(plan):
        scope = plan.request_snapshot[direct_update_service.SCOPE_KIND]
        record = (scope.get("windows") or {}).get("reboot")
    else:
        record = plan.approval_reboot_window
    if not isinstance(record, dict) or not {"id", "enabled", "schedule"} <= set(record):
        return None
    return record


def _coverage_hold(
    plan: PatchUpdatePlan, row: PatchUpdateExecutionReboot
) -> Optional[Dict]:
    """Whether the approval can be shown to cover the window of this row."""
    if row.reboot_window_id_snapshot is None:
        return _hold("reboot_window_unset", "the run has no reboot window")
    approved = approved_window(plan)
    if approved is None:
        return _hold(
            "reboot_window_unapproved",
            "the approval of this plan has no complete record of its reboot "
            "window, so the reboot needs a new approved plan",
        )
    if approved["id"] != row.reboot_window_id_snapshot:
        return _hold(
            "reboot_window_unapproved",
            "the approval of this plan covers another reboot window, so the "
            "reboot needs a new approved plan",
        )
    return None


def _plan_hold(db: Session, plan: Optional[PatchUpdatePlan]) -> Optional[Dict]:
    from . import patch_update_plan_service as plans

    if plan is None:
        return _hold("plan_missing", "the plan that authorized this reboot is gone")
    if plan.state in (plans.PLAN_STATE_SUPERSEDED, plans.PLAN_STATE_CANCELED):
        return _hold(
            "plan_withdrawn",
            f"the plan that authorized this reboot is {plan.state}",
        )
    if (plan.policy_snapshot or {}).get("requires_approval"):
        approval = plans.get_plan_approval(db, plan)
        if approval is None or approval.get("status") != "approved":
            return _hold(
                "plan_approval_missing",
                "the policy requires approval and the plan has none that stands",
            )
    return None


def _decision_hold(
    db: Session, execution: PatchUpdateExecution, row: PatchUpdateExecutionReboot
) -> Optional[Dict]:
    expected = _SENDABLE_DECISIONS.get(row.reboot_policy_snapshot)
    if expected is None or row.reboot_policy_snapshot != (
        execution.policy_snapshot or {}
    ).get("reboot_policy"):
        return _hold(
            "reboot_policy_invalid",
            "the queued reboot does not rest on a valid reboot policy",
        )
    if row.decision_code != expected:
        return _hold(
            "reboot_decision_invalid",
            "the queue does not record a known need for this reboot",
        )
    state = (
        db.query(PatchUpdateExecutionHost.state)
        .filter(PatchUpdateExecutionHost.id == row.execution_host_id)
        .scalar()
    )
    if state != "succeeded":
        return _hold("host_not_succeeded", "the host did not complete its package work")
    return None


def _host_work_hold(db: Session, row: PatchUpdateExecutionReboot) -> Optional[Dict]:
    from . import direct_update_service

    if row.system_id_snapshot is None:
        return None
    if direct_update_service.unresolved_send(db, row.system_id_snapshot):
        return _hold(
            "package_work_unresolved",
            "a package command sent to this host has no result yet, so the "
            "host is not rebooted",
        )
    if (
        db.query(PatchUpdateExecutionHost.id)
        .filter(
            PatchUpdateExecutionHost.system_id_snapshot == row.system_id_snapshot,
            PatchUpdateExecutionHost.state == "running",
        )
        .first()
        is not None
    ):
        return _hold("package_work_running", "package work is running on the host")
    if (
        db.query(PatchUpdateExecutionReboot.id)
        .filter(
            PatchUpdateExecutionReboot.id != row.id,
            PatchUpdateExecutionReboot.system_id_snapshot == row.system_id_snapshot,
            PatchUpdateExecutionReboot.state.in_(
                (REBOOT_STATE_REBOOTING, REBOOT_STATE_VERIFYING)
            ),
        )
        .first()
        is not None
    ):
        return _hold(
            "host_reboot_in_progress",
            "another reboot of this host has not been verified yet",
        )
    return None


def _policy_and_window_hold(
    db: Session,
    execution: PatchUpdateExecution,
    plan: PatchUpdatePlan,
    row: PatchUpdateExecutionReboot,
    *,
    now: datetime,
    host_exists: bool,
) -> Optional[Dict]:
    from . import direct_update_service, patch_policy_service
    from . import patch_remediation_service as remediation

    frozen_policy = execution.policy_snapshot or {}
    if host_exists:
        try:
            policy, _kind = patch_policy_service.resolve_effective_policy(
                db, row.system_id_snapshot
            )
        except patch_policy_service.EffectivePolicyConflict:
            policy = None
        if policy is not None:
            db.refresh(policy)
        if (
            policy is None
            or policy.id != plan.policy_id
            or not policy.enabled
            or policy.reboot_policy != frozen_policy.get("reboot_policy")
            or policy.reboot_window_id != frozen_policy.get("reboot_window_id")
        ):
            return _hold(
                "reboot_policy_changed",
                "the patch policy that authorized this reboot changed or no "
                "longer applies, so it is not sent",
            )
    held = _coverage_hold(plan, row)
    if held is not None:
        return held
    window_id = row.reboot_window_id_snapshot
    decision = remediation.window_decision(db, window_id, now=now)
    if decision["state"] != "open":
        return _hold("reboot_window_" + decision["state"], decision["message"])
    if direct_update_service.window_definition(db, window_id) != approved_window(plan):
        return _hold(
            "reboot_window_changed",
            "the reboot window changed since the plan was approved, so the reboot "
            "needs a new approved plan",
        )
    return None


def _unattended_hold(
    db: Session,
    execution: PatchUpdateExecution,
    plan: PatchUpdatePlan,
) -> Optional[Dict]:
    """The further limits on a reboot nobody is asking for right now."""
    from . import patch_remediation_service as remediation

    if execution.state in ("canceled", "paused"):
        return _hold(
            "execution_" + execution.state,
            f"the execution is {execution.state}, so its reboots wait for an operator",
        )
    if patch_reboot_service.reconciliation_failed(execution):
        return _hold(
            "reboot_reconcile_failed",
            "the last reboot queue reconcile failed; reconcile the queue",
        )
    items = (
        db.query(PatchRemediationItem)
        .filter(
            PatchRemediationItem.plan_id == plan.id,
            PatchRemediationItem.origin == "rule",
        )
        .all()
    )
    for item in items:
        rules = remediation.item_rules(db, item)
        if len(rules) != len(set(item.rule_ids or [])) or not all(
            r.enabled for r in rules
        ):
            return _hold(
                "remediation_rule_withdrawn",
                "a remediation rule behind this run was disabled or removed",
            )
    return None


def _phase_hold(
    db: Session, execution: PatchUpdateExecution, row: PatchUpdateExecutionReboot
) -> Optional[Dict]:
    """Whether the run has got far enough to reboot this host: it has ended, or
    the whole wave of this host has finished. One host that succeeded is not
    enough while others of its wave are still waiting or running."""
    from . import patch_reboot_dispatch_service

    try:
        waves = patch_reboot_dispatch_service.require_send_phase(db, execution)
    except patch_reboot_service.PatchUpdateRebootError as exc:
        return _hold("reboot_phase_not_ready", str(exc))
    if waves is not None and row.wave_index not in waves:
        return _hold(
            "reboot_wave_incomplete",
            "the wave of this host has not finished, so it is not rebooted yet",
        )
    return None


def send_hold(
    db: Session,
    execution: PatchUpdateExecution,
    row: PatchUpdateExecutionReboot,
    *,
    now: datetime,
    sender_user_id: Optional[int],
    automatic: bool = False,
) -> Optional[Dict[str, Any]]:
    """Why ``row`` may not be sent at ``now``, or ``None``. ``sender_user_id``
    is the person the send acts for: the operator asking for it, or for the
    background worker the operator who started the run."""
    from . import direct_update_service
    from . import patch_remediation_rules_service as rules

    batch = patch_reboot_batch.send_hold(db, execution.id)
    if batch is not None:
        return batch
    plan = _plan(db, execution)
    held = _plan_hold(db, plan)
    if held is not None:
        return held
    if automatic:
        held = _unattended_hold(db, execution, plan)
        if held is not None:
            return held
    held = _phase_hold(db, execution, row)
    if held is not None:
        return held
    held = _decision_hold(db, execution, row)
    if held is not None:
        return held
    # A host that is gone has no scope or policy to judge: nothing can be sent
    # to it, and the send records that.
    exists = system_exists(db, row.system_id_snapshot)
    problem = rules.user_authority_problem(
        db, sender_user_id, {row.system_id_snapshot} if exists else set()
    )
    if problem is not None:
        return _hold("actor_authority", problem)
    held = _host_work_hold(db, row)
    if held is not None:
        return held
    if direct_update_service.is_direct_plan(plan):
        held = direct_update_service.reboot_hold(
            db, execution, row, now=now, sender_user_id=sender_user_id
        )
        # The row must also name the window that confirmation covers.
        return held or _coverage_hold(plan, row)
    return _policy_and_window_hold(
        db, execution, plan, row, now=now, host_exists=exists
    )


def window_gate(
    db: Session, execution: PatchUpdateExecution, row: PatchUpdateExecutionReboot
) -> Callable[[datetime], Optional[Dict[str, Any]]]:
    """Read the reboot window now and return a judgement of the instant of the
    send that reads nothing more."""
    from . import direct_update_service

    if direct_update_service.is_direct_execution(db, execution):
        return direct_update_service.reboot_window_gate(db, execution)
    # pylint: disable-next=protected-access
    judge = direct_update_service._opening_judgement(
        db, [row.reboot_window_id_snapshot]
    )
    unset = row.reboot_window_id_snapshot is None

    def closed(moment: datetime) -> Optional[Dict[str, Any]]:
        if not unset and judge(moment) is None:
            return None
        return _hold(
            "reboot_window_closed",
            "the reboot window closed before the reboot was sent",
        )

    return closed


def system_exists(db: Session, system_id: Optional[int]) -> bool:
    """Whether the host a row names is still managed."""
    return (
        system_id is not None
        and db.query(System.id).filter(System.id == system_id).first() is not None
    )
