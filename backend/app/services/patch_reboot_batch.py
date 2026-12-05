"""Pause, resume and cancellation of one execution's pending reboots.

An execution with no control row is active. A batch is paused by an operator or
by the reboot failure threshold, and resumed only by an operator. Cancellation
is final: every reboot not yet sent is dropped and no later one is taken in.
Nothing here touches a reboot that has been sent; it is still verified.

Every change is stored together with its audit event.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..db.models import (
    PatchRebootBatchControl,
    PatchUpdateExecution,
    PatchUpdateExecutionReboot,
)
from . import audit_event_service, patch_scope
from .patch_reboot_service import (
    REBOOT_DECISION_OPERATOR_CANCELED,
    REBOOT_STATE_FAILED,
    REBOOT_STATE_HEALTHY,
    REBOOT_STATE_PENDING,
    REBOOT_STATE_REBOOTING,
    REBOOT_STATE_SCHEDULED,
    REBOOT_STATE_SKIPPED,
    REBOOT_STATE_VERIFYING,
    PatchUpdateRebootError,
    append_history,
    utc_iso,
)

BATCH_ACTIVE = "active"
BATCH_PAUSED = "paused"
BATCH_CANCELED = "canceled"

SOURCE_OPERATOR = "operator"
SOURCE_THRESHOLD = "threshold"

HOLD_BATCH_PAUSED = "reboot_batch_paused"
HOLD_BATCH_CANCELED = "reboot_batch_canceled"
HOLD_THRESHOLD_PAUSED = "reboot_failure_threshold_exceeded"

AUDIT_BATCH_PAUSED = "patch_update_execution_reboot.batch_paused"
AUDIT_BATCH_RESUMED = "patch_update_execution_reboot.batch_resumed"
AUDIT_BATCH_CANCELED = "patch_update_execution_reboot.batch_canceled"

UNSENT_ACTIVE_STATES = (REBOOT_STATE_PENDING, REBOOT_STATE_SCHEDULED)
_ATTEMPTED_STATES = (
    REBOOT_STATE_REBOOTING,
    REBOOT_STATE_VERIFYING,
    REBOOT_STATE_HEALTHY,
    REBOOT_STATE_FAILED,
)


def control_for(db: Session, execution_id: int) -> Optional[PatchRebootBatchControl]:
    return (
        db.query(PatchRebootBatchControl)
        .filter(PatchRebootBatchControl.execution_id == execution_id)
        .populate_existing()
        .first()
    )


def state_of(control: Optional[PatchRebootBatchControl]) -> str:
    return control.state if control is not None else BATCH_ACTIVE


def view(control: Optional[PatchRebootBatchControl]) -> Dict[str, Any]:
    """The batch as the read surfaces report it."""
    if control is None:
        return {
            "state": BATCH_ACTIVE,
            "source": None,
            "reason": None,
            "actor_username": None,
            "changed_at": None,
            "threshold": None,
        }
    return {
        "state": control.state,
        "source": control.source,
        "reason": control.reason,
        "actor_username": control.actor_username,
        "changed_at": utc_iso(control.changed_at),
        "threshold": (control.details or {}).get("threshold"),
    }


def send_hold(db: Session, execution_id: int) -> Optional[Dict[str, Any]]:
    """Why the batch as a whole may not send, or ``None``."""
    control = control_for(db, execution_id)
    state = state_of(control)
    if state == BATCH_CANCELED:
        return {
            "code": HOLD_BATCH_CANCELED,
            "message": "the reboot batch was canceled",
        }
    if state != BATCH_PAUSED:
        return None
    if control.source == SOURCE_THRESHOLD:
        return {"code": HOLD_THRESHOLD_PAUSED, "message": control.reason}
    return {
        "code": HOLD_BATCH_PAUSED,
        "message": f"the reboot batch is paused: {control.reason}",
    }


def lock_execution(db: Session, execution_id: int) -> PatchUpdateExecution:
    """Hold the execution until the caller's transaction ends, which orders
    sends, pauses and cancellations of its reboots."""
    execution = (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.id == execution_id)
        .with_for_update(key_share=True)
        .populate_existing()
        .first()
    )
    if execution is None:
        raise PatchUpdateRebootError(
            f"patch update execution id={execution_id} not found"
        )
    return execution


def _upsert(
    db: Session,
    execution_id: int,
    *,
    state: str,
    source: str,
    reason: str,
    actor_user_id: Optional[int],
    actor_username: Optional[str],
    now: datetime,
) -> PatchRebootBatchControl:
    values = {
        "state": state,
        "source": source,
        "reason": reason,
        "actor_user_id": actor_user_id,
        "actor_username": actor_username,
        "changed_at": now,
        "updated_at": now,
    }
    db.execute(
        pg_insert(PatchRebootBatchControl)
        .values(execution_id=execution_id, created_at=now, **values)
        .on_conflict_do_update(index_elements=["execution_id"], set_=values)
    )
    return control_for(db, execution_id)


def _audit(
    db: Session,
    action: str,
    execution: PatchUpdateExecution,
    *,
    actor_user_id: Optional[int],
    actor_username: Optional[str],
    actor_ip: Optional[str],
    context: Dict[str, Any],
) -> None:
    """Write the event and commit it with the change it describes."""
    audit_event_service.emit(
        db,
        action=action,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        target_kind="patch_update_execution",
        target_id=str(execution.id),
        context={"execution_id": execution.id, "plan_id": execution.plan_id, **context},
        related_system_ids=patch_scope.execution_target_system_ids(db, execution.id),
    )


def pause(
    db: Session,
    execution_id: int,
    *,
    reason: str,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str] = None,
    now: Optional[datetime] = None,
) -> PatchRebootBatchControl:
    """Stop sending this execution's reboots until an operator resumes."""
    now = now or datetime.utcnow()
    execution = lock_execution(db, execution_id)
    control = control_for(db, execution_id)
    old = state_of(control)
    if old == BATCH_CANCELED:
        db.rollback()
        raise PatchUpdateRebootError("a canceled reboot batch cannot be paused")
    if old == BATCH_PAUSED and control.source == SOURCE_OPERATOR:
        db.rollback()
        return control_for(db, execution_id)
    control = _upsert(
        db,
        execution_id,
        state=BATCH_PAUSED,
        source=SOURCE_OPERATOR,
        reason=reason,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        now=now,
    )
    _audit(
        db,
        AUDIT_BATCH_PAUSED,
        execution,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        context={
            "old_state": old,
            "new_state": BATCH_PAUSED,
            "source": SOURCE_OPERATOR,
            "reason": reason,
            "changed_at": utc_iso(now),
        },
    )
    return control_for(db, execution_id)


def _attempt(row: PatchUpdateExecutionReboot) -> List[int]:
    """Which attempt of a row a verdict belongs to. Sending it again or
    verifying it again makes a new one."""
    return [row.attempt_count, row.verification_attempt_count]


def resume(
    db: Session,
    execution_id: int,
    *,
    reason: str,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str] = None,
    now: Optional[datetime] = None,
) -> PatchRebootBatchControl:
    """Allow sending again. The verdicts reached so far are accepted: the
    threshold counts only attempts made after this, including a later send or
    verification of a row whose earlier failure was accepted."""
    now = now or datetime.utcnow()
    execution = lock_execution(db, execution_id)
    control = control_for(db, execution_id)
    old = state_of(control)
    if old != BATCH_PAUSED:
        db.rollback()
        raise PatchUpdateRebootError(
            f"only a paused reboot batch can be resumed; this one is {old}"
        )
    attempts = {
        row.id: _attempt(row)
        for row in db.query(PatchUpdateExecutionReboot)
        .filter(
            PatchUpdateExecutionReboot.execution_id == execution_id,
            PatchUpdateExecutionReboot.state.in_(
                (REBOOT_STATE_FAILED, REBOOT_STATE_HEALTHY)
            ),
        )
        .populate_existing()
    }
    accepted = sorted(attempts)
    control.state = BATCH_ACTIVE
    control.source = SOURCE_OPERATOR
    control.reason = reason
    control.actor_user_id = actor_user_id
    control.actor_username = actor_username
    control.changed_at = now
    control.acknowledged_attempts = {
        str(row_id): attempt for row_id, attempt in attempts.items()
    }
    control.details = {}
    _audit(
        db,
        AUDIT_BATCH_RESUMED,
        execution,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        context={
            "old_state": old,
            "new_state": BATCH_ACTIVE,
            "reason": reason,
            "accepted_reboot_ids": accepted,
            "changed_at": utc_iso(now),
        },
    )
    return control_for(db, execution_id)


def _drop(
    row: PatchUpdateExecutionReboot,
    *,
    now: datetime,
    actor_user_id: Optional[int],
    actor_username: Optional[str],
    reason: str,
) -> str:
    old = row.state
    row.state = REBOOT_STATE_SKIPPED
    row.scheduled_for_at = None
    row.completed_at = now
    row.decision_details = {
        **(row.decision_details or {}),
        "operator": {
            "decision_before": row.decision_code,
            "reason": reason,
            "actor_username": actor_username,
            "at": utc_iso(now),
        },
    }
    row.decision_code = REBOOT_DECISION_OPERATOR_CANCELED
    append_history(
        row,
        "batch_canceled",
        at=now,
        old_state=old,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        reason=reason,
    )
    return old


def cancel(
    db: Session,
    execution_id: int,
    *,
    reason: str,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str] = None,
    now: Optional[datetime] = None,
) -> PatchRebootBatchControl:
    """Drop every reboot not yet sent, for good."""
    now = now or datetime.utcnow()
    execution = lock_execution(db, execution_id)
    old = state_of(control_for(db, execution_id))
    if old == BATCH_CANCELED:
        db.rollback()
        return control_for(db, execution_id)
    rows: List[PatchUpdateExecutionReboot] = (
        db.query(PatchUpdateExecutionReboot)
        .filter(
            PatchUpdateExecutionReboot.execution_id == execution_id,
            PatchUpdateExecutionReboot.state.in_(UNSENT_ACTIVE_STATES),
            PatchUpdateExecutionReboot.started_at.is_(None),
        )
        .order_by(PatchUpdateExecutionReboot.id)
        .with_for_update()
        .populate_existing()
        .all()
    )
    dropped = []
    for row in rows:
        old_state = _drop(
            row,
            now=now,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            reason=reason,
        )
        dropped.append(
            {
                "reboot_id": row.id,
                "system_id": row.system_id_snapshot,
                "old_state": old_state,
                "new_state": row.state,
            }
        )
    _upsert(
        db,
        execution_id,
        state=BATCH_CANCELED,
        source=SOURCE_OPERATOR,
        reason=reason,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        now=now,
    )
    _audit(
        db,
        AUDIT_BATCH_CANCELED,
        execution,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        context={
            "old_state": old,
            "new_state": BATCH_CANCELED,
            "reason": reason,
            "dropped": dropped,
            "changed_at": utc_iso(now),
        },
    )
    return control_for(db, execution_id)


def apply_cancellation(
    db: Session,
    execution_id: int,
    rows: List[PatchUpdateExecutionReboot],
    *,
    now: datetime,
) -> None:
    """Drop reboots a reconcile added to a batch that was already canceled. The
    caller commits."""
    control = control_for(db, execution_id)
    if state_of(control) != BATCH_CANCELED:
        return
    for row in rows:
        if row.state in UNSENT_ACTIVE_STATES and row.started_at is None:
            _drop(
                row,
                now=now,
                actor_user_id=control.actor_user_id,
                actor_username=control.actor_username,
                reason=control.reason,
            )
    db.flush()


def threshold_breach(
    db: Session, execution: PatchUpdateExecution
) -> Optional[Dict[str, Any]]:
    """Whether the failures of this execution's reboots, taken together and
    leaving out the attempts accepted at the last resume, exceed its failure
    threshold."""
    threshold = execution.failure_threshold_percent
    if threshold is None or not 0 <= threshold <= 100:
        return None
    control = control_for(db, execution.id)
    accepted = (control.acknowledged_attempts or {}) if control else {}
    states = [
        row.state
        for row in db.query(
            PatchUpdateExecutionReboot.id,
            PatchUpdateExecutionReboot.state,
            PatchUpdateExecutionReboot.attempt_count,
            PatchUpdateExecutionReboot.verification_attempt_count,
        ).filter(
            PatchUpdateExecutionReboot.execution_id == execution.id,
            PatchUpdateExecutionReboot.state.in_(_ATTEMPTED_STATES),
        )
        if accepted.get(str(row.id)) != _attempt(row)
    ]
    failed = sum(1 for state in states if state == REBOOT_STATE_FAILED)
    if not failed:
        return None
    percent = (failed * 100) // len(states)
    if percent <= threshold:
        return None
    return {
        "code": HOLD_THRESHOLD_PAUSED,
        "failure_threshold_percent": threshold,
        "failed_count": failed,
        "attempted_count": len(states),
        "observed_failure_percent": percent,
    }


def commit_failure(
    db: Session, execution: PatchUpdateExecution, *, now: datetime
) -> Optional[Dict[str, Any]]:
    """Commit a reboot that has just failed together with the pause it calls
    for, and return the threshold breach, if any.

    The caller took :func:`lock_execution` before changing the row and still
    holds it. The failure, the pause and the pause's audit event are one
    transaction: no other reboot of the execution can be claimed between them,
    and a process that stops first leaves none of them, with the row still to be
    verified. A batch already paused or canceled is left as it is.
    """
    db.flush()
    breach = threshold_breach(db, execution)
    old = state_of(control_for(db, execution.id))
    if breach is None or old != BATCH_ACTIVE:
        db.commit()
        return breach
    reason = (
        f"{breach['failed_count']} of {breach['attempted_count']} reboots failed, "
        f"above the {breach['failure_threshold_percent']}% threshold"
    )
    control = _upsert(
        db,
        execution.id,
        state=BATCH_PAUSED,
        source=SOURCE_THRESHOLD,
        reason=reason,
        actor_user_id=None,
        actor_username=None,
        now=now,
    )
    control.details = {"threshold": breach}
    db.flush()
    _audit(
        db,
        AUDIT_BATCH_PAUSED,
        execution,
        actor_user_id=None,
        actor_username=None,
        actor_ip=None,
        context={
            "old_state": old,
            "new_state": BATCH_PAUSED,
            "source": SOURCE_THRESHOLD,
            "reason": reason,
            "threshold": breach,
            "changed_at": utc_iso(now),
        },
    )
    return breach
