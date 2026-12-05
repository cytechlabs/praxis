"""What an operator may do to one queued reboot.

Each control accepts only the states listed for it and works under the row's
exclusive claim, so it cannot interleave with a send or a verification. None of
them widens what the approved plan covers: sending goes through the same checks
as every other send, and there is no force option.

Every override is stored with its audit event, which records the person, the
reason, the old and new state, the host and the time. The row keeps the same in
its history.

=====================  ==========================================  =========
Control                Accepts                                     Leaves
=====================  ==========================================  =========
send now               unsent ``scheduled`` or ``pending``         sent
skip                   unsent ``scheduled`` or ``pending``         skipped
reschedule             unsent ``scheduled`` or ``pending``         scheduled
verify now             ``rebooting``                               verdict
retry verification     ``failed`` after a send                     rebooting
reset                  ``failed`` with proof of no reboot          scheduled
re-check evidence      ``pending`` with unknown evidence           decided
acknowledge            ``failed``, or ``pending`` unknown          unchanged
=====================  ==========================================  =========
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Generator, List, Optional

from sqlalchemy.orm import Session

from ..db.models import MaintenanceWindow, PatchUpdateExecutionReboot, System
from . import (
    audit_event_service,
    patch_reboot_batch,
    patch_reboot_dispatch_service,
    patch_reboot_service,
    patch_reboot_settings,
    patch_reboot_verify_service,
    reboot_evidence_service,
)
from .patch_reboot_service import (
    REBOOT_DECISION_EVIDENCE_UNKNOWN,
    REBOOT_DECISION_OPERATOR_SKIPPED,
    REBOOT_STATE_FAILED,
    REBOOT_STATE_PENDING,
    REBOOT_STATE_REBOOTING,
    REBOOT_STATE_SCHEDULED,
    REBOOT_STATE_SKIPPED,
    SCHEDULING_OUTCOME_SCHEDULED,
    PatchUpdateRebootError,
    append_history,
    utc_iso,
)

ACTION_DISPATCH = "dispatch"
ACTION_SKIP = "skip"
ACTION_RESCHEDULE = "reschedule"
ACTION_VERIFY = "verify"
ACTION_RETRY_VERIFICATION = "retry_verification"
ACTION_RESET = "reset"
ACTION_RECHECK_EVIDENCE = "recheck_evidence"
ACTION_ACKNOWLEDGE = "acknowledge"

AUDIT_PREFIX = "patch_update_execution_reboot."
AUDIT_ACTIONS = {
    ACTION_DISPATCH: AUDIT_PREFIX + "send_requested",
    ACTION_SKIP: AUDIT_PREFIX + "skipped_by_operator",
    ACTION_RESCHEDULE: AUDIT_PREFIX + "rescheduled",
    ACTION_VERIFY: AUDIT_PREFIX + "verification_requested",
    ACTION_RETRY_VERIFICATION: AUDIT_PREFIX + "verification_retried",
    ACTION_RESET: AUDIT_PREFIX + "reset",
    ACTION_RECHECK_EVIDENCE: AUDIT_PREFIX + "evidence_rechecked",
    ACTION_ACKNOWLEDGE: AUDIT_PREFIX + "acknowledged",
}

# Exit signals that say the command was refused or no session was opened, so no
# time has to pass before an unchanged boot can be trusted.
_REFUSED_SIGNALS = (
    patch_reboot_dispatch_service.EXIT_SIGNAL_NON_ZERO,
    patch_reboot_dispatch_service.EXIT_SIGNAL_TRANSPORT_UNAVAILABLE,
)

ACKNOWLEDGEMENT_KEY = patch_reboot_service.ACKNOWLEDGEMENT_DETAIL_KEY


@dataclass
class Operator:
    user_id: int
    username: Optional[str] = None
    ip: Optional[str] = None


@dataclass
class ActionResult:
    action: str
    reboot_id: int
    state: str
    # Why nothing was sent, when a send was asked for and held.
    hold: Optional[Dict[str, Any]] = None


def _unsent(row: PatchUpdateExecutionReboot) -> bool:
    return (
        row.started_at is None and row.state in patch_reboot_batch.UNSENT_ACTIVE_STATES
    )


def _unknown_evidence(row: PatchUpdateExecutionReboot) -> bool:
    return (
        row.state == REBOOT_STATE_PENDING
        and row.decision_code == REBOOT_DECISION_EVIDENCE_UNKNOWN
    )


def available_actions(
    row: PatchUpdateExecutionReboot,
    *,
    execution_state: str,
    batch_state: str,
) -> List[str]:
    """The controls that fit the row as it is. A control offered here may still
    be refused, or its send held, by a check made when it is used."""
    open_run = (
        execution_state == "running"
        or execution_state in patch_reboot_service.TERMINAL_EXECUTION_STATES
    )
    verifiable = open_run or execution_state == "paused"
    actions: List[str] = []
    if _unsent(row):
        if _unknown_evidence(row):
            actions += [ACTION_RECHECK_EVIDENCE, ACTION_ACKNOWLEDGE]
        else:
            if open_run and batch_state == patch_reboot_batch.BATCH_ACTIVE:
                actions.append(ACTION_DISPATCH)
            actions.append(ACTION_RESCHEDULE)
        actions.append(ACTION_SKIP)
    elif row.state == REBOOT_STATE_REBOOTING and verifiable:
        actions.append(ACTION_VERIFY)
    elif row.state == REBOOT_STATE_FAILED:
        if row.started_at is not None and verifiable:
            actions.append(ACTION_RETRY_VERIFICATION)
        if open_run and batch_state != patch_reboot_batch.BATCH_CANCELED:
            actions.append(ACTION_RESET)
        actions.append(ACTION_ACKNOWLEDGE)
    return actions


def _load(db: Session, execution_id: int, reboot_id: int) -> PatchUpdateExecutionReboot:
    row = (
        db.query(PatchUpdateExecutionReboot)
        .filter(
            PatchUpdateExecutionReboot.id == reboot_id,
            PatchUpdateExecutionReboot.execution_id == execution_id,
        )
        .populate_existing()
        .first()
    )
    if row is None:
        raise PatchUpdateRebootError(
            f"reboot id={reboot_id} of execution id={execution_id} not found"
        )
    return row


@contextlib.contextmanager
def _claimed(
    db: Session, execution_id: int, reboot_id: int
) -> Generator[PatchUpdateExecutionReboot, None, None]:
    _load(db, execution_id, reboot_id)
    with patch_reboot_service.claim_reboot_row(reboot_id) as held:
        if not held:
            raise PatchUpdateRebootError(
                "this reboot is being sent or verified right now; try again shortly"
            )
        try:
            yield _load(db, execution_id, reboot_id)
        except Exception:
            db.rollback()
            raise


def _lock(db: Session, row: PatchUpdateExecutionReboot) -> None:
    """Order the change after any send, cancellation or reconcile under way."""
    patch_reboot_batch.lock_execution(db, row.execution_id)
    db.refresh(row, with_for_update=True)


def _require(row: PatchUpdateExecutionReboot, action: str, fits: bool) -> None:
    if not fits:
        sent = "sent" if row.started_at is not None else "not sent"
        raise PatchUpdateRebootError(
            f"{action.replace('_', ' ')} does not apply to a reboot that is "
            f"{row.state} and {sent}"
        )


def _audit(
    db: Session,
    action: str,
    row: PatchUpdateExecutionReboot,
    operator: Operator,
    *,
    reason: Optional[str],
    old_state: str,
    at: datetime,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """Commit the change together with the event that records it."""
    audit_event_service.emit(
        db,
        action=AUDIT_ACTIONS[action],
        actor_user_id=operator.user_id,
        actor_username=operator.username,
        actor_ip=operator.ip,
        target_system_id=row.system_id_snapshot,
        target_kind="patch_update_execution_reboot",
        target_id=str(row.id),
        context={
            "execution_id": row.execution_id,
            "execution_host_id": row.execution_host_id,
            "plan_id": row.plan_id_snapshot,
            "system_id": row.system_id_snapshot,
            "system_hostname": row.system_hostname_snapshot,
            "reason": reason,
            "old_state": old_state,
            "new_state": row.state,
            "scheduled_for_at": utc_iso(row.scheduled_for_at),
            "at": utc_iso(at),
            **(details or {}),
        },
    )


def _change(
    db: Session,
    action: str,
    row: PatchUpdateExecutionReboot,
    operator: Operator,
    *,
    reason: Optional[str],
    old_state: str,
    at: datetime,
    details: Optional[Dict[str, Any]] = None,
) -> ActionResult:
    append_history(
        row,
        action,
        at=at,
        old_state=old_state,
        actor_user_id=operator.user_id,
        actor_username=operator.username,
        reason=reason,
        details=details,
    )
    result = ActionResult(action=action, reboot_id=row.id, state=row.state)
    _audit(
        db,
        action,
        row,
        operator,
        reason=reason,
        old_state=old_state,
        at=at,
        details=details,
    )
    return result


def _without_hold(details: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        key: value
        for key, value in (details or {}).items()
        if key != patch_reboot_dispatch_service.DISPATCH_HOLD_DETAIL_KEY
    }


def _continue_run(db: Session, row: PatchUpdateExecutionReboot) -> None:
    """Let a direct update that was waiting on this reboot go on."""
    from . import direct_update_service

    direct_update_service.reboots_verified(db, row.execution)


def dispatch_now(
    db: Session,
    execution_id: int,
    reboot_id: int,
    operator: Operator,
    *,
    reason: str,
    clock: Callable[[], datetime] = datetime.utcnow,
    **seams: Any,
) -> ActionResult:
    """Send one unsent reboot without waiting for its scheduled time. Its
    window must be open, like every other send. ``seams`` are the transport
    overrides of :func:`patch_reboot_dispatch_service.build_send_request`."""
    row = _load(db, execution_id, reboot_id)
    _require(row, ACTION_DISPATCH, _unsent(row) and not _unknown_evidence(row))
    execution = row.execution
    waves = patch_reboot_dispatch_service.require_send_phase(db, execution)
    if waves is not None and row.wave_index not in waves:
        raise PatchUpdateRebootError("the wave of this host has not finished")
    old_state, initial_state = row.state, execution.state
    # The request is recorded before anything is sent.
    _audit(
        db,
        ACTION_DISPATCH,
        row,
        operator,
        reason=reason,
        old_state=old_state,
        at=clock(),
    )
    request = patch_reboot_dispatch_service.build_send_request(
        db,
        sender_user_id=operator.user_id,
        clock=clock,
        actor_user_id=operator.user_id,
        actor_username=operator.username,
        actor_ip=operator.ip,
        reason=reason,
        **seams,
    )
    outcome = patch_reboot_dispatch_service.send_reboot(
        db,
        reboot_id,
        request,
        initial_state=initial_state,
        send_now=True,
    )
    if outcome.sent is None and outcome.hold is None:
        raise PatchUpdateRebootError(
            "this reboot is being handled by another request; reload and try again"
        )
    with _claimed(db, execution_id, reboot_id) as row:
        _lock(db, row)
        append_history(
            row,
            ACTION_DISPATCH,
            at=clock(),
            old_state=old_state,
            actor_user_id=operator.user_id,
            actor_username=operator.username,
            reason=reason,
            details={"held": outcome.hold["code"]} if outcome.hold else None,
        )
        db.commit()
        return ActionResult(
            action=ACTION_DISPATCH,
            reboot_id=reboot_id,
            state=row.state,
            hold=outcome.hold,
        )


def skip(
    db: Session,
    execution_id: int,
    reboot_id: int,
    operator: Operator,
    *,
    reason: str,
    now: Optional[datetime] = None,
) -> ActionResult:
    """Decide that this host is not rebooted. Later waves no longer wait for
    it."""
    now = now or datetime.utcnow()
    with _claimed(db, execution_id, reboot_id) as row:
        _lock(db, row)
        _require(row, ACTION_SKIP, _unsent(row))
        old_state, old_decision = row.state, row.decision_code
        row.state = REBOOT_STATE_SKIPPED
        row.decision_details = {
            **_without_hold(row.decision_details),
            "operator": {
                "decision_before": old_decision,
                "reason": reason,
                "actor_username": operator.username,
                "at": utc_iso(now),
            },
        }
        row.decision_code = REBOOT_DECISION_OPERATOR_SKIPPED
        row.scheduled_for_at = None
        row.completed_at = now
        result = _change(
            db,
            ACTION_SKIP,
            row,
            operator,
            reason=reason,
            old_state=old_state,
            at=now,
            details={"decision_before": old_decision},
        )
    _continue_run(db, _load(db, execution_id, reboot_id))
    return result


def _naive_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def reschedule(
    db: Session,
    execution_id: int,
    reboot_id: int,
    operator: Operator,
    *,
    reason: str,
    scheduled_for_at: datetime,
    now: Optional[datetime] = None,
) -> ActionResult:
    """Move an unsent reboot to another time inside its reboot window. A time
    without an offset is UTC."""
    from . import patch_remediation_service as remediation

    now = now or datetime.utcnow()
    target = _naive_utc(scheduled_for_at).replace(microsecond=0)
    if target <= now:
        raise PatchUpdateRebootError("the new time must be in the future")
    with _claimed(db, execution_id, reboot_id) as row:
        _lock(db, row)
        _require(row, ACTION_RESCHEDULE, _unsent(row) and not _unknown_evidence(row))
        window_id = row.reboot_window_id_snapshot
        if window_id is None:
            raise PatchUpdateRebootError("the run has no reboot window")
        decision = remediation.window_decision(db, window_id, now=target)
        if decision["state"] != "open":
            raise PatchUpdateRebootError(
                f"the reboot window is not open at {utc_iso(target)}: "
                f"{decision['message']}"
            )
        old_state, old_time = row.state, row.scheduled_for_at
        row.state = REBOOT_STATE_SCHEDULED
        row.scheduled_for_at = target
        row.last_automation_at = None
        row.decision_details = {
            **_without_hold(row.decision_details),
            "scheduling": {
                "outcome": SCHEDULING_OUTCOME_SCHEDULED,
                "evaluated_at": utc_iso(now),
                "set_by": operator.username,
            },
        }
        return _change(
            db,
            ACTION_RESCHEDULE,
            row,
            operator,
            reason=reason,
            old_state=old_state,
            at=now,
            details={
                "previous_scheduled_for_at": utc_iso(old_time),
                "scheduled_for_at": utc_iso(target),
            },
        )


def verify_now(
    db: Session,
    execution_id: int,
    reboot_id: int,
    operator: Operator,
    *,
    reason: Optional[str] = None,
    clock: Callable[[], datetime] = datetime.utcnow,
    health_check_callable: Optional[Callable] = None,
) -> ActionResult:
    """Ask a rebooting host now. Before the row's deadline an unproven answer
    leaves it ``rebooting``."""
    row = _load(db, execution_id, reboot_id)
    _require(row, ACTION_VERIFY, row.state == REBOOT_STATE_REBOOTING)
    patch_reboot_verify_service.require_verify_phase(db, row.execution)
    old_state = row.state
    _audit(
        db,
        ACTION_VERIFY,
        row,
        operator,
        reason=reason,
        old_state=old_state,
        at=clock(),
    )
    request = patch_reboot_verify_service.build_verify_request(
        db,
        clock=clock,
        patient=True,
        health_check_callable=health_check_callable,
        actor_user_id=operator.user_id,
        actor_username=operator.username,
        actor_ip=operator.ip,
    )
    outcome = patch_reboot_verify_service.verify_reboot(db, reboot_id, request)
    if outcome is None:
        raise PatchUpdateRebootError(
            "this reboot is being handled by another request; reload and try again"
        )
    return ActionResult(
        action=ACTION_VERIFY, reboot_id=reboot_id, state=outcome.host.state
    )


def _later_send(db: Session, row: PatchUpdateExecutionReboot) -> bool:
    return (
        db.query(PatchUpdateExecutionReboot.id)
        .filter(
            PatchUpdateExecutionReboot.id != row.id,
            PatchUpdateExecutionReboot.system_id_snapshot == row.system_id_snapshot,
            PatchUpdateExecutionReboot.started_at > row.started_at,
        )
        .first()
        is not None
    )


def retry_verification(
    db: Session,
    execution_id: int,
    reboot_id: int,
    operator: Operator,
    *,
    reason: str,
    now: Optional[datetime] = None,
) -> ActionResult:
    """Give a sent reboot that failed another verification period. Nothing is
    sent."""
    now = now or datetime.utcnow()
    with _claimed(db, execution_id, reboot_id) as row:
        _lock(db, row)
        _require(
            row,
            ACTION_RETRY_VERIFICATION,
            row.state == REBOOT_STATE_FAILED and row.started_at is not None,
        )
        patch_reboot_verify_service.require_verify_phase(db, row.execution)
        if _later_send(db, row):
            raise PatchUpdateRebootError(
                "this host was sent a later reboot, so its current boot cannot "
                "prove this one"
            )
        old_state = row.state
        previous = (row.verification_details or {}).get("reason")
        row.state = REBOOT_STATE_REBOOTING
        row.verified_at = None
        row.completed_at = None
        row.next_verification_at = now
        row.last_automation_at = None
        row.verification_deadline_at = now + timedelta(
            seconds=patch_reboot_settings.timeout_seconds()
        )
        return _change(
            db,
            ACTION_RETRY_VERIFICATION,
            row,
            operator,
            reason=reason,
            old_state=old_state,
            at=now,
            details={"previous_reason": previous},
        )


def _require_proof_of_no_reboot(
    db: Session,
    row: PatchUpdateExecutionReboot,
    *,
    now: datetime,
    facts_callable: Callable,
) -> Dict[str, Any]:
    """A reboot that was sent is only queued again once the host itself shows it
    never happened."""
    if (
        row.exit_signal_kind not in _REFUSED_SIGNALS
        and (now - row.started_at).total_seconds()
        < patch_reboot_settings.RESEND_SETTLE_SECONDS
    ):
        raise PatchUpdateRebootError(
            "this reboot may still happen; wait until "
            f"{patch_reboot_settings.RESEND_SETTLE_SECONDS // 60} minutes have "
            "passed since it was sent"
        )
    system = (
        db.query(System).filter(System.id == row.system_id_snapshot).first()
        if row.system_id_snapshot is not None
        else None
    )
    if system is None:
        raise PatchUpdateRebootError("the host is no longer managed")
    pre = (row.dispatch_details or {}).get("pre_reboot_facts") or {}
    sent_at = row.started_at
    post = facts_callable(db, system)
    if post is None:
        raise PatchUpdateRebootError(
            "the host's current facts could not be collected, so it is not known "
            "whether it rebooted"
        )
    if not patch_reboot_verify_service.proves_not_rebooted(pre, post, sent_at=sent_at):
        raise PatchUpdateRebootError(
            "the host does not show that it is still on the boot from before the "
            "send, so the reboot is not queued again; retry verification instead"
        )
    return post


def _next_time(
    db: Session, row: PatchUpdateExecutionReboot, *, now: datetime
) -> Optional[datetime]:
    """Now when the row's window is open, otherwise its next opening."""
    from . import patch_remediation_service as remediation

    window_id = row.reboot_window_id_snapshot
    if window_id is None:
        return None
    if remediation.window_decision(db, window_id, now=now)["state"] == "open":
        return now
    window = (
        db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window_id).first()
    )
    return (
        patch_reboot_service.next_window_start(window, now=now)
        if window is not None
        else None
    )


def _queue_again(
    db: Session, row: PatchUpdateExecutionReboot, *, now: datetime
) -> None:
    when = _next_time(db, row, now=now)
    row.state = REBOOT_STATE_SCHEDULED if when is not None else REBOOT_STATE_PENDING
    row.scheduled_for_at = when
    row.last_automation_at = None
    row.decision_details = {
        **_without_hold(row.decision_details),
        "scheduling": {
            "outcome": (
                SCHEDULING_OUTCOME_SCHEDULED if when is not None else "window_unusable"
            ),
            "evaluated_at": utc_iso(now),
        },
    }


def reset(
    db: Session,
    execution_id: int,
    reboot_id: int,
    operator: Operator,
    *,
    reason: str,
    now: Optional[datetime] = None,
    facts_callable: Optional[Callable] = None,
) -> ActionResult:
    """Queue a failed reboot again. If it was sent, the host must first show
    that it never rebooted."""
    now = now or datetime.utcnow()
    facts_callable = facts_callable or patch_reboot_dispatch_service.collect_fresh_facts
    with _claimed(db, execution_id, reboot_id) as row:
        _require(row, ACTION_RESET, row.state == REBOOT_STATE_FAILED)
        patch_reboot_dispatch_service.require_send_phase(db, row.execution)
        control = patch_reboot_batch.control_for(db, execution_id)
        if patch_reboot_batch.state_of(control) == patch_reboot_batch.BATCH_CANCELED:
            raise PatchUpdateRebootError("the reboot batch was canceled")
        proof = None
        if row.started_at is not None:
            proof = _require_proof_of_no_reboot(
                db, row, now=now, facts_callable=facts_callable
            )
            row = _load(db, execution_id, reboot_id)
        _lock(db, row)
        _require(row, ACTION_RESET, row.state == REBOOT_STATE_FAILED)
        old_state = row.state
        previous = {
            "sent_at": utc_iso(row.started_at),
            "exit_signal_kind": row.exit_signal_kind,
            "dispatch_error": (row.dispatch_details or {}).get("error"),
            "verification_reason": (row.verification_details or {}).get("reason"),
            "host_evidence": proof,
        }
        row.started_at = None
        row.completed_at = None
        row.verified_at = None
        row.verification_deadline_at = None
        row.next_verification_at = None
        row.transport_kind = None
        row.command_snapshot = None
        row.exit_signal_kind = None
        row.dispatch_details = {}
        row.verification_details = {}
        _queue_again(db, row, now=now)
        return _change(
            db,
            ACTION_RESET,
            row,
            operator,
            reason=reason,
            old_state=old_state,
            at=now,
            details={"previous_attempt": previous},
        )


def recheck_evidence(
    db: Session,
    execution_id: int,
    reboot_id: int,
    operator: Operator,
    *,
    reason: Optional[str] = None,
    now: Optional[datetime] = None,
    evidence_runner: Optional[reboot_evidence_service.ProbeRunner] = None,
) -> ActionResult:
    """Ask a host again whether it needs the reboot. Only a conclusive answer
    changes anything."""
    now = now or datetime.utcnow()
    with _claimed(db, execution_id, reboot_id) as row:
        _require(row, ACTION_RECHECK_EVIDENCE, _unsent(row) and _unknown_evidence(row))
        system = (
            db.query(System).filter(System.id == row.system_id_snapshot).first()
            if row.system_id_snapshot is not None
            else None
        )
        if system is None:
            raise PatchUpdateRebootError("the host is no longer managed")
        evidence = reboot_evidence_service.collect(
            db,
            system,
            runner=evidence_runner or reboot_evidence_service.dispatch_runner(db),
            now=now,
        )
        row = _load(db, execution_id, reboot_id)
        _lock(db, row)
        _require(row, ACTION_RECHECK_EVIDENCE, _unsent(row) and _unknown_evidence(row))
        old_state = row.state
        patch_reboot_dispatch_service.apply_evidence(db, row, evidence, now=now)
        if evidence.is_conclusive and evidence.value is True:
            patch_reboot_service.schedule_next_opening(db, row, now=now)
        return _change(
            db,
            ACTION_RECHECK_EVIDENCE,
            row,
            operator,
            reason=reason,
            old_state=old_state,
            at=now,
            details={
                "evidence_outcome": evidence.outcome,
                "reboot_required": evidence.value if evidence.is_conclusive else None,
                "decision_code": row.decision_code,
            },
        )


def acknowledge(
    db: Session,
    execution_id: int,
    reboot_id: int,
    operator: Operator,
    *,
    reason: str,
    now: Optional[datetime] = None,
) -> ActionResult:
    """Record that a person has seen a reboot that needs attention. It changes
    neither the state nor what later waves wait for."""
    now = now or datetime.utcnow()
    with _claimed(db, execution_id, reboot_id) as row:
        _lock(db, row)
        _require(
            row,
            ACTION_ACKNOWLEDGE,
            row.state == REBOOT_STATE_FAILED or _unknown_evidence(row),
        )
        row.decision_details = {
            **(row.decision_details or {}),
            ACKNOWLEDGEMENT_KEY: {
                "state": row.state,
                "reason": reason,
                "actor_user_id": operator.user_id,
                "actor_username": operator.username,
                "at": utc_iso(now),
            },
        }
        return _change(
            db,
            ACTION_ACKNOWLEDGE,
            row,
            operator,
            reason=reason,
            old_state=row.state,
            at=now,
        )


def row_view(
    row: PatchUpdateExecutionReboot,
    *,
    execution_state: str,
    batch_state: str,
    batch_hold: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """One queue row as the API reports it. Times are absolute UTC."""
    details = dict(row.decision_details or {})
    # Only a reboot still waiting to be sent is held. Nothing is attempted for a
    # paused batch, so what an earlier attempt found is not why it waits now.
    hold = None
    if _unsent(row):
        hold = batch_hold or details.get(
            patch_reboot_dispatch_service.DISPATCH_HOLD_DETAIL_KEY
        )
    return {
        "id": row.id,
        "execution_id": row.execution_id,
        "execution_host_id": row.execution_host_id,
        "plan_id_snapshot": row.plan_id_snapshot,
        "system_id_snapshot": row.system_id_snapshot,
        "system_hostname_snapshot": row.system_hostname_snapshot,
        "wave_index": row.wave_index,
        "state": row.state,
        "reboot_policy_snapshot": row.reboot_policy_snapshot,
        "reboot_window_id_snapshot": row.reboot_window_id_snapshot,
        "reboot_required_fact": row.reboot_required_fact,
        "decision_code": row.decision_code,
        "decision_details": details,
        "scheduled_for_at": utc_iso(row.scheduled_for_at),
        "started_at": utc_iso(row.started_at),
        "completed_at": utc_iso(row.completed_at),
        "transport_kind": row.transport_kind,
        "command_snapshot": row.command_snapshot,
        "exit_signal_kind": row.exit_signal_kind,
        "dispatch_details": dict(row.dispatch_details or {}),
        "verified_at": utc_iso(row.verified_at),
        "verification_details": dict(row.verification_details or {}),
        "attempt_count": row.attempt_count,
        "verification_attempt_count": row.verification_attempt_count,
        "next_verification_at": utc_iso(row.next_verification_at),
        "verification_deadline_at": utc_iso(row.verification_deadline_at),
        "hold": hold,
        "acknowledgement": details.get(ACKNOWLEDGEMENT_KEY),
        "history": list(row.history or []),
        "available_actions": available_actions(
            row, execution_state=execution_state, batch_state=batch_state
        ),
        "created_at": utc_iso(row.created_at),
        "updated_at": utc_iso(row.updated_at),
    }


def row_views(
    db: Session,
    rows: List[PatchUpdateExecutionReboot],
    execution_states: Dict[int, str],
) -> List[Dict[str, Any]]:
    batches = {
        execution_id: (
            patch_reboot_batch.state_of(
                patch_reboot_batch.control_for(db, execution_id)
            ),
            patch_reboot_batch.send_hold(db, execution_id),
        )
        for execution_id in {row.execution_id for row in rows}
    }
    return [
        row_view(
            row,
            execution_state=execution_states[row.execution_id],
            batch_state=batches[row.execution_id][0],
            batch_hold=batches[row.execution_id][1],
        )
        for row in rows
    ]


def queue_view(db: Session, execution_id: int) -> Dict[str, Any]:
    """The reboot queue of one execution with its batch state."""
    execution, rows, summary = patch_reboot_service.get_reboot_queue(db, execution_id)
    return {
        "execution_id": execution.id,
        "execution_state": execution.state,
        "plan_id": execution.plan_id,
        "summary": summary,
        "rows": row_views(db, rows, {execution.id: execution.state}),
        "batch": patch_reboot_batch.view(
            patch_reboot_batch.control_for(db, execution_id)
        ),
    }
