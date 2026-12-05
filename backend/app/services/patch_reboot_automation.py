"""The background worker that sends due reboots and verifies sent ones.

Every backend process runs the scheduler. One process per interval wins the
sweep, which picks the rows with work due and hands them to its own bounded
pool. Which process sweeps does not decide correctness: each row is sent or
verified only under an exclusive database claim and a conditional state change,
the same ones the API uses, so a second worker, a retried request or a restarted
process cannot act on a row twice.

Nothing the worker knows is held only in memory. A row handed to a pool that is
lost is found again by a later sweep. A process that stops during a send leaves
a ``rebooting`` row, which is verified from the host and never resent; one that
stops during a verification leaves a ``verifying`` row, which a later sweep
returns to ``rebooting``.

Sends are held to :mod:`patch_reboot_authority` with the limits that apply when
nobody is asking: they act for the operator who started the run and stop if that
person loses the role or scope.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Set

from sqlalchemy import func, or_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..db.models import (
    MaintenanceWindow,
    PatchRebootBatchControl,
    PatchRebootWorkerStatus,
    PatchUpdateExecution,
    PatchUpdateExecutionReboot,
)
from ..db.session import SessionLocal
from . import (
    patch_reboot_batch,
    patch_reboot_dispatch_service,
    patch_reboot_service,
    patch_reboot_settings,
    patch_reboot_verify_service,
)
from .direct_update_runner import BoundedRunner
from .patch_reboot_service import (
    REBOOT_DECISION_EVIDENCE_UNKNOWN,
    REBOOT_STATE_FAILED,
    REBOOT_STATE_PENDING,
    REBOOT_STATE_REBOOTING,
    REBOOT_STATE_SCHEDULED,
    REBOOT_STATE_VERIFYING,
    PatchUpdateRebootError,
    append_history,
    utc_iso,
)

logger = logging.getLogger(__name__)

# Health of the selection of due work.
STATUS_SWEEP = "sweep"
# Failures while handling individual rows.
STATUS_ROWS = "rows"

# Sweeps that may be missed before the worker is reported unhealthy.
MISSED_SWEEPS_ALLOWED = 3
# How far past its time a due reboot counts as overdue.
OVERDUE_SECONDS = 300


def _record_status(
    db: Session,
    name: str,
    *,
    now: datetime,
    started: bool = False,
    succeeded: bool = False,
    error: Optional[str] = None,
    report: Optional[Dict[str, Any]] = None,
) -> None:
    values: Dict[str, Any] = {"updated_at": now}
    if started:
        values["last_started_at"] = now
    if succeeded:
        values.update(last_succeeded_at=now, consecutive_failures=0)
    if report is not None:
        values["last_report"] = report
    if error is not None:
        values.update(last_failed_at=now, last_error=error)
    inserted = {"name": name, "created_at": now, **values}
    if error is not None:
        inserted["consecutive_failures"] = 1
        values["consecutive_failures"] = (
            PatchRebootWorkerStatus.consecutive_failures + 1
        )
    db.execute(
        pg_insert(PatchRebootWorkerStatus)
        .values(**inserted)
        .on_conflict_do_update(index_elements=["name"], set_=values)
    )
    db.commit()


def _due_filters(now: datetime):
    """What makes a row due for each kind of work."""
    retry_before = now - timedelta(seconds=patch_reboot_settings.HOLD_RETRY_SECONDS)
    send = (
        PatchUpdateExecutionReboot.state == REBOOT_STATE_SCHEDULED,
        PatchUpdateExecutionReboot.scheduled_for_at <= now,
        *patch_reboot_dispatch_service.sendable(),
        or_(
            PatchUpdateExecutionReboot.last_automation_at.is_(None),
            PatchUpdateExecutionReboot.last_automation_at <= retry_before,
        ),
    )
    verify = (
        PatchUpdateExecutionReboot.state == REBOOT_STATE_REBOOTING,
        *patch_reboot_verify_service.automatic_due(now),
    )
    return send, verify


def _due_ids(db: Session, filters, *, limit: int, exclude_held: bool) -> List[int]:
    query = db.query(PatchUpdateExecutionReboot.id).filter(*filters)
    if exclude_held:
        # A paused or canceled batch sends nothing, so its rows take no turns.
        held = db.query(PatchRebootBatchControl.execution_id).filter(
            PatchRebootBatchControl.state != patch_reboot_batch.BATCH_ACTIVE
        )
        query = query.filter(~PatchUpdateExecutionReboot.execution_id.in_(held))
    query = query.order_by(
        PatchUpdateExecutionReboot.last_automation_at.asc().nullsfirst(),
        PatchUpdateExecutionReboot.wave_index.asc(),
        PatchUpdateExecutionReboot.scheduled_for_at.asc().nullsfirst(),
        PatchUpdateExecutionReboot.id.asc(),
    )
    return [row_id for (row_id,) in query.limit(limit)]


def due_row_ids(db: Session, *, now: datetime) -> List[int]:
    """Rows with work due, verifications first: they free room for sends."""
    send, verify = _due_filters(now)
    limit = patch_reboot_settings.SWEEP_LIMIT
    return _due_ids(db, verify, limit=limit, exclude_held=False) + _due_ids(
        db, send, limit=limit, exclude_held=True
    )


def sweep(
    db: Session,
    schedule: Callable[[int], bool],
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Return abandoned verifications to the queue and hand every row with work
    due to ``schedule``."""
    now = now or datetime.utcnow()
    _record_status(db, STATUS_SWEEP, now=now, started=True)
    try:
        released = patch_reboot_verify_service.release_abandoned_claims(db)
        handed: List[int] = []
        deferred = 0
        for row_id in due_row_ids(db, now=now):
            # Stamped before the hand-over so the row is not stamped after its
            # work has already run.
            db.query(PatchUpdateExecutionReboot).filter(
                PatchUpdateExecutionReboot.id == row_id
            ).update(
                {PatchUpdateExecutionReboot.last_automation_at: now},
                synchronize_session=False,
            )
            db.commit()
            if schedule(row_id):
                handed.append(row_id)
            else:
                deferred += 1
        report = {
            "handed_over": len(handed),
            "deferred": deferred,
            "released_claims": released,
        }
        _record_status(db, STATUS_SWEEP, now=now, succeeded=True, report=report)
        return report
    except Exception as exc:
        db.rollback()
        _record_status(
            db, STATUS_SWEEP, now=now, error=f"{type(exc).__name__} during a sweep"
        )
        raise


def _roll_to_next_window(db: Session, row_id: int, *, now: datetime) -> None:
    """Move a reboot whose window has closed to the next opening, so its
    schedule says when it will next be considered."""
    from . import patch_remediation_service as remediation

    with patch_reboot_service.claim_reboot_row(row_id) as held:
        if not held:
            return
        row = db.get(PatchUpdateExecutionReboot, row_id)
        if row is None:
            return
        patch_reboot_batch.lock_execution(db, row.execution_id)
        db.refresh(row, with_for_update=True)
        window_id = row.reboot_window_id_snapshot
        window = db.get(MaintenanceWindow, window_id) if window_id else None
        if (
            window is None
            or row.state != REBOOT_STATE_SCHEDULED
            or row.started_at is not None
            # A time an operator moved ahead since the send was held stands.
            or row.scheduled_for_at is None
            or row.scheduled_for_at > now
            or remediation.window_decision(db, window_id, now=now)["state"] != "closed"
        ):
            db.rollback()
            return
        opening = patch_reboot_service.next_window_start(window, now=now)
        if opening is None:
            db.rollback()
            return
        previous = row.scheduled_for_at
        row.scheduled_for_at = opening
        row.last_automation_at = None
        append_history(
            row,
            "moved_to_next_window",
            at=now,
            old_state=row.state,
            actor_username=patch_reboot_dispatch_service.AUTOMATIC_ACTOR,
            details={
                "previous_scheduled_for_at": utc_iso(previous),
                "scheduled_for_at": utc_iso(opening),
            },
        )
        db.commit()


def process_row(
    db: Session,
    row_id: int,
    *,
    clock: Callable[[], datetime] = datetime.utcnow,
    dispatch_callable: Optional[Callable] = None,
    facts_callable: Optional[Callable] = None,
    health_check_callable: Optional[Callable] = None,
    evidence_runner: Optional[Callable] = None,
) -> None:
    """Do whatever one row has due. The callables replace the transports."""
    row = db.get(PatchUpdateExecutionReboot, row_id)
    if row is None:
        return
    execution = db.get(PatchUpdateExecution, row.execution_id)
    if row.state == REBOOT_STATE_REBOOTING:
        try:
            patch_reboot_verify_service.require_verify_phase(db, execution)
        except PatchUpdateRebootError:
            return
        request = patch_reboot_verify_service.build_verify_request(
            db,
            clock=clock,
            patient=True,
            health_check_callable=health_check_callable,
            automatic=True,
        )
        patch_reboot_verify_service.verify_reboot(db, row_id, request)
        return
    if row.state != REBOOT_STATE_SCHEDULED:
        return
    now = clock()
    if row.scheduled_for_at is None or row.scheduled_for_at > now:
        return
    request = patch_reboot_dispatch_service.build_send_request(
        db,
        sender_user_id=execution.started_by,
        clock=clock,
        dispatch_callable=dispatch_callable,
        facts_callable=facts_callable,
        evidence_runner=evidence_runner,
        automatic=True,
    )
    outcome = patch_reboot_dispatch_service.send_reboot(
        db, row_id, request, initial_state=execution.state
    )
    if outcome.hold is not None:
        _roll_to_next_window(db, row_id, now=clock())


def _run_row(row_id: int) -> None:
    db = SessionLocal()
    try:
        process_row(db, row_id)
    except Exception as exc:  # pylint: disable=broad-except
        logger.warning("reboot work for row %s failed: %s", row_id, type(exc).__name__)
        db.rollback()
        # The message is not stored: it can name hosts a reader may not see.
        _record_status(
            db,
            STATUS_ROWS,
            now=datetime.utcnow(),
            error=f"{type(exc).__name__} while handling reboot row {row_id}",
        )
    finally:
        db.close()


runner = BoundedRunner(
    _run_row,
    workers=patch_reboot_settings.WORKERS,
    limit=patch_reboot_settings.SWEEP_LIMIT * 2,
    name="reboot",
)


def run_sweep() -> None:
    """The scheduled job."""
    db = SessionLocal()
    try:
        sweep(db, runner.schedule)
    finally:
        db.close()


def _status_view(row: Optional[PatchRebootWorkerStatus]) -> Dict[str, Any]:
    return {
        "last_started_at": utc_iso(row.last_started_at) if row else None,
        "last_succeeded_at": utc_iso(row.last_succeeded_at) if row else None,
        "last_failed_at": utc_iso(row.last_failed_at) if row else None,
        "last_error": row.last_error if row else None,
        "consecutive_failures": row.consecutive_failures if row else 0,
        "last_report": (row.last_report or {}) if row else {},
    }


def _backlog(
    db: Session, scope: Optional[Set[int]], *, now: datetime
) -> Dict[str, Any]:
    reboot = PatchUpdateExecutionReboot

    def query(*filters):
        found = db.query(func.count(reboot.id)).filter(*filters)
        if scope is not None:
            found = found.filter(reboot.system_id_snapshot.in_(scope))
        return found.scalar() or 0

    due = (
        reboot.state == REBOOT_STATE_SCHEDULED,
        reboot.scheduled_for_at <= now,
        reboot.started_at.is_(None),
    )
    oldest = db.query(func.min(reboot.scheduled_for_at)).filter(*due)
    if scope is not None:
        oldest = oldest.filter(reboot.system_id_snapshot.in_(scope))
    _send, verify = _due_filters(now)
    paused = db.query(PatchRebootBatchControl.execution_id).filter(
        PatchRebootBatchControl.state == patch_reboot_batch.BATCH_PAUSED
    )
    if scope is not None:
        paused = paused.join(
            reboot, reboot.execution_id == PatchRebootBatchControl.execution_id
        ).filter(reboot.system_id_snapshot.in_(scope))
    return {
        "due": query(*due),
        "overdue": query(
            *due,
            reboot.scheduled_for_at <= now - timedelta(seconds=OVERDUE_SECONDS),
        ),
        "held": query(
            *due,
            reboot.decision_details.has_key(
                patch_reboot_dispatch_service.DISPATCH_HOLD_DETAIL_KEY
            ),
        ),
        "oldest_due_at": utc_iso(oldest.scalar()),
        "rebooting": query(
            reboot.state.in_((REBOOT_STATE_REBOOTING, REBOOT_STATE_VERIFYING))
        ),
        "verification_due": query(*verify),
        "failed": query(reboot.state == REBOOT_STATE_FAILED),
        "awaiting_evidence": query(
            reboot.state == REBOOT_STATE_PENDING,
            reboot.decision_code == REBOOT_DECISION_EVIDENCE_UNKNOWN,
        ),
        "paused_batches": paused.distinct().count(),
    }


def health(
    db: Session, scope: Optional[Set[int]], *, now: Optional[datetime] = None
) -> Dict[str, Any]:
    """Whether the worker is sweeping, and what waits for it among the hosts in
    ``scope`` (``None`` for all)."""
    now = now or datetime.utcnow()
    rows = {r.name: r for r in db.query(PatchRebootWorkerStatus).populate_existing()}
    swept = rows.get(STATUS_SWEEP)
    interval = patch_reboot_settings.SWEEP_SECONDS
    healthy = bool(
        swept is not None
        and swept.last_succeeded_at is not None
        and now - swept.last_succeeded_at
        <= timedelta(seconds=interval * MISSED_SWEEPS_ALLOWED)
    )
    return {
        "healthy": healthy,
        "checked_at": utc_iso(now),
        "sweep_interval_seconds": interval,
        "verify_grace_seconds": patch_reboot_settings.grace_seconds(),
        "verify_timeout_seconds": patch_reboot_settings.timeout_seconds(),
        "sweep": _status_view(swept),
        "row_failures": _status_view(rows.get(STATUS_ROWS)),
        "backlog": _backlog(db, scope, now=now),
    }
