"""Patch reboot verification service.

Proves from the host itself whether a sent reboot happened. A ``rebooting`` row
is claimed as ``verifying``, probed over SSH, and ends ``healthy`` or
``failed`` with a structured reason. :func:`verify_reboot` is the only path by
which a row is judged.

Health probe (SSH only; replaced by a fake in tests):

1. **Reachability** - a benign ``true`` command confirms the host accepts SSH
   sessions again.
2. **Reboot evidence** - the host's facts are collected afresh and compared
   with the facts recorded just before the send. A different running kernel,
   an uptime counter that restarted, or a boot that began after the send are
   proof. Reachability alone never is, and a missing baseline can prove
   nothing.

The background worker and the per-host control verify patiently: until the
row's deadline, an unreachable host or one that does not yet show a new boot
returns the row to ``rebooting`` and is asked again. The batch endpoint judges
each due row once, as it always has.

The background worker takes its claim only once the grace period and the stored
retry time have passed. An operator may ask sooner.

Verifying only reads the host. A row left ``verifying`` by a process that
stopped is returned to ``rebooting`` and verified again; nothing is resent.

Audit events: ``patch_update_execution_reboot.verification_passed`` and
``.verification_failed``, via ``safe_emit`` after the row is committed.

Terminal failures count against the execution's failure threshold; exceeding it
pauses the reboot batch, in the transaction that records the failure.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from sqlalchemy import or_
from sqlalchemy.orm import Session

from ..db.models import PatchUpdateExecution, PatchUpdateExecutionReboot, System
from . import (
    notification_events,
    patch_reboot_batch,
    patch_reboot_service,
    patch_reboot_settings,
    transport_control,
)
from .audit_event_service import safe_emit
from .patch_execution_dispatch_service import _run_async_from_sync
from .patch_reboot_dispatch_service import (
    AUDIT_REBOOT_VERIFICATION_FAILED,
    AUDIT_REBOOT_VERIFICATION_PASSED,
    AUTOMATIC_ACTOR,
    TRIGGER_AUTOMATIC,
    TRIGGER_OPERATOR,
    collect_fresh_facts,
)
from .patch_reboot_service import (
    REBOOT_STATE_FAILED,
    REBOOT_STATE_HEALTHY,
    REBOOT_STATE_REBOOTING,
    REBOOT_STATE_VERIFYING,
    PatchUpdateRebootError,
    append_history,
    utc_iso,
)
from .transport import TransportError
from .transport.ssh import SSHTransport

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Verification reason vocabulary (mirrors the values the service
# writes into ``verification_details.reason``).
# ---------------------------------------------------------------------------

VERIFY_REASON_REACHABILITY_FAILED = "reachability_failed"
VERIFY_REASON_NO_REBOOT_EVIDENCE = "no_reboot_evidence"
VERIFY_REASON_PROBE_TIMEOUT = "probe_timeout"
VERIFY_REASON_TRANSPORT_ERROR = "transport_error"
VERIFY_REASON_SYSTEM_DELETED = "system_deleted"
VERIFY_REASON_UPTIME_RESET = "uptime_reset"
VERIFY_REASON_KERNEL_CHANGED = "kernel_changed"
VERIFY_REASON_BOOT_TIME_CHANGED = "boot_time_changed"
# Without facts from before the send there is nothing to compare against, so the
# row cannot be proven healthy.
VERIFY_REASON_NO_BASELINE = "no_baseline"

# Failures that a host still on its way back can produce.
RETRYABLE_REASONS = frozenset(
    {
        VERIFY_REASON_REACHABILITY_FAILED,
        VERIFY_REASON_NO_REBOOT_EVIDENCE,
        VERIFY_REASON_PROBE_TIMEOUT,
        VERIFY_REASON_TRANSPORT_ERROR,
    }
)

# Two estimates of when one boot began agree to within this, allowing for the
# time a facts collection takes.
BOOT_ESTIMATE_TOLERANCE_SECONDS = 60


PAUSE_REASON_REBOOT_VERIFY_THRESHOLD_EXCEEDED = (
    "reboot_verify_failure_threshold_exceeded"
)


# ---------------------------------------------------------------------------
# Probe seam — tests pass a fake to avoid real SSH.
# ---------------------------------------------------------------------------


@dataclass
class RebootHealthProbeResult:
    """Outcome of one SSH-only reboot health probe.

    ``reachable`` indicates the SSH session reached the host and
    returned a benign command (i.e. ``transport.run_command(["true"])``
    succeeded). ``post_reboot_facts`` carries the fresh facts the
    verifier compares against the pre-reboot snapshot; the dict
    keys match :func:`patch_reboot_dispatch_service.collect_fresh_facts`.
    A probe that hit the host but couldn't refresh facts returns
    ``reachable=True`` with ``post_reboot_facts={}``.

    ``reason`` carries a structured failure code when ``reachable``
    is False; ``error`` carries the underlying error message for
    operator-UI display.
    """

    reachable: bool
    post_reboot_facts: Dict[str, Any] = field(default_factory=dict)
    reason: Optional[str] = None
    error: Optional[str] = None
    attempts: int = 1


# Sync callable: takes (System ORM row, pre_reboot_facts dict) and
# returns a ``RebootHealthProbeResult``. Tests pass fakes; the
# default implementation bridges to the async SSH transport.
RebootHealthProbeCallable = Callable[[System, Dict[str, Any]], RebootHealthProbeResult]


def default_reboot_health_probe(
    db: Session, system: System, pre_reboot_facts: Dict[str, Any]
) -> RebootHealthProbeResult:
    """Default reboot health probe. SSH-only by spec lock.

    Runs ``true`` over SSH to confirm reachability, then collects the
    host's facts over SSH so uptime and kernel are compared against the
    pre-reboot baseline as they are now. Stored facts are never used: a
    reachable host whose facts cannot be collected yields none, which
    verifies as no reboot evidence. This never goes through the generic
    transport factory: agent reboot verification is not supported.
    """
    from .ssh_service import SSHService

    async def _run() -> RebootHealthProbeResult:
        ssh_service = SSHService(db)
        try:
            await asyncio.to_thread(lambda: ssh_service.get_connection(system.id))
        except Exception as exc:  # pylint: disable=broad-except
            ssh_service.close_all_connections()
            return RebootHealthProbeResult(
                reachable=False,
                reason=VERIFY_REASON_REACHABILITY_FAILED,
                error=str(exc),
            )

        transport = SSHTransport(system, ssh_service)
        try:
            try:
                await asyncio.wait_for(
                    transport.run_command(
                        ["true"], timeout_seconds=transport_control.REBOOT_SECONDS
                    ),
                    transport_control.REBOOT_SECONDS,
                )
            except asyncio.TimeoutError as exc:
                # Closing the connection releases the thread still reading it.
                ssh_service.close_all_connections()
                return RebootHealthProbeResult(
                    reachable=False,
                    reason=VERIFY_REASON_PROBE_TIMEOUT,
                    error=str(exc) or "no answer within the time limit",
                )
            except TransportError as exc:
                return RebootHealthProbeResult(
                    reachable=False,
                    reason=VERIFY_REASON_TRANSPORT_ERROR,
                    error=str(exc),
                )

            return RebootHealthProbeResult(reachable=True)
        finally:
            ssh_service.close_all_connections()

    # Reuse PRA-171's sync↔async bridge.
    result = _run_async_from_sync(_run())
    if result.reachable:
        facts = collect_fresh_facts(db, system)
        if facts is None:
            result.error = "the host's facts could not be collected"
        else:
            result.post_reboot_facts = facts
    return result


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------


@dataclass
class RebootVerifyHostOutcome:
    """One per-row outcome inside a verify-due batch result."""

    execution_reboot_id: int
    execution_host_id: int
    system_id: Optional[int]
    state: str  # ``healthy`` on success; ``failed`` on verification failure
    reason: Optional[str] = None


@dataclass
class RebootVerifyBatchSummary:
    """Result of one ``POST /reboots/verify-due`` invocation."""

    execution_id: int
    verified_count: int = 0
    succeeded_count: int = 0
    failed_count: int = 0
    not_due_count: int = 0
    no_due: bool = False
    pause_reason: Optional[str] = None
    threshold_pause: Optional[Dict[str, Any]] = None
    host_outcomes: List[RebootVerifyHostOutcome] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Evidence evaluation
# ---------------------------------------------------------------------------


def _boot_instant(facts: Optional[Dict[str, Any]]) -> Optional[datetime]:
    """When the boot a facts reading describes began, in naive UTC."""
    if not facts:
        return None
    uptime, collected = facts.get("uptime_seconds"), facts.get("collected_at")
    if not isinstance(uptime, int) or not isinstance(collected, str):
        return None
    try:
        at = datetime.fromisoformat(collected.replace("Z", "+00:00"))
    except ValueError:
        return None
    if at.tzinfo is not None:
        at = at.astimezone(timezone.utc).replace(tzinfo=None)
    return at - timedelta(seconds=uptime)


def proves_not_rebooted(
    pre: Optional[Dict[str, Any]],
    post: Optional[Dict[str, Any]],
    *,
    sent_at: datetime,
) -> bool:
    """Whether ``post`` shows that the host is still on the boot ``pre`` was read
    from: the same kernel, and a boot that began before the send."""
    before, after = _boot_instant(pre), _boot_instant(post)
    if before is None or after is None:
        return False
    if (pre or {}).get("kernel_version") != (post or {}).get("kernel_version"):
        return False
    return (
        after < sent_at
        and post["uptime_seconds"] >= pre["uptime_seconds"]
        and abs((after - before).total_seconds()) <= BOOT_ESTIMATE_TOLERANCE_SECONDS
    )


def _evaluate_reboot_evidence(
    pre: Dict[str, Any],
    post: Dict[str, Any],
    sent_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Compare pre- and post-reboot fact snapshots.

    Returns a dict with at minimum ``rebooted`` (bool) and
    ``reason`` (code). Reboot evidence requires PROOF — not just
    reachability:

    * ``uptime_seconds`` reset: post < pre indicates the uptime
      counter restarted (i.e. host rebooted).
    * ``kernel_version`` changed: the host loaded a different
      kernel, which only happens on reboot.

    Absent baseline (no pre-reboot facts captured) → returns
    ``rebooted=False`` with ``no_baseline`` reason. PRA-172
    Slice 4a: reachability alone is NOT proof of
    reboot — a host that never actually rebooted would still
    accept SSH sessions, so without a baseline to compare we
    cannot mark the row ``healthy``. The verifier records the
    missing-baseline gap as a structured failure so operators
    can investigate / re-establish the facts baseline.

    Missing post-reboot facts despite a baseline → returns
    ``rebooted=False`` with ``no_reboot_evidence``.
    """
    pre_uptime = _fact(pre, "uptime_seconds")
    pre_kernel = _fact(pre, "kernel_version")
    post_uptime = _fact(post, "uptime_seconds")
    post_kernel = _fact(post, "kernel_version")
    rebooted, reason = _judge_reboot(pre, post, sent_at)
    return {
        "rebooted": rebooted,
        "reason": reason,
        "pre_uptime_seconds": pre_uptime,
        "post_uptime_seconds": post_uptime,
        "pre_kernel_version": pre_kernel,
        "post_kernel_version": post_kernel,
    }


def _fact(facts: Optional[Dict[str, Any]], key: str) -> Any:
    return facts.get(key) if facts else None


def _judge_reboot(
    pre: Dict[str, Any],
    post: Dict[str, Any],
    sent_at: Optional[datetime],
) -> Tuple[bool, str]:
    """Whether the snapshots prove a reboot, and the reason code. The first
    kind of proof that holds names the reason."""
    pre_uptime = _fact(pre, "uptime_seconds")
    pre_kernel = _fact(pre, "kernel_version")

    # No baseline at all: structured failure. Reachability alone
    # is not proof of reboot.
    if not pre or (pre_uptime is None and pre_kernel is None):
        return False, VERIFY_REASON_NO_BASELINE

    # Baseline present but post-reboot facts missing entirely.
    if not post:
        return False, VERIFY_REASON_NO_REBOOT_EVIDENCE

    # Kernel change is unambiguous reboot evidence.
    if _kernel_changed(pre_kernel, post.get("kernel_version")):
        return True, VERIFY_REASON_KERNEL_CHANGED

    # Uptime reset: post < pre means the counter restarted.
    if _uptime_reset(pre_uptime, post.get("uptime_seconds")):
        return True, VERIFY_REASON_UPTIME_RESET

    # A host that had been up only briefly can pass its old uptime before it is
    # asked. Its boot still began later than the one before the send.
    if _boot_began_after_send(pre, post, sent_at):
        return True, VERIFY_REASON_BOOT_TIME_CHANGED

    # No evidence the host rebooted.
    return False, VERIFY_REASON_NO_REBOOT_EVIDENCE


def _kernel_changed(before: Any, after: Any) -> bool:
    return bool(
        before
        and after
        and isinstance(before, str)
        and isinstance(after, str)
        and before != after
    )


def _uptime_reset(before: Any, after: Any) -> bool:
    return isinstance(before, int) and isinstance(after, int) and after < before


def _boot_began_after_send(
    pre: Dict[str, Any], post: Dict[str, Any], sent_at: Optional[datetime]
) -> bool:
    before, after = _boot_instant(pre), _boot_instant(post)
    return (
        sent_at is not None
        and before is not None
        and after is not None
        and (after - before).total_seconds() > BOOT_ESTIMATE_TOLERANCE_SECONDS
        and after >= sent_at
    )


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


def _emit_audit(
    *,
    action: str,
    row: PatchUpdateExecutionReboot,
    actor_user_id: Optional[int],
    actor_username: Optional[str],
    actor_ip: Optional[str],
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    context: Dict[str, Any] = {
        "execution_id": row.execution_id,
        "execution_host_id": row.execution_host_id,
        "plan_id": row.plan_id_snapshot,
        "system_id": row.system_id_snapshot,
        "wave_index": row.wave_index,
        "state": row.state,
        "started_at": utc_iso(row.started_at),
        "verified_at": utc_iso(row.verified_at),
    }
    if extra:
        context.update(extra)
    safe_emit(
        action=action,
        outcome="success",
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        target_system_id=row.system_id_snapshot,
        target_kind="patch_update_execution_reboot",
        target_id=str(row.id),
        context=context,
    )


# ---------------------------------------------------------------------------
# Public API — verify_due_reboots
# ---------------------------------------------------------------------------


def _due_rebooting_rows(
    db: Session,
    execution_id: int,
    *,
    now: datetime,
    grace_seconds: int,
) -> List[PatchUpdateExecutionReboot]:
    cutoff = now - timedelta(seconds=grace_seconds)
    return (
        db.query(PatchUpdateExecutionReboot)
        .filter(
            PatchUpdateExecutionReboot.execution_id == execution_id,
            PatchUpdateExecutionReboot.state == REBOOT_STATE_REBOOTING,
            PatchUpdateExecutionReboot.started_at <= cutoff,
        )
        .order_by(
            PatchUpdateExecutionReboot.wave_index.asc(),
            PatchUpdateExecutionReboot.started_at.asc().nullsfirst(),
            PatchUpdateExecutionReboot.id.asc(),
        )
        .all()
    )


def _not_due_rebooting_count(
    db: Session,
    execution_id: int,
    *,
    now: datetime,
    grace_seconds: int,
) -> int:
    cutoff = now - timedelta(seconds=grace_seconds)
    return (
        db.query(PatchUpdateExecutionReboot)
        .filter(
            PatchUpdateExecutionReboot.execution_id == execution_id,
            PatchUpdateExecutionReboot.state == REBOOT_STATE_REBOOTING,
            PatchUpdateExecutionReboot.started_at > cutoff,
        )
        .count()
    )


def automatic_due(now: datetime) -> tuple:
    """When the background worker may ask the host of a ``rebooting`` row: once
    the grace period since the send has passed and no sooner than the stored
    time of its next attempt."""
    row = PatchUpdateExecutionReboot
    sent_before = now - timedelta(seconds=patch_reboot_settings.grace_seconds())
    return (
        row.started_at <= sent_before,
        or_(row.next_verification_at.is_(None), row.next_verification_at <= now),
    )


def release_abandoned_claims(db: Session, execution_id: Optional[int] = None) -> int:
    """Return rows whose verifier stopped part way to ``rebooting``, so they can
    be verified again. Verifying only reads the host, and the row keeps the
    record of its send, so nothing is sent again. Returns the number released."""
    query = db.query(PatchUpdateExecutionReboot.id).filter(
        PatchUpdateExecutionReboot.state == REBOOT_STATE_VERIFYING
    )
    if execution_id is not None:
        query = query.filter(PatchUpdateExecutionReboot.execution_id == execution_id)
    released = 0
    for row_id in [found[0] for found in query.all()]:
        with patch_reboot_service.claim_reboot_row(row_id) as abandoned:
            if not abandoned:
                continue
            row = (
                db.query(PatchUpdateExecutionReboot)
                .filter(
                    PatchUpdateExecutionReboot.id == row_id,
                    PatchUpdateExecutionReboot.state == REBOOT_STATE_VERIFYING,
                )
                .with_for_update()
                .populate_existing()
                .first()
            )
            if row is not None:
                row.state = REBOOT_STATE_REBOOTING
                append_history(
                    row,
                    "verification_interrupted",
                    at=datetime.utcnow(),
                    old_state=REBOOT_STATE_VERIFYING,
                )
                released += 1
            db.commit()
    return released


def _resolve_probe(
    db: Session,
    override: Optional[RebootHealthProbeCallable],
) -> RebootHealthProbeCallable:
    if override is not None:
        return override

    def _impl(system: System, pre: Dict[str, Any]) -> RebootHealthProbeResult:
        return default_reboot_health_probe(db, system, pre)

    return _impl


@dataclass
class RebootVerifyRequest:
    """Who is asking for verification, and how a failed attempt is taken."""

    probe: RebootHealthProbeCallable
    clock: Callable[[], datetime]
    # Whether an attempt before the deadline may be tried again.
    patient: bool
    automatic: bool = False
    actor_user_id: Optional[int] = None
    actor_username: Optional[str] = None
    actor_ip: Optional[str] = None


def build_verify_request(
    db: Session,
    *,
    clock: Callable[[], datetime],
    patient: bool,
    health_check_callable: Optional[RebootHealthProbeCallable] = None,
    automatic: bool = False,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
) -> RebootVerifyRequest:
    return RebootVerifyRequest(
        probe=_resolve_probe(db, health_check_callable),
        clock=clock,
        patient=patient,
        automatic=automatic,
        actor_user_id=actor_user_id,
        actor_username=AUTOMATIC_ACTOR if automatic else actor_username,
        actor_ip=actor_ip,
    )


def _probe_row(
    db: Session, row: PatchUpdateExecutionReboot, request: RebootVerifyRequest
) -> tuple:
    pre_facts = (row.dispatch_details or {}).get("pre_reboot_facts") or {}
    sent_at = row.started_at
    system: Optional[System] = None
    if row.system_id_snapshot is not None:
        system = db.query(System).filter(System.id == row.system_id_snapshot).first()
    if system is None:
        result = RebootHealthProbeResult(
            reachable=False,
            reason=VERIFY_REASON_SYSTEM_DELETED,
            error=f"system id={row.system_id_snapshot} no longer exists",
        )
    else:
        try:
            result = request.probe(system, pre_facts)
        except Exception as exc:  # pylint: disable=broad-except
            logger.warning(
                "reboot health_check_callable raised for row=%d: %s",
                row.id,
                type(exc).__name__,
            )
            db.rollback()
            result = RebootHealthProbeResult(
                reachable=False,
                reason=VERIFY_REASON_TRANSPORT_ERROR,
                error=str(exc),
            )
    if result.reachable:
        evidence = _evaluate_reboot_evidence(
            pre_facts, result.post_reboot_facts, sent_at
        )
    else:
        evidence = {
            "rebooted": False,
            "reason": result.reason or VERIFY_REASON_REACHABILITY_FAILED,
            "error": result.error,
        }
    return result, evidence


@dataclass
class RebootVerifyOutcome:
    host: RebootVerifyHostOutcome
    threshold_pause: Optional[Dict[str, Any]] = None


def verify_reboot(
    db: Session, row_id: int, request: RebootVerifyRequest
) -> Optional[RebootVerifyOutcome]:
    """Verify one ``rebooting`` row. Returns ``None`` when another process has it,
    it is no longer waiting for verification or, for the background worker, it is
    not yet due."""
    with patch_reboot_service.claim_reboot_row(row_id) as held:
        if not held:
            return None
        # ``rebooting`` -> ``verifying``. The conditional UPDATE keeps two
        # verifications of one row from both probing it.
        due = automatic_due(request.clock()) if request.automatic else ()
        claimed = (
            db.query(PatchUpdateExecutionReboot)
            .filter(
                PatchUpdateExecutionReboot.id == row_id,
                PatchUpdateExecutionReboot.state == REBOOT_STATE_REBOOTING,
                *due,
            )
            .update(
                {
                    PatchUpdateExecutionReboot.state: REBOOT_STATE_VERIFYING,
                    PatchUpdateExecutionReboot.verification_attempt_count: (
                        PatchUpdateExecutionReboot.verification_attempt_count + 1
                    ),
                },
                synchronize_session=False,
            )
        )
        db.commit()
        if claimed == 0:
            return None
        db.expire_all()
        row = db.get(PatchUpdateExecutionReboot, row_id)
        probe_result, evidence = _probe_row(db, row, request)
        return _record_verification(db, row, probe_result, evidence, request)


def _record_verification(
    db: Session,
    row: PatchUpdateExecutionReboot,
    probe_result: RebootHealthProbeResult,
    evidence: Dict[str, Any],
    request: RebootVerifyRequest,
) -> RebootVerifyOutcome:
    now = request.clock()
    success = bool(evidence.get("rebooted"))
    reason = evidence.get("reason")
    deadline = row.verification_deadline_at or (
        (row.started_at or now)
        + timedelta(seconds=patch_reboot_settings.timeout_seconds())
    )
    again = (
        not success
        and request.patient
        and reason in RETRYABLE_REASONS
        and now < deadline
    )
    details = _verification_details(row, probe_result, evidence, request, now)
    if again:
        _schedule_retry(db, row, details, now=now, deadline=deadline)
        return RebootVerifyOutcome(_host_outcome(row, reason))

    breach = _commit_verdict(
        db, row, request, details, success=success, now=now, deadline=deadline
    )
    _announce_verdict(db, row, request, details, success=success)
    return RebootVerifyOutcome(_host_outcome(row, reason), threshold_pause=breach)


def _verification_details(
    row: PatchUpdateExecutionReboot,
    probe_result: RebootHealthProbeResult,
    evidence: Dict[str, Any],
    request: RebootVerifyRequest,
    now: datetime,
) -> Dict[str, Any]:
    details = {
        "reachable": probe_result.reachable,
        "attempts": probe_result.attempts,
        "verified_at": utc_iso(now),
        "reason": evidence.get("reason"),
        "evidence": evidence,
        "error": probe_result.error,
        "trigger": TRIGGER_AUTOMATIC if request.automatic else TRIGGER_OPERATOR,
    }
    if row.exit_signal_kind is None:
        # The send was claimed and no result was ever recorded for it.
        details["dispatch_result"] = "not_recorded"
    return details


def _schedule_retry(
    db: Session,
    row: PatchUpdateExecutionReboot,
    details: Dict[str, Any],
    *,
    now: datetime,
    deadline: datetime,
) -> None:
    """Return the row to ``rebooting``, to be asked again no later than its
    deadline, and commit."""
    row.verification_deadline_at = deadline
    row.state = REBOOT_STATE_REBOOTING
    row.next_verification_at = min(
        now + timedelta(seconds=patch_reboot_settings.VERIFY_RETRY_SECONDS),
        deadline,
    )
    row.verification_details = {**details, "pending": True}
    db.commit()


def _commit_verdict(
    db: Session,
    row: PatchUpdateExecutionReboot,
    request: RebootVerifyRequest,
    details: Dict[str, Any],
    *,
    success: bool,
    now: datetime,
    deadline: datetime,
) -> Optional[Dict[str, Any]]:
    """Commit the row's final verdict. Returns the threshold pause a failure
    caused, if any."""
    # The verdict is stored with the execution held, as every claim is, so a
    # failure and the pause it calls for reach senders together.
    db.commit()
    execution = patch_reboot_batch.lock_execution(db, row.execution_id)
    db.refresh(row, with_for_update=True)
    row.verification_deadline_at = deadline
    row.state = REBOOT_STATE_HEALTHY if success else REBOOT_STATE_FAILED
    row.verified_at = now
    row.completed_at = now
    row.next_verification_at = None
    row.verification_details = details
    append_history(
        row,
        "verification_passed" if success else "verification_failed",
        at=now,
        old_state=REBOOT_STATE_VERIFYING,
        actor_user_id=request.actor_user_id,
        actor_username=request.actor_username,
        details={"reason": details["reason"]},
    )
    if success:
        db.commit()
        return None
    return patch_reboot_batch.commit_failure(db, execution, now=now)


def _announce_verdict(
    db: Session,
    row: PatchUpdateExecutionReboot,
    request: RebootVerifyRequest,
    details: Dict[str, Any],
    *,
    success: bool,
) -> None:
    """Audit and notify a committed verdict."""
    extra = {"reason": details["reason"], "trigger": details["trigger"]}
    if "dispatch_result" in details:
        # No send event was written, so this one says who the send was for.
        sent = row.dispatch_details or {}
        extra["dispatch_result"] = details["dispatch_result"]
        extra["send"] = {
            key: sent[key]
            for key in ("trigger", "authorized_by", "reason")
            if key in sent
        }
    _emit_audit(
        action=(
            AUDIT_REBOOT_VERIFICATION_PASSED
            if success
            else AUDIT_REBOOT_VERIFICATION_FAILED
        ),
        row=row,
        actor_user_id=request.actor_user_id,
        actor_username=request.actor_username,
        actor_ip=request.actor_ip,
        extra=extra,
    )
    # One notification per row that reaches a verdict.
    notification_events.emit_patch_reboot_completed(
        db,
        execution_id=row.execution_id,
        system_id=row.system_id_snapshot,
        system_hostname=row.system_hostname_snapshot,
        state=row.state,
    )
    if success:
        from . import direct_update_service

        direct_update_service.reboots_verified(db, row.execution)


def _host_outcome(
    row: PatchUpdateExecutionReboot, reason: Optional[str]
) -> RebootVerifyHostOutcome:
    return RebootVerifyHostOutcome(
        execution_reboot_id=row.id,
        execution_host_id=row.execution_host_id,
        system_id=row.system_id_snapshot,
        state=row.state,
        reason=reason,
    )


def _batch_breach(
    execution: PatchUpdateExecution, failed: int, attempted: int
) -> Optional[Dict[str, Any]]:
    """Whether this batch's own failures exceed the execution's threshold."""
    threshold = execution.failure_threshold_percent
    if threshold is None or not 0 <= threshold <= 100 or not attempted:
        return None
    percent = (failed * 100) // attempted
    if percent <= threshold:
        return None
    return {
        "code": PAUSE_REASON_REBOOT_VERIFY_THRESHOLD_EXCEEDED,
        "failure_threshold_percent": threshold,
        "failed_count": failed,
        "attempted_count": attempted,
        "observed_failure_percent": percent,
    }


def verify_due_reboots(
    db: Session,
    execution_id: int,
    *,
    actor_user_id: int,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    now: Optional[datetime] = None,
    grace_seconds: Optional[int] = None,
    health_check_callable: Optional[RebootHealthProbeCallable] = None,
    max_verify: Optional[int] = None,
) -> RebootVerifyBatchSummary:
    """Verify one bounded batch of due ``rebooting`` reboot rows for an operator,
    judging each of them once.

    Walks rows in state ``rebooting`` whose ``started_at`` is at least
    ``grace_seconds`` (the configured grace period when omitted) in the past.
    On breach of the execution's failure threshold within the batch it stops
    and the summary carries the ``threshold_pause`` context.

    The parent execution is terminal, or running or paused with completed
    waves. A row left ``verifying`` by a verifier that stopped is taken up
    again.
    """
    execution = (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.id == execution_id)
        .first()
    )
    if execution is None:
        raise PatchUpdateRebootError(
            f"patch update execution id={execution_id} not found"
        )
    require_verify_phase(db, execution)

    current_now = now or datetime.utcnow()
    if grace_seconds is None:
        grace_seconds = patch_reboot_settings.grace_seconds()
    summary = RebootVerifyBatchSummary(execution_id=execution_id)
    release_abandoned_claims(db, execution_id)

    due_rows = _due_rebooting_rows(
        db, execution_id, now=current_now, grace_seconds=grace_seconds
    )
    summary.not_due_count = _not_due_rebooting_count(
        db, execution_id, now=current_now, grace_seconds=grace_seconds
    )
    if not due_rows:
        summary.no_due = True
        return summary

    bound = (
        max_verify
        if max_verify is not None
        else (execution.max_parallel_per_wave or len(due_rows))
    )
    request = build_verify_request(
        db,
        clock=lambda: current_now,
        patient=False,
        health_check_callable=health_check_callable,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
    )

    for row_id in [row.id for row in due_rows[:bound]]:
        outcome = verify_reboot(db, row_id, request)
        if outcome is None:
            continue
        summary.verified_count += 1
        if outcome.host.state == REBOOT_STATE_HEALTHY:
            summary.succeeded_count += 1
        else:
            summary.failed_count += 1
        summary.host_outcomes.append(outcome.host)
        breach = _batch_breach(execution, summary.failed_count, summary.verified_count)
        if breach is not None:
            summary.pause_reason = PAUSE_REASON_REBOOT_VERIFY_THRESHOLD_EXCEEDED
            summary.threshold_pause = breach
            break

    return summary


def require_verify_phase(db: Session, execution: PatchUpdateExecution) -> None:
    patch_reboot_service.require_reboot_phase(
        db, execution, open_states=("running", "paused"), action="verify reboots"
    )
