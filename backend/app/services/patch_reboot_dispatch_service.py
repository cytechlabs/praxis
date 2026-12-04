"""Patch reboot dispatch service (PRA-172 slice 3).

First transport-bound reboot dispatch primitive on top of the
Slice 1+2 reboot queue substrate. Walks ``scheduled`` rows whose
``scheduled_for_at`` is due, transitions them to ``rebooting``
(or ``failed`` on dispatch failure), and records the structured
per-row dispatch outcome.

Slice 3 deliberately stops before post-reboot verification. A row
that lands in ``rebooting`` waits there until a later Slice 4
verification pass moves it to ``verifying`` / ``healthy`` /
``failed``. The dispatcher itself does NOT poll the host, refresh
facts, compare uptime/kernel, or gate dependent waves on reboot
health.

Transport posture:

* SSH-only via the existing PRA-171 transport abstraction (mirrors
  PRA-171 dispatch). Agent transport is reserved for a later slice
  when the agent exposes a reboot primitive.
* Tests pass a fake ``RebootDispatchCallable`` so no test ever
  issues a real ``systemctl reboot`` / ``shutdown`` call.

Special exit-signal handling:

A reboot command is unusual because the SSH session dies mid-
command when the kernel takes the host down. The default reboot
dispatcher recognises this as the ``connection_lost_clean`` exit
signal and treats it as dispatch SUCCESS (the host accepted the
reboot command and is now in the process of rebooting). The full
exit-signal vocabulary:

* ``exit_zero`` — command returned exit 0 before the connection
  closed (typical when systemd defers the reboot far enough). Success.
* ``connection_lost_clean`` — transport raised a ``TransportError``
  after the run-command call started; the host accepted the
  command and the session died because the kernel is rebooting.
  Success.
* ``non_zero`` — command returned a non-zero exit code. Failure
  (permission denied, command not found, etc.).
* ``timeout`` — transport raised ``asyncio.TimeoutError``. Failure.
* ``transport_error`` — transport raised a generic
  ``TransportError`` BEFORE the run-command call. Failure.
* ``transport_unavailable`` — transport factory could not open a
  session at all. Failure.

Audit events (via ``safe_emit`` no ``db=`` per the established
session-boundary lock):

* ``patch_update_execution_reboot.started`` — emitted on every
  ``scheduled`` → ``rebooting`` transition (dispatch success).
* ``patch_update_execution_reboot.dispatch_failed`` — emitted on
  every ``scheduled`` → ``failed`` transition (dispatch failure).
  Reserved separately from ``.verification_failed`` (Slice 4) so
  the audit code identifies the lifecycle phase that failed.

Reboot-wave threshold pause:

The service consumes the execution's ``failure_threshold_percent``
to bound how many dispatch failures it tolerates within a single
batch. On breach the dispatcher stops mid-batch, leaving the
remaining due rows in ``scheduled`` state; the batch summary
returns the structured ``threshold_pause`` context so the operator
UI can render a "paused / N% failure threshold breached" surface.
No execution-level state change happens — the parent execution is
already terminal at this point, and the reboot queue carries its
own per-row state.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import shlex
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from ..db.models import (
    HostFacts,
    PatchUpdateExecution,
    PatchUpdateExecutionReboot,
    System,
)
from . import patch_reboot_service, transport_control
from .audit_event_service import safe_emit
from .patch_reboot_service import (
    REBOOT_DECISION_EVIDENCE_UNKNOWN,
    REBOOT_STATE_FAILED,
    REBOOT_STATE_REBOOTING,
    REBOOT_STATE_SCHEDULED,
    PatchUpdateRebootError,
    utc_iso,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Exit-signal vocabulary (mirrors the DB CHECK constraint added in
# migration ``pra172_reboot_dispatch``).
# ---------------------------------------------------------------------------

EXIT_SIGNAL_EXIT_ZERO = "exit_zero"
EXIT_SIGNAL_CONNECTION_LOST_CLEAN = "connection_lost_clean"
EXIT_SIGNAL_NON_ZERO = "non_zero"
EXIT_SIGNAL_TIMEOUT = "timeout"
EXIT_SIGNAL_TRANSPORT_ERROR = "transport_error"
EXIT_SIGNAL_TRANSPORT_UNAVAILABLE = "transport_unavailable"
# PRA-229 PATCH-03: the credential's sudo_method was null/blank or unrecognized,
# so the reboot was never dispatched. Not a SUCCESS signal → row goes to failed
# with a structured, operator-actionable reason instead of an unescalated try.
EXIT_SIGNAL_SUDO_METHOD_INVALID = "sudo_method_invalid"

VALID_EXIT_SIGNALS = frozenset(
    {
        EXIT_SIGNAL_EXIT_ZERO,
        EXIT_SIGNAL_CONNECTION_LOST_CLEAN,
        EXIT_SIGNAL_NON_ZERO,
        EXIT_SIGNAL_TIMEOUT,
        EXIT_SIGNAL_TRANSPORT_ERROR,
        EXIT_SIGNAL_TRANSPORT_UNAVAILABLE,
    }
)

# Success signals — host accepted the reboot command. The row
# transitions to ``rebooting`` and waits for a future verification
# pass.
SUCCESS_EXIT_SIGNALS = frozenset(
    {EXIT_SIGNAL_EXIT_ZERO, EXIT_SIGNAL_CONNECTION_LOST_CLEAN}
)

# Transport vocab. Slice 3 only writes ``ssh``; ``agent`` is
# reserved for a later slice when the agent exposes a reboot
# primitive.
TRANSPORT_KIND_SSH = "ssh"


# ---------------------------------------------------------------------------
# Audit constants. Slice 3 emits ``.started`` (success) and
# ``.dispatch_failed`` (failure); ``.verification_passed`` and
# ``.verification_failed`` are reserved for Slice 4 so the audit
# vocabulary doesn't churn route/read schemas.
# ---------------------------------------------------------------------------

AUDIT_REBOOT_STARTED = "patch_update_execution_reboot.started"
AUDIT_REBOOT_DISPATCH_FAILED = "patch_update_execution_reboot.dispatch_failed"

# Reserved for Slice 4; declared here so the operator UI / external
# consumers can hardcode the full vocabulary now.
AUDIT_REBOOT_VERIFICATION_PASSED = "patch_update_execution_reboot.verification_passed"
AUDIT_REBOOT_VERIFICATION_FAILED = "patch_update_execution_reboot.verification_failed"


# ---------------------------------------------------------------------------
# Default reboot command. A future slice can promote this to a
# policy-configurable snapshot per ``reboot_policy``; Slice 3 keeps
# the command behind a single helper so the operator UI / tests
# have one stable place to mock.
#
# PRA-175: this is the *planned* argv. Privilege escalation is
# applied at dispatch time by ``default_reboot_dispatch`` via
# ``dispatch_sudo.wrap_argv_for_sudo`` so the effective command
# matches the host credential's ``sudo_method`` (``none`` runs the
# argv as-is, ``nopasswd`` prepends ``sudo -n``, ``password``
# prepends ``sudo -S`` + pipes the Vault-stored sudo password to
# stdin). Pre-PRA-175 the command was hardcoded as
# ``["sudo", "systemctl", "reboot"]``, which ignored the credential
# intent and failed for the ``password`` mode (hung on the password
# prompt) and was redundant for ``nopasswd``.
# ---------------------------------------------------------------------------

DEFAULT_REBOOT_COMMAND = ["systemctl", "reboot"]

# Default reboot-wave failure threshold cap if the execution
# snapshot has no explicit value. Conservative: any failure breaches
# a threshold of zero by spec, so callers that want a permissive
# default should set the execution-level
# ``failure_threshold_percent`` explicitly.
DEFAULT_FAILURE_THRESHOLD_PERCENT = None  # None == no auto-pause


PAUSE_REASON_REBOOT_THRESHOLD_EXCEEDED = "reboot_failure_threshold_exceeded"
# The host's facts could not be collected before the send, so a later
# verification would have nothing current to compare against.
PAUSE_REASON_BASELINE_UNAVAILABLE = "reboot_baseline_unavailable"
DISPATCH_HOLD_DETAIL_KEY = "dispatch_hold"


# ---------------------------------------------------------------------------
# Public dataclasses
# ---------------------------------------------------------------------------


@dataclass
class RebootDispatchResult:
    """Outcome of one ``(system, reboot_command)`` dispatch call.

    ``exit_signal_kind`` is the canonical success/failure indicator
    — see module docstring for the full vocabulary. ``exit_code``
    stays ``None`` for connection-lost / transport-unavailable
    paths where the command never reported an exit.

    ``effective_argv`` (PRA-175 Slice 2) is the actual argv handed
    to the SSH transport after :func:`dispatch_sudo.wrap_argv_for_sudo`
    applied any ``sudo -n`` / ``sudo -S`` prefix. ``None`` means
    the dispatcher did not record it (a test fake bypassed the
    default dispatcher). The orchestrator persists it into
    ``PatchUpdateExecutionReboot.dispatch_details`` alongside the
    planned ``command_snapshot``. The sudo password (password
    mode) is NEVER part of ``effective_argv`` — it flows through
    ``transport.run_command(stdin=...)`` and is not retained.
    """

    exit_signal_kind: str
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    transport_name: str = ""
    error: Optional[str] = None
    effective_argv: Optional[List[str]] = None
    # What the last check before the command returned, when it was not sent.
    send_refusal: Optional[Dict[str, Any]] = None


RebootDispatchCallable = Callable[[System, List[str]], RebootDispatchResult]
# Facts of a host as they are now, or ``None`` when they cannot be collected.
RebootFactsCallable = Callable[[Session, System], Optional[Dict[str, Any]]]


@dataclass
class RebootDispatchHostOutcome:
    """One host-row summary inside a dispatch-due batch result."""

    execution_reboot_id: int
    execution_host_id: int
    system_id: Optional[int]
    state: str  # ``rebooting`` on success; ``failed`` on dispatch failure
    exit_signal_kind: str
    transport_kind: str
    exit_code: Optional[int] = None
    error_code: Optional[str] = None


@dataclass
class RebootDispatchBatchSummary:
    """Result of one ``POST /reboots/dispatch-due`` invocation."""

    execution_id: int
    dispatched_count: int = 0
    succeeded_count: int = 0
    failed_count: int = 0
    not_due_count: int = 0
    no_due: bool = False
    pause_reason: Optional[str] = None
    threshold_pause: Optional[Dict[str, Any]] = None
    host_outcomes: List[RebootDispatchHostOutcome] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Default reboot transport — bridges to the PRA-171 async transport
# factory but recognises mid-command transport errors as the
# ``connection_lost_clean`` success signal.
# ---------------------------------------------------------------------------


def default_reboot_dispatch(
    db: Session, system: System, cmd: List[str]
) -> RebootDispatchResult:
    """Default reboot transport. Issues ``cmd`` over SSH **only**.

    Slice 3 is SSH-only by spec lock. The generic
    ``get_transport(...)`` factory can return an
    :class:`AgentTransport` for systems whose
    ``transport_preference`` is ``agent`` or ``auto``-with-healthy-
    tunnel, which would route a reboot command through the agent
    path — out of scope for this slice. We bind directly to
    :class:`SSHTransport(system, ssh_service)` so the agent path is
    never selected here. Agent-backed reboot dispatch is reserved
    for a later slice when the agent exposes a reboot primitive.

    Failure-path mapping:

    * ``ssh_service.get_connection`` raising at transport-init time
      → ``transport_unavailable`` (failure — we never opened a session).
    * ``transport.run_command`` raising ``asyncio.TimeoutError`` →
      ``timeout`` (failure — operator should investigate).
    * ``transport.run_command`` raising any other ``TransportError``
      → ``transport_error`` (failure). The PRA-171 SSH transport
      cannot currently distinguish "exec_command failed pre-
      acceptance" from "socket dropped post-acceptance"; per the
      Slice 3 acceptance criterion, connection loss is treated as
      dispatch success ONLY when the command was accepted. Since
      the current transport cannot prove command acceptance, we
      surface the structured failure rather than risk persisting
      ``rebooting`` for a host that never accepted the command. A
      later slice that refines the SSH transport to surface command-
      acceptance separately can promote the post-acceptance case
      to ``connection_lost_clean`` (the enum value is preserved
      for that future path and is still exercised by test fakes).
    * Otherwise, the exit code is honored: 0 → ``exit_zero``
      (success), non-zero → ``non_zero`` (failure).
    """
    from .dispatch_sudo import (
        SudoMethodError,
        resolve_system_credential,
        wrap_argv_for_sudo,
    )
    from .ssh_service import SSHService
    from .transport import TransportError
    from .transport.ssh import SSHTransport

    control = transport_control.current()
    limit = control.seconds if control else transport_control.REBOOT_SECONDS

    # PRA-175: wrap the planned reboot argv per the credential's
    # ``sudo_method`` so the actual SSH exec honors privilege
    # intent. ``none`` keeps argv as-is, ``nopasswd`` prepends
    # ``sudo -n``, ``password`` prepends ``sudo -S`` and pipes the
    # Vault-stored sudo password into stdin so the prompt is
    # consumed on the first read instead of hanging the session.
    credential = resolve_system_credential(db, system)
    try:
        effective_argv, sudo_stdin = wrap_argv_for_sudo(db, credential, cmd)
    except SudoMethodError as exc:
        # PRA-229 PATCH-03: a null/unknown credential sudo_method is a structured
        # dispatch-failed condition — record it on the reboot row rather than
        # attempting an unescalated reboot that would fail opaquely as non-root.
        return RebootDispatchResult(
            exit_signal_kind=EXIT_SIGNAL_SUDO_METHOD_INVALID,
            error=exc.reason,
            stderr=exc.operator_message(),
            effective_argv=None,
        )

    async def _run() -> RebootDispatchResult:
        ssh_service = SSHService(db)
        # Probe the pooled SSH connection up front so we can map a
        # connection-init failure to ``transport_unavailable``
        # (failure — never opened a session) and never get there
        # mid-command.
        try:
            await asyncio.to_thread(lambda: ssh_service.get_connection(system.id))
        except Exception as exc:  # pylint: disable=broad-except
            ssh_service.close_all_connections()
            # PRA-175 Slice 2: surface effective_argv on every
            # return path so the orchestrator can persist the
            # post-wrap argv even when the transport never opened.
            return RebootDispatchResult(
                exit_signal_kind=EXIT_SIGNAL_TRANSPORT_UNAVAILABLE,
                error="transport_unavailable",
                stderr=str(exc),
                effective_argv=list(effective_argv),
            )

        transport = SSHTransport(system, ssh_service)
        try:
            refusal = control.before_send() if control and control.before_send else None
            if refusal is not None:
                return RebootDispatchResult(
                    exit_signal_kind=EXIT_SIGNAL_TRANSPORT_UNAVAILABLE,
                    error="send_refused",
                    send_refusal=refusal,
                    effective_argv=list(effective_argv),
                )
            try:
                result = await asyncio.wait_for(
                    transport.run_command(
                        effective_argv, stdin=sudo_stdin, timeout_seconds=limit
                    ),
                    limit,
                )
            except asyncio.TimeoutError as exc:
                # Closing the connection releases the thread still reading it.
                ssh_service.close_all_connections()
                return RebootDispatchResult(
                    exit_signal_kind=EXIT_SIGNAL_TIMEOUT,
                    error="timeout",
                    stderr=str(exc) or "no result within the time limit",
                    transport_name=transport.name,
                    effective_argv=list(effective_argv),
                )
            except TransportError as exc:
                # Pre-acceptance failures and post-acceptance socket
                # drops both surface as ``TransportError`` from the
                # current SSH transport — we cannot distinguish, so
                # we treat every TransportError as a structured
                # transport_error failure. The acceptance criterion
                # remains satisfied in spirit: ``connection_lost_clean``
                # is still the success signal a future, more granular
                # SSH transport can use; this slice just never reaches
                # it from the default dispatcher.
                return RebootDispatchResult(
                    exit_signal_kind=EXIT_SIGNAL_TRANSPORT_ERROR,
                    error="transport_error",
                    stderr=str(exc),
                    transport_name=transport.name,
                    effective_argv=list(effective_argv),
                )

            exit_code = int(result.exit_code)
            signal = EXIT_SIGNAL_EXIT_ZERO if exit_code == 0 else EXIT_SIGNAL_NON_ZERO
            return RebootDispatchResult(
                exit_signal_kind=signal,
                exit_code=exit_code,
                stdout=result.stdout.decode("utf-8", errors="replace"),
                stderr=result.stderr.decode("utf-8", errors="replace"),
                duration_ms=int(result.duration_ms),
                transport_name=transport.name,
                effective_argv=list(effective_argv),
            )
        finally:
            ssh_service.close_all_connections()

    # Reuse PRA-171's sync↔async bridge so a sync FastAPI route can
    # call us safely even from within a parent event loop.
    from .patch_execution_dispatch_service import _run_async_from_sync

    return _run_async_from_sync(_run())


# ---------------------------------------------------------------------------
# Threshold helpers
# ---------------------------------------------------------------------------


def _resolve_failure_threshold(execution: PatchUpdateExecution) -> Optional[int]:
    """Resolve the reboot-wave failure threshold from the
    execution's ``failure_threshold_percent`` snapshot.

    Slice 3 reuses the parent execution's threshold so operators
    have one place to tune fleet failure tolerance. A later slice
    could introduce a reboot-specific override.
    """
    value = getattr(execution, "failure_threshold_percent", None)
    if value is None:
        return DEFAULT_FAILURE_THRESHOLD_PERCENT
    if isinstance(value, bool) or not isinstance(value, int):
        return DEFAULT_FAILURE_THRESHOLD_PERCENT
    if value < 0 or value > 100:
        return DEFAULT_FAILURE_THRESHOLD_PERCENT
    return value


def _threshold_breach_context(
    threshold_pct: Optional[int],
    failed_count: int,
    attempted_count: int,
) -> Optional[Dict[str, Any]]:
    """Return a structured breach context when the threshold is
    exceeded, or ``None`` when no breach. Uses strict greater-than
    so a threshold of ``0`` breaches on the first failure (matches
    PRA-171's existing threshold semantics)."""
    if threshold_pct is None:
        return None
    if attempted_count == 0:
        return None
    failure_pct = (failed_count * 100) // attempted_count
    if failure_pct <= threshold_pct:
        return None
    return {
        "code": PAUSE_REASON_REBOOT_THRESHOLD_EXCEEDED,
        "failure_threshold_percent": threshold_pct,
        "failed_count": failed_count,
        "attempted_count": attempted_count,
        "observed_failure_percent": failure_pct,
    }


# ---------------------------------------------------------------------------
# Audit emission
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
        "transport_kind": row.transport_kind,
        "command_snapshot": row.command_snapshot,
        "exit_signal_kind": row.exit_signal_kind,
        "started_at": utc_iso(row.started_at),
        "completed_at": utc_iso(row.completed_at),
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
# Public API — dispatch_due_reboots
# ---------------------------------------------------------------------------


def _facts_view(system_id: int, facts: Any) -> Dict[str, Any]:
    return {
        "system_id": system_id,
        "uptime_seconds": facts.uptime_seconds,
        "kernel_version": facts.kernel_version,
        "collected_at": utc_iso(facts.collected_at),
    }


def collect_fresh_facts(db: Session, system: System) -> Optional[Dict[str, Any]]:
    """Collect the host's facts over SSH now and return the uptime and kernel
    just read, or ``None`` when this collection did not establish them."""
    from . import ssh_facts_collector_service

    system_id = system.id
    try:
        result = ssh_facts_collector_service.collect_and_ingest(db, system_id=system_id)
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.warning(
            "facts collection for system %s failed: %s", system_id, type(exc).__name__
        )
        return None
    row = result.row
    if (
        result.status != "upserted"
        or row is None
        or (row.uptime_seconds is None and not row.kernel_version)
    ):
        return None
    return _facts_view(system_id, row)


def _capture_pre_reboot_facts(db: Session, system: System) -> Optional[Dict[str, Any]]:
    """The facts already stored for a host, for a caller that carries its own
    transport. A host with none yields null values, which the verifier reports
    as a missing baseline."""
    facts = db.query(HostFacts).filter(HostFacts.system_id == system.id).first()
    if facts is None:
        return {"system_id": system.id, "uptime_seconds": None, "kernel_version": None}
    return _facts_view(system.id, facts)


def _due_scheduled_rows(
    db: Session, execution_id: int, *, now: datetime
) -> List[PatchUpdateExecutionReboot]:
    return (
        db.query(PatchUpdateExecutionReboot)
        .filter(
            PatchUpdateExecutionReboot.execution_id == execution_id,
            PatchUpdateExecutionReboot.state == REBOOT_STATE_SCHEDULED,
            PatchUpdateExecutionReboot.scheduled_for_at <= now,
            *_sendable(),
        )
        .order_by(
            PatchUpdateExecutionReboot.wave_index.asc(),
            PatchUpdateExecutionReboot.scheduled_for_at.asc().nullsfirst(),
            PatchUpdateExecutionReboot.id.asc(),
        )
        .all()
    )


def _sendable() -> Tuple[Any, Any]:
    """A reboot is sent at most once, and never on an unanswered question."""
    return (
        PatchUpdateExecutionReboot.started_at.is_(None),
        PatchUpdateExecutionReboot.decision_code != REBOOT_DECISION_EVIDENCE_UNKNOWN,
    )


def _not_due_scheduled_count(db: Session, execution_id: int, *, now: datetime) -> int:
    return (
        db.query(PatchUpdateExecutionReboot)
        .filter(
            PatchUpdateExecutionReboot.execution_id == execution_id,
            PatchUpdateExecutionReboot.state == REBOOT_STATE_SCHEDULED,
            PatchUpdateExecutionReboot.scheduled_for_at > now,
        )
        .count()
    )


def _record_hold(
    db: Session,
    row: PatchUpdateExecutionReboot,
    hold: Dict[str, Any],
    *,
    now: datetime,
) -> None:
    """Note on the row why a due reboot was not sent."""
    row.decision_details = {
        **(row.decision_details or {}),
        DISPATCH_HOLD_DETAIL_KEY: {
            "code": hold["code"],
            "message": hold["message"],
            "evaluated_at": utc_iso(now),
        },
    }
    db.commit()


def _send_hold(
    db: Session,
    *,
    execution_id: int,
    row: PatchUpdateExecutionReboot,
    initial_state: str,
    now: datetime,
    sender_user_id: int,
) -> Optional[Dict[str, Any]]:
    """The last check before a reboot is sent, with the execution held locked,
    so a pause, cancel, closed window or changed governance that arrived while
    this or an earlier host was being handled is honored."""
    from . import direct_update_service

    db.expire_all()
    execution = (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.id == execution_id)
        .with_for_update(key_share=True)
        .populate_existing()
        .one()
    )
    if execution.state != initial_state and execution.state in ("paused", "canceled"):
        return {
            "code": "execution_" + execution.state,
            "message": f"the execution was {execution.state} before this reboot "
            "was sent",
        }
    return direct_update_service.reboot_hold(
        db, execution, row, now=now, sender_user_id=sender_user_id
    )


def _resolve_dispatch_callable(
    db: Session,
    override: Optional[RebootDispatchCallable],
) -> RebootDispatchCallable:
    if override is not None:
        return override

    def _impl(system: System, cmd: List[str]) -> RebootDispatchResult:
        return default_reboot_dispatch(db, system, cmd)

    return _impl


def dispatch_due_reboots(
    db: Session,
    execution_id: int,
    *,
    actor_user_id: int,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    now: Optional[datetime] = None,
    dispatch_callable: Optional[RebootDispatchCallable] = None,
    max_dispatch: Optional[int] = None,
    facts_callable: Optional[RebootFactsCallable] = None,
    clock: Optional[Callable[[], datetime]] = None,
) -> RebootDispatchBatchSummary:
    """Dispatch one bounded batch of due scheduled reboot rows.

    Walks rows in state ``scheduled`` with
    ``scheduled_for_at <= now``, transitions each to ``rebooting``
    (or ``failed`` on dispatch failure), records the structured
    per-row dispatch outcome, and emits the matching reboot audit
    event. The batch is bounded by ``max_dispatch`` (defaults to the
    execution's ``max_parallel_per_wave``). The parent execution is
    terminal, or running with completed waves, whose reboots must
    finish before a later wave runs. A paused execution sends nothing.

    The host's facts are collected immediately before the send and stored with
    the claim, so the verifier compares against the boot that is about to end
    even if this process stops during the send. The window and governance are
    judged again for each host after that, from ``clock`` (``now`` when given).
    A host whose facts cannot be collected is not rebooted. A caller that
    supplies ``dispatch_callable`` and no ``facts_callable`` gets the
    stored facts. A direct update is further held to the reboot window
    and policy it was confirmed against and to its concurrency limit.

    Reboot-wave threshold pause: failures within the batch are
    tracked against the execution's
    ``failure_threshold_percent``. On breach the batch stops mid-
    dispatch, leaves remaining due rows in ``scheduled`` state,
    and returns the structured ``threshold_pause`` context in the
    summary so the operator UI can render a paused state.

    No real reboot is issued by tests — they pass a fake
    ``dispatch_callable`` so the transport is mocked.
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
    waves = patch_reboot_service.require_reboot_phase(
        db, execution, open_states=("running",), action="dispatch reboots"
    )
    if waves is not None and patch_reboot_service.reconciliation_failed(execution):
        raise PatchUpdateRebootError(
            f"execution {execution_id} has a failed reboot queue reconcile; "
            "reconcile the queue before sending reboots from a running execution"
        )

    from . import direct_update_service

    clock = clock or ((lambda: now) if now is not None else datetime.utcnow)
    current_now = clock()
    initial_state = execution.state
    summary = RebootDispatchBatchSummary(execution_id=execution_id)

    due_rows = [
        r
        for r in _due_scheduled_rows(db, execution_id, now=current_now)
        if waves is None or r.wave_index in waves
    ]
    summary.not_due_count = _not_due_scheduled_count(db, execution_id, now=current_now)
    if not due_rows:
        summary.no_due = True
        return summary

    bound = (
        max_dispatch
        if max_dispatch is not None
        else (execution.max_parallel_per_wave or len(due_rows))
    )
    batch = due_rows[:bound]
    threshold_pct = _resolve_failure_threshold(execution)
    dispatcher = _resolve_dispatch_callable(db, dispatch_callable)
    if facts_callable is None:
        facts_callable = (
            collect_fresh_facts
            if dispatch_callable is None
            else _capture_pre_reboot_facts
        )

    attempted = 0
    failed = 0

    for row in batch:
        # The host is looked up and read before the claim: a reboot that cannot
        # be authorized or later verified leaves the row scheduled and unsent.
        system: Optional[System] = None
        if row.system_id_snapshot is not None:
            system = (
                db.query(System).filter(System.id == row.system_id_snapshot).first()
            )
        hold = direct_update_service.reboot_hold(db, execution, row, now=clock())
        baseline: Dict[str, Any] = {
            "system_id": row.system_id_snapshot,
            "uptime_seconds": None,
            "kernel_version": None,
        }
        if hold is None and system is not None:
            collected = facts_callable(db, system)
            if collected is None:
                hold = {
                    "code": PAUSE_REASON_BASELINE_UNAVAILABLE,
                    "message": "the host's current facts could not be collected, "
                    "so the reboot was not sent",
                }
            else:
                baseline = collected
        if hold is not None:
            _record_hold(db, row, hold, now=clock())
            summary.pause_reason = hold["code"]
            continue

        # Atomic claim: conditional UPDATE flips the row from
        # ``scheduled`` to ``rebooting`` only if no other dispatcher
        # has already claimed it. Two concurrent ``dispatch-due``
        # calls would both observe the row as ``scheduled`` in the
        # initial batch fetch; the first UPDATE that affects 1 row
        # wins the claim, every other UPDATE affects 0 rows and the
        # losing caller skips this row without ever issuing the
        # reboot command. The claim is durable via the immediate
        # ``db.commit()`` so a crash between claim and transport
        # leaves a stable ``rebooting`` row (Slice 4 verification
        # will reconcile stale claims).
        cmd = list(DEFAULT_REBOOT_COMMAND)
        command_snapshot = shlex.join(cmd)
        # Taken in the claim transaction, so concurrent senders cannot both see
        # room under a direct update's concurrency limit.
        full = direct_update_service.capacity_hold(db, execution)
        if full is not None:
            db.rollback()
            summary.pause_reason = full["code"]
            break
        check = functools.partial(
            _send_hold,
            db,
            execution_id=execution_id,
            row=row,
            initial_state=initial_state,
            sender_user_id=actor_user_id,
        )
        sent_at = clock()
        hold = check(now=sent_at)
        if hold is not None:
            _record_hold(db, row, hold, now=sent_at)
            summary.pause_reason = hold["code"]
            continue
        window_at_send = direct_update_service.reboot_window_gate(db, execution)
        claimed = (
            db.query(PatchUpdateExecutionReboot)
            .filter(
                PatchUpdateExecutionReboot.id == row.id,
                PatchUpdateExecutionReboot.state == REBOOT_STATE_SCHEDULED,
                *_sendable(),
            )
            .update(
                {
                    PatchUpdateExecutionReboot.state: REBOOT_STATE_REBOOTING,
                    PatchUpdateExecutionReboot.started_at: sent_at,
                    PatchUpdateExecutionReboot.transport_kind: TRANSPORT_KIND_SSH,
                    PatchUpdateExecutionReboot.command_snapshot: command_snapshot,
                    # Stored with the claim: a verifier needs it even when
                    # nothing after the send is ever recorded.
                    PatchUpdateExecutionReboot.dispatch_details: {
                        "pre_reboot_facts": baseline
                    },
                },
                synchronize_session=False,
            )
        )
        db.commit()
        if claimed == 0:
            # Another worker claimed this row first; skip without
            # incrementing ``attempted`` / sending the command.
            continue
        db.refresh(row)
        row.decision_details = {
            k: v
            for k, v in (row.decision_details or {}).items()
            if k != DISPATCH_HOLD_DETAIL_KEY
        }

        attempted += 1

        if system is None:
            # Skip the transport call entirely — there is no host.
            result = RebootDispatchResult(
                exit_signal_kind=EXIT_SIGNAL_TRANSPORT_UNAVAILABLE,
                error="system_deleted",
                stderr=(f"system id={row.system_id_snapshot} no longer exists"),
            )
        else:

            def before_send(check=check) -> Optional[Dict[str, Any]]:
                refusal = check(now=clock())
                final = direct_update_service.reboot_window_gate(db, execution)
                db.commit()
                return refusal or final(clock())

            try:
                # The claim is committed. Nothing is read between this look at
                # the window and the transport.
                late = window_at_send(clock())
                with transport_control.controlled(
                    transport_control.REBOOT_SECONDS, before_send
                ):
                    result = (
                        dispatcher(system, cmd)
                        if late is None
                        else RebootDispatchResult(
                            exit_signal_kind=EXIT_SIGNAL_TRANSPORT_UNAVAILABLE,
                            error="send_refused",
                            send_refusal=late,
                        )
                    )
            except Exception as exc:  # pylint: disable=broad-except
                logger.warning(
                    "reboot dispatch_callable raised for row=%d: %s",
                    row.id,
                    exc,
                )
                result = RebootDispatchResult(
                    exit_signal_kind=EXIT_SIGNAL_TRANSPORT_ERROR,
                    error="dispatch_callable_error",
                    stderr=str(exc),
                )

        if result.send_refusal is not None:
            # Nothing was sent, so the row goes back to waiting.
            attempted -= 1
            row.state = REBOOT_STATE_SCHEDULED
            row.started_at = None
            row.transport_kind = None
            row.command_snapshot = None
            row.dispatch_details = {}
            _record_hold(db, row, result.send_refusal, now=clock())
            summary.pause_reason = result.send_refusal["code"]
            continue

        # A refusal over the credential's escalation method happens before any
        # connection. The row records it as an unopened transport, keeping the
        # structured reason, and does not read as sent, so a reconcile may
        # queue it again once the credential is fixed.
        unsent = result.exit_signal_kind == EXIT_SIGNAL_SUDO_METHOD_INVALID
        if unsent:
            result = RebootDispatchResult(
                exit_signal_kind=EXIT_SIGNAL_TRANSPORT_UNAVAILABLE,
                error=result.error,
                stderr=result.stderr,
            )

        if result.exit_signal_kind not in VALID_EXIT_SIGNALS:
            # Defensive: any unknown signal becomes a structured
            # transport_error so the CHECK constraint never trips.
            logger.warning(
                "reboot dispatcher returned unknown exit_signal_kind=%r "
                "for row=%d; coercing to transport_error",
                result.exit_signal_kind,
                row.id,
            )
            result = RebootDispatchResult(
                exit_signal_kind=EXIT_SIGNAL_TRANSPORT_ERROR,
                error="unknown_exit_signal",
                stderr=str(result.exit_signal_kind),
            )

        # Persist the dispatch outcome on the row.
        # A direct update's reboot whose result never arrived may be under way.
        # It is not sent again, and verification decides from the host.
        unconfirmed = result.exit_signal_kind in (
            EXIT_SIGNAL_TIMEOUT,
            EXIT_SIGNAL_TRANSPORT_ERROR,
        ) and direct_update_service.is_direct_execution(db, execution)
        success = unconfirmed or result.exit_signal_kind in SUCCESS_EXIT_SIGNALS
        new_state = REBOOT_STATE_REBOOTING if success else REBOOT_STATE_FAILED
        completed_at = None if success else current_now

        row.state = new_state
        row.started_at = None if unsent else sent_at
        row.completed_at = completed_at
        row.transport_kind = TRANSPORT_KIND_SSH
        row.command_snapshot = command_snapshot
        row.exit_signal_kind = result.exit_signal_kind
        row.dispatch_details = {
            "exit_code": result.exit_code,
            "stderr": (result.stderr or "")[:4096],
            "stdout_truncated": bool(result.stdout),
            "duration_ms": result.duration_ms,
            "transport_name": result.transport_name,
            "error": result.error,
            "dispatched_at": utc_iso(sent_at),
            "pre_reboot_facts": baseline,
            # PRA-175 Slice 2: planned argv lives in
            # ``command_snapshot`` (e.g. ``systemctl reboot``);
            # ``effective_argv`` is the post-sudo-wrap argv
            # actually sent to SSH (e.g.
            # ``["sudo", "-n", "systemctl", "reboot"]``), recorded
            # when the default dispatcher ran. ``None`` for test
            # fakes that bypass the wrap. The sudo password is
            # never present here — it travels via stdin and is
            # not retained.
            "effective_argv": (
                list(result.effective_argv)
                if result.effective_argv is not None
                else None
            ),
        }
        db.commit()

        # Audit emit (safe_emit no db= — opens own session).
        if success:
            _emit_audit(
                action=AUDIT_REBOOT_STARTED,
                row=row,
                actor_user_id=actor_user_id,
                actor_username=actor_username,
                actor_ip=actor_ip,
            )
            summary.succeeded_count += 1
        else:
            _emit_audit(
                action=AUDIT_REBOOT_DISPATCH_FAILED,
                row=row,
                actor_user_id=actor_user_id,
                actor_username=actor_username,
                actor_ip=actor_ip,
                extra={"error": result.error},
            )
            summary.failed_count += 1
            failed += 1

        summary.dispatched_count += 1
        summary.host_outcomes.append(
            RebootDispatchHostOutcome(
                execution_reboot_id=row.id,
                execution_host_id=row.execution_host_id,
                system_id=row.system_id_snapshot,
                state=new_state,
                exit_signal_kind=result.exit_signal_kind,
                transport_kind=TRANSPORT_KIND_SSH,
                exit_code=result.exit_code,
                error_code=result.error,
            )
        )

        # Threshold check after each row. On breach, stop and
        # return the pause context; remaining rows in ``batch`` stay
        # in ``scheduled`` state for a later operator-triggered
        # dispatch call.
        breach = _threshold_breach_context(threshold_pct, failed, attempted)
        if breach is not None:
            summary.pause_reason = PAUSE_REASON_REBOOT_THRESHOLD_EXCEEDED
            summary.threshold_pause = breach
            break

    return summary
