"""Patch execution dispatch service (PRA-171 slices 2 and 3).

Trigger-based per-host dispatcher that consumes one bounded batch
from a Slice 1 execution row, builds package-manager command
invocations from the PRA-164 selected-package snapshots, hands the
command to a small adapter seam (mockable in tests; default bridges
to the existing transport factory), captures per-host and
per-package results, transitions host state, emits host-level audit
events, and applies Slice 3 lifecycle hooks for wave completion,
execution completion, and threshold-driven auto-pause.

**Bounded batch only.** One ``POST /dispatch-next`` call dispatches
at most ``execution.max_parallel_per_wave`` pending hosts in the
lowest pending wave. There is NO long-lived background worker, NO
continuous scheduling loop, NO reboot, NO rollback, NO version
re-pin, NO mirror mutation, NO airgap behavior, and NO package
history mutation. Reboot/rollback/mirror/airgap work belongs to
later slices.

Adapter seam:

The dispatcher delegates the actual remote command execution to a
``DispatchCallable``: a sync ``(System, list[str]) -> DispatchResult``
function. Tests pass a fake. The default implementation
(``default_dispatch``) also receives the request database session so
the SSH fallback path can build the existing ``SSHService(db)``. It
bridges to the existing async transport factory using the same sync↔async pattern
``command_execution_service`` uses (`_run_async_from_sync`).

Per-package outcome derivation:

Slice 2 runs a single command per host (one apt or dnf invocation
covering all selected packages for that host). When the command
exits 0, every package row is marked ``succeeded``; when it exits
non-zero, every package row is marked ``failed`` with the same
structured error code. Per-package output parsing for partial
success is deferred to a later slice.

Audit events emitted (via ``safe_emit`` no ``db=`` per the
session-boundary lock):

- ``patch_update_execution.host_started`` — once per host before
  the dispatch attempt.
- ``patch_update_execution.host_succeeded`` — once per host whose
  dispatch returned exit 0.
- ``patch_update_execution.host_failed`` — once per host whose
  dispatch failed (non-zero exit, transport error, or unsupported
  family).
- ``patch_update_execution.wave_completed`` — once per completed wave.
- ``patch_update_execution.completed`` — once when the execution
  reaches ``succeeded`` or ``failed``.
- ``patch_update_execution.paused`` — reused when failure-threshold
  auto-pause trips.

A host event names its one host in ``target_system_id``. An execution
or wave event spans a set of hosts and names none of them as its
target, so it carries that set as ``related_system_ids`` and reaches
each affected host's audit history from there. A wave event carries
only the hosts in that wave, never the whole execution.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import functools
import logging
import shlex
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set, Tuple

from sqlalchemy import func, null
from sqlalchemy.orm import Session

from ..db.models import (
    Package,
    PatchAdvisory,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionHostPackage,
    PatchUpdatePlanPreflightSnapshot,
    PatchUpdatePlanSelectedPackage,
    System,
    User,
)
from . import direct_update_builds, patch_scope
from . import third_party_update_service as candidates
from . import transport_control
from .audit_event_service import safe_emit
from .patch_execution_service import (  # noqa: F401  (re-export friendliness)
    AUDIT_EXECUTION_PAUSED,
    EXECUTION_HOST_STATE_CANCELED,
    EXECUTION_HOST_STATE_FAILED,
    EXECUTION_HOST_STATE_PENDING,
    EXECUTION_HOST_STATE_RUNNING,
    EXECUTION_HOST_STATE_SKIPPED,
    EXECUTION_HOST_STATE_SUCCEEDED,
    EXECUTION_STATE_CANCELED,
    EXECUTION_STATE_FAILED,
    EXECUTION_STATE_PAUSED,
    EXECUTION_STATE_RUNNING,
    EXECUTION_STATE_SUCCEEDED,
    PatchUpdateExecutionError,
    _build_progress_summary,
)
from .patch_update_plan_service import (
    PACKAGE_MANAGER_FAMILY_APT,
    PACKAGE_MANAGER_FAMILY_DNF,
    PACKAGE_MANAGER_FAMILY_UNKNOWN,
    SELECTION_REASON_INVENTORY_MISSING,
    SELECTION_STATE_SELECTED,
)
from .update_origin_service import list_trusts as list_origin_trusts

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Audit constants for the three new host-level events Slice 2 emits.
# Reserved-but-not-yet-emitted strings (`wave_completed`, `completed`)
# stay in later slices that own wave/plan completion semantics.
# ---------------------------------------------------------------------------

AUDIT_EXECUTION_HOST_STARTED = "patch_update_execution.host_started"
AUDIT_EXECUTION_HOST_SUCCEEDED = "patch_update_execution.host_succeeded"
AUDIT_EXECUTION_HOST_FAILED = "patch_update_execution.host_failed"

# Slice 3: lifecycle events emitted at most once per wave / per execution.
# Idempotency is enforced via ``progress_summary["completed_wave_indexes"]``
# and the execution's terminal state (running -> succeeded/failed flips
# at most once and refuses further dispatch by the existing 422 path).
AUDIT_EXECUTION_WAVE_COMPLETED = "patch_update_execution.wave_completed"
AUDIT_EXECUTION_COMPLETED = "patch_update_execution.completed"


# ---------------------------------------------------------------------------
# Slice 3: structured pause reason for failure-threshold auto-pause
# ---------------------------------------------------------------------------

PAUSE_REASON_THRESHOLD_EXCEEDED = "failure_threshold_exceeded"


# ---------------------------------------------------------------------------
# Per-package outcome vocabulary (mirrors DB CHECK)
# ---------------------------------------------------------------------------

PACKAGE_OUTCOME_SUCCEEDED = "succeeded"
PACKAGE_OUTCOME_FAILED = "failed"
PACKAGE_OUTCOME_SKIPPED = "skipped"
PACKAGE_OUTCOME_UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Host-level structured failure codes
# ---------------------------------------------------------------------------

ERROR_CODE_UNSUPPORTED_FAMILY = "unsupported_package_family"
ERROR_CODE_TRANSPORT_UNAVAILABLE = "transport_unavailable"
ERROR_CODE_TRANSPORT_ERROR = "transport_error"
ERROR_CODE_PACKAGE_MANAGER_FAILED = "package_manager_failed"
ERROR_CODE_NO_SELECTED_PACKAGES = "no_selected_packages"
ERROR_CODE_CANDIDATE_REVALIDATION = "candidate_revalidation_failed"
# The caller stopped waiting for a command that had been handed to the host.
ERROR_CODE_TIMEOUT = "timeout"
# The last check before a command failed, so it was not sent.
ERROR_CODE_SEND_REFUSED = "send_refused"


# Cap stored stdout/stderr size so the result table doesn't grow
# pathologically on misbehaving package managers.
MAX_OUTPUT_BYTES = 64 * 1024


# ---------------------------------------------------------------------------
# DispatchResult + DispatchCallable adapter seam
# ---------------------------------------------------------------------------


@dataclass
class DispatchResult:
    """Outcome of one ``(system, command)`` dispatch.

    ``error`` carries a structured error-code string when the
    transport / adapter could not even produce an exit code (e.g.
    ``transport_unavailable``); otherwise it stays ``None`` and
    callers interpret the exit code.

    ``effective_argv`` (PRA-175 Slice 2) is the actual argv handed
    to the transport after :func:`dispatch_sudo.wrap_argv_for_sudo`
    applied any ``sudo -n`` / ``sudo -S`` prefix. ``None`` means
    the dispatcher did not record it (the wrap was a no-op or a
    test fake bypassed the default dispatcher). Orchestrators
    persist it into the existing JSONB evidence column alongside
    the planned argv. The password (when ``sudo_method=password``)
    is NEVER part of ``effective_argv`` — it travels through
    ``transport.run_command(stdin=...)`` and is not retained on
    the result.
    """

    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    transport_name: str = ""
    error: Optional[str] = None
    effective_argv: Optional[List[str]] = None
    # What the last check before the command returned, when it was not sent.
    send_refusal: Optional[Dict[str, Any]] = None
    # The command was handed to the host and what became of it is not known.
    unconfirmed: bool = False


# Sync callable: takes (System ORM row, command argv list) and returns
# a DispatchResult. Tests pass a fake; default implementation bridges
# to the async transport factory.
DispatchCallable = Callable[[System, List[str]], DispatchResult]


def default_dispatch(db: Session, system: System, cmd: List[str]) -> DispatchResult:
    """Default DispatchCallable that bridges to the async transport
    factory. Uses the same sync↔async pattern command_execution_service
    uses so a FastAPI sync route handler can call us safely from
    within a parent event loop.

    The bridge owns its BrokerClient lifecycle so the httpx.AsyncClient
    is bound to the freshly-built loop and torn down before the loop
    closes (per ``feedback_async_broker_client.md``).

    PRA-175: resolves the system's credential at dispatch time and
    routes the planned ``cmd`` argv through :func:`wrap_argv_for_sudo`
    so the transport call honors ``credential.sudo_method``
    (``none`` keeps argv as-is, ``nopasswd`` prepends ``sudo -n``,
    ``password`` prepends ``sudo -S`` and pipes the Vault-stored
    sudo password to stdin). The fake-dispatcher test path
    (callers passing ``dispatch_callable=fake``) bypasses this
    function entirely, so existing dispatch tests that record raw
    planned argv remain accurate.

    A caller that set :func:`transport_control.controlled` gets a bounded wait.
    The connection is opened first, so a host that cannot be reached is known
    not to have been sent anything, then the caller's last check runs, and only
    then is the command written. Giving up on it returns ``timeout``: the host
    may still be running it.
    """
    from .broker_client import BrokerClient
    from .dispatch_sudo import (
        SudoMethodError,
        resolve_system_credential,
        wrap_argv_for_sudo,
    )
    from .ssh_service import SSHService
    from .transport import TransportError, TransportUnavailable, get_transport

    credential = resolve_system_credential(db, system)
    try:
        effective_argv, sudo_stdin = wrap_argv_for_sudo(db, credential, cmd)
    except SudoMethodError as exc:
        # PRA-229 PATCH-03: a null/unknown credential sudo_method is a structured,
        # operator-actionable dispatch condition — record it on the row instead
        # of silently running the planned argv unescalated. Also covers rollback,
        # which dispatches through this same default_dispatch.
        return DispatchResult(
            exit_code=-1,
            error=exc.reason,
            stderr=exc.operator_message(),
            effective_argv=None,
        )
    control = transport_control.current()

    async def _run() -> DispatchResult:
        broker_client = BrokerClient()
        ssh_service = SSHService(db)

        def _unsent(error: str, stderr: str, **extra: Any) -> DispatchResult:
            return DispatchResult(
                exit_code=-1,
                error=error,
                stderr=stderr,
                effective_argv=list(effective_argv),
                **extra,
            )

        try:
            try:
                transport = await get_transport(
                    system,
                    broker_client,
                    ssh_service=ssh_service,
                )
            except TransportUnavailable as exc:
                # PRA-175 Slice 2: surface effective_argv on every
                # return path so the orchestrator can record what the
                # wrapper produced even when the transport never opened.
                return DispatchResult(
                    exit_code=-1,
                    error=ERROR_CODE_TRANSPORT_UNAVAILABLE,
                    stderr=str(exc),
                    effective_argv=list(effective_argv),
                )
            if control is not None:
                if control.on_transport is not None:
                    control.on_transport(transport.name)
                if transport.name == "ssh":
                    try:
                        await asyncio.to_thread(ssh_service.get_connection, system.id)
                    except Exception as exc:  # pylint: disable=broad-except
                        return _unsent(
                            ERROR_CODE_TRANSPORT_UNAVAILABLE, type(exc).__name__
                        )
                if control.before_send is not None:
                    refusal = control.before_send()
                    if refusal is not None:
                        return _unsent(
                            ERROR_CODE_SEND_REFUSED,
                            "the command was not sent",
                            send_refusal=refusal,
                        )
            try:
                if control is None:
                    result = await transport.run_command(
                        effective_argv, stdin=sudo_stdin
                    )
                else:
                    result = await asyncio.wait_for(
                        transport.run_command(
                            effective_argv,
                            stdin=sudo_stdin,
                            timeout_seconds=control.seconds,
                        ),
                        control.seconds,
                    )
            except asyncio.TimeoutError:
                # Closing the connection releases the thread still reading it.
                ssh_service.close_all_connections()
                return DispatchResult(
                    exit_code=-1,
                    error=ERROR_CODE_TIMEOUT,
                    stderr="no result within the time limit",
                    transport_name=transport.name,
                    effective_argv=list(effective_argv),
                    unconfirmed=True,
                )
            except Exception as exc:  # pylint: disable=broad-except
                # A bounded caller must learn that the command may have reached
                # the host, whatever broke while its result was awaited.
                if control is None and not isinstance(exc, TransportError):
                    raise
                return DispatchResult(
                    exit_code=-1,
                    error=ERROR_CODE_TRANSPORT_ERROR,
                    stderr=str(exc) if control is None else type(exc).__name__,
                    transport_name=transport.name,
                    effective_argv=list(effective_argv),
                    unconfirmed=control is not None,
                )
            return DispatchResult(
                exit_code=int(result.exit_code),
                stdout=result.stdout.decode("utf-8", errors="replace"),
                stderr=result.stderr.decode("utf-8", errors="replace"),
                duration_ms=int(result.duration_ms),
                transport_name=transport.name,
                effective_argv=list(effective_argv),
            )
        finally:
            ssh_service.close_all_connections()
            await broker_client.__aexit__(None, None, None)

    return _run_async_from_sync(_run())


def _run_async_from_sync(coro: Awaitable) -> Any:
    """Mirror of command_execution_service._run_async_from_sync.

    Lets a sync caller invoke an async coroutine even if a parent
    event loop is already running in the current thread.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _require_actor(db: Session, actor_user_id: int) -> None:
    if not db.query(User.id).filter(User.id == actor_user_id).first():
        raise PatchUpdateExecutionError(
            f"actor_user_id={actor_user_id} does not reference a user"
        )


def _require_execution(db: Session, execution_id: int) -> PatchUpdateExecution:
    execution = (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.id == execution_id)
        .first()
    )
    if execution is None:
        raise PatchUpdateExecutionError(
            f"patch update execution id={execution_id} not found"
        )
    return execution


def _truncate(text: str) -> str:
    if not text:
        return ""
    if len(text) <= MAX_OUTPUT_BYTES:
        return text
    return (
        text[:MAX_OUTPUT_BYTES] + f"...[truncated {len(text) - MAX_OUTPUT_BYTES} bytes]"
    )


def _select_lowest_pending_wave(db: Session, execution_id: int) -> Optional[int]:
    """Return the lowest wave_index that still has at least one
    ``pending`` host on this execution, or ``None`` when no wave
    has pending hosts left."""
    row = (
        db.query(PatchUpdateExecutionHost.wave_index)
        .filter(
            PatchUpdateExecutionHost.execution_id == execution_id,
            PatchUpdateExecutionHost.state == EXECUTION_HOST_STATE_PENDING,
        )
        .order_by(PatchUpdateExecutionHost.wave_index.asc())
        .first()
    )
    return row[0] if row else None


def _take_pending_hosts(
    db: Session, execution_id: int, wave_index: int, limit: int
) -> List[PatchUpdateExecutionHost]:
    """Take up to ``limit`` pending hosts from a specific wave,
    ordered by id for determinism."""
    return (
        db.query(PatchUpdateExecutionHost)
        .filter(
            PatchUpdateExecutionHost.execution_id == execution_id,
            PatchUpdateExecutionHost.wave_index == wave_index,
            PatchUpdateExecutionHost.state == EXECUTION_HOST_STATE_PENDING,
        )
        .order_by(PatchUpdateExecutionHost.id.asc())
        .limit(limit)
        .all()
    )


# ---------------------------------------------------------------------------
# Slice 3 lifecycle helpers — wave/plan completion + threshold auto-pause
# ---------------------------------------------------------------------------

# Terminal host states: a host in any of these has reached an end state
# and will not be dispatched again. Slice 3 uses this set to decide
# wave/plan completion and to compute the failure-threshold ratio.
TERMINAL_HOST_STATES = frozenset(
    {
        EXECUTION_HOST_STATE_SUCCEEDED,
        EXECUTION_HOST_STATE_FAILED,
        EXECUTION_HOST_STATE_SKIPPED,
        EXECUTION_HOST_STATE_CANCELED,
    }
)


def _wave_indexes_for_execution(db: Session, execution_id: int) -> List[int]:
    """Distinct wave_index values present on this execution, ordered."""
    rows = (
        db.query(PatchUpdateExecutionHost.wave_index)
        .filter(PatchUpdateExecutionHost.execution_id == execution_id)
        .distinct()
        .order_by(PatchUpdateExecutionHost.wave_index.asc())
        .all()
    )
    return [r[0] for r in rows]


def _wave_is_complete(db: Session, execution_id: int, wave_index: int) -> bool:
    """A wave is complete when every host in that wave is in a terminal
    state (no remaining pending / running / paused host rows)."""
    non_terminal = (
        db.query(PatchUpdateExecutionHost.id)
        .filter(
            PatchUpdateExecutionHost.execution_id == execution_id,
            PatchUpdateExecutionHost.wave_index == wave_index,
            PatchUpdateExecutionHost.state.notin_(TERMINAL_HOST_STATES),
        )
        .first()
    )
    return non_terminal is None


def _execution_is_complete(db: Session, execution_id: int) -> bool:
    """Whole execution is complete when every host across every wave is
    terminal. Computed by looking for any non-terminal row."""
    non_terminal = (
        db.query(PatchUpdateExecutionHost.id)
        .filter(
            PatchUpdateExecutionHost.execution_id == execution_id,
            PatchUpdateExecutionHost.state.notin_(TERMINAL_HOST_STATES),
        )
        .first()
    )
    return non_terminal is None


def _terminal_host_counts(db: Session, execution_id: int) -> Tuple[int, int]:
    """Return ``(failed_terminal_count, total_terminal_count)`` for the
    execution. Used by the failure-threshold check.

    Terminal hosts include succeeded / failed / skipped / canceled.
    A ``skipped`` host is NOT counted as a failure for threshold
    purposes (it never dispatched). A ``canceled`` host similarly
    never produced a real failure result.
    """
    rows = (
        db.query(
            PatchUpdateExecutionHost.state,
        )
        .filter(
            PatchUpdateExecutionHost.execution_id == execution_id,
            PatchUpdateExecutionHost.state.in_(TERMINAL_HOST_STATES),
        )
        .all()
    )
    failed = sum(1 for (s,) in rows if s == EXECUTION_HOST_STATE_FAILED)
    return failed, len(rows)


def _threshold_breach_context(
    execution: PatchUpdateExecution, failed: int, total: int
) -> Optional[Dict[str, Any]]:
    """Return a structured breach-context dict when the execution's
    ``failure_threshold_percent`` is set and the current failure rate
    exceeds it; ``None`` otherwise.

    Convention (per slice packet): breach when
    ``failed / total * 100 > threshold``. Threshold ``0`` means any
    failure breaches; threshold ``None`` means no auto-pause.
    """
    threshold = execution.failure_threshold_percent
    if threshold is None or total == 0:
        return None
    pct = (failed / total) * 100.0
    if pct <= threshold:
        return None
    return {
        "code": PAUSE_REASON_THRESHOLD_EXCEEDED,
        "failure_threshold_percent": threshold,
        "failed_terminal_hosts": failed,
        "terminal_hosts": total,
        "failure_percent": round(pct, 2),
    }


def _completed_wave_indexes(execution: PatchUpdateExecution) -> List[int]:
    """Read the JSONB list of waves whose ``wave_completed`` audit
    event has already been emitted. Stored in ``progress_summary``
    so a re-call cannot duplicate the event."""
    summary = execution.progress_summary or {}
    raw = summary.get("completed_wave_indexes") or []
    return [int(x) for x in raw]


def _record_completed_wave(execution: PatchUpdateExecution, wave_index: int) -> None:
    """Append ``wave_index`` to the JSONB completed-waves list in
    ``progress_summary`` (idempotent)."""
    summary = dict(execution.progress_summary or {})
    existing = list(summary.get("completed_wave_indexes") or [])
    if wave_index not in existing:
        existing.append(wave_index)
        existing.sort()
        summary["completed_wave_indexes"] = existing
        execution.progress_summary = summary


def _record_threshold_pause(
    execution: PatchUpdateExecution, breach_context: Dict[str, Any]
) -> None:
    """Stash the breach context inside ``progress_summary`` so the
    operator UI can render the threshold-pause callout without parsing
    the freeform pause_reason text."""
    summary = dict(execution.progress_summary or {})
    summary["threshold_pause"] = breach_context
    execution.progress_summary = summary


def _emit_lifecycle_audit(
    *,
    action: str,
    execution: PatchUpdateExecution,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str],
    extra: Optional[Dict[str, Any]] = None,
    related_system_ids: Optional[Set[int]] = None,
) -> None:
    context: Dict[str, Any] = {
        "execution_id": execution.id,
        "plan_id": execution.plan_id,
    }
    if extra:
        context.update(extra)
    safe_emit(
        action=action,
        outcome="success",
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        target_kind="patch_update_execution",
        target_id=str(execution.id),
        context=context,
        related_system_ids=related_system_ids,
    )


def _emit_unrecorded_wave_completions(
    db: Session,
    *,
    execution: PatchUpdateExecution,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str],
) -> List[int]:
    """Walk all wave indexes on this execution; for any wave that is
    complete and whose index is not yet in
    ``progress_summary.completed_wave_indexes``, emit
    ``patch_update_execution.wave_completed`` and record the index.

    Returns the list of newly-emitted wave indexes for the caller to
    surface in the dispatch summary.
    """
    newly_completed: List[int] = []
    already_recorded = set(_completed_wave_indexes(execution))
    for wave_index in _wave_indexes_for_execution(db, execution.id):
        if wave_index in already_recorded:
            continue
        if not _wave_is_complete(db, execution.id, wave_index):
            continue
        # Aggregate counts for the audit event context.
        wave_rows = (
            db.query(PatchUpdateExecutionHost.state)
            .filter(
                PatchUpdateExecutionHost.execution_id == execution.id,
                PatchUpdateExecutionHost.wave_index == wave_index,
            )
            .all()
        )
        wave_counts: Dict[str, int] = {}
        for (s,) in wave_rows:
            wave_counts[s] = wave_counts.get(s, 0) + 1
        _record_completed_wave(execution, wave_index)
        already_recorded.add(wave_index)
        newly_completed.append(wave_index)
        _emit_lifecycle_audit(
            action=AUDIT_EXECUTION_WAVE_COMPLETED,
            execution=execution,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
            extra={
                "wave_index": wave_index,
                "host_count": len(wave_rows),
                "host_counts_by_state": wave_counts,
            },
            related_system_ids=patch_scope.execution_wave_target_system_ids(
                db, execution.id, wave_index
            ),
        )

        # PRA-172 Slice 5: as each wave completes, reconcile the
        # reboot queue rows for THAT wave's hosts so the
        # dependent-wave gate has rows to inspect before the
        # next wave can dispatch. The execution stays in
        # ``running`` here — the per-wave reconcile entry point
        # gates on the wave being complete, not the whole
        # execution. Best-effort: a reboot-queue failure must
        # not roll back the just-emitted ``wave_completed``
        # audit. Lazy import to avoid a circular reference.
        try:
            from . import patch_reboot_service

            existing_reboot_ids = {
                r.id
                for r in db.query(patch_reboot_service.PatchUpdateExecutionReboot.id)
                .filter(
                    patch_reboot_service.PatchUpdateExecutionReboot.execution_id
                    == execution.id,
                    patch_reboot_service.PatchUpdateExecutionReboot.wave_index
                    == wave_index,
                )
                .all()
            }
            from . import direct_update_service

            # A completed wave's reboots are scheduled at once, so a staged
            # rollout can finish them before its next wave is released.
            wave_reboot_rows = patch_reboot_service.reconcile_wave_reboots(
                db,
                execution.id,
                wave_index,
                promote=True,
                actor={
                    "actor_user_id": actor_user_id,
                    "actor_username": actor_username,
                    "actor_ip": actor_ip,
                },
            )
            # A direct update records this audit with the rows themselves.
            direct = direct_update_service.is_direct_execution(db, execution)
            for row in wave_reboot_rows:
                if row.id in existing_reboot_ids:
                    continue
                actions: List[str] = []
                if row.state in (
                    patch_reboot_service.REBOOT_STATE_PENDING,
                    patch_reboot_service.REBOOT_STATE_SCHEDULED,
                ):
                    actions.append(patch_reboot_service.AUDIT_REBOOT_QUEUED)
                    if row.state == patch_reboot_service.REBOOT_STATE_SCHEDULED:
                        actions.append(patch_reboot_service.AUDIT_REBOOT_SCHEDULED)
                    direct_update_service.notify_queued_reboot(db, execution, row)
                elif row.state == patch_reboot_service.REBOOT_STATE_SKIPPED:
                    actions.append(patch_reboot_service.AUDIT_REBOOT_SKIPPED)
                for action in [] if direct else actions:
                    patch_reboot_service._emit_reboot_audit(
                        action=action,
                        row=row,
                        actor_user_id=actor_user_id,
                        actor_username=actor_username,
                        actor_ip=actor_ip,
                    )
        except Exception as exc:  # pylint: disable=broad-except
            logger.warning(
                "per-wave reboot reconcile failed for execution=%d wave=%d: %s",
                execution.id,
                wave_index,
                type(exc).__name__,
            )
            try:
                db.rollback()
            except Exception:  # pylint: disable=broad-except
                pass
            # The wave's reboot rows are missing or partial, so the
            # gate will block the next wave. Report that to operators
            # rather than leaving it to a log line.
            from . import patch_reboot_service as _reboot

            _reboot.surface_reconciliation_failure(
                db,
                execution.id,
                reason=str(exc),
                phase="wave_reconcile",
                wave_index=wave_index,
                actor_user_id=actor_user_id,
                actor_username=actor_username,
                actor_ip=actor_ip,
            )
    return newly_completed


def _record_cve_status(db: Session, execution_id: int) -> None:
    """Record, per host, that the finished run now awaits verification, before
    any post-update inventory arrives. Best effort: it never undoes the terminal
    state it follows."""
    from . import patch_cve_changes_service

    try:
        patch_cve_changes_service.record_execution(db, execution_id)
    except Exception:  # pylint: disable=broad-except
        db.rollback()
        logger.exception("could not record CVE status for execution %s", execution_id)


def _record_cve_status_for_host(
    db: Session, execution_host: PatchUpdateExecutionHost
) -> None:
    """Record that a host whose update just succeeded now awaits verification.
    Done as the host completes, ahead of any later wave, scan or inventory that
    could supersede it. Best effort and isolated: a failure rolls back only this
    recording."""
    from . import patch_cve_changes_service

    if execution_host.state != "succeeded" or not execution_host.system_id_snapshot:
        return
    host_id = execution_host.id
    try:
        # Isolated in a savepoint: a failure here discards only this recording,
        # never the host's own just-recorded result in the same transaction.
        with db.begin_nested():
            patch_cve_changes_service.record_execution_host(
                db, execution_host.system_id_snapshot, execution_host.plan_host_id
            )
        db.commit()
    except Exception:  # pylint: disable=broad-except
        logger.exception("could not record CVE status for execution host %s", host_id)


def _maybe_finalize_execution(
    db: Session,
    *,
    execution: PatchUpdateExecution,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str],
) -> bool:
    """If every host across every wave is terminal and the execution
    is still ``running``, transition it to ``succeeded`` (no failed
    hosts) or ``failed`` (any failed host) and emit
    ``patch_update_execution.completed`` exactly once. Returns True
    on transition, False otherwise.

    Idempotency: the existing dispatch refusal path (`state != running`
    raises 422) prevents a re-call from re-running the finalize
    branch; the audit event therefore emits at most once.
    """
    if execution.state != EXECUTION_STATE_RUNNING:
        return False
    if not _execution_is_complete(db, execution.id):
        return False

    failed, total = _terminal_host_counts(db, execution.id)
    final_state = EXECUTION_STATE_FAILED if failed > 0 else EXECUTION_STATE_SUCCEEDED
    now = datetime.utcnow()
    execution.state = final_state
    execution.completed_at = now
    db.flush()

    _emit_lifecycle_audit(
        action=AUDIT_EXECUTION_COMPLETED,
        execution=execution,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        extra={
            "final_state": final_state,
            "failed_terminal_hosts": failed,
            "terminal_hosts": total,
            "completed_at": now.isoformat(),
        },
        related_system_ids=patch_scope.execution_target_system_ids(db, execution.id),
    )

    # PRA-178 Slice 3: emit the patch.executed notification beside the
    # existing audit event. Best-effort — a notification/alert delivery
    # failure must not unwind the just-committed terminal state.
    from . import notification_events

    plan_name = None
    if execution.plan is not None:
        plan_name = getattr(execution.plan, "name", None)
    notification_events.emit_patch_executed(
        db,
        execution_id=execution.id,
        plan_id=execution.plan_id,
        plan_name=plan_name,
        state=final_state,
        progress=dict(execution.progress_summary or {}),
    )

    # PRA-172 Slice 2: auto-reconcile the reboot queue after a terminal
    # state. Commit the terminal state first so reconcile reads from
    # stable state (the call shares this session). Best-effort — a
    # reboot-queue failure does NOT roll back the just-emitted
    # ``completed`` audit. Lazy import to avoid a circular reference
    # (the reboot service imports from this dispatch module's sibling
    # execution module).
    db.commit()
    _record_cve_status(db, execution.id)
    from . import patch_reboot_service

    patch_reboot_service.auto_reconcile_on_terminal(
        db,
        execution.id,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
    )
    return True


def _maybe_threshold_auto_pause(
    db: Session,
    *,
    execution: PatchUpdateExecution,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str],
) -> Optional[Dict[str, Any]]:
    """Check the failure threshold against current terminal-host
    counts. If breached and the execution is still ``running``,
    auto-pause the execution (state -> paused, paused_at, structured
    pause_reason text, threshold context recorded in
    progress_summary), emit ``patch_update_execution.paused`` with
    the breach context, and return the breach context dict.

    Returns ``None`` when no breach (or the threshold is null /
    nothing terminal yet).
    """
    if execution.state != EXECUTION_STATE_RUNNING:
        return None
    failed, total = _terminal_host_counts(db, execution.id)
    breach = _threshold_breach_context(execution, failed, total)
    if breach is None:
        return None
    now = datetime.utcnow()
    execution.state = EXECUTION_STATE_PAUSED
    execution.paused_at = now
    execution.pause_reason = PAUSE_REASON_THRESHOLD_EXCEEDED
    _record_threshold_pause(execution, breach)
    db.flush()

    _emit_lifecycle_audit(
        action=AUDIT_EXECUTION_PAUSED,
        execution=execution,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        extra={
            "pause_reason": PAUSE_REASON_THRESHOLD_EXCEEDED,
            "auto": True,
            **breach,
        },
        related_system_ids=patch_scope.execution_target_system_ids(db, execution.id),
    )
    return breach


def _selected_packages_for_host(
    db: Session, plan_host_id: int
) -> List[PatchUpdatePlanSelectedPackage]:
    """Selected-state, non-inventory-missing packages for a plan
    host, ordered by package_name for command determinism."""
    return (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter(
            PatchUpdatePlanSelectedPackage.plan_host_id == plan_host_id,
            PatchUpdatePlanSelectedPackage.state == SELECTION_STATE_SELECTED,
            PatchUpdatePlanSelectedPackage.selection_reason
            != SELECTION_REASON_INVENTORY_MISSING,
        )
        .order_by(
            PatchUpdatePlanSelectedPackage.package_name.asc(),
            PatchUpdatePlanSelectedPackage.id.asc(),
        )
        .all()
    )


def _resolve_package_family(db: Session, plan_host_id: int) -> str:
    """Derive the package-manager family for a host from its
    Slice-3 preflight snapshot rows. All preflight rows for one
    host share the same family snapshot (it's host-derived); we
    take the first one. Returns ``unknown`` when there are no
    preflight rows (host had no selected packages or preflight
    skipped)."""
    row = (
        db.query(PatchUpdatePlanPreflightSnapshot.package_manager_family_snapshot)
        .filter(PatchUpdatePlanPreflightSnapshot.plan_host_id == plan_host_id)
        .first()
    )
    if row is None:
        return PACKAGE_MANAGER_FAMILY_UNKNOWN
    return row[0]


# ---------------------------------------------------------------------------
# Command builders (pure; unit-tested separately)
# ---------------------------------------------------------------------------


def build_apt_command(package_specs: List[Tuple[str, Optional[str]]]) -> List[str]:
    """Build a single apt-get install argv for a list of
    ``(name, version)`` package specs. Pins each package to its
    requested version when version is non-None
    (``name=version`` per apt(8)), otherwise installs the candidate.

    Uses ``-y --no-install-recommends`` to avoid prompts and
    incidental installs. The dispatcher invokes the result via the
    transport's ``run_command(list[str], ...)`` so each argv member
    is preserved as a separate token without shell interpretation.
    """
    args = ["apt-get", "install", "-y", "--no-install-recommends"]
    for name, version in package_specs:
        if version:
            args.append(f"{name}={version}")
        else:
            args.append(name)
    return args


def build_dnf_command(package_specs: List[Tuple[str, Optional[str]]]) -> List[str]:
    """Build a single dnf install argv for a list of
    ``(name, version)`` package specs. Pins to the requested
    version when non-None (``name-version`` per dnf(8)).

    Uses ``-y`` for non-interactive operation. Same argv-style
    invocation as the apt path.
    """
    args = ["dnf", "install", "-y"]
    for name, version in package_specs:
        if version:
            args.append(f"{name}-{version}")
        else:
            args.append(name)
    return args


def build_command_for_family(
    family: str, package_specs: List[Tuple[str, Optional[str]]]
) -> List[str]:
    """Family-dispatch helper. Raises ``PatchUpdateExecutionError``
    for unknown/unsupported families so the dispatcher can map it
    to the structured ``unsupported_package_family`` host failure."""
    if family == PACKAGE_MANAGER_FAMILY_APT:
        return build_apt_command(package_specs)
    if family == PACKAGE_MANAGER_FAMILY_DNF:
        return build_dnf_command(package_specs)
    raise PatchUpdateExecutionError(f"unsupported package family: {family!r}")


def build_apt_remove_command(package_names: List[str]) -> List[str]:
    """Build a single ``apt-get remove`` argv for a list of package
    names. ``-y`` for non-interactive operation; explicit ``remove``
    rather than ``purge`` so configuration files survive (the
    compliance check we're satisfying targets package presence, not
    configuration state). Same argv-style invocation as the install
    path — no shell interpretation.
    """
    args = ["apt-get", "remove", "-y"]
    args.extend(package_names)
    return args


def build_dnf_remove_command(package_names: List[str]) -> List[str]:
    """Build a single ``dnf remove`` argv for a list of package
    names. ``-y`` for non-interactive operation.
    """
    args = ["dnf", "remove", "-y"]
    args.extend(package_names)
    return args


def build_remove_command_for_family(family: str, package_names: List[str]) -> List[str]:
    """Family-dispatch helper for removals. Raises
    ``PatchUpdateExecutionError`` for unknown/unsupported families
    so callers can map it to a structured failure code.
    """
    if family == PACKAGE_MANAGER_FAMILY_APT:
        return build_apt_remove_command(package_names)
    if family == PACKAGE_MANAGER_FAMILY_DNF:
        return build_dnf_remove_command(package_names)
    raise PatchUpdateExecutionError(f"unsupported package family: {family!r}")


# ---------------------------------------------------------------------------
# Dispatch core
# ---------------------------------------------------------------------------


@dataclass
class DispatchBatchSummary:
    """Result envelope returned by ``dispatch_next_batch``."""

    execution_id: int
    wave_index: Optional[int]
    dispatched_count: int = 0
    succeeded_count: int = 0
    failed_count: int = 0
    no_pending: bool = False
    pause_reason: Optional[str] = None
    host_outcomes: List[Dict[str, Any]] = field(default_factory=list)
    # Slice 3: wave indexes that emitted ``wave_completed`` during this
    # call. Empty when no wave completed (or the only completions were
    # already-recorded waves from a previous call).
    completed_wave_indexes: List[int] = field(default_factory=list)
    # Slice 3: structured context recorded when the dispatcher
    # auto-paused due to ``failure_threshold_percent`` breach. Null
    # otherwise. Mirrors ``progress_summary["threshold_pause"]``.
    threshold_pause: Optional[Dict[str, Any]] = None
    # Slice 3: terminal state the execution flipped to during this
    # call (``succeeded`` / ``failed``), or null when the execution
    # is not yet complete.
    finalized_state: Optional[str] = None


def _record_per_package_outcomes(
    db: Session,
    *,
    execution_host: PatchUpdateExecutionHost,
    selected_packages: List[PatchUpdatePlanSelectedPackage],
    package_family: str,
    outcome: str,
    error_code: Optional[str],
    preflight_versions: Dict[str, Optional[str]],
) -> None:
    """Persist one row per attempted package. Called once per host
    after the bundle command returns. ``outcome`` applies to every
    package in this slice (per-package output parsing is deferred)."""
    for sp in selected_packages:
        requested = sp.available_version_snapshot
        before = (
            preflight_versions.get(sp.package_name) or sp.installed_version_snapshot
        )
        if (sp.details or {}).get("scope_kind") == "direct_update":
            build = direct_update_builds.of_row(sp)[0]
            requested = build["target_version"]
            before = build["installed_version"]
            if ":" in requested:
                # Stated, so an earlier epoch is never read as the same revision.
                before = direct_update_builds.explicit(before, build["rpm"])
        db.add(
            PatchUpdateExecutionHostPackage(
                execution_host_id=execution_host.id,
                package_name=sp.package_name,
                requested_version_snapshot=requested,
                installed_version_before=before,
                installed_version_after=None,
                package_manager_family_snapshot=package_family,
                outcome=outcome,
                error_code=error_code,
                details={},
            )
        )
    db.flush()


def _emit_host_audit(
    *,
    action: str,
    execution: PatchUpdateExecution,
    execution_host: PatchUpdateExecutionHost,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str],
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    context: Dict[str, Any] = {
        "execution_id": execution.id,
        "plan_id": execution.plan_id,
        "wave_index": execution_host.wave_index,
        "system_id": execution_host.system_id_snapshot,
        "system_hostname": execution_host.system_hostname_snapshot,
    }
    if extra:
        context.update(extra)
    safe_emit(
        action=action,
        outcome="success",
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        target_system_id=execution_host.system_id_snapshot,
        target_kind="patch_update_execution_host",
        target_id=str(execution_host.id),
        context=context,
    )


def _preflight_versions_for_host(
    db: Session, plan_host_id: int
) -> Dict[str, Optional[str]]:
    rows = (
        db.query(
            PatchUpdatePlanPreflightSnapshot.package_name,
            PatchUpdatePlanPreflightSnapshot.installed_version_at_preflight,
        )
        .filter(PatchUpdatePlanPreflightSnapshot.plan_host_id == plan_host_id)
        .all()
    )
    return {pkg: ver for pkg, ver in rows}


def _policy_path(db: Session, sp: PatchUpdatePlanSelectedPackage) -> str:
    """The policy path recorded when the row was approved.

    It is read from the row and never recomputed from today's trust, so
    withdrawing trust cannot downgrade a repository row. A row made before
    paths were recorded is classified from what it kept: a security-only row
    backed by a hand-imported advisory is an operator import, anything else is
    ordinary."""
    details = sp.details or {}
    recorded = details.get("policy_path")
    if recorded in (
        candidates.POLICY_REPOSITORY,
        candidates.POLICY_OPERATOR_IMPORT,
        candidates.POLICY_ORDINARY,
    ):
        return recorded
    advisory_id = (details.get("advisory") or {}).get("id")
    if details.get("scope_kind") == "security_only" and advisory_id is not None:
        origin = (
            db.query(PatchAdvisory.origin)
            .filter(PatchAdvisory.id == advisory_id)
            .scalar()
        )
        if origin == "manual":
            return candidates.POLICY_OPERATOR_IMPORT
    return candidates.POLICY_ORDINARY


def _revalidate_candidates(
    db: Session,
    *,
    system: System,
    selected_packages: List[PatchUpdatePlanSelectedPackage],
    dispatch_callable: Optional[DispatchCallable],
    actor: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[int, List[Tuple[str, str]]]]:
    """Check the selected candidates again immediately before dispatch.

    Returns ``(failures, specs)``: one failure per package that no longer
    qualifies, and for every repository row the install specs built from the
    identity the host just confirmed, one per architecture. Empty failures mean
    dispatch may proceed.

    The row's recorded policy path decides what applies, and it is never
    downgraded:

    * ``repository`` rows always get the strict check, even if trust was
      withdrawn since. The inventory must hold exactly the identities that were
      approved, every architecture with the same installed and offered
      revision: an identity that has appeared or gone is refused. Each is
      checked against the host, read-only, for its installed revision and
      recorded origin, the exact candidate, every offering repository and any
      pin. No approval is created here; a row without recorded identities is
      refused.
    * ``operator_import`` rows keep the established rule only while nothing
      governs the package now. A row approved under repository trust is a
      ``repository`` row and never gets this exception.
    * ``ordinary`` rows are untouched unless a trusted repository or mapping
      names the package now, in which case the strict check applies against what
      was approved.

    Without a ``dispatch_callable`` the host is not asked anything and no specs
    are built: only what stored state decides is checked again, for use after
    the host has already been probed. That form covers direct update and
    repository rows.
    """
    failures: List[Dict[str, Any]] = []
    specs: Dict[int, List[Tuple[str, str]]] = {}
    entries = None
    # Readings shared by the direct update rows of this one check.
    direct_readings: Dict[str, Any] = {}
    for sp in selected_packages:
        version = sp.available_version_snapshot
        path = _policy_path(db, sp)
        identity_specs: List[Tuple[str, str]] = []
        if (sp.details or {}).get("scope_kind") == "direct_update":
            from . import direct_update_service

            stale = direct_update_service.revalidate_row(
                db, system, sp, (actor or {}).get("user_id"), direct_readings
            )
            if stale:
                failures.append(
                    {"package": sp.package_name, "version": version, "blockers": stale}
                )
                continue
        if (sp.details or {}).get("scope_kind") == "remediation":
            # A CVE remediation row is installed only while current evidence
            # still shows the approved candidate meets each fixed version.
            from . import patch_remediation_service

            stale = patch_remediation_service.revalidate_row(db, system, sp)
            identity_blockers: List[Dict[str, str]] = []
            if not stale:
                identity_blockers, identity_specs = (
                    patch_remediation_service.revalidate_identities(db, system, sp)
                )
            live_blockers: List[Dict[str, str]] = []
            if not stale and not identity_blockers:
                # The inventory is a record, not the host: holds set out of band
                # and a candidate that moved since the last scan are visible
                # only by asking the package manager now.
                live_blockers = _live_probe(system, sp, dispatch_callable)
            if stale or identity_blockers or live_blockers:
                failures.append(
                    {
                        "package": sp.package_name,
                        "version": version,
                        "blockers": stale or identity_blockers or live_blockers,
                    }
                )
                continue
        governed_now, views = candidates.current_governance(
            db, system.id, sp.package_name
        )
        if path != candidates.POLICY_REPOSITORY and not governed_now:
            if (sp.details or {}).get("scope_kind") == "remediation":
                # An ordinary distribution package still installs only the
                # identities that were approved and just proved.
                specs.setdefault(sp.id, []).extend(identity_specs)
            continue
        blockers: List[Dict[str, str]] = []
        approved = (sp.details or {}).get("candidates") or []
        approved_by_arch = {a.get("package_architecture"): a for a in approved}
        current_by_arch = {v["architecture"]: v for v in views}
        if not approved or not version:
            blockers.append(
                {
                    "code": candidates.BLOCK_NOT_APPROVED,
                    "message": "no approved candidate identity is recorded for this package",
                }
            )
        else:
            for arch in sorted(set(current_by_arch) - set(approved_by_arch), key=str):
                blockers.append(
                    {
                        "code": candidates.BLOCK_IDENTITY_ADDED,
                        "message": f"the inventory now offers an update for {arch or 'an unnamed architecture'} that was not approved",
                    }
                )
            for arch in sorted(set(approved_by_arch) - set(current_by_arch), key=str):
                blockers.append(
                    {
                        "code": candidates.BLOCK_IDENTITY_MISSING,
                        "message": f"the approved update for {arch or 'an unnamed architecture'} is no longer offered",
                    }
                )
            if not blockers and not current_by_arch:
                blockers.append(
                    {
                        "code": candidates.BLOCK_NOT_OFFERED,
                        "message": "the inventory offers no candidate for this package",
                    }
                )
        for arch, snapshot in approved_by_arch.items():
            view = current_by_arch.get(arch)
            if view is None or not version or blockers:
                continue
            if snapshot.get("offered_version") != version:
                blockers.append(
                    {
                        "code": candidates.BLOCK_CHANGED,
                        "message": "the approved revision is not the one selected for this row",
                    }
                )
                continue
            verdict = candidates.validate_candidate(
                db,
                system_id=system.id,
                name=sp.package_name,
                version=version,
                epoch=snapshot.get("offered_epoch"),
                architecture=arch,
                snapshot=snapshot,
            )
            found = list(verdict["blockers"])
            if not found and dispatch_callable is not None:
                if entries is None:
                    entries = list_origin_trusts(db)
                if candidates.has_host_check(snapshot):
                    found.extend(
                        candidates.qualify_for_dispatch(
                            db,
                            system,
                            name=sp.package_name,
                            version=version,
                            snapshot=snapshot,
                            entries=entries,
                            run=dispatch_callable,
                            actor=actor or {},
                        )
                    )
                else:
                    found.extend(
                        _probe_candidate(
                            system, sp, snapshot, version, entries, dispatch_callable
                        )
                    )
                spec = candidates.install_spec(
                    snapshot.get("package_manager") or "",
                    sp.package_name,
                    version,
                    snapshot,
                )
                if spec is None and not found:
                    found.append(
                        {
                            "code": candidates.BLOCK_IDENTITY,
                            "message": "the candidate's identity is incomplete",
                        }
                    )
                elif spec is not None:
                    specs.setdefault(sp.id, []).append(spec)
            blockers.extend(b for b in found if b not in blockers)
        if blockers:
            failures.append(
                {
                    "package": sp.package_name,
                    "version": version,
                    "blockers": blockers,
                }
            )
    return failures, specs


def _live_probe(
    system: System,
    sp: PatchUpdatePlanSelectedPackage,
    dispatch_callable: DispatchCallable,
) -> List[Dict[str, str]]:
    """Ask the host, immediately before the change, whether each approved
    identity is still unheld, still at the approved installed revision and still
    the exact candidate the package manager would install. Any identity the host
    cannot confirm blocks the row."""
    blockers: List[Dict[str, str]] = []
    approved = (sp.details or {}).get("candidates") or []
    version = sp.available_version_snapshot
    if not approved or not version:
        return blockers
    for snapshot in approved:
        manager = snapshot.get("package_manager")
        argvs = (
            candidates.live_argvs(manager, sp.package_name, snapshot)
            if manager
            else None
        )
        if argvs is None:
            blockers.append(
                {
                    "code": candidates.BLOCK_PROBE_FAILED,
                    "message": "no live check exists for this package identity",
                }
            )
            continue
        outputs: List[str] = []
        failed = False
        for argv in argvs:
            try:
                result = dispatch_callable(system, argv)
            except Exception:  # pylint: disable=broad-except
                result = DispatchResult(exit_code=-1, error=ERROR_CODE_TRANSPORT_ERROR)
            tolerated = (
                argv[:3] == ["dnf", "-q", "versionlock"]
                and result.exit_code != 0
                and not result.error
                and any(
                    marker in (result.stderr or "").lower()
                    or marker in (result.stdout or "").lower()
                    for marker in candidates.VERSIONLOCK_ABSENT
                )
            )
            if tolerated:
                outputs.append("")
                continue
            # A dry run that stops at the confirmation prompt exits non-zero by
            # design, having shown the transaction it would have made.
            dry_run_shown = (
                argv[:2] == ["dnf", "--assumeno"]
                and not result.error
                and candidates.DNF_ABORTED
                in ((result.stdout or "") + (result.stderr or "")).lower()
            )
            if dry_run_shown:
                outputs.append(result.stdout or "")
                continue
            if result.error or result.exit_code != 0:
                failed = True
                break
            outputs.append(result.stdout or "")
        if failed:
            blockers.append(
                {
                    "code": candidates.BLOCK_PROBE_FAILED,
                    "message": "the host could not confirm the holds and the "
                    "candidate for this package",
                }
            )
            continue
        blockers.extend(
            candidates.evaluate_live(
                manager=manager,
                name=sp.package_name,
                version=version,
                snapshot=snapshot,
                outputs=outputs,
            )
        )
    unique: List[Dict[str, str]] = []
    for blocker in blockers:
        if blocker not in unique:
            unique.append(blocker)
    return unique


def _mutation_intent(
    db: Session,
    system_id: int,
    cmd: List[str],
    package_specs: List[Tuple[str, Optional[str]]],
    selected_packages: List[PatchUpdatePlanSelectedPackage],
) -> Dict[str, Any]:
    """The command and the installed identities it starts from, so a later
    pass can tell from fresh evidence whether the command took effect."""
    names = sorted({sp.package_name for sp in selected_packages})
    installed = (
        db.query(Package)
        .filter(Package.system_id == system_id, Package.name.in_(names))
        .order_by(Package.name, Package.architecture)
        .all()
        if names
        else []
    )
    return {
        "recorded_at": datetime.utcnow().isoformat() + "Z",
        "argv": list(cmd),
        "specs": [[name, version] for name, version in package_specs],
        "installed_before": [
            {
                "name": p.name,
                "arch": p.architecture,
                "epoch": p.epoch,
                "version": p.installed_version,
                "observed_at": (
                    p.last_audited.isoformat() + "Z" if p.last_audited else None
                ),
            }
            for p in installed
        ],
    }


def _probe_candidate(
    system: System,
    sp: PatchUpdatePlanSelectedPackage,
    snapshot: Dict[str, Any],
    version: str,
    entries: List[Any],
    dispatch_callable: DispatchCallable,
) -> List[Dict[str, str]]:
    manager = snapshot.get("package_manager")
    argvs = (
        candidates.probe_argvs(manager, sp.package_name, snapshot) if manager else None
    )
    if argvs is None:
        return [
            {
                "code": candidates.BLOCK_PROBE_FAILED,
                "message": "no repository check exists for this package identity",
            }
        ]
    outputs: List[str] = []
    for argv in argvs:
        try:
            result = dispatch_callable(system, argv)
        except Exception:  # pylint: disable=broad-except
            result = DispatchResult(exit_code=-1, error=ERROR_CODE_TRANSPORT_ERROR)
        if result.error or result.exit_code != 0:
            return [
                {
                    "code": candidates.BLOCK_PROBE_FAILED,
                    "message": "the host could not confirm the candidate and its repositories",
                }
            ]
        outputs.append(result.stdout or "")
    return candidates.evaluate_probe(
        entries,
        manager=manager,
        name=sp.package_name,
        version=version,
        snapshot=snapshot,
        outputs=outputs,
    )


# PRA-180 PATCH-01: outcome sentinel returned by ``_process_host`` when it lost
# the atomic claim race for a host (another concurrent dispatcher already flipped
# it to ``running``). The dispatch loop skips these without counting or
# re-dispatching them.
OUTCOME_SKIPPED_CLAIM = "skipped_claim"

# ``_process_host`` outcomes that mean the host was not touched and stays
# ``pending``: the execution is already running as many hosts as it may in this
# wave, or the last check before the change did not pass.
OUTCOME_AT_CAPACITY = "at_capacity"
OUTCOME_DEFERRED = "deferred"
# The execution was paused, cancelled or finished by another session after the
# caller last looked: nothing was claimed and nothing is sent.
OUTCOME_NOT_RUNNING = "not_running"
# The command was handed to the host and its result is not known.
OUTCOME_UNCONFIRMED = "unconfirmed"
PAUSE_REASON_AT_CAPACITY = "max_parallel_reached"
PAUSE_REASON_RECHECK_FAILED = "recheck_failed"
PAUSE_REASON_HOST_BUSY = "host_busy"
DEFERRED_PAUSE_REASONS = frozenset(
    {PAUSE_REASON_AT_CAPACITY, PAUSE_REASON_RECHECK_FAILED}
)


def _last_check(
    db: Session,
    *,
    execution_id: int,
    system: System,
    selected_packages: List[PatchUpdatePlanSelectedPackage],
    actor: Dict[str, Any],
    clock: Callable[[], datetime],
) -> Tuple[Optional[Dict[str, Any]], Callable[[], Optional[Dict[str, Any]]]]:
    """Why a claimed direct update host must not be sent its command, or
    ``None``, with a final window judgement for the caller to make once it has
    committed. Runs after the host has been probed, with the execution locked,
    so a pause, cancel, closed window or changed governance that arrived while
    the host was being read is honored. Stored state is checked first and the
    window last, so time spent checking cannot carry a command past it."""
    from . import direct_update_service

    execution = (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.id == execution_id)
        .with_for_update()
        .populate_existing()
        .one()
    )

    def nothing() -> Optional[Dict[str, Any]]:
        return None

    if execution.state != EXECUTION_STATE_RUNNING:
        stop = {"outcome": OUTCOME_NOT_RUNNING, "execution_state": execution.state}
        return stop, nothing
    failures, _specs = _revalidate_candidates(
        db,
        system=system,
        selected_packages=selected_packages,
        dispatch_callable=None,
        actor=actor,
    )
    if failures:
        return {"outcome": "failed", "failures": failures}, nothing
    deferral = direct_update_service.dispatch_deferral(
        db, execution, selected_packages, now=clock()
    )
    if deferral is not None:
        return {"outcome": OUTCOME_DEFERRED, "reason": deferral["code"]}, nothing
    gate = direct_update_service.command_window_gate(db, execution, selected_packages)

    def at_send() -> Optional[Dict[str, Any]]:
        closed = gate(clock())
        if closed is None:
            return None
        return {"outcome": OUTCOME_DEFERRED, "reason": closed["code"]}

    return None, at_send


def release_unsent_host(
    db: Session,
    execution: PatchUpdateExecution,
    execution_host: PatchUpdateExecutionHost,
) -> None:
    """Give up the claim on a host that was sent nothing, and commit. It waits
    for a later batch, or ends with a canceled run."""
    from . import direct_update_service

    execution = (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.id == execution.id)
        .with_for_update()
        .populate_existing()
        .one()
    )
    direct_update_service.discard_history(db, execution_host.mutation_intent)
    execution_host.mutation_intent = null()
    if execution.state == EXECUTION_STATE_CANCELED:
        execution_host.state = EXECUTION_HOST_STATE_CANCELED
        execution_host.completed_at = datetime.utcnow()
    else:
        execution_host.state = EXECUTION_HOST_STATE_PENDING
        execution_host.started_at = None
    db.commit()


def _fail_unqualified_host(
    db: Session,
    *,
    execution: PatchUpdateExecution,
    execution_host: PatchUpdateExecutionHost,
    selected_packages: List[PatchUpdatePlanSelectedPackage],
    package_family: str,
    failures: List[Dict[str, Any]],
    direct: bool,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str],
) -> Dict[str, Any]:
    """Fail a claimed host whose selected candidates no longer qualify."""
    from . import direct_update_service

    execution_host.state = EXECUTION_HOST_STATE_FAILED
    execution_host.completed_at = datetime.utcnow()
    execution_host.error_details = {
        "code": ERROR_CODE_CANDIDATE_REVALIDATION,
        "message": "a selected candidate no longer qualifies; nothing was installed",
        "failures": failures,
    }
    _record_per_package_outcomes(
        db,
        execution_host=execution_host,
        selected_packages=selected_packages,
        package_family=package_family,
        outcome=PACKAGE_OUTCOME_FAILED,
        error_code=ERROR_CODE_CANDIDATE_REVALIDATION,
        preflight_versions=_preflight_versions_for_host(
            db, execution_host.plan_host_id
        ),
    )
    db.flush()
    _emit_host_audit(
        action=AUDIT_EXECUTION_HOST_FAILED,
        execution=execution,
        execution_host=execution_host,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        extra={
            "error_code": ERROR_CODE_CANDIDATE_REVALIDATION,
            "failures": failures,
        },
    )
    if direct:
        direct_update_service.refuse_host(
            db, execution, execution_host, selected_packages, failures
        )
    return {
        "execution_host_id": execution_host.id,
        "system_id": execution_host.system_id_snapshot,
        "outcome": "failed",
        "error_code": ERROR_CODE_CANDIDATE_REVALIDATION,
    }


def _stop_unsent_host(db: Session, stop: Dict[str, Any], **host: Any) -> Dict[str, Any]:
    """End a claimed host's turn after its last check refused the command."""
    execution_host = host["execution_host"]
    if "failures" in stop:
        from . import direct_update_service

        direct_update_service.discard_history(db, execution_host.mutation_intent)
        execution_host.mutation_intent = null()
        return _fail_unqualified_host(db, failures=stop["failures"], **host)
    summary = {
        "execution_host_id": execution_host.id,
        "system_id": execution_host.system_id_snapshot,
        **stop,
    }
    release_unsent_host(db, host["execution"], execution_host)
    return summary


def _process_host(
    db: Session,
    *,
    execution: PatchUpdateExecution,
    execution_host: PatchUpdateExecutionHost,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str],
    dispatch_callable: DispatchCallable,
    clock: Optional[Callable[[], datetime]] = None,
    automatic: bool = False,
) -> Dict[str, Any]:
    """Dispatch a single host. Updates host state + per-package
    rows + emits audit events. Returns a summary dict for the
    batch result envelope."""
    plan_host_id = execution_host.plan_host_id

    # PRA-180 PATCH-01: atomically claim the host before doing any
    # dispatch work. The previous ``state = RUNNING`` + ``flush`` let
    # two concurrent ``dispatch_next_batch`` calls (operator
    # double-click, or a scheduler tick overlapping an operator action
    # across the prod uvicorn workers) both observe the same ``pending``
    # row from ``_take_pending_hosts`` and both dispatch the package
    # command. The conditional UPDATE flips ``pending -> running`` only
    # if the row is still pending; the loser's UPDATE matches 0 rows and
    # we return a ``skipped_claim`` sentinel so the caller neither issues
    # the command nor double-counts the host. Mirrors the reboot
    # dispatcher's atomic-claim pattern.
    # Capacity is judged under a lock on the execution row, so independent
    # dispatchers (another worker, an operator, a scheduler pass) cannot each
    # see room that the others have already used. Hosts already ``running`` in
    # this wave count, including any a crash left behind, and a host of a later
    # wave waits for running hosts of the earlier ones.
    # What earlier hosts of this batch recorded is committed before this host's
    # transaction begins, so that giving this host up (a rollback that drops its
    # uncommitted claim) can never take another host's result with it.
    db.commit()
    # A direct update's limit spans every plan of its request, so it is judged
    # under the request's own lock, taken before the execution's.
    from . import direct_update_service

    operation_full = direct_update_service.capacity_hold(db, execution)
    locked = (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.id == execution.id)
        .with_for_update()
        .populate_existing()
        .first()
    )
    # The caller read the execution as running some time ago; a pause (an
    # operator's or a threshold auto-pause by another dispatcher), a cancel or a
    # finish may have committed since. The state is judged here, on the row this
    # transaction now holds locked and has just reloaded, immediately before the
    # host is claimed, so a host is never claimed, probed or sent a command by a
    # run that is no longer running.
    if locked is not None and locked.state != EXECUTION_STATE_RUNNING:
        state = locked.state
        db.commit()
        return {
            "execution_host_id": execution_host.id,
            "system_id": execution_host.system_id_snapshot,
            "outcome": OUTCOME_NOT_RUNNING,
            "execution_state": state,
        }
    running_rows = (
        db.query(
            PatchUpdateExecutionHost.wave_index,
            func.count(PatchUpdateExecutionHost.id),
        )
        .filter(
            PatchUpdateExecutionHost.execution_id == execution.id,
            PatchUpdateExecutionHost.state == EXECUTION_HOST_STATE_RUNNING,
        )
        .group_by(PatchUpdateExecutionHost.wave_index)
        .all()
    )
    running_here = sum(
        n for wave, n in running_rows if wave == execution_host.wave_index
    )
    running_earlier = sum(
        n for wave, n in running_rows if wave < execution_host.wave_index
    )
    if (
        locked is None
        or operation_full is not None
        or running_here >= locked.max_parallel_per_wave
        or running_earlier > 0
    ):
        db.commit()
        return {
            "execution_host_id": execution_host.id,
            "system_id": execution_host.system_id_snapshot,
            "outcome": OUTCOME_AT_CAPACITY,
        }
    now_started = datetime.utcnow()
    claimed = (
        db.query(PatchUpdateExecutionHost)
        .filter(
            PatchUpdateExecutionHost.id == execution_host.id,
            PatchUpdateExecutionHost.state == EXECUTION_HOST_STATE_PENDING,
        )
        .update(
            {
                PatchUpdateExecutionHost.state: EXECUTION_HOST_STATE_RUNNING,
                PatchUpdateExecutionHost.started_at: now_started,
            },
            synchronize_session=False,
        )
    )
    db.flush()
    if claimed == 0:
        # Lost the race: another dispatcher already claimed this host.
        # synchronize_session=False left the in-Python row stale; refresh
        # so callers/logging see the real (running) state.
        db.refresh(execution_host)
        return {
            "execution_host_id": execution_host.id,
            "system_id": execution_host.system_id_snapshot,
            "outcome": OUTCOME_SKIPPED_CLAIM,
        }
    # Won the claim. Refresh the stale ORM row (synchronize_session=False)
    # so the rest of this function operates on the running state.
    db.refresh(execution_host)

    selected_packages = _selected_packages_for_host(db, plan_host_id)
    package_family = _resolve_package_family(db, plan_host_id)

    # A direct update host outside its maintenance window gives up the claim and
    # stays pending, whoever asked for the batch.
    deferral = direct_update_service.dispatch_deferral(
        db, execution, selected_packages, now=(clock or datetime.utcnow)()
    )
    if deferral is not None:
        host_id = execution_host.id
        system_snapshot = execution_host.system_id_snapshot
        db.rollback()
        return {
            "execution_host_id": host_id,
            "system_id": system_snapshot,
            "outcome": OUTCOME_DEFERRED,
            "reason": deferral["code"],
        }
    direct = any(
        (sp.details or {}).get("scope_kind") == "direct_update"
        for sp in selected_packages
    )

    # Audit the host start BEFORE the dispatch call so the audit row is
    # in place even if the transport call hangs and we abort.
    _emit_host_audit(
        action=AUDIT_EXECUTION_HOST_STARTED,
        execution=execution,
        execution_host=execution_host,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        extra={
            "package_family": package_family,
            "selected_package_count": len(selected_packages),
        },
    )

    # Defensive: a planned host with zero selected packages should
    # never have reached `pending` (Slice 1 marks it `skipped`),
    # but guard the dispatcher path anyway.
    if not selected_packages:
        execution_host.state = EXECUTION_HOST_STATE_FAILED
        execution_host.completed_at = datetime.utcnow()
        execution_host.error_details = {
            "code": ERROR_CODE_NO_SELECTED_PACKAGES,
            "message": "host has no selected packages to dispatch",
        }
        db.flush()
        _emit_host_audit(
            action=AUDIT_EXECUTION_HOST_FAILED,
            execution=execution,
            execution_host=execution_host,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
            extra={"error_code": ERROR_CODE_NO_SELECTED_PACKAGES},
        )
        return {
            "execution_host_id": execution_host.id,
            "system_id": execution_host.system_id_snapshot,
            "outcome": "failed",
            "error_code": ERROR_CODE_NO_SELECTED_PACKAGES,
        }

    if package_family == PACKAGE_MANAGER_FAMILY_UNKNOWN:
        execution_host.state = EXECUTION_HOST_STATE_FAILED
        execution_host.completed_at = datetime.utcnow()
        execution_host.error_details = {
            "code": ERROR_CODE_UNSUPPORTED_FAMILY,
            "package_family": package_family,
            "message": "host package-manager family is 'unknown'; refuse to dispatch",
        }
        _record_per_package_outcomes(
            db,
            execution_host=execution_host,
            selected_packages=selected_packages,
            package_family=package_family,
            outcome=PACKAGE_OUTCOME_FAILED,
            error_code=ERROR_CODE_UNSUPPORTED_FAMILY,
            preflight_versions=_preflight_versions_for_host(db, plan_host_id),
        )
        db.flush()
        _emit_host_audit(
            action=AUDIT_EXECUTION_HOST_FAILED,
            execution=execution,
            execution_host=execution_host,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
            extra={"error_code": ERROR_CODE_UNSUPPORTED_FAMILY},
        )
        return {
            "execution_host_id": execution_host.id,
            "system_id": execution_host.system_id_snapshot,
            "outcome": "failed",
            "error_code": ERROR_CODE_UNSUPPORTED_FAMILY,
        }

    # Resolve the System ORM row for the dispatch call. Slice 1
    # tolerates `system_id_snapshot is None` (host was deleted) but
    # those rows land as `skipped` at materialization time, not
    # `pending`. Defensive: if we somehow reached here without a
    # system_id, fail with a structured error.
    system: Optional[System] = None
    if execution_host.system_id_snapshot is not None:
        system = (
            db.query(System)
            .filter(System.id == execution_host.system_id_snapshot)
            .first()
        )
    if system is None:
        execution_host.state = EXECUTION_HOST_STATE_FAILED
        execution_host.completed_at = datetime.utcnow()
        execution_host.error_details = {
            "code": ERROR_CODE_TRANSPORT_UNAVAILABLE,
            "message": "system row not found at dispatch time",
            "system_id_snapshot": execution_host.system_id_snapshot,
        }
        _record_per_package_outcomes(
            db,
            execution_host=execution_host,
            selected_packages=selected_packages,
            package_family=package_family,
            outcome=PACKAGE_OUTCOME_FAILED,
            error_code=ERROR_CODE_TRANSPORT_UNAVAILABLE,
            preflight_versions=_preflight_versions_for_host(db, plan_host_id),
        )
        db.flush()
        _emit_host_audit(
            action=AUDIT_EXECUTION_HOST_FAILED,
            execution=execution,
            execution_host=execution_host,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
            extra={"error_code": ERROR_CODE_TRANSPORT_UNAVAILABLE},
        )
        return {
            "execution_host_id": execution_host.id,
            "system_id": execution_host.system_id_snapshot,
            "outcome": "failed",
            "error_code": ERROR_CODE_TRANSPORT_UNAVAILABLE,
        }

    actor = {"user_id": actor_user_id, "username": actor_username, "ip": actor_ip}
    host_args = {
        "execution": execution,
        "execution_host": execution_host,
        "selected_packages": selected_packages,
        "package_family": package_family,
        "direct": direct,
        "actor_user_id": actor_user_id,
        "actor_username": actor_username,
        "actor_ip": actor_ip,
    }
    with (
        transport_control.controlled(transport_control.PROBE_SECONDS)
        if direct
        else contextlib.nullcontext()
    ):
        failures, verified_specs = _revalidate_candidates(
            db,
            system=system,
            selected_packages=selected_packages,
            dispatch_callable=dispatch_callable,
            actor=actor,
        )
    if failures:
        return _fail_unqualified_host(db, failures=failures, **host_args)

    remediation_rows = [
        sp
        for sp in selected_packages
        if (sp.details or {}).get("scope_kind") == "remediation"
    ]
    if remediation_rows:
        # The last look before the host changes, after every probe of the host
        # and sampled from the clock now, so a window that closed while earlier
        # hosts ran is seen by this one. It runs inside the transaction that
        # holds the claim; a failure rolls that transaction back, so a claim for
        # work that does not go ahead is never committed, and a crash at any
        # point leaves the host pending. ``automatic`` is the caller's
        # provenance: unattended work that has lost its rule is never retried as
        # if an operator had asked for it.
        from . import patch_remediation_reconcile_service as remediation_gate

        blocked = remediation_gate.host_recheck(
            db,
            execution=execution,
            execution_host=execution_host,
            selected=remediation_rows,
            actor_user_id=actor_user_id,
            now=(clock or datetime.utcnow)(),
            automatic=automatic,
        )
        if blocked is not None:
            host_id = execution_host.id
            plan_host = execution_host.plan_host_id
            system_snapshot = execution_host.system_id_snapshot
            names = [sp.package_name for sp in remediation_rows]
            db.rollback()
            remediation_gate.record_host_deferral(db, plan_host, names, blocked)
            return {
                "execution_host_id": host_id,
                "system_id": system_snapshot,
                "outcome": OUTCOME_DEFERRED,
                "reason": blocked.get("code"),
            }

    package_specs: List[Tuple[str, Optional[str]]] = []
    for sp in selected_packages:
        default = [(sp.package_name, sp.available_version_snapshot)]
        if direct:
            default = direct_update_builds.install_specs(
                db, system.id, sp, package_family
            )
        package_specs.extend(verified_specs.get(sp.id, default))
    cmd = build_command_for_family(package_family, package_specs)

    versions_before = None
    send_check = functools.partial(
        _last_check,
        db,
        execution_id=execution.id,
        system=system,
        selected_packages=selected_packages,
        actor=actor,
        clock=clock or datetime.utcnow,
    )
    if direct:
        # The claim is made durable before the host is read. A crash from here
        # to the intent below leaves a running host with nothing recorded as
        # sent, which reconciliation gives back.
        db.commit()
        versions_before = direct_update_service.observe(db, system)
        # Everything that has to be read from the host has been. The window,
        # the run and the governance are judged once more, and stay held until
        # the intent is committed.
        stop, at_send = send_check()
        if stop is not None:
            return _stop_unsent_host(db, stop, **host_args)

    # Record what is about to be submitted, and commit it with the claim, before
    # the remote call. A crash after the host accepted the command then leaves a
    # running host with an intent instead of a rolled-back claim that would be
    # dispatched a second time.
    intent = _mutation_intent(db, system.id, cmd, package_specs, selected_packages)
    if direct:
        intent["history_ids"] = direct_update_service.prepare_history(
            db, execution, system, selected_packages
        )
        intent["versions_before"] = versions_before
    execution_host.mutation_intent = intent
    db.commit()
    if direct:
        stop = at_send()
        if stop is not None:
            return _stop_unsent_host(db, stop, **host_args)

    def before_send() -> Optional[Dict[str, Any]]:
        # Opening the connection takes time too, so the default transport asks
        # once more with nothing left but the command. The window is judged
        # after that check has been committed.
        refusal, final = send_check()
        db.commit()
        return refusal or final()

    chosen: List[str] = []
    claimed_id = execution_host.id

    def on_transport(name: str) -> None:
        direct_update_service.record_delivery(db, claimed_id, name)
        chosen.append(name)

    # Hand off to the adapter. Catch broad exceptions defensively so
    # one host's transport blowup cannot crash the rest of the batch.
    try:
        with (
            transport_control.controlled(
                transport_control.COMMAND_SECONDS, before_send, on_transport
            )
            if direct
            else contextlib.nullcontext()
        ):
            result = dispatch_callable(system, cmd)
    except Exception as exc:  # pragma: no cover - defensive
        # A direct update answers its caller with this text, so it names the
        # exception class only: the message can carry host or credential detail.
        if direct:
            db.rollback()
        result = DispatchResult(
            exit_code=-1,
            error=ERROR_CODE_TRANSPORT_ERROR,
            stderr=type(exc).__name__ if direct else f"adapter raised: {exc}",
            transport_name=chosen[-1] if chosen else None,
            # Whatever broke, a transport that can still deliver a command may
            # have taken this one.
            unconfirmed=bool(chosen)
            and not direct_update_service.host_evidence_settles(chosen[-1]),
        )

    if direct and result.send_refusal is not None:
        return _stop_unsent_host(db, result.send_refusal, **host_args)
    if direct and direct_update_service.send_is_unconfirmed(result):
        # The host may have the command and may still be running it. It stays
        # claimed by this run, is never sent again, and is settled from what the
        # host reports later.
        direct_update_service.hold_unconfirmed(db, execution_host, result)
        return {
            "execution_host_id": execution_host.id,
            "system_id": execution_host.system_id_snapshot,
            "outcome": OUTCOME_UNCONFIRMED,
            "transport": result.transport_name,
        }

    verification = (
        direct_update_service.verify_host(
            db,
            execution,
            system,
            selected_packages,
            intent["history_ids"],
            versions_before,
            result,
        )
        if direct
        else None
    )
    preflight_versions = _preflight_versions_for_host(db, plan_host_id)
    # A direct update's host fails on what verification found, before the
    # thresholds, the audit, the reboot queue or a later wave read its result.
    unconfirmed = (
        direct_update_service.verification_failure(verification)
        if verification is not None
        else None
    )

    if result.error or result.exit_code != 0 or unconfirmed is not None:
        host_outcome = "failed"
        error_code = (
            unconfirmed[0]
            if unconfirmed is not None
            else result.error or ERROR_CODE_PACKAGE_MANAGER_FAILED
        )
        execution_host.state = EXECUTION_HOST_STATE_FAILED
        execution_host.completed_at = datetime.utcnow()
        # PRA-175 Slice 2: ``command`` is the planned/raw argv (the
        # apt-get / dnf invocation the dispatcher built);
        # ``effective_argv`` (when the default dispatcher ran)
        # records the post-wrap argv actually sent to the transport
        # so operators see e.g. ``sudo -n apt-get install -y …``
        # without recomputing it from ``credential.sudo_method``.
        # The sudo password (password mode) never appears in
        # ``effective_argv`` — it travels through ``stdin`` and is
        # never persisted.
        execution_host.error_details = {
            "code": error_code,
            **({"message": unconfirmed[1]} if unconfirmed is not None else {}),
            "exit_code": result.exit_code,
            "stdout": _truncate(result.stdout),
            "stderr": _truncate(result.stderr),
            "duration_ms": result.duration_ms,
            "transport": result.transport_name,
            "command": " ".join(shlex.quote(c) for c in cmd),
            "effective_argv": (
                list(result.effective_argv)
                if result.effective_argv is not None
                else None
            ),
        }
        _record_per_package_outcomes(
            db,
            execution_host=execution_host,
            selected_packages=selected_packages,
            package_family=package_family,
            # After a clean exit, verification below marks exactly the packages
            # it could not confirm.
            outcome=(
                PACKAGE_OUTCOME_SUCCEEDED
                if unconfirmed is not None
                else PACKAGE_OUTCOME_FAILED
            ),
            error_code=None if unconfirmed is not None else error_code,
            preflight_versions=preflight_versions,
        )
        db.flush()
        _emit_host_audit(
            action=AUDIT_EXECUTION_HOST_FAILED,
            execution=execution,
            execution_host=execution_host,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
            extra={
                "error_code": error_code,
                "exit_code": result.exit_code,
                "transport": result.transport_name,
            },
        )
    else:
        host_outcome = "succeeded"
        execution_host.state = EXECUTION_HOST_STATE_SUCCEEDED
        execution_host.completed_at = datetime.utcnow()
        execution_host.error_details = {
            "stdout": _truncate(result.stdout),
            "stderr": _truncate(result.stderr),
            "exit_code": result.exit_code,
            "duration_ms": result.duration_ms,
            "transport": result.transport_name,
            "command": " ".join(shlex.quote(c) for c in cmd),
            "effective_argv": (
                list(result.effective_argv)
                if result.effective_argv is not None
                else None
            ),
        }
        _record_per_package_outcomes(
            db,
            execution_host=execution_host,
            selected_packages=selected_packages,
            package_family=package_family,
            outcome=PACKAGE_OUTCOME_SUCCEEDED,
            error_code=None,
            preflight_versions=preflight_versions,
        )
        db.flush()
        _emit_host_audit(
            action=AUDIT_EXECUTION_HOST_SUCCEEDED,
            execution=execution,
            execution_host=execution_host,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
            extra={
                "exit_code": result.exit_code,
                "transport": result.transport_name,
                "duration_ms": result.duration_ms,
            },
        )

    if verification is not None:
        direct_update_service.finish_host(
            db, execution, execution_host, selected_packages, verification
        )

    return {
        "execution_host_id": execution_host.id,
        "system_id": execution_host.system_id_snapshot,
        "outcome": host_outcome,
        "exit_code": result.exit_code,
        "transport": result.transport_name,
    }


def dispatch_next_batch(
    db: Session,
    execution_id: int,
    *,
    actor_user_id: int,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    dispatch_callable: Optional[DispatchCallable] = None,
    clock: Optional[Callable[[], datetime]] = None,
    automatic: bool = False,
) -> DispatchBatchSummary:
    """Dispatch the next eligible batch of pending hosts for an
    execution.

    * Refuses unknown executions (404 via "not found" message).
    * Refuses non-`running` executions (`pending` / `paused` /
      `succeeded` / `failed` / `canceled`) with structured 422.
    * Picks the lowest wave_index that has at least one `pending`
      host. Returns ``no_pending=True`` when no wave has pending
      hosts left.
    * Dispatches at most ``execution.max_parallel_per_wave`` hosts
      from that wave, ordered by id for determinism.
    * Per host: see ``_process_host``.

    Slice 3 lifecycle hooks (run after each per-host commit):

    * Reconcile any newly-completed waves and emit
      ``patch_update_execution.wave_completed`` for waves that
      haven't yet been recorded.
    * If every host across every wave is terminal, transition the
      execution to ``succeeded`` / ``failed``, set ``completed_at``,
      emit ``patch_update_execution.completed``, and stop.
    * Otherwise, evaluate ``failure_threshold_percent``; if breached,
      auto-pause the execution with a structured
      ``failure_threshold_exceeded`` reason, emit
      ``patch_update_execution.paused`` with the breach context,
      and stop. Unprocessed hosts remain ``pending``.

    Refreshes ``execution.progress_summary`` after the batch (the
    summary now also carries ``completed_wave_indexes`` and
    ``threshold_pause`` from the lifecycle hooks).
    """
    _require_actor(db, actor_user_id)
    execution = _require_execution(db, execution_id)
    if execution.state != EXECUTION_STATE_RUNNING:
        raise PatchUpdateExecutionError(
            f"execution {execution_id} is in state {execution.state!r}; only "
            f"'{EXECUTION_STATE_RUNNING}' executions may dispatch"
        )

    if dispatch_callable is None:
        dispatch_callable = lambda system, cmd: default_dispatch(db, system, cmd)

    wave_index = _select_lowest_pending_wave(db, execution.id)
    if wave_index is None:
        # Nothing left to dispatch in any wave. Run a final
        # reconciliation pass so any waves that completed earlier
        # without a dispatch call (e.g. all-skipped waves recorded at
        # materialization time) get their wave_completed event, and
        # so the execution transitions to its terminal state if every
        # host is terminal.
        summary = DispatchBatchSummary(
            execution_id=execution.id,
            wave_index=None,
            no_pending=True,
        )
        summary.completed_wave_indexes = _emit_unrecorded_wave_completions(
            db,
            execution=execution,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
        )
        if _maybe_finalize_execution(
            db,
            execution=execution,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
        ):
            summary.finalized_state = execution.state
        execution.progress_summary = _build_progress_summary(db, execution.id)
        db.commit()
        db.refresh(execution)
        return summary

    # PRA-172 Slice 5: dependent-wave reboot gate. Before
    # dispatching wave_index, check that all earlier waves' reboot
    # rows are in safe states (``not_required`` / ``healthy`` /
    # ``skipped``). If any earlier wave still has rows in
    # ``pending`` / ``scheduled`` / ``rebooting`` / ``verifying``
    # OR has rows in ``failed`` (terminal verification failure),
    # refuse to advance. Remaining wave_index hosts stay
    # ``pending`` so a subsequent dispatch call can retry once
    # operators drive the reboot queue forward. Lazy import to
    # avoid a circular reference.
    from . import patch_reboot_service

    gate_blocker = patch_reboot_service.is_wave_blocked_by_reboot_gate(
        db, execution.id, wave_index
    )
    if gate_blocker is not None:
        summary = DispatchBatchSummary(
            execution_id=execution.id,
            wave_index=wave_index,
            dispatched_count=0,
            no_pending=False,
            pause_reason="reboot_gate_pending",
            threshold_pause=gate_blocker,
        )
        # Refresh progress_summary so the read API surfaces the
        # blocker context.
        execution.progress_summary = {
            **(execution.progress_summary or {}),
            "wave_reboot_gate_blocker": gate_blocker,
        }
        db.commit()
        db.refresh(execution)
        return summary

    # No gate block: clear any stale blocker context the previous
    # call may have recorded.
    if (execution.progress_summary or {}).get("wave_reboot_gate_blocker") is not None:
        updated_summary = dict(execution.progress_summary or {})
        updated_summary.pop("wave_reboot_gate_blocker", None)
        execution.progress_summary = updated_summary
        db.commit()
        db.refresh(execution)

    hosts = _take_pending_hosts(
        db, execution.id, wave_index, execution.max_parallel_per_wave
    )

    summary = DispatchBatchSummary(
        execution_id=execution.id,
        wave_index=wave_index,
        dispatched_count=len(hosts),
    )

    for host_row in hosts:
        # Re-check execution state inside the loop so a concurrent
        # pause/cancel halts the batch cleanly. (Slice 1 transitions
        # are metadata-only so this is the dispatcher's only check.)
        db.refresh(execution)
        if execution.state != EXECUTION_STATE_RUNNING:
            summary.pause_reason = (
                f"execution transitioned to {execution.state!r} mid-batch"
            )
            break
        from . import direct_update_service

        with direct_update_service.host_guard(db, host_row) as free:
            if not free:
                summary.dispatched_count -= 1
                summary.pause_reason = PAUSE_REASON_HOST_BUSY
                break
            host_summary = _process_host(
                db,
                execution=execution,
                execution_host=host_row,
                actor_user_id=actor_user_id,
                actor_username=actor_username,
                actor_ip=actor_ip,
                dispatch_callable=dispatch_callable,
                clock=clock,
                automatic=automatic,
            )
        if host_summary["outcome"] == OUTCOME_NOT_RUNNING:
            summary.dispatched_count -= 1
            summary.pause_reason = (
                f"execution transitioned to {host_summary['execution_state']!r} "
                "mid-batch"
            )
            break
        if host_summary["outcome"] in (OUTCOME_AT_CAPACITY, OUTCOME_DEFERRED):
            # The host was not touched and stays pending. Nothing further is
            # tried in this batch: the reason is the same for the rest.
            summary.dispatched_count -= 1
            summary.pause_reason = (
                PAUSE_REASON_AT_CAPACITY
                if host_summary["outcome"] == OUTCOME_AT_CAPACITY
                else PAUSE_REASON_RECHECK_FAILED
            )
            break
        if host_summary["outcome"] == OUTCOME_SKIPPED_CLAIM:
            # PRA-180 PATCH-01: a concurrent dispatcher claimed this host
            # between the batch SELECT and our claim. It was not dispatched
            # here, so don't record or count it.
            summary.dispatched_count -= 1
            continue
        summary.host_outcomes.append(host_summary)
        if host_summary["outcome"] == OUTCOME_UNCONFIRMED:
            # Neither succeeded nor failed yet: nothing completes or breaches.
            continue
        if host_summary["outcome"] == "succeeded":
            summary.succeeded_count += 1
            _record_cve_status_for_host(db, host_row)
        else:
            summary.failed_count += 1

        # Slice 3 lifecycle hooks. Order matters:
        # 1. Wave-completion: emit wave_completed for any waves that
        #    just became fully terminal (idempotent via
        #    progress_summary.completed_wave_indexes).
        # 2. Plan-completion: if every host is terminal, finalize
        #    succeeded/failed and stop the loop.
        # 3. Threshold auto-pause: if not finalized, check the
        #    failure-threshold and pause if breached.
        newly_done = _emit_unrecorded_wave_completions(
            db,
            execution=execution,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
        )
        for w in newly_done:
            if w not in summary.completed_wave_indexes:
                summary.completed_wave_indexes.append(w)

        if _maybe_finalize_execution(
            db,
            execution=execution,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
        ):
            summary.finalized_state = execution.state
            break

        breach = _maybe_threshold_auto_pause(
            db,
            execution=execution,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
        )
        if breach is not None:
            summary.threshold_pause = breach
            summary.pause_reason = PAUSE_REASON_THRESHOLD_EXCEEDED
            break

    execution.progress_summary = _build_progress_summary(db, execution.id)
    db.commit()
    db.refresh(execution)
    return summary


# ---------------------------------------------------------------------------
# Read helper for routes / UI per-package drill-down
# ---------------------------------------------------------------------------


def list_host_packages(
    db: Session, execution_host_id: int
) -> List[PatchUpdateExecutionHostPackage]:
    """Per-package result rows for one execution host, ordered by
    ``(outcome, package_name, id)`` for stable rendering."""
    if (
        db.query(PatchUpdateExecutionHost.id)
        .filter(PatchUpdateExecutionHost.id == execution_host_id)
        .first()
        is None
    ):
        raise PatchUpdateExecutionError(
            f"patch update execution host id={execution_host_id} not found"
        )
    return (
        db.query(PatchUpdateExecutionHostPackage)
        .filter(PatchUpdateExecutionHostPackage.execution_host_id == execution_host_id)
        .order_by(
            PatchUpdateExecutionHostPackage.outcome.asc(),
            PatchUpdateExecutionHostPackage.package_name.asc(),
            PatchUpdateExecutionHostPackage.id.asc(),
        )
        .all()
    )


def selected_packages_for_host(
    db: Session, plan_host_id: int
) -> List[PatchUpdatePlanSelectedPackage]:
    """The packages the plan selected for one host, as the dispatch sees them."""
    return _selected_packages_for_host(db, plan_host_id)


def settle_interrupted_host(
    db: Session,
    execution_host: PatchUpdateExecutionHost,
    selected_packages: List[PatchUpdatePlanSelectedPackage],
    *,
    succeeded: bool,
    now: datetime,
    commit: bool = True,
) -> None:
    """Record the outcome of a host whose dispatch was interrupted, from package
    evidence collected afterwards. The caller decides ``succeeded``; nothing is
    dispatched again. With ``commit`` False the caller commits it with the rest
    of what it records, and then records the CVE status."""
    package_family = _resolve_package_family(db, execution_host.plan_host_id)
    execution_host.completed_at = now
    if succeeded:
        execution_host.state = "succeeded"
        outcome, code = PACKAGE_OUTCOME_SUCCEEDED, None
    else:
        execution_host.state = "failed"
        outcome, code = PACKAGE_OUTCOME_FAILED, "interrupted"
        execution_host.error_details = {
            "code": "interrupted",
            "message": "dispatch was interrupted and fresh package evidence "
            "does not show the update installed",
        }
    _record_per_package_outcomes(
        db,
        execution_host=execution_host,
        selected_packages=selected_packages,
        package_family=package_family,
        outcome=outcome,
        error_code=code,
        preflight_versions=_preflight_versions_for_host(
            db, execution_host.plan_host_id
        ),
    )
    if commit:
        db.commit()
        _record_cve_status_for_host(db, execution_host)
