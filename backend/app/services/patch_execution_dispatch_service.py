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

Audit events emitted. Host events go through ``safe_emit`` with no
``db=``, per the session-boundary lock. The lifecycle events (wave
completed, completed, threshold auto-pause) go through ``emit(db, ...)``
instead, so each is committed in one transaction with the state or marker
it reports, and a failure to write it leaves neither:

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
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Awaitable, Callable, Dict, Iterator, List, Optional, Set, Tuple

from sqlalchemy import func, null
from sqlalchemy import text as sql_text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, joinedload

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
from . import (
    direct_update_builds,
    notification_events,
    patch_cve_changes_service,
    patch_reboot_service,
    patch_remediation_service,
    patch_scope,
)
from . import third_party_update_service as candidates
from . import transport_control
from .audit_event_service import emit as emit_audit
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


def _isolated_session(db: Session) -> Session:
    """A session on its own connection from the engine ``db`` is bound to, even
    when ``db`` is bound to one open connection. It is configured as the
    application sessions are, so a commit does not expire what was validated."""
    bind = db.get_bind()
    return Session(
        bind=bind.engine if isinstance(bind, Connection) else bind,
        autoflush=False,
        expire_on_commit=False,
    )


def _route(system: System) -> Tuple[Any, ...]:
    metadata = system.system_metadata
    return (
        system.id,
        system.hostname,
        str(system.ip_address),
        system.transport_preference,
        system.credentials_id,
        metadata.ssh_port if metadata is not None else None,
    )


def isolated_default_dispatch(
    db: Session, system: System, cmd: List[str]
) -> DispatchResult:
    """:func:`default_dispatch` for a read-only probe made while ``db`` holds an
    uncommitted claim, on a session of its own.

    The SSH service commits its connection housekeeping, which on ``db`` would
    also persist the claim. Here the system is loaded in the probe's own
    session and must be the target the claim was made on; a changed route or
    credential is refused unsent, never rebound. Commands that change the host
    are sent on ``db`` with :func:`default_dispatch`.

    The probe holds a second connection while it runs. If none is free within
    the pool timeout the call raises, the revalidation records a failed probe,
    and the host is failed with ``candidate_revalidation_failed``; it is not
    deferred."""
    own = _isolated_session(db)
    try:
        target = own.get(System, system.id)
        if target is None or _route(target) != _route(system):
            return DispatchResult(
                exit_code=-1,
                error=ERROR_CODE_TRANSPORT_UNAVAILABLE,
                stderr="the target is not the one the host was claimed on",
            )
        return default_dispatch(own, target, cmd)
    finally:
        own.close()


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


def _acknowledged_failures(execution: PatchUpdateExecution) -> int:
    """Failed hosts the latest persisted threshold pause already accounted for.
    An operator resume keeps that snapshot, so the same failures do not pause
    the run again; only a further failure can."""
    snapshot = (execution.progress_summary or {}).get("threshold_pause")
    if not isinstance(snapshot, dict):
        return 0
    try:
        return int(snapshot.get("failed_terminal_hosts") or 0)
    except (TypeError, ValueError):
        return 0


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


def _lock_progress(db: Session, execution: PatchUpdateExecution) -> Dict[str, Any]:
    """Lock the execution row for a ``progress_summary`` change and return the
    summary as last committed.

    Every writer here takes this lock, then reads, changes and commits, so the
    completed-wave marker, the pause context and the host counts never overwrite
    one another from a stale read. Pending changes are flushed first, since the
    row is read again."""
    db.flush()
    db.query(PatchUpdateExecution).filter(
        PatchUpdateExecution.id == execution.id
    ).with_for_update(key_share=True).populate_existing().one()
    return dict(execution.progress_summary or {})


def _refresh_progress(db: Session, execution: PatchUpdateExecution) -> None:
    """Rebuild the host and package counts under the row lock."""
    _lock_progress(db, execution)
    progress = _build_progress_summary(db, execution.id)
    if progress != execution.progress_summary:
        execution.progress_summary = progress


def _record_completed_wave(
    db: Session, execution: PatchUpdateExecution, wave_index: int
) -> bool:
    """Append ``wave_index`` to the JSONB completed-waves list in
    ``progress_summary``. Returns whether it was not recorded yet."""
    summary = _lock_progress(db, execution)
    existing = list(summary.get("completed_wave_indexes") or [])
    if wave_index in existing:
        return False
    existing.append(wave_index)
    existing.sort()
    summary["completed_wave_indexes"] = existing
    execution.progress_summary = summary
    return True


def _record_threshold_pause(
    db: Session, execution: PatchUpdateExecution, breach_context: Dict[str, Any]
) -> None:
    """Stash the breach context inside ``progress_summary`` so the
    operator UI can render the threshold-pause callout without parsing
    the freeform pause_reason text."""
    summary = _lock_progress(db, execution)
    summary["threshold_pause"] = breach_context
    execution.progress_summary = summary


# Advisory-lock namespace ("PE") serializing one execution's lifecycle
# bookkeeping: wave completion, finalization and the reboot reconciliation they
# start. The second key is the execution id.
_LIFECYCLE_LOCK_NAMESPACE = 0x5045
# How long a caller waits for another worker doing that bookkeeping.
LIFECYCLE_LOCK_TIMEOUT_MS = 5000


@contextlib.contextmanager
def _lifecycle_lock(
    db: Session, execution_id: int, *, wait: bool = True
) -> Iterator[bool]:
    """Hold the lifecycle lock of one execution while the body runs.

    The lock is taken on a connection of its own, so a commit the bookkeeping
    makes on ``db`` (a reboot probe commits) does not release it, and it never
    blocks a row update ``db`` makes. Yields whether it was acquired; ``wait``
    False only tries. A caller without it does none of the wave or completion
    bookkeeping: the holder, or a later dispatch or reconciliation pass, records
    what it finds complete."""
    bind = db.get_bind()
    engine = bind.engine if isinstance(bind, Connection) else bind
    own: Optional[Connection] = None
    held = False
    key = {"ns": _LIFECYCLE_LOCK_NAMESPACE, "id": execution_id}
    try:
        own = engine.connect()
        if wait:
            own.execute(
                sql_text("SELECT set_config('lock_timeout', :timeout, true)"),
                {"timeout": f"{LIFECYCLE_LOCK_TIMEOUT_MS}ms"},
            )
            own.execute(sql_text("SELECT pg_advisory_xact_lock(:ns, :id)"), key)
            held = True
        else:
            held = bool(
                own.execute(
                    sql_text("SELECT pg_try_advisory_xact_lock(:ns, :id)"), key
                ).scalar()
            )
    except SQLAlchemyError as exc:
        # A lock wait that timed out, or no connection free for the lock.
        logger.info(
            "lifecycle bookkeeping for execution=%d was not locked: %s",
            execution_id,
            type(exc).__name__,
        )
    try:
        yield held
    finally:
        if own is not None:
            # Ending the lock's transaction releases the lock.
            own.close()


def _emit_lifecycle_audit(
    db: Session,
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
    # Commits what the session holds with the event: the state or marker the
    # event reports. A failed write rolls both back and raises.
    emit_audit(
        db,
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


def _waves_missing_reboot_rows(
    db: Session, execution_id: int, wave_indexes: List[int]
) -> List[int]:
    """Recorded waves with fewer reboot queue rows than hosts: their reboot
    setup failed or was interrupted after the wave was recorded."""
    if not wave_indexes:
        return []
    reboot_row = patch_reboot_service.PatchUpdateExecutionReboot
    hosts = Counter(
        w
        for (w,) in db.query(PatchUpdateExecutionHost.wave_index).filter(
            PatchUpdateExecutionHost.execution_id == execution_id,
            PatchUpdateExecutionHost.wave_index.in_(wave_indexes),
        )
    )
    rows = Counter(
        w
        for (w,) in db.query(reboot_row.wave_index).filter(
            reboot_row.execution_id == execution_id,
            reboot_row.wave_index.in_(wave_indexes),
        )
    )
    return [w for w in sorted(set(wave_indexes)) if rows[w] < hosts[w]]


def _emit_unrecorded_wave_completions(
    db: Session,
    *,
    execution: PatchUpdateExecution,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str],
    evidence_runner: Optional[Callable[..., Dict[str, Any]]] = None,
) -> List[int]:
    """Walk all wave indexes on this execution; for any wave that is
    complete and whose index is not yet in
    ``progress_summary.completed_wave_indexes``, emit
    ``patch_update_execution.wave_completed`` and record the index.

    The record and its event are committed together, before the wave's reboot
    setup, which is attempted again on every later call for as long as the wave
    has fewer reboot rows than hosts, so a failed or interrupted setup is
    repaired without the event being written again. A failure to write the
    event records neither and raises; a later call records both.

    Returns the list of newly-emitted wave indexes for the caller to
    surface in the dispatch summary.
    """
    audit_actor = {
        "actor_user_id": actor_user_id,
        "actor_username": actor_username,
        "actor_ip": actor_ip,
    }
    newly_completed: List[int] = []
    for wave_index in _wave_indexes_for_execution(db, execution.id):
        if wave_index in _completed_wave_indexes(execution):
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
        if not _record_completed_wave(db, execution, wave_index):
            db.commit()
            continue
        _emit_lifecycle_audit(
            db,
            action=AUDIT_EXECUTION_WAVE_COMPLETED,
            execution=execution,
            **audit_actor,
            extra={
                "wave_index": wave_index,
                "host_count": len(wave_rows),
                "host_counts_by_state": wave_counts,
            },
            related_system_ids=patch_scope.execution_wave_target_system_ids(
                db, execution.id, wave_index
            ),
        )
        newly_completed.append(wave_index)
        _set_up_wave_reboots(
            db, execution, wave_index, audit_actor, evidence_runner=evidence_runner
        )
    for wave_index in _waves_missing_reboot_rows(
        db, execution.id, _completed_wave_indexes(execution)
    ):
        if wave_index not in newly_completed:
            _set_up_wave_reboots(
                db, execution, wave_index, audit_actor, evidence_runner=evidence_runner
            )
    return newly_completed


def record_completed_waves(
    db: Session,
    *,
    execution: PatchUpdateExecution,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str],
) -> List[int]:
    """Record and announce every wave of ``execution`` that is complete and not
    yet recorded; see ``_emit_unrecorded_wave_completions``. For callers outside
    the dispatcher, such as cancel."""
    return _emit_unrecorded_wave_completions(
        db,
        execution=execution,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
    )


def _set_up_wave_reboots(
    db: Session,
    execution: PatchUpdateExecution,
    wave_index: int,
    audit_actor: Dict[str, Any],
    *,
    evidence_runner: Optional[Callable[..., Dict[str, Any]]] = None,
) -> None:
    """Reconcile the reboot queue rows of one completed wave.

    PRA-172 Slice 5: as each wave completes, reconcile the reboot queue rows
    for THAT wave's hosts so the dependent-wave gate has rows to inspect before
    the next wave can dispatch. The execution stays in ``running`` here. Best
    effort: a failure is surfaced to operators and never undoes the recorded
    wave; a later call sets the wave up again while rows are missing.
    ``evidence_runner`` carries the reboot-required probe; the default is the
    dispatch transport."""
    actor_user_id = audit_actor["actor_user_id"]
    actor_username = audit_actor["actor_username"]
    actor_ip = audit_actor["actor_ip"]
    # Read now: after a failed flush the row's attributes cannot be loaded
    # until the session is rolled back.
    execution_id = execution.id
    try:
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
            evidence_runner=evidence_runner,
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
                safe_emit(
                    **patch_reboot_service.reboot_audit_event(
                        action=action,
                        row=row,
                        actor_user_id=actor_user_id,
                        actor_username=actor_username,
                        actor_ip=actor_ip,
                    )
                )
    except Exception as exc:  # pylint: disable=broad-except
        logger.warning(
            "per-wave reboot reconcile failed for execution=%d wave=%d: %s",
            execution_id,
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
        patch_reboot_service.surface_reconciliation_failure(
            db,
            execution_id,
            reason=str(exc),
            phase="wave_reconcile",
            wave_index=wave_index,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
        )


def _record_cve_status(db: Session, execution_id: int) -> bool:
    """Record, per host, that the finished run now awaits verification, before
    any post-update inventory arrives. It never undoes the terminal state it
    follows. Returns whether every succeeded host is recorded; recording a host
    again keeps its rows, so a failed pass is safe to repeat."""
    recorded = True
    hosts = (
        db.query(
            PatchUpdateExecutionHost.system_id_snapshot,
            PatchUpdateExecutionHost.plan_host_id,
        )
        .filter(
            PatchUpdateExecutionHost.execution_id == execution_id,
            PatchUpdateExecutionHost.state == "succeeded",
            PatchUpdateExecutionHost.system_id_snapshot.isnot(None),
        )
        .all()
    )
    for system_id, plan_host_id in hosts:
        try:
            patch_cve_changes_service.record_execution_host(db, system_id, plan_host_id)
            db.commit()
        except Exception:  # pylint: disable=broad-except
            db.rollback()
            recorded = False
            logger.exception(
                "could not record CVE status for execution %s", execution_id
            )
    return recorded


def _record_cve_status_for_host(
    db: Session, execution_host: PatchUpdateExecutionHost
) -> None:
    """Record that a host whose update just succeeded now awaits verification.
    Done as the host completes, ahead of any later wave, scan or inventory that
    could supersede it. Best effort and isolated: a failure rolls back only this
    recording."""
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
    evidence_runner: Optional[Callable[..., Dict[str, Any]]] = None,
) -> bool:
    """If every host across every wave is terminal and the execution
    is still ``running``, transition it to ``succeeded`` (no failed
    hosts) or ``failed`` (any failed host) and emit
    ``patch_update_execution.completed`` exactly once. Returns True
    on transition, False otherwise.

    Idempotency: the transition is a compare-and-set on ``running``, so a
    pause, cancel or finalization another session committed first wins and
    everything below runs at most once. The terminal state, its
    ``completed_at``, the final counts, the ``completed`` event (carrying the
    same ``completed_at``) and the follow-up marker are committed in one
    transaction; a failure to write the event commits none of them and raises,
    and a later pass completes the run afresh. The follow-up work (notification,
    CVE status, reboot queue) then runs, each step cleared from the marker as
    it is durably done; see ``_run_completion_followup``.
    """
    if execution.state != EXECUTION_STATE_RUNNING:
        return False
    if not _execution_is_complete(db, execution.id):
        return False

    failed, total = _terminal_host_counts(db, execution.id)
    final_state = EXECUTION_STATE_FAILED if failed > 0 else EXECUTION_STATE_SUCCEEDED
    now = datetime.utcnow()
    db.flush()
    claimed = (
        db.query(PatchUpdateExecution)
        .filter(
            PatchUpdateExecution.id == execution.id,
            PatchUpdateExecution.state == EXECUTION_STATE_RUNNING,
        )
        .update(
            {
                PatchUpdateExecution.state: final_state,
                PatchUpdateExecution.completed_at: now,
            },
            synchronize_session=False,
        )
    )
    db.refresh(execution)
    if not claimed:
        return False
    _refresh_progress(db, execution)
    summary = dict(execution.progress_summary or {})
    # A finished run is no longer held for a reboot gate.
    summary.pop("wave_reboot_gate_blocker", None)
    summary[COMPLETION_FOLLOWUP_KEY] = {"steps": list(COMPLETION_FOLLOWUP_STEPS)}
    execution.progress_summary = summary
    audit_actor = {
        "actor_user_id": actor_user_id,
        "actor_username": actor_username,
        "actor_ip": actor_ip,
    }
    _emit_lifecycle_audit(
        db,
        action=AUDIT_EXECUTION_COMPLETED,
        execution=execution,
        **audit_actor,
        extra={
            "final_state": final_state,
            "failed_terminal_hosts": failed,
            "terminal_hosts": total,
            "completed_at": now.isoformat(),
        },
        related_system_ids=patch_scope.execution_target_system_ids(db, execution.id),
    )
    _run_completion_followup(db, execution, audit_actor, evidence_runner)
    return True


# What a completed execution still owes after its terminal commit, kept in its
# ``progress_summary`` from that commit until each step is durably done: the
# ``patch.executed`` notification, the CVE status of its hosts and its reboot
# queue. A step that fails stays listed and is tried again by the
# reconciliation sweep: on each pass for the first
# ``COMPLETION_FOLLOWUP_MAX_ATTEMPTS`` attempts, then no sooner than the marker's
# ``next_attempt_at``, a delay that doubles with each further attempt up to
# ``COMPLETION_FOLLOWUP_BACKOFF_MAX_SECONDS``. Recovery never gives up for good.
COMPLETION_FOLLOWUP_KEY = "completion_followup"
FOLLOWUP_NOTICE = "notice"
FOLLOWUP_CVE_STATUS = "cve_status"
FOLLOWUP_REBOOT_QUEUE = "reboot_queue"
COMPLETION_FOLLOWUP_STEPS = (
    FOLLOWUP_NOTICE,
    FOLLOWUP_CVE_STATUS,
    FOLLOWUP_REBOOT_QUEUE,
)
COMPLETION_FOLLOWUP_MAX_ATTEMPTS = 5
COMPLETION_FOLLOWUP_BACKOFF_SECONDS = 300
COMPLETION_FOLLOWUP_BACKOFF_MAX_SECONDS = 6 * 3600


def _followup_retry_delay(attempts: int) -> timedelta:
    """How long the sweep waits before trying a marker again after
    ``attempts`` attempts."""
    beyond = attempts - COMPLETION_FOLLOWUP_MAX_ATTEMPTS
    if beyond < 0:
        return timedelta(0)
    seconds = COMPLETION_FOLLOWUP_BACKOFF_SECONDS * 2 ** min(beyond, 16)
    return timedelta(seconds=min(seconds, COMPLETION_FOLLOWUP_BACKOFF_MAX_SECONDS))


def completion_followup_steps(execution: PatchUpdateExecution) -> List[str]:
    """The follow-up steps a completed execution still owes."""
    marker = (execution.progress_summary or {}).get(COMPLETION_FOLLOWUP_KEY)
    if not isinstance(marker, dict):
        return []
    return [str(step) for step in marker.get("steps") or []]


def _clear_followup_step(
    db: Session, execution: PatchUpdateExecution, step: str
) -> bool:
    """Drop ``step`` from the marker under the row lock, uncommitted, so the
    caller commits it with the step's own durable write. Returns False when the
    step is no longer listed: another worker did it."""
    summary = _lock_progress(db, execution)
    marker = summary.get(COMPLETION_FOLLOWUP_KEY)
    if not isinstance(marker, dict) or step not in (marker.get("steps") or []):
        return False
    steps = [s for s in marker["steps"] if s != step]
    if steps:
        summary[COMPLETION_FOLLOWUP_KEY] = {**marker, "steps": steps}
    else:
        summary.pop(COMPLETION_FOLLOWUP_KEY, None)
    execution.progress_summary = summary
    return True


def _finish_followup_step(
    db: Session, execution: PatchUpdateExecution, step: str
) -> None:
    """Commit a step's removal from the marker once it is durably done."""
    if _clear_followup_step(db, execution, step):
        db.commit()


def _send_completion_notice(db: Session, execution: PatchUpdateExecution) -> None:
    """Send the ``patch.executed`` notification in the transaction that removes
    its step from the marker, so it is sent once. A failure keeps the step."""
    if not _clear_followup_step(db, execution, FOLLOWUP_NOTICE):
        return
    plan_name = None
    if execution.plan is not None:
        plan_name = getattr(execution.plan, "name", None)
    try:
        notification_events.emit_patch_executed(
            db,
            execution_id=execution.id,
            plan_id=execution.plan_id,
            plan_name=plan_name,
            state=execution.state,
            progress=dict(execution.progress_summary or {}),
            strict=True,
        )
        db.commit()
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.warning(
            "completion notification for execution=%d failed: %s",
            execution.id,
            type(exc).__name__,
        )


def _count_followup_attempt(db: Session, execution: PatchUpdateExecution) -> None:
    """Count an attempt on a marker that still lists steps and set when the
    sweep may try it next, then commit."""
    summary = _lock_progress(db, execution)
    marker = summary.get(COMPLETION_FOLLOWUP_KEY)
    if isinstance(marker, dict):
        attempts = int(marker.get("attempts") or 0) + 1
        now = datetime.utcnow()
        summary[COMPLETION_FOLLOWUP_KEY] = {
            **marker,
            "attempts": attempts,
            "last_attempt_at": now.isoformat(),
            "next_attempt_at": (now + _followup_retry_delay(attempts)).isoformat(),
        }
        execution.progress_summary = summary
        if attempts >= COMPLETION_FOLLOWUP_MAX_ATTEMPTS:
            logger.warning(
                "completion follow-up for execution=%d still owes %s after %d "
                "attempts; retrying with backoff",
                execution.id,
                ",".join(str(step) for step in marker.get("steps") or []),
                attempts,
            )
    db.commit()


def _run_completion_followup(
    db: Session,
    execution: PatchUpdateExecution,
    audit_actor: Dict[str, Any],
    evidence_runner: Optional[Callable[..., Dict[str, Any]]] = None,
) -> None:
    """Do the follow-up steps the execution's marker still lists.

    The notification row is committed together with its step's removal, so it
    is sent once. The CVE status and the reboot queue are safe to repeat, and
    their steps are removed once they report success. A step that fails is left
    listed, and the attempt is counted on the marker. ``evidence_runner``
    carries any reboot-required probe."""
    steps = completion_followup_steps(execution)
    if FOLLOWUP_NOTICE in steps:
        _send_completion_notice(db, execution)
    if FOLLOWUP_CVE_STATUS in steps and _record_cve_status(db, execution.id):
        _finish_followup_step(db, execution, FOLLOWUP_CVE_STATUS)
    if (
        FOLLOWUP_REBOOT_QUEUE in steps
        and patch_reboot_service.auto_reconcile_on_terminal(
            db, execution.id, evidence_runner=evidence_runner, **audit_actor
        )
    ):
        _finish_followup_step(db, execution, FOLLOWUP_REBOOT_QUEUE)
    _count_followup_attempt(db, execution)


def retry_completion_followup(
    db: Session,
    execution_id: int,
    *,
    actor_user_id: Optional[int],
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    evidence_runner: Optional[Callable[..., Dict[str, Any]]] = None,
) -> bool:
    """Try again the follow-up steps a completed execution still owes, under
    its lifecycle lock (only tried: a holder is already at it). Returns whether
    an attempt was made."""
    with _lifecycle_lock(db, execution_id, wait=False) as held:
        if not held:
            return False
        execution = (
            db.query(PatchUpdateExecution)
            .filter(PatchUpdateExecution.id == execution_id)
            .populate_existing()
            .first()
        )
        if (
            execution is None
            or execution.state
            not in (EXECUTION_STATE_SUCCEEDED, EXECUTION_STATE_FAILED)
            or not completion_followup_steps(execution)
        ):
            return False
        _run_completion_followup(
            db,
            execution,
            {
                "actor_user_id": actor_user_id,
                "actor_username": actor_username,
                "actor_ip": actor_ip,
            },
            evidence_runner,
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
    nothing terminal yet), and when every failed host was already accounted
    for by the latest threshold pause, which an operator resume keeps: the
    resumed run proceeds until a new failure. The pause is a compare-and-set
    on ``running``:
    when another session paused, canceled or finished the execution first,
    nothing is recorded or emitted here. The pause, its context and its event
    are committed together, with anything else the session holds; a failure
    to write the event commits none of it and raises.
    """
    if execution.state != EXECUTION_STATE_RUNNING:
        return None
    failed, total = _terminal_host_counts(db, execution.id)
    if failed <= _acknowledged_failures(execution):
        return None
    breach = _threshold_breach_context(execution, failed, total)
    if breach is None:
        return None
    now = datetime.utcnow()
    db.flush()
    claimed = (
        db.query(PatchUpdateExecution)
        .filter(
            PatchUpdateExecution.id == execution.id,
            PatchUpdateExecution.state == EXECUTION_STATE_RUNNING,
        )
        .update(
            {
                PatchUpdateExecution.state: EXECUTION_STATE_PAUSED,
                PatchUpdateExecution.paused_at: now,
                PatchUpdateExecution.pause_reason: PAUSE_REASON_THRESHOLD_EXCEEDED,
            },
            synchronize_session=False,
        )
    )
    db.refresh(execution)
    if not claimed:
        return None
    _record_threshold_pause(db, execution, breach)
    _emit_lifecycle_audit(
        db,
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
    return dict(rows)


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


@dataclass
class _Revalidation:
    """Inputs and shared readings of one candidate revalidation pass."""

    db: Session
    system: System
    dispatch_callable: Optional[DispatchCallable]
    actor: Optional[Dict[str, Any]]
    # Readings shared by the direct update rows of this one check.
    direct_readings: Dict[str, Any] = field(default_factory=dict)
    # Trusted origins, read once when a row first needs the host asked.
    entries: Optional[List[Any]] = None
    # Install specs by selected row id.
    specs: Dict[int, List[Tuple[str, str]]] = field(default_factory=dict)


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
    check = _Revalidation(db, system, dispatch_callable, actor)
    failures: List[Dict[str, Any]] = []
    for sp in selected_packages:
        version = sp.available_version_snapshot
        blockers = _revalidate_row(check, sp, version)
        if blockers:
            failures.append(
                {
                    "package": sp.package_name,
                    "version": version,
                    "blockers": blockers,
                }
            )
    return failures, check.specs


def _scope_kind(sp: PatchUpdatePlanSelectedPackage) -> Optional[str]:
    return (sp.details or {}).get("scope_kind")


def _revalidate_row(
    check: _Revalidation,
    sp: PatchUpdatePlanSelectedPackage,
    version: Optional[str],
) -> List[Dict[str, str]]:
    """Why one selected row no longer qualifies; empty when it still does.
    The checks of the row's scope come first and, when they refuse it, current
    governance is not consulted."""
    path = _policy_path(check.db, sp)
    identity_specs: List[Tuple[str, str]] = []
    if _scope_kind(sp) == "direct_update":
        from . import direct_update_service

        stale = direct_update_service.revalidate_row(
            check.db,
            check.system,
            sp,
            (check.actor or {}).get("user_id"),
            check.direct_readings,
        )
        if stale:
            return stale
    if _scope_kind(sp) == "remediation":
        refused, identity_specs = _recheck_remediation_row(check, sp)
        if refused:
            return refused
    governed_now, views = candidates.current_governance(
        check.db, check.system.id, sp.package_name
    )
    if path != candidates.POLICY_REPOSITORY and not governed_now:
        if _scope_kind(sp) == "remediation":
            # An ordinary distribution package still installs only the
            # identities that were approved and just proved.
            check.specs.setdefault(sp.id, []).extend(identity_specs)
        return []
    return _approved_identity_blockers(check, sp, version, views)


def _recheck_remediation_row(
    check: _Revalidation, sp: PatchUpdatePlanSelectedPackage
) -> Tuple[List[Dict[str, str]], List[Tuple[str, str]]]:
    """Blockers and proven install specs for a CVE remediation row, which is
    installed only while current evidence still shows the approved candidate
    meets each fixed version. Each check runs only if the ones before it
    passed."""
    stale = patch_remediation_service.revalidate_row(check.db, check.system, sp)
    if stale:
        return stale, []
    identity_blockers, identity_specs = patch_remediation_service.revalidate_identities(
        check.db, check.system, sp
    )
    if identity_blockers:
        return identity_blockers, identity_specs
    # The inventory is a record, not the host: holds set out of band and a
    # candidate that moved since the last scan are visible only by asking the
    # package manager now.
    return _live_probe(check.system, sp, check.dispatch_callable), identity_specs


def _identity_set_blockers(
    version: Optional[str],
    approved: List[Dict[str, Any]],
    approved_by_arch: Dict[Any, Dict[str, Any]],
    current_by_arch: Dict[Any, Any],
) -> List[Dict[str, str]]:
    """Why the architectures offered now are not exactly the approved ones."""
    if not approved or not version:
        return [
            {
                "code": candidates.BLOCK_NOT_APPROVED,
                "message": "no approved candidate identity is recorded for this package",
            }
        ]
    blockers: List[Dict[str, str]] = []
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
    return blockers


def _approved_identity_blockers(
    check: _Revalidation,
    sp: PatchUpdatePlanSelectedPackage,
    version: Optional[str],
    views: List[Dict[str, Any]],
) -> List[Dict[str, str]]:
    """The strict check of a row against the identities that were approved. The
    first architecture that is refused ends the check."""
    approved = (sp.details or {}).get("candidates") or []
    approved_by_arch = {a.get("package_architecture"): a for a in approved}
    current_by_arch = {v["architecture"]: v for v in views}
    blockers = _identity_set_blockers(
        version, approved, approved_by_arch, current_by_arch
    )
    for arch, snapshot in approved_by_arch.items():
        view = current_by_arch.get(arch)
        if view is None or not version or blockers:
            continue
        found = _architecture_blockers(check, sp, version, arch, snapshot)
        blockers.extend(b for b in found if b not in blockers)
    return blockers


def _architecture_blockers(
    check: _Revalidation,
    sp: PatchUpdatePlanSelectedPackage,
    version: str,
    arch: Any,
    snapshot: Dict[str, Any],
) -> List[Dict[str, str]]:
    """Check one approved identity against stored state and, when that passes
    and the host may be asked, against the host. Records its install spec."""
    if snapshot.get("offered_version") != version:
        return [
            {
                "code": candidates.BLOCK_CHANGED,
                "message": "the approved revision is not the one selected for this row",
            }
        ]
    verdict = candidates.validate_candidate(
        check.db,
        system_id=check.system.id,
        name=sp.package_name,
        version=version,
        epoch=snapshot.get("offered_epoch"),
        architecture=arch,
        snapshot=snapshot,
    )
    found = list(verdict["blockers"])
    if not found and check.dispatch_callable is not None:
        found.extend(_host_identity_blockers(check, sp, snapshot, version))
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
            check.specs.setdefault(sp.id, []).append(spec)
    return found


def _host_identity_blockers(
    check: _Revalidation,
    sp: PatchUpdatePlanSelectedPackage,
    snapshot: Dict[str, Any],
    version: str,
) -> List[Dict[str, str]]:
    """Ask the host about one approved identity."""
    if check.entries is None:
        check.entries = list_origin_trusts(check.db)
    if candidates.has_host_check(snapshot):
        return candidates.qualify_for_dispatch(
            check.db,
            check.system,
            name=sp.package_name,
            version=version,
            snapshot=snapshot,
            entries=check.entries,
            run=check.dispatch_callable,
            actor=check.actor or {},
        )
    return _probe_candidate(
        check.system, sp, snapshot, version, check.entries, check.dispatch_callable
    )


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
        blockers.extend(
            _live_identity_blockers(system, sp, snapshot, version, dispatch_callable)
        )
    unique: List[Dict[str, str]] = []
    for blocker in blockers:
        if blocker not in unique:
            unique.append(blocker)
    return unique


def _live_identity_blockers(
    system: System,
    sp: PatchUpdatePlanSelectedPackage,
    snapshot: Dict[str, Any],
    version: str,
    dispatch_callable: DispatchCallable,
) -> List[Dict[str, str]]:
    manager = snapshot.get("package_manager")
    argvs = (
        candidates.live_argvs(manager, sp.package_name, snapshot) if manager else None
    )
    if argvs is None:
        return [
            {
                "code": candidates.BLOCK_PROBE_FAILED,
                "message": "no live check exists for this package identity",
            }
        ]
    outputs = _live_outputs(system, argvs, dispatch_callable)
    if outputs is None:
        return [
            {
                "code": candidates.BLOCK_PROBE_FAILED,
                "message": "the host could not confirm the holds and the "
                "candidate for this package",
            }
        ]
    return candidates.evaluate_live(
        manager=manager,
        name=sp.package_name,
        version=version,
        snapshot=snapshot,
        outputs=outputs,
    )


def _live_outputs(
    system: System,
    argvs: List[List[str]],
    dispatch_callable: DispatchCallable,
) -> Optional[List[str]]:
    """The output of every live check command, or ``None`` as soon as one cannot
    be accepted; the commands after it are not sent."""
    outputs: List[str] = []
    for argv in argvs:
        try:
            result = dispatch_callable(system, argv)
        except Exception:  # pylint: disable=broad-except
            result = DispatchResult(exit_code=-1, error=ERROR_CODE_TRANSPORT_ERROR)
        output = _live_output(argv, result)
        if output is None:
            return None
        outputs.append(output)
    return outputs


def _live_output(argv: List[str], result: DispatchResult) -> Optional[str]:
    """The text to judge from one live check command, or ``None`` when its result
    cannot be accepted."""
    if _versionlock_is_absent(argv, result):
        return ""
    # A dry run that stops at the confirmation prompt exits non-zero by
    # design, having shown the transaction it would have made.
    dry_run_shown = (
        argv[:2] == ["dnf", "--assumeno"]
        and not result.error
        and candidates.DNF_ABORTED
        in ((result.stdout or "") + (result.stderr or "")).lower()
    )
    if not dry_run_shown and (result.error or result.exit_code != 0):
        return None
    return result.stdout or ""


def _versionlock_is_absent(argv: List[str], result: DispatchResult) -> bool:
    """Whether a version lock query failed only because the host has no version
    lock support, so nothing can be locked."""
    return (
        argv[:3] == ["dnf", "-q", "versionlock"]
        and result.exit_code != 0
        and not result.error
        and any(
            marker in (result.stderr or "").lower()
            or marker in (result.stdout or "").lower()
            for marker in candidates.VERSIONLOCK_ABSENT
        )
    )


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

    def refused(
        stop: Dict[str, Any],
    ) -> Tuple[Dict[str, Any], Callable[[], Dict[str, Any]]]:
        # A refused check stays refused if its window judgement is asked.
        return stop, lambda: stop

    if execution.state != EXECUTION_STATE_RUNNING:
        return refused(
            {"outcome": OUTCOME_NOT_RUNNING, "execution_state": execution.state}
        )
    failures, _specs = _revalidate_candidates(
        db,
        system=system,
        selected_packages=selected_packages,
        dispatch_callable=None,
        actor=actor,
    )
    if failures:
        return refused({"outcome": "failed", "failures": failures})
    deferral = direct_update_service.dispatch_deferral(
        db, execution, selected_packages, now=clock()
    )
    if deferral is not None:
        return refused({"outcome": OUTCOME_DEFERRED, "reason": deferral["code"]})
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


@dataclass
class _HostTurn:
    """One claimed host's turn: who is asking and what the plan selected."""

    execution: PatchUpdateExecution
    execution_host: PatchUpdateExecutionHost
    plan_host_id: int
    selected_packages: List[PatchUpdatePlanSelectedPackage]
    package_family: str
    direct: bool
    # ``actor_user_id``, ``actor_username`` and ``actor_ip``.
    audit_actor: Dict[str, Any]

    def actor(self) -> Dict[str, Any]:
        """The actor as candidate checks and the send check take it."""
        return {
            "user_id": self.audit_actor["actor_user_id"],
            "username": self.audit_actor["actor_username"],
            "ip": self.audit_actor["actor_ip"],
        }

    def host_args(self) -> Dict[str, Any]:
        """The keyword arguments that fail or release this host."""
        return {
            "execution": self.execution,
            "execution_host": self.execution_host,
            "selected_packages": self.selected_packages,
            "package_family": self.package_family,
            "direct": self.direct,
            **self.audit_actor,
        }

    def audit(self, action: str, extra: Dict[str, Any]) -> None:
        """Emit one host event for this turn."""
        _emit_host_audit(
            action=action,
            execution=self.execution,
            execution_host=self.execution_host,
            extra=extra,
            **self.audit_actor,
        )


def _host_summary(
    execution_host: PatchUpdateExecutionHost, outcome: str, **extra: Any
) -> Dict[str, Any]:
    return {
        "execution_host_id": execution_host.id,
        "system_id": execution_host.system_id_snapshot,
        "outcome": outcome,
        **extra,
    }


def _running_hosts_by_wave(
    db: Session, execution_id: int, wave_index: int
) -> Tuple[int, int]:
    """How many hosts are ``running`` in this wave and in the waves before it."""
    running_rows = (
        db.query(
            PatchUpdateExecutionHost.wave_index,
            func.count(PatchUpdateExecutionHost.id),
        )
        .filter(
            PatchUpdateExecutionHost.execution_id == execution_id,
            PatchUpdateExecutionHost.state == EXECUTION_HOST_STATE_RUNNING,
        )
        .group_by(PatchUpdateExecutionHost.wave_index)
        .all()
    )
    running_here = sum(n for wave, n in running_rows if wave == wave_index)
    running_earlier = sum(n for wave, n in running_rows if wave < wave_index)
    return running_here, running_earlier


def _claim_host(
    db: Session,
    execution: PatchUpdateExecution,
    execution_host: PatchUpdateExecutionHost,
    audit_actor: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """Claim a pending host for this dispatcher. Returns ``None`` when the claim
    is held, uncommitted, by the current transaction; otherwise the summary of
    why the host was left alone."""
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
        return _host_summary(execution_host, OUTCOME_NOT_RUNNING, execution_state=state)
    # The candidate was selected some time ago; another dispatcher may have
    # claimed and settled it since. Its state is read again under the lock, so
    # a host that is no longer pending is left alone here and never stands as
    # evidence of work left: a run whose every host is terminal is completed by
    # whoever settled its last host, never paused.
    current = (
        db.query(PatchUpdateExecutionHost.state)
        .filter(PatchUpdateExecutionHost.id == execution_host.id)
        .scalar()
    )
    if current != EXECUTION_HOST_STATE_PENDING:
        db.commit()
        db.refresh(execution_host)
        return _host_summary(execution_host, OUTCOME_SKIPPED_CLAIM)
    # A failure committed earlier (by this dispatcher, another one or
    # reconciliation) whose threshold pause was not recorded, because its
    # event could not be written or the process stopped first, is judged here
    # under the same lock, before any host is claimed. On a breach the pause
    # and its event commit together; if they cannot, this raises and nothing
    # is claimed. This host is still pending, so the run is not complete.
    if locked is not None:
        breach = _maybe_threshold_auto_pause(db, execution=locked, **audit_actor)
        if breach is not None:
            return _host_summary(
                execution_host,
                OUTCOME_NOT_RUNNING,
                execution_state=locked.state,
                threshold_pause=breach,
            )
    running_here, running_earlier = _running_hosts_by_wave(
        db, execution.id, execution_host.wave_index
    )
    if (
        locked is None
        or operation_full is not None
        or running_here >= locked.max_parallel_per_wave
        or running_earlier > 0
    ):
        db.commit()
        return _host_summary(execution_host, OUTCOME_AT_CAPACITY)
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
        return _host_summary(execution_host, OUTCOME_SKIPPED_CLAIM)
    # Won the claim. Refresh the stale ORM row (synchronize_session=False)
    # so the rest of the turn operates on the running state.
    db.refresh(execution_host)
    return None


def _defer_outside_window(
    db: Session,
    execution: PatchUpdateExecution,
    execution_host: PatchUpdateExecutionHost,
    selected_packages: List[PatchUpdatePlanSelectedPackage],
    clock: Callable[[], datetime],
) -> Optional[Dict[str, Any]]:
    """A direct update host outside its maintenance window gives up the claim
    and stays pending, whoever asked for the batch."""
    from . import direct_update_service

    deferral = direct_update_service.dispatch_deferral(
        db, execution, selected_packages, now=clock()
    )
    if deferral is None:
        return None
    host_id = execution_host.id
    system_snapshot = execution_host.system_id_snapshot
    db.rollback()
    return {
        "execution_host_id": host_id,
        "system_id": system_snapshot,
        "outcome": OUTCOME_DEFERRED,
        "reason": deferral["code"],
    }


def _fail_undispatched_host(
    db: Session,
    turn: _HostTurn,
    error_details: Dict[str, Any],
    *,
    record_packages: bool = True,
) -> Dict[str, Any]:
    """Fail a claimed host for which no command can be built or delivered."""
    error_code = error_details["code"]
    execution_host = turn.execution_host
    execution_host.state = EXECUTION_HOST_STATE_FAILED
    execution_host.completed_at = datetime.utcnow()
    execution_host.error_details = error_details
    if record_packages:
        _record_per_package_outcomes(
            db,
            execution_host=execution_host,
            selected_packages=turn.selected_packages,
            package_family=turn.package_family,
            outcome=PACKAGE_OUTCOME_FAILED,
            error_code=error_code,
            preflight_versions=_preflight_versions_for_host(db, turn.plan_host_id),
        )
    db.flush()
    turn.audit(AUDIT_EXECUTION_HOST_FAILED, {"error_code": error_code})
    return _host_summary(execution_host, "failed", error_code=error_code)


def _dispatch_target(
    db: Session, turn: _HostTurn
) -> Tuple[Optional[System], Optional[Dict[str, Any]]]:
    """``(system, None)`` for a host a command can be built for, otherwise
    ``(None, summary)`` once the host has been failed."""
    # Defensive: a planned host with zero selected packages should
    # never have reached `pending` (materialization marks it `skipped`),
    # but guard the dispatcher path anyway.
    if not turn.selected_packages:
        return None, _fail_undispatched_host(
            db,
            turn,
            {
                "code": ERROR_CODE_NO_SELECTED_PACKAGES,
                "message": "host has no selected packages to dispatch",
            },
            record_packages=False,
        )
    if turn.package_family == PACKAGE_MANAGER_FAMILY_UNKNOWN:
        return None, _fail_undispatched_host(
            db,
            turn,
            {
                "code": ERROR_CODE_UNSUPPORTED_FAMILY,
                "package_family": turn.package_family,
                "message": "host package-manager family is 'unknown'; refuse to dispatch",
            },
        )
    # Resolve the System ORM row for the dispatch call. Slice 1
    # tolerates `system_id_snapshot is None` (host was deleted) but
    # those rows land as `skipped` at materialization time, not
    # `pending`. Defensive: if we somehow reached here without a
    # system_id, fail with a structured error.
    system: Optional[System] = None
    if turn.execution_host.system_id_snapshot is not None:
        system = (
            db.query(System)
            .options(joinedload(System.system_metadata))
            .filter(System.id == turn.execution_host.system_id_snapshot)
            .first()
        )
    if system is None:
        return None, _fail_undispatched_host(
            db,
            turn,
            {
                "code": ERROR_CODE_TRANSPORT_UNAVAILABLE,
                "message": "system row not found at dispatch time",
                "system_id_snapshot": turn.execution_host.system_id_snapshot,
            },
        )
    return system, None


def _defer_blocked_remediation(
    db: Session,
    turn: _HostTurn,
    *,
    clock: Callable[[], datetime],
    automatic: bool,
) -> Optional[Dict[str, Any]]:
    """The remediation recheck of a claimed host. A refusal rolls the claim back,
    records why, and returns the deferred summary."""
    remediation_rows = [
        sp for sp in turn.selected_packages if _scope_kind(sp) == "remediation"
    ]
    if not remediation_rows:
        return None
    # The last look before the host changes, after every probe of the host
    # and sampled from the clock now, so a window that closed while earlier
    # hosts ran is seen by this one. It runs inside the transaction that
    # holds the claim; a failure rolls that transaction back, so a claim for
    # work that does not go ahead is never committed, and a crash at any
    # point leaves the host pending. ``automatic`` is the caller's
    # provenance: unattended work that has lost its rule is never retried as
    # if an operator had asked for it.
    from . import patch_remediation_reconcile_service as remediation_gate

    execution_host = turn.execution_host
    blocked = remediation_gate.host_recheck(
        db,
        execution=turn.execution,
        execution_host=execution_host,
        selected=remediation_rows,
        actor_user_id=turn.audit_actor["actor_user_id"],
        now=clock(),
        automatic=automatic,
    )
    if blocked is None:
        return None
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


def _package_specs(
    db: Session,
    turn: _HostTurn,
    system: System,
    verified_specs: Dict[int, List[Tuple[str, str]]],
) -> List[Tuple[str, Optional[str]]]:
    """What the command names for each selected row: the identities just
    verified for it, otherwise the row's default."""
    package_specs: List[Tuple[str, Optional[str]]] = []
    for sp in turn.selected_packages:
        default = [(sp.package_name, sp.available_version_snapshot)]
        if turn.direct:
            default = direct_update_builds.install_specs(
                db, system.id, sp, turn.package_family
            )
        package_specs.extend(verified_specs.get(sp.id, default))
    return package_specs


@dataclass
class _SendRecord:
    """What was committed about a command before it is sent. With ``stop`` set
    the command must not be sent."""

    stop: Optional[Dict[str, Any]] = None
    intent: Dict[str, Any] = field(default_factory=dict)
    versions_before: Any = None


def _commit_send_intent(
    db: Session,
    turn: _HostTurn,
    system: System,
    cmd: List[str],
    package_specs: List[Tuple[str, Optional[str]]],
    send_check: Callable[[], Tuple[Any, Callable[[], Optional[Dict[str, Any]]]]],
) -> _SendRecord:
    """Commit the claim together with what is about to be sent. A direct update
    is checked after the host has been read, and its window once more after the
    intent has been committed."""
    from . import direct_update_service

    versions_before = None
    if turn.direct:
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
            return _SendRecord(stop=stop)

    # Record what is about to be submitted, and commit it with the claim, before
    # the remote call. A crash after the host accepted the command then leaves a
    # running host with an intent instead of a rolled-back claim that would be
    # dispatched a second time.
    intent = _mutation_intent(db, system.id, cmd, package_specs, turn.selected_packages)
    if turn.direct:
        intent["history_ids"] = direct_update_service.prepare_history(
            db, turn.execution, system, turn.selected_packages
        )
        intent["versions_before"] = versions_before
    turn.execution_host.mutation_intent = intent
    db.commit()
    if turn.direct:
        stop = at_send()
        if stop is not None:
            return _SendRecord(stop=stop)
    return _SendRecord(intent=intent, versions_before=versions_before)


def _send_command(
    db: Session,
    turn: _HostTurn,
    system: System,
    cmd: List[str],
    send_check: Callable[[], Tuple[Any, Callable[[], Optional[Dict[str, Any]]]]],
    dispatch_callable: DispatchCallable,
) -> DispatchResult:
    """Hand the command to the adapter. An adapter that raises becomes a
    transport error result."""
    from . import direct_update_service

    def before_send() -> Optional[Dict[str, Any]]:
        # Opening the connection takes time too, so the default transport asks
        # once more with nothing left but the command. The window is judged
        # after that check has been committed.
        refusal, final = send_check()
        db.commit()
        return refusal or final()

    chosen: List[str] = []
    claimed_id = turn.execution_host.id

    def on_transport(name: str) -> None:
        direct_update_service.record_delivery(db, claimed_id, name)
        chosen.append(name)

    # Catch broad exceptions defensively so one host's transport blowup cannot
    # crash the rest of the batch.
    try:
        with (
            transport_control.controlled(
                transport_control.COMMAND_SECONDS, before_send, on_transport
            )
            if turn.direct
            else contextlib.nullcontext()
        ):
            return dispatch_callable(system, cmd)
    except Exception as exc:  # pragma: no cover - defensive
        # A direct update answers its caller with this text, so it names the
        # exception class only: the message can carry host or credential detail.
        if turn.direct:
            db.rollback()
        return DispatchResult(
            exit_code=-1,
            error=ERROR_CODE_TRANSPORT_ERROR,
            stderr=type(exc).__name__ if turn.direct else f"adapter raised: {exc}",
            transport_name=chosen[-1] if chosen else None,
            # Whatever broke, a transport that can still deliver a command may
            # have taken this one.
            unconfirmed=bool(chosen)
            and not direct_update_service.host_evidence_settles(chosen[-1]),
        )


def _command_evidence(result: DispatchResult, cmd: List[str]) -> Dict[str, Any]:
    """How a command ran, as stored on the host row.

    ``command`` is the planned/raw argv (the apt-get / dnf
    invocation the dispatcher built); ``effective_argv`` (when the default
    dispatcher ran) records the post-wrap argv actually sent to the transport so
    operators see e.g. ``sudo -n apt-get install -y ...`` without recomputing it
    from ``credential.sudo_method``. The sudo password (password mode) never
    appears in ``effective_argv``: it travels through ``stdin`` and is never
    persisted.
    """
    return {
        "duration_ms": result.duration_ms,
        "transport": result.transport_name,
        "command": " ".join(shlex.quote(c) for c in cmd),
        "effective_argv": (
            list(result.effective_argv) if result.effective_argv is not None else None
        ),
    }


def _record_command_failure(
    db: Session,
    turn: _HostTurn,
    cmd: List[str],
    result: DispatchResult,
    unconfirmed: Optional[Tuple[str, str]],
    preflight_versions: Dict[str, Optional[str]],
) -> None:
    """Record a host whose command failed, or whose clean exit verification
    could not confirm."""
    error_code = (
        unconfirmed[0]
        if unconfirmed is not None
        else result.error or ERROR_CODE_PACKAGE_MANAGER_FAILED
    )
    execution_host = turn.execution_host
    execution_host.state = EXECUTION_HOST_STATE_FAILED
    execution_host.completed_at = datetime.utcnow()
    execution_host.error_details = {
        "code": error_code,
        **({"message": unconfirmed[1]} if unconfirmed is not None else {}),
        "exit_code": result.exit_code,
        "stdout": _truncate(result.stdout),
        "stderr": _truncate(result.stderr),
        **_command_evidence(result, cmd),
    }
    _record_per_package_outcomes(
        db,
        execution_host=execution_host,
        selected_packages=turn.selected_packages,
        package_family=turn.package_family,
        # After a clean exit, verification marks exactly the packages it could
        # not confirm.
        outcome=(
            PACKAGE_OUTCOME_SUCCEEDED
            if unconfirmed is not None
            else PACKAGE_OUTCOME_FAILED
        ),
        error_code=None if unconfirmed is not None else error_code,
        preflight_versions=preflight_versions,
    )
    db.flush()
    turn.audit(
        AUDIT_EXECUTION_HOST_FAILED,
        {
            "error_code": error_code,
            "exit_code": result.exit_code,
            "transport": result.transport_name,
        },
    )


def _record_command_success(
    db: Session,
    turn: _HostTurn,
    cmd: List[str],
    result: DispatchResult,
    preflight_versions: Dict[str, Optional[str]],
) -> None:
    execution_host = turn.execution_host
    execution_host.state = EXECUTION_HOST_STATE_SUCCEEDED
    execution_host.completed_at = datetime.utcnow()
    execution_host.error_details = {
        "stdout": _truncate(result.stdout),
        "stderr": _truncate(result.stderr),
        "exit_code": result.exit_code,
        **_command_evidence(result, cmd),
    }
    _record_per_package_outcomes(
        db,
        execution_host=execution_host,
        selected_packages=turn.selected_packages,
        package_family=turn.package_family,
        outcome=PACKAGE_OUTCOME_SUCCEEDED,
        error_code=None,
        preflight_versions=preflight_versions,
    )
    db.flush()
    turn.audit(
        AUDIT_EXECUTION_HOST_SUCCEEDED,
        {
            "exit_code": result.exit_code,
            "transport": result.transport_name,
            "duration_ms": result.duration_ms,
        },
    )


def _settle_sent_host(
    db: Session,
    turn: _HostTurn,
    system: System,
    cmd: List[str],
    result: DispatchResult,
    sent: _SendRecord,
) -> Dict[str, Any]:
    """Turn the adapter's result into the host's recorded state, audit event and
    batch summary."""
    from . import direct_update_service

    execution_host = turn.execution_host
    if turn.direct and result.send_refusal is not None:
        return _stop_unsent_host(db, result.send_refusal, **turn.host_args())
    if turn.direct and direct_update_service.send_is_unconfirmed(result):
        # The host may have the command and may still be running it. It stays
        # claimed by this run, is never sent again, and is settled from what the
        # host reports later.
        direct_update_service.hold_unconfirmed(db, execution_host, result)
        return _host_summary(
            execution_host, OUTCOME_UNCONFIRMED, transport=result.transport_name
        )

    verification = (
        direct_update_service.verify_host(
            db,
            turn.execution,
            system,
            turn.selected_packages,
            sent.intent["history_ids"],
            sent.versions_before,
            result,
        )
        if turn.direct
        else None
    )
    preflight_versions = _preflight_versions_for_host(db, turn.plan_host_id)
    # A direct update's host fails on what verification found, before the
    # thresholds, the audit, the reboot queue or a later wave read its result.
    unconfirmed = (
        direct_update_service.verification_failure(verification)
        if verification is not None
        else None
    )

    if result.error or result.exit_code != 0 or unconfirmed is not None:
        host_outcome = "failed"
        _record_command_failure(db, turn, cmd, result, unconfirmed, preflight_versions)
    else:
        host_outcome = "succeeded"
        _record_command_success(db, turn, cmd, result, preflight_versions)

    if verification is not None:
        direct_update_service.finish_host(
            db, turn.execution, execution_host, turn.selected_packages, verification
        )

    return _host_summary(
        execution_host,
        host_outcome,
        exit_code=result.exit_code,
        transport=result.transport_name,
    )


def _process_host(
    db: Session,
    *,
    execution: PatchUpdateExecution,
    execution_host: PatchUpdateExecutionHost,
    actor_user_id: int,
    actor_username: Optional[str],
    actor_ip: Optional[str],
    dispatch_callable: DispatchCallable,
    probe_callable: Optional[DispatchCallable] = None,
    clock: Optional[Callable[[], datetime]] = None,
    automatic: bool = False,
) -> Dict[str, Any]:
    """Dispatch a single host. Updates host state + per-package
    rows + emits audit events. Returns a summary dict for the
    batch result envelope."""
    plan_host_id = execution_host.plan_host_id
    left_alone = _claim_host(
        db,
        execution,
        execution_host,
        {
            "actor_user_id": actor_user_id,
            "actor_username": actor_username,
            "actor_ip": actor_ip,
        },
    )
    if left_alone is not None:
        return left_alone

    selected_packages = _selected_packages_for_host(db, plan_host_id)
    package_family = _resolve_package_family(db, plan_host_id)
    clock = clock or datetime.utcnow
    deferred = _defer_outside_window(
        db, execution, execution_host, selected_packages, clock
    )
    if deferred is not None:
        return deferred
    turn = _HostTurn(
        execution=execution,
        execution_host=execution_host,
        plan_host_id=plan_host_id,
        selected_packages=selected_packages,
        package_family=package_family,
        direct=any(_scope_kind(sp) == "direct_update" for sp in selected_packages),
        audit_actor={
            "actor_user_id": actor_user_id,
            "actor_username": actor_username,
            "actor_ip": actor_ip,
        },
    )

    # Audit the host start BEFORE the dispatch call so the audit row is
    # in place even if the transport call hangs and we abort.
    turn.audit(
        AUDIT_EXECUTION_HOST_STARTED,
        {
            "package_family": package_family,
            "selected_package_count": len(selected_packages),
        },
    )
    system, failed = _dispatch_target(db, turn)
    if failed is not None:
        return failed

    actor = turn.actor()
    with (
        transport_control.controlled(transport_control.PROBE_SECONDS)
        if turn.direct
        else contextlib.nullcontext()
    ):
        failures, verified_specs = _revalidate_candidates(
            db,
            system=system,
            selected_packages=selected_packages,
            dispatch_callable=probe_callable or dispatch_callable,
            actor=actor,
        )
    if failures:
        return _fail_unqualified_host(db, failures=failures, **turn.host_args())
    deferred = _defer_blocked_remediation(db, turn, clock=clock, automatic=automatic)
    if deferred is not None:
        return deferred

    package_specs = _package_specs(db, turn, system, verified_specs)
    cmd = build_command_for_family(package_family, package_specs)
    send_check = functools.partial(
        _last_check,
        db,
        execution_id=execution.id,
        system=system,
        selected_packages=selected_packages,
        actor=actor,
        clock=clock,
    )
    sent = _commit_send_intent(db, turn, system, cmd, package_specs, send_check)
    if sent.stop is not None:
        return _stop_unsent_host(db, sent.stop, **turn.host_args())
    result = _send_command(db, turn, system, cmd, send_check, dispatch_callable)
    return _settle_sent_host(db, turn, system, cmd, result, sent)


def _close_drained_execution(
    db: Session, execution: PatchUpdateExecution, audit_actor: Dict[str, Any]
) -> DispatchBatchSummary:
    """Nothing is left to dispatch in any wave. Run a final reconciliation pass
    so any waves that completed earlier without a dispatch call (e.g.
    all-skipped waves recorded at materialization time) get their
    wave_completed event, and so the execution transitions to its terminal state
    if every host is terminal."""
    summary = DispatchBatchSummary(
        execution_id=execution.id,
        wave_index=None,
        no_pending=True,
    )
    _run_lifecycle_hooks(db, execution, summary, audit_actor, pause_on_threshold=False)
    _refresh_progress(db, execution)
    db.commit()
    db.refresh(execution)
    return summary


def _hold_for_reboot_gate(
    db: Session,
    execution: PatchUpdateExecution,
    wave_index: int,
    gate_blocker: Dict[str, Any],
) -> DispatchBatchSummary:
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
        **_lock_progress(db, execution),
        "wave_reboot_gate_blocker": gate_blocker,
    }
    db.commit()
    db.refresh(execution)
    return summary


def _clear_reboot_gate_blocker(db: Session, execution: PatchUpdateExecution) -> None:
    """Drop blocker context a previous call recorded."""
    if (execution.progress_summary or {}).get("wave_reboot_gate_blocker") is not None:
        updated_summary = _lock_progress(db, execution)
        if updated_summary.pop("wave_reboot_gate_blocker", None) is not None:
            execution.progress_summary = updated_summary
        db.commit()
        db.refresh(execution)


def _batch_stop_reason(host_summary: Dict[str, Any]) -> Optional[str]:
    """Why the batch ends at a host that was not touched and stays pending, or
    ``None`` when this outcome does not end it."""
    outcome = host_summary["outcome"]
    if outcome == OUTCOME_NOT_RUNNING:
        return (
            f"execution transitioned to {host_summary['execution_state']!r} "
            "mid-batch"
        )
    # Nothing further is tried in this batch: the reason is the same for the
    # rest.
    if outcome == OUTCOME_AT_CAPACITY:
        return PAUSE_REASON_AT_CAPACITY
    if outcome == OUTCOME_DEFERRED:
        return PAUSE_REASON_RECHECK_FAILED
    return None


def _count_host_result(
    db: Session,
    summary: DispatchBatchSummary,
    host_row: PatchUpdateExecutionHost,
    host_summary: Dict[str, Any],
) -> bool:
    """Add a dispatched host to the batch. Returns whether it reached a result
    that can complete a wave or breach a threshold."""
    summary.host_outcomes.append(host_summary)
    if host_summary["outcome"] == OUTCOME_UNCONFIRMED:
        # Neither succeeded nor failed yet: nothing completes or breaches.
        return False
    if host_summary["outcome"] == "succeeded":
        summary.succeeded_count += 1
        _record_cve_status_for_host(db, host_row)
    else:
        summary.failed_count += 1
    return True


def _run_lifecycle_hooks(
    db: Session,
    execution: PatchUpdateExecution,
    summary: DispatchBatchSummary,
    audit_actor: Dict[str, Any],
    *,
    pause_on_threshold: bool = True,
    wait: bool = True,
    evidence_runner: Optional[Callable[..., Dict[str, Any]]] = None,
) -> bool:
    """The lifecycle hooks after one host. Returns whether the batch
    must stop.

    Order matters:
    1. Wave-completion: emit wave_completed for any waves that just became fully
       terminal (idempotent via progress_summary.completed_wave_indexes).
    2. Plan-completion: if every host is terminal, finalize succeeded/failed and
       stop the loop.
    3. Threshold auto-pause: if not finalized, check the failure-threshold and
       pause if breached.

    Steps 1 and 2 run under the execution's lifecycle lock and read the
    execution again once it is held, so a dispatcher, a reconciliation pass and
    a repeated pass never record the same wave or completion twice. Without the
    lock (another worker holds it, or no connection is free) they are left to
    the holder or a later pass, but step 3 still runs for an execution with work
    left: its pause is a compare-and-set on ``running``, so no further host is
    dispatched past a breach whoever holds the lock. An execution that is no
    longer running is left as it is; a batch notices that before its next host.
    """
    # Every caller has committed what it changed, so no row lock is held while
    # waiting, and the session keeps its own connection while the lock takes
    # another.
    with _lifecycle_lock(db, execution.id, wait=wait) as held:
        db.refresh(execution)
        if execution.state != EXECUTION_STATE_RUNNING:
            return False
        if held:
            newly_done = _emit_unrecorded_wave_completions(
                db, execution=execution, evidence_runner=evidence_runner, **audit_actor
            )
            for w in newly_done:
                if w not in summary.completed_wave_indexes:
                    summary.completed_wave_indexes.append(w)

            if _maybe_finalize_execution(
                db, execution=execution, evidence_runner=evidence_runner, **audit_actor
            ):
                summary.finalized_state = execution.state
                return True
        elif _execution_is_complete(db, execution.id):
            # Nothing is left to dispatch; the holder or a later pass completes it.
            return False

        if not pause_on_threshold:
            return False
        breach = _maybe_threshold_auto_pause(db, execution=execution, **audit_actor)
        if breach is None:
            return False
        summary.threshold_pause = breach
        summary.pause_reason = PAUSE_REASON_THRESHOLD_EXCEEDED
        db.commit()
        return True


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

    probe_callable: Optional[DispatchCallable] = None
    if dispatch_callable is None:
        dispatch_callable = functools.partial(default_dispatch, db)
        probe_callable = functools.partial(isolated_default_dispatch, db)

    audit_actor = {
        "actor_user_id": actor_user_id,
        "actor_username": actor_username,
        "actor_ip": actor_ip,
    }
    wave_index = _select_lowest_pending_wave(db, execution.id)
    if wave_index is None:
        return _close_drained_execution(db, execution, audit_actor)

    # PRA-172 Slice 5: dependent-wave reboot gate. Before
    # dispatching wave_index, check that all earlier waves' reboot
    # rows are in safe states (``not_required`` / ``healthy`` /
    # ``skipped``). If any earlier wave still has rows in
    # ``pending`` / ``scheduled`` / ``rebooting`` / ``verifying``
    # OR has rows in ``failed`` (terminal verification failure),
    # refuse to advance. Remaining wave_index hosts stay
    # ``pending`` so a subsequent dispatch call can retry once
    # operators drive the reboot queue forward.
    gate_blocker = patch_reboot_service.is_wave_blocked_by_reboot_gate(
        db, execution.id, wave_index
    )
    if gate_blocker is not None:
        return _hold_for_reboot_gate(db, execution, wave_index, gate_blocker)
    _clear_reboot_gate_blocker(db, execution)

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
                probe_callable=probe_callable,
                clock=clock,
                automatic=automatic,
            )
        stop_reason = _batch_stop_reason(host_summary)
        if stop_reason is not None:
            summary.dispatched_count -= 1
            summary.pause_reason = stop_reason
            if host_summary.get("threshold_pause") is not None:
                summary.threshold_pause = host_summary["threshold_pause"]
                summary.pause_reason = PAUSE_REASON_THRESHOLD_EXCEEDED
            break
        if host_summary["outcome"] == OUTCOME_SKIPPED_CLAIM:
            # PRA-180 PATCH-01: a concurrent dispatcher claimed this host
            # between the batch SELECT and our claim. It was not dispatched
            # here, so don't record or count it.
            summary.dispatched_count -= 1
            continue
        if not _count_host_result(db, summary, host_row, host_summary):
            continue
        # The host's result is committed on its own: a lifecycle event that
        # cannot be written must not take the outcome of a sent command with
        # it. A pause owed for it is then recorded before any further claim.
        db.commit()
        if _run_lifecycle_hooks(db, execution, summary, audit_actor):
            break

    _refresh_progress(db, execution)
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


def complete_settled_hosts(
    db: Session,
    execution_id: int,
    *,
    actor_user_id: int,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    evidence_runner: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Optional[DispatchBatchSummary]:
    """Bring a running execution's lifecycle up to date after hosts were settled
    outside a batch, as the reconciliation of an interrupted dispatch settles
    them.

    It runs the bookkeeping a batch runs after a host, under the same lock: each
    wave now complete is recorded with its ``wave_completed`` event and reboot
    reconciliation, and when every host is terminal the execution is finalized
    with its ``completed`` event, notification, CVE status and reboot queue.
    Each happens once, whoever gets there first; the lock is only tried, since
    a holder is already doing this work. The failure threshold is not evaluated
    here: ``settle_reconciled_host`` decides it with the failure it settles.
    Nothing is claimed or dispatched:
    a pending, running or paused host stays as it is. ``evidence_runner``
    carries any reboot-required probe. Returns ``None`` for an execution that is
    not running, which is not touched."""
    execution = (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.id == execution_id)
        .first()
    )
    if execution is None or execution.state != EXECUTION_STATE_RUNNING:
        return None
    summary = DispatchBatchSummary(
        execution_id=execution.id,
        wave_index=None,
        no_pending=_select_lowest_pending_wave(db, execution.id) is None,
    )
    _run_lifecycle_hooks(
        db,
        execution,
        summary,
        {
            "actor_user_id": actor_user_id,
            "actor_username": actor_username,
            "actor_ip": actor_ip,
        },
        pause_on_threshold=False,
        wait=False,
        evidence_runner=evidence_runner,
    )
    _refresh_progress(db, execution)
    db.commit()
    db.refresh(execution)
    return summary


def settle_reconciled_host(
    db: Session,
    execution_host: PatchUpdateExecutionHost,
    selected_packages: List[PatchUpdatePlanSelectedPackage],
    *,
    succeeded: bool,
    now: datetime,
    actor_user_id: Optional[int],
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
) -> Optional[PatchUpdateExecutionHost]:
    """Settle an interrupted host from reconciled evidence, and decide the
    failure threshold with it, in one transaction.

    The execution row is locked first and then the host, the order a
    dispatcher claiming a host takes them, so no dispatcher can claim another
    host between a failure being recorded and the threshold being evaluated
    for it. A failure that breaches the threshold while other hosts still have
    work pauses the execution, and the host's result, the pause, its context
    and its event are committed together; when no host is left, completion
    takes precedence and nothing is paused. A host no longer running, settled
    by a concurrent pass, is left as it is and ``None`` returned. Nothing is
    dispatched. A failure to write the pause event commits nothing and raises,
    leaving the host for a later pass."""
    db.commit()
    execution = (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.id == execution_host.execution_id)
        .with_for_update()
        .populate_existing()
        .first()
    )
    claimed = (
        db.query(PatchUpdateExecutionHost)
        .filter(
            PatchUpdateExecutionHost.id == execution_host.id,
            PatchUpdateExecutionHost.state == EXECUTION_HOST_STATE_RUNNING,
        )
        .with_for_update()
        .populate_existing()
        .first()
    )
    if execution is None or claimed is None:
        db.commit()
        return None
    settle_interrupted_host(
        db, claimed, selected_packages, succeeded=succeeded, now=now, commit=False
    )
    db.flush()
    if (
        not succeeded
        and execution.state == EXECUTION_STATE_RUNNING
        and not _execution_is_complete(db, execution.id)
    ):
        _maybe_threshold_auto_pause(
            db,
            execution=execution,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
        )
    db.commit()
    _record_cve_status_for_host(db, claimed)
    return claimed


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
