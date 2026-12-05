"""Patch reboot dispatch service.

Sends the reboot of a queued row: it transitions the row to ``rebooting`` (or
``failed`` when the dispatch fails) and records the structured outcome.
:func:`send_reboot` is the only path by which a reboot leaves, whether the
background worker, the batch endpoint or a per-host operator control asks for
it. Verification of what the host did afterwards belongs to the verify service.

Each send holds an exclusive claim on the row, passes
:mod:`patch_reboot_authority`, including that the wave of the host has finished
while the run goes on, collects the host's facts, and then claims the
row in a transaction that also enforces the concurrency limit and, unless an
operator asks for the reboot now, that its scheduled time has come. The claim is
committed before the command leaves, so a process that stops at any later point
leaves a ``rebooting`` row that is verified from the host and never sent again.

Transport posture:

* SSH only. Agent transport has no reboot primitive.
* Tests pass a fake ``RebootDispatchCallable`` so no test ever issues a real
  ``systemctl reboot`` / ``shutdown`` call.

Special exit-signal handling:

A reboot command is unusual because the SSH session dies mid-command when the
kernel takes the host down. The full exit-signal vocabulary:

* ``exit_zero`` - command returned exit 0 before the connection closed.
  Success.
* ``connection_lost_clean`` - the host accepted the command and the session
  died because it is rebooting. Success.
* ``non_zero`` - command returned a non-zero exit code. Failure.
* ``timeout`` - no answer within the time limit. Failure.
* ``transport_error`` - the transport failed. Failure.
* ``transport_unavailable`` - no session could be opened. Failure.

A direct update's reboot that ends in ``timeout`` or ``transport_error``, and
any automatically sent reboot that does, may be under way. It stays
``rebooting`` and verification decides from the host.

Audit events (via ``safe_emit`` after the row is committed):

* ``patch_update_execution_reboot.started``
* ``patch_update_execution_reboot.dispatch_failed``

When the failures of an execution's reboots exceed its failure threshold the
reboot batch is paused and nothing more is sent until an operator resumes it.
A failure and that pause are committed together.
"""

from __future__ import annotations

import asyncio
import logging
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Tuple

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..db.models import (
    HostFacts,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionReboot,
    System,
)
from . import (
    patch_reboot_authority,
    patch_reboot_batch,
    patch_reboot_service,
    patch_reboot_settings,
    reboot_evidence_service,
    transport_control,
)
from .audit_event_service import safe_emit
from .patch_reboot_service import (
    REBOOT_DECISION_EVIDENCE_UNKNOWN,
    REBOOT_DECISION_FACT_NOT_REQUIRED,
    REBOOT_DECISION_HOST_FACT_REBOOT_REQUIRED,
    REBOOT_POLICY_IF_REQUIRED,
    REBOOT_STATE_FAILED,
    REBOOT_STATE_NOT_REQUIRED,
    REBOOT_STATE_PENDING,
    REBOOT_STATE_REBOOTING,
    REBOOT_STATE_SCHEDULED,
    REBOOT_STATE_VERIFYING,
    PatchUpdateRebootError,
    append_history,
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

PAUSE_REASON_REBOOT_THRESHOLD_EXCEEDED = patch_reboot_batch.HOLD_THRESHOLD_PAUSED
PAUSE_REASON_CONCURRENCY_LIMIT = "reboot_concurrency_limit"
# The host's facts could not be collected before the send, so a later
# verification would have nothing current to compare against.
PAUSE_REASON_BASELINE_UNAVAILABLE = "reboot_baseline_unavailable"
DISPATCH_HOLD_DETAIL_KEY = "dispatch_hold"

TRIGGER_OPERATOR = "operator"
TRIGGER_AUTOMATIC = "automatic"
AUTOMATIC_ACTOR = "reboot-worker"

# One transaction at a time claims a reboot of a given host.
_HOST_LOCK_NAMESPACE = 0x5248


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
            *sendable(),
        )
        .order_by(
            PatchUpdateExecutionReboot.wave_index.asc(),
            PatchUpdateExecutionReboot.scheduled_for_at.asc().nullsfirst(),
            PatchUpdateExecutionReboot.id.asc(),
        )
        .all()
    )


def sendable() -> Tuple[Any, Any]:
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


@dataclass
class RebootSendRequest:
    """Who is asking for sends, and the seams the send goes through."""

    # The person the send acts for. For the background worker, the operator who
    # started the run.
    sender_user_id: int
    clock: Callable[[], datetime]
    dispatcher: RebootDispatchCallable
    facts_callable: RebootFactsCallable
    evidence_runner: Optional[reboot_evidence_service.ProbeRunner] = None
    automatic: bool = False
    actor_user_id: Optional[int] = None
    actor_username: Optional[str] = None
    actor_ip: Optional[str] = None
    # Why an operator overrode the schedule.
    reason: Optional[str] = None

    @property
    def audit_context(self) -> Dict[str, Any]:
        if not self.automatic:
            context = {"trigger": TRIGGER_OPERATOR}
            if self.reason:
                context["reason"] = self.reason
            return context
        return {"trigger": TRIGGER_AUTOMATIC, "authorized_by": self.sender_user_id}


@dataclass
class RebootSendOutcome:
    """What one attempt to send one row came to. Neither field is set when
    another process has the row, it no longer waits to be sent or its scheduled
    time has not come."""

    hold: Optional[Dict[str, Any]] = None
    sent: Optional[RebootDispatchHostOutcome] = None
    threshold_pause: Optional[Dict[str, Any]] = None

    @property
    def failed(self) -> bool:
        return self.sent is not None and self.sent.state == REBOOT_STATE_FAILED


def build_send_request(
    db: Session,
    *,
    sender_user_id: int,
    clock: Callable[[], datetime],
    dispatch_callable: Optional[RebootDispatchCallable] = None,
    facts_callable: Optional[RebootFactsCallable] = None,
    evidence_runner: Optional[reboot_evidence_service.ProbeRunner] = None,
    automatic: bool = False,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    reason: Optional[str] = None,
) -> RebootSendRequest:
    """A caller that supplies ``dispatch_callable`` and no ``facts_callable``
    gets the stored facts."""
    if facts_callable is None:
        facts_callable = (
            collect_fresh_facts
            if dispatch_callable is None
            else _capture_pre_reboot_facts
        )
    return RebootSendRequest(
        sender_user_id=sender_user_id,
        clock=clock,
        dispatcher=_resolve_dispatch_callable(db, dispatch_callable),
        facts_callable=facts_callable,
        evidence_runner=evidence_runner,
        automatic=automatic,
        actor_user_id=actor_user_id,
        actor_username=AUTOMATIC_ACTOR if automatic else actor_username,
        actor_ip=actor_ip,
        reason=reason,
    )


def _record_hold(
    db: Session,
    row: PatchUpdateExecutionReboot,
    hold: Dict[str, Any],
    *,
    now: datetime,
) -> None:
    """Note on the row why a reboot was not sent."""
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
    request: RebootSendRequest,
) -> Optional[Dict[str, Any]]:
    """The check made with the execution held locked, so a pause, cancel, closed
    window or changed governance that arrived while this or an earlier host was
    being handled is honored."""
    db.expire_all()
    execution = patch_reboot_batch.lock_execution(db, execution_id)
    if execution.state != initial_state and execution.state in ("paused", "canceled"):
        return {
            "code": "execution_" + execution.state,
            "message": f"the execution was {execution.state} before this reboot "
            "was sent",
        }
    return patch_reboot_authority.send_hold(
        db,
        execution,
        row,
        now=now,
        sender_user_id=request.sender_user_id,
        automatic=request.automatic,
    )


def _capacity_hold(
    db: Session, execution: PatchUpdateExecution, row: PatchUpdateExecutionReboot
) -> Optional[Dict[str, Any]]:
    """Whether another reboot may be started. Read with the execution locked, so
    concurrent senders cannot both see room."""
    from . import direct_update_service

    if direct_update_service.is_direct_execution(db, execution):
        return direct_update_service.capacity_hold(db, execution)
    limit = execution.max_parallel_per_wave
    if not limit:
        return None
    in_flight = (
        db.query(PatchUpdateExecutionReboot.id)
        .filter(
            PatchUpdateExecutionReboot.execution_id == execution.id,
            PatchUpdateExecutionReboot.id != row.id,
            PatchUpdateExecutionReboot.state.in_(
                (REBOOT_STATE_REBOOTING, REBOOT_STATE_VERIFYING)
            ),
        )
        .count()
    )
    if in_flight < limit:
        return None
    return {
        "code": PAUSE_REASON_CONCURRENCY_LIMIT,
        "message": f"{in_flight} reboots of this run are still unverified, "
        f"which is its limit of {limit}",
    }


def _evidence_gate(
    db: Session,
    row: PatchUpdateExecutionReboot,
    system: Optional[System],
) -> Callable[[datetime], Optional[Dict[str, Any]]]:
    """Read what an ``if_required`` reboot rests on now and return a judgement of
    a given instant that reads nothing more. It passes only while the stored
    observation shows that the host needs this reboot: a consistent successful
    answer from the indicator of the host's package family, taken since its
    package work finished and not too long before that instant."""
    if system is None or row.reboot_policy_snapshot != REBOOT_POLICY_IF_REQUIRED:
        return lambda _moment: None
    hold = {
        "code": REBOOT_DECISION_EVIDENCE_UNKNOWN,
        "message": "the host's recorded answer no longer shows that it needs a "
        "reboot, so it is asked again before anything is sent",
    }
    host = db.query(System).filter(System.id == row.system_id_snapshot).first()
    if host is None:
        return lambda _moment: hold
    family = reboot_evidence_service.resolve_family(db, host)
    completed_at = (
        db.query(PatchUpdateExecutionHost.completed_at)
        .filter(PatchUpdateExecutionHost.id == row.execution_host_id)
        .scalar()
    )
    recorded = reboot_evidence_service.evidence_from_dict(
        (row.decision_details or {}).get(patch_reboot_service.EVIDENCE_DETAIL_KEY)
    )

    def judge(moment: datetime) -> Optional[Dict[str, Any]]:
        usable = reboot_evidence_service.is_reusable(
            recorded, family=family, now=moment, not_before=completed_at
        )
        return None if usable and recorded.value is True else hold

    return judge


def _refresh_stale_evidence(
    db: Session,
    row: PatchUpdateExecutionReboot,
    system: System,
    request: RebootSendRequest,
) -> Optional[Dict[str, Any]]:
    """Under ``if_required`` the reboot rests on what the host last said. Once
    that is too old, ask again before sending. Returns why nothing is sent."""
    if row.reboot_policy_snapshot != REBOOT_POLICY_IF_REQUIRED:
        return None
    now = request.clock()
    if _evidence_gate(db, row, system)(now) is None:
        return None
    evidence = reboot_evidence_service.collect(
        db,
        system,
        runner=request.evidence_runner or reboot_evidence_service.dispatch_runner(db),
        now=now,
    )
    patch_reboot_batch.lock_execution(db, row.execution_id)
    db.refresh(row, with_for_update=True)
    if row.started_at is not None:
        db.rollback()
        return {
            "code": "reboot_already_sent",
            "message": "the reboot was sent by another request",
        }
    hold = apply_evidence(db, row, evidence, now=now)
    db.commit()
    return hold


def apply_evidence(
    db: Session,
    row: PatchUpdateExecutionReboot,
    evidence: reboot_evidence_service.RebootEvidence,
    *,
    now: datetime,
) -> Optional[Dict[str, Any]]:
    """Decide an unsent ``if_required`` row from a new answer of its host.
    Returns why it may not be sent. The caller holds the row locked."""
    old_state, old_decision = row.state, row.decision_code
    details = {
        **(row.decision_details or {}),
        patch_reboot_service.EVIDENCE_DETAIL_KEY: evidence.to_dict(),
        "evaluated_at": utc_iso(now),
    }
    hold = None
    if evidence.is_conclusive and evidence.value is True:
        row.decision_details = details
        row.decision_code = REBOOT_DECISION_HOST_FACT_REBOOT_REQUIRED
        row.reboot_required_fact = True
    elif evidence.is_conclusive:
        row.decision_details = details
        row.decision_code = REBOOT_DECISION_FACT_NOT_REQUIRED
        row.reboot_required_fact = False
        row.state = REBOOT_STATE_NOT_REQUIRED
        row.scheduled_for_at = None
        hold = {
            "code": "reboot_not_required",
            "message": "the host no longer reports that it needs a reboot",
        }
    else:
        row.decision_details = {
            **details,
            "scheduling": {
                "outcome": patch_reboot_service.SCHEDULING_OUTCOME_EVIDENCE_UNKNOWN,
                "evaluated_at": utc_iso(now),
            },
        }
        row.decision_code = REBOOT_DECISION_EVIDENCE_UNKNOWN
        row.reboot_required_fact = None
        row.state = REBOOT_STATE_PENDING
        row.scheduled_for_at = None
        hold = {
            "code": REBOOT_DECISION_EVIDENCE_UNKNOWN,
            "message": "the host could not say whether it needs a reboot, so it "
            "is not rebooted",
        }
    if (row.state, row.decision_code) != (old_state, old_decision):
        append_history(
            row,
            "evidence_changed",
            at=now,
            old_state=old_state,
            details={"decision_code": row.decision_code},
        )
    db.flush()
    return hold


def _resolve_dispatch_callable(
    db: Session,
    override: Optional[RebootDispatchCallable],
) -> RebootDispatchCallable:
    if override is not None:
        return override

    def _impl(system: System, cmd: List[str]) -> RebootDispatchResult:
        return default_reboot_dispatch(db, system, cmd)

    return _impl


def _waiting(row_id: int, *, send_now: bool, now: datetime) -> Tuple[Any, ...]:
    """Matches the row only while it may still be sent: unsent and, unless an
    operator asks for it now, scheduled for a time that has come."""
    row = PatchUpdateExecutionReboot
    if send_now:
        due = (row.state.in_(patch_reboot_batch.UNSENT_ACTIVE_STATES),)
    else:
        due = (row.state == REBOOT_STATE_SCHEDULED, row.scheduled_for_at <= now)
    return (row.id == row_id, *due, *sendable())


def send_reboot(
    db: Session,
    row_id: int,
    request: RebootSendRequest,
    *,
    initial_state: str,
    send_now: bool = False,
) -> RebootSendOutcome:
    """Send one row's reboot if everything it rests on holds now. Only
    ``send_now``, an operator asking for this one host, passes over its
    scheduled time."""
    with patch_reboot_service.claim_reboot_row(row_id) as held:
        if not held:
            return RebootSendOutcome()
        # Read under the claim: a schedule changed since the row was picked is
        # the one that counts.
        db.expire_all()
        row = (
            db.query(PatchUpdateExecutionReboot)
            .filter(*_waiting(row_id, send_now=send_now, now=request.clock()))
            .first()
        )
        if row is None:
            return RebootSendOutcome()
        return _send_claimed_row(
            db, row, request, initial_state=initial_state, send_now=send_now
        )


def _held(
    db: Session,
    row: PatchUpdateExecutionReboot,
    hold: Dict[str, Any],
    *,
    now: datetime,
) -> RebootSendOutcome:
    _record_hold(db, row, hold, now=now)
    return RebootSendOutcome(hold=hold)


def _check_before_claim(
    db: Session,
    row: PatchUpdateExecutionReboot,
    system: Optional[System],
    request: RebootSendRequest,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """Judge a waiting row before it is claimed. Returns the hold that keeps it
    unsent, if any, and the facts a later verification compares against."""
    hold = patch_reboot_authority.send_hold(
        db,
        row.execution,
        row,
        now=request.clock(),
        sender_user_id=request.sender_user_id,
        automatic=request.automatic,
    )
    if hold is None and system is not None:
        hold = _refresh_stale_evidence(db, row, system, request)
    baseline: Dict[str, Any] = {
        "system_id": row.system_id_snapshot,
        "uptime_seconds": None,
        "kernel_version": None,
    }
    if hold is None and system is not None:
        collected = request.facts_callable(db, system)
        if collected is None:
            hold = {
                "code": PAUSE_REASON_BASELINE_UNAVAILABLE,
                "message": "the host's current facts could not be collected, "
                "so the reboot was not sent",
            }
        else:
            baseline = collected
    return hold, baseline


def _transmit_claimed(
    db: Session,
    row: PatchUpdateExecutionReboot,
    system: Optional[System],
    cmd: List[str],
    request: RebootSendRequest,
    *,
    initial_state: str,
    window_at_send: Callable[[datetime], Optional[Dict[str, Any]]],
    evidence_at_send: Callable[[datetime], Optional[Dict[str, Any]]],
) -> RebootDispatchResult:
    """Hand a committed claim to the transport and return what happened. A send
    refused at the last moment is reported as ``send_refusal``."""
    clock = request.clock
    execution_id = row.execution_id
    if system is None:
        # Skip the transport call entirely - there is no host.
        return RebootDispatchResult(
            exit_signal_kind=EXIT_SIGNAL_TRANSPORT_UNAVAILABLE,
            error="system_deleted",
            stderr=(f"system id={row.system_id_snapshot} no longer exists"),
        )

    def before_send() -> Optional[Dict[str, Any]]:
        refusal = _send_hold(
            db,
            execution_id=execution_id,
            row=row,
            initial_state=initial_state,
            now=clock(),
            request=request,
        )
        if refusal is not None:
            db.commit()
            return refusal
        window = patch_reboot_authority.window_gate(db, row.execution, row)
        evidence = _evidence_gate(db, row, system)
        db.commit()
        # Judged at one instant, with the connection open and nothing left
        # but the command: time spent connecting counts.
        moment = clock()
        return window(moment) or evidence(moment)

    try:
        # The claim is committed. Nothing is read between this look at the
        # window and the evidence and the transport.
        moment = clock()
        late = window_at_send(moment) or evidence_at_send(moment)
        with transport_control.controlled(
            transport_control.REBOOT_SECONDS, before_send
        ):
            result = (
                request.dispatcher(system, cmd)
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
            type(exc).__name__,
        )
        db.rollback()
        result = RebootDispatchResult(
            exit_signal_kind=EXIT_SIGNAL_TRANSPORT_ERROR,
            error="dispatch_callable_error",
            stderr=str(exc),
        )
    return result


def _send_claimed_row(
    db: Session,
    row: PatchUpdateExecutionReboot,
    request: RebootSendRequest,
    *,
    initial_state: str,
    send_now: bool,
) -> RebootSendOutcome:
    clock = request.clock
    execution = row.execution
    execution_id = execution.id
    # The host is looked up and read before the claim: a reboot that cannot be
    # authorized or later verified leaves the row unsent.
    system: Optional[System] = None
    if row.system_id_snapshot is not None:
        system = db.query(System).filter(System.id == row.system_id_snapshot).first()

    hold, baseline = _check_before_claim(db, row, system, request)
    if hold is not None:
        return _held(db, row, hold, now=clock())

    # The claim. With the execution and the host locked, everything is judged
    # again and a conditional UPDATE flips the row to ``rebooting`` only if
    # nothing else has. It is committed before the command leaves.
    cmd = list(DEFAULT_REBOOT_COMMAND)
    command_snapshot = shlex.join(cmd)
    db.commit()
    execution = patch_reboot_batch.lock_execution(db, execution_id)
    if row.system_id_snapshot is not None:
        db.execute(
            text("SELECT pg_advisory_xact_lock(:ns, :id)"),
            {"ns": _HOST_LOCK_NAMESPACE, "id": row.system_id_snapshot},
        )
    sent_at = clock()
    waiting = _waiting(row.id, send_now=send_now, now=sent_at)
    if db.query(PatchUpdateExecutionReboot.id).filter(*waiting).first() is None:
        db.rollback()
        return RebootSendOutcome()
    hold = (
        _capacity_hold(db, execution, row)
        or _send_hold(
            db,
            execution_id=execution_id,
            row=row,
            initial_state=initial_state,
            now=sent_at,
            request=request,
        )
        or _evidence_gate(db, row, system)(sent_at)
    )
    if hold is not None:
        return _held(db, row, hold, now=sent_at)
    window_at_send = patch_reboot_authority.window_gate(db, row.execution, row)
    evidence_at_send = _evidence_gate(db, row, system)

    before_state = row.state
    before_schedule = row.scheduled_for_at
    before_history = list(row.history or [])
    claim_history = patch_reboot_service.extended_history(
        before_history,
        "dispatch_claimed",
        at=sent_at,
        old_state=before_state,
        new_state=REBOOT_STATE_REBOOTING,
        actor_user_id=request.actor_user_id,
        actor_username=request.actor_username,
        details=request.audit_context,
    )
    verify_after = sent_at + timedelta(seconds=patch_reboot_settings.grace_seconds())
    claimed = (
        db.query(PatchUpdateExecutionReboot)
        .filter(*waiting)
        .update(
            {
                PatchUpdateExecutionReboot.state: REBOOT_STATE_REBOOTING,
                PatchUpdateExecutionReboot.started_at: sent_at,
                PatchUpdateExecutionReboot.scheduled_for_at: before_schedule or sent_at,
                PatchUpdateExecutionReboot.transport_kind: TRANSPORT_KIND_SSH,
                PatchUpdateExecutionReboot.command_snapshot: command_snapshot,
                PatchUpdateExecutionReboot.exit_signal_kind: None,
                PatchUpdateExecutionReboot.completed_at: None,
                PatchUpdateExecutionReboot.verified_at: None,
                PatchUpdateExecutionReboot.verification_details: {},
                # Stored with the claim: a verifier needs it even when nothing
                # after the send is ever recorded.
                PatchUpdateExecutionReboot.dispatch_details: {
                    "pre_reboot_facts": baseline,
                    **request.audit_context,
                },
                PatchUpdateExecutionReboot.attempt_count: (
                    PatchUpdateExecutionReboot.attempt_count + 1
                ),
                PatchUpdateExecutionReboot.next_verification_at: verify_after,
                PatchUpdateExecutionReboot.verification_deadline_at: sent_at
                + timedelta(seconds=patch_reboot_settings.timeout_seconds()),
                PatchUpdateExecutionReboot.history: claim_history,
            },
            synchronize_session=False,
        )
    )
    db.commit()
    if claimed == 0:
        return RebootSendOutcome()
    db.refresh(row)

    result = _transmit_claimed(
        db,
        row,
        system,
        cmd,
        request,
        initial_state=initial_state,
        window_at_send=window_at_send,
        evidence_at_send=evidence_at_send,
    )

    if result.send_refusal is not None:
        # Nothing was sent, so the row goes back to waiting, unless the batch
        # was canceled while it was claimed.
        patch_reboot_batch.lock_execution(db, execution_id)
        row.state = before_state
        row.scheduled_for_at = before_schedule
        row.started_at = None
        row.transport_kind = None
        row.command_snapshot = None
        row.dispatch_details = {}
        row.attempt_count = max(0, row.attempt_count - 1)
        row.next_verification_at = None
        row.verification_deadline_at = None
        row.history = before_history
        patch_reboot_batch.apply_cancellation(db, execution_id, [row], now=clock())
        return _held(db, row, result.send_refusal, now=clock())

    return _record_result(
        db,
        row,
        result,
        request,
        sent_at=sent_at,
        baseline=baseline,
        command_snapshot=command_snapshot,
    )


def _normalize_result(
    row: PatchUpdateExecutionReboot, result: RebootDispatchResult
) -> Tuple[RebootDispatchResult, bool]:
    """Map a dispatcher's result onto the stored exit signals. The flag is true
    when the reboot is known never to have been sent."""
    # A refusal over the credential's escalation method happens before any
    # connection. The row records it as an unopened transport, keeping the
    # structured reason, and does not read as sent, so a reconcile may queue it
    # again once the credential is fixed.
    unsent = result.exit_signal_kind == EXIT_SIGNAL_SUDO_METHOD_INVALID
    if unsent:
        result = RebootDispatchResult(
            exit_signal_kind=EXIT_SIGNAL_TRANSPORT_UNAVAILABLE,
            error=result.error,
            stderr=result.stderr,
        )

    if result.exit_signal_kind not in VALID_EXIT_SIGNALS:
        # Any unknown signal becomes a structured transport_error so the CHECK
        # constraint never trips.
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
    return result, unsent


def _dispatch_details(
    result: RebootDispatchResult,
    request: RebootSendRequest,
    *,
    sent_at: datetime,
    baseline: Dict[str, Any],
) -> Dict[str, Any]:
    """The ``dispatch_details`` stored with a send's result."""
    return {
        "exit_code": result.exit_code,
        "stderr": (result.stderr or "")[:4096],
        "stdout_truncated": bool(result.stdout),
        "duration_ms": result.duration_ms,
        "transport_name": result.transport_name,
        "error": result.error,
        "dispatched_at": utc_iso(sent_at),
        "pre_reboot_facts": baseline,
        # ``command_snapshot`` holds the planned argv; ``effective_argv`` is the
        # post-sudo-wrap argv sent over SSH, ``None`` when a caller supplied the
        # transport. The sudo password travels on stdin and is not retained.
        "effective_argv": (
            list(result.effective_argv) if result.effective_argv is not None else None
        ),
        **request.audit_context,
    }


def _record_result(
    db: Session,
    row: PatchUpdateExecutionReboot,
    result: RebootDispatchResult,
    request: RebootSendRequest,
    *,
    sent_at: datetime,
    baseline: Dict[str, Any],
    command_snapshot: str,
) -> RebootSendOutcome:
    from . import direct_update_service

    result, unsent = _normalize_result(row, result)

    # A reboot whose result never arrived may be under way. For a direct update
    # or an automatic send it is not declared failed: verification decides from
    # the host.
    unconfirmed = result.exit_signal_kind in (
        EXIT_SIGNAL_TIMEOUT,
        EXIT_SIGNAL_TRANSPORT_ERROR,
    ) and (
        request.automatic
        or direct_update_service.is_direct_execution(db, row.execution)
    )
    success = unconfirmed or result.exit_signal_kind in SUCCESS_EXIT_SIGNALS
    new_state = REBOOT_STATE_REBOOTING if success else REBOOT_STATE_FAILED

    # The result is stored with the execution held, as every claim is, so a
    # failure and the pause it calls for reach other senders together.
    db.commit()
    execution = patch_reboot_batch.lock_execution(db, row.execution_id)
    db.refresh(row, with_for_update=True)
    finished_at = request.clock()

    row.state = new_state
    row.started_at = None if unsent else sent_at
    row.completed_at = None if success else finished_at
    if not success:
        row.next_verification_at = None
        row.verification_deadline_at = None
    row.transport_kind = TRANSPORT_KIND_SSH
    row.command_snapshot = command_snapshot
    row.exit_signal_kind = result.exit_signal_kind
    row.decision_details = {
        k: v
        for k, v in (row.decision_details or {}).items()
        if k != DISPATCH_HOLD_DETAIL_KEY
    }
    row.dispatch_details = _dispatch_details(
        result, request, sent_at=sent_at, baseline=baseline
    )
    append_history(
        row,
        "dispatch_accepted" if success else "dispatch_failed",
        at=finished_at,
        old_state=REBOOT_STATE_REBOOTING,
        actor_user_id=request.actor_user_id,
        actor_username=request.actor_username,
        details={
            "exit_signal_kind": result.exit_signal_kind,
            "exit_code": result.exit_code,
            "error": result.error,
        },
    )
    breach = None
    if success:
        db.commit()
    else:
        breach = patch_reboot_batch.commit_failure(db, execution, now=finished_at)

    # Audit emit (safe_emit no db= - opens own session).
    _emit_audit(
        action=AUDIT_REBOOT_STARTED if success else AUDIT_REBOOT_DISPATCH_FAILED,
        row=row,
        actor_user_id=request.actor_user_id,
        actor_username=request.actor_username,
        actor_ip=request.actor_ip,
        extra={
            **request.audit_context,
            **({} if success else {"error": result.error}),
        },
    )
    return RebootSendOutcome(
        threshold_pause=breach,
        sent=RebootDispatchHostOutcome(
            execution_reboot_id=row.id,
            execution_host_id=row.execution_host_id,
            system_id=row.system_id_snapshot,
            state=new_state,
            exit_signal_kind=result.exit_signal_kind,
            transport_kind=TRANSPORT_KIND_SSH,
            exit_code=result.exit_code,
            error_code=result.error,
        ),
    )


def _send_due_rows(
    db: Session,
    row_ids: List[int],
    request: RebootSendRequest,
    summary: RebootDispatchBatchSummary,
    *,
    initial_state: str,
) -> None:
    """Send the rows in order, tallying into ``summary``. Stops at the
    concurrency limit or when a failure pauses the batch."""
    for row_id in row_ids:
        outcome = send_reboot(db, row_id, request, initial_state=initial_state)
        if outcome.hold is not None:
            summary.pause_reason = outcome.hold["code"]
            if outcome.hold["code"] == PAUSE_REASON_CONCURRENCY_LIMIT:
                break
        if outcome.sent is None:
            continue
        summary.dispatched_count += 1
        if outcome.failed:
            summary.failed_count += 1
        else:
            summary.succeeded_count += 1
        summary.host_outcomes.append(outcome.sent)
        if outcome.threshold_pause is not None:
            summary.pause_reason = PAUSE_REASON_REBOOT_THRESHOLD_EXCEEDED
            summary.threshold_pause = outcome.threshold_pause
            break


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
    evidence_runner: Optional[reboot_evidence_service.ProbeRunner] = None,
) -> RebootDispatchBatchSummary:
    """Send one bounded batch of due scheduled reboot rows for an operator.

    Walks rows in state ``scheduled`` with ``scheduled_for_at <= now``. The
    batch is bounded by ``max_dispatch`` (defaults to the execution's
    ``max_parallel_per_wave``), and reboots still unverified count against the
    execution's limit. The parent execution is terminal, or running with
    completed waves, whose reboots must finish before a later wave runs. A
    paused execution sends nothing, and neither does a paused or canceled
    reboot batch.

    The host's facts are collected immediately before the send and stored with
    the claim, so the verifier compares against the boot that is about to end
    even if this process stops during the send. The window and governance are
    judged again for each host after that, from ``clock`` (``now`` when given).
    A host whose facts cannot be collected is not rebooted.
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
    waves = require_send_phase(db, execution)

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

    batch_hold = patch_reboot_batch.send_hold(db, execution_id)
    if batch_hold is not None:
        summary.pause_reason = batch_hold["code"]
        summary.threshold_pause = patch_reboot_batch.view(
            patch_reboot_batch.control_for(db, execution_id)
        )["threshold"]
        return summary

    bound = (
        max_dispatch
        if max_dispatch is not None
        else (execution.max_parallel_per_wave or len(due_rows))
    )
    request = build_send_request(
        db,
        sender_user_id=actor_user_id,
        clock=clock,
        dispatch_callable=dispatch_callable,
        facts_callable=facts_callable,
        evidence_runner=evidence_runner,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
    )

    _send_due_rows(
        db,
        [row.id for row in due_rows[:bound]],
        request,
        summary,
        initial_state=initial_state,
    )
    return summary


def require_send_phase(
    db: Session, execution: PatchUpdateExecution
) -> Optional[List[int]]:
    """Refuse to send for an execution that is not ready. Returns the completed
    waves of a running one, or ``None`` for a terminal one."""
    waves = patch_reboot_service.require_reboot_phase(
        db, execution, open_states=("running",), action="dispatch reboots"
    )
    if waves is not None and patch_reboot_service.reconciliation_failed(execution):
        raise PatchUpdateRebootError(
            f"execution {execution.id} has a failed reboot queue reconcile; "
            "reconcile the queue before sending reboots from a running execution"
        )
    return waves
