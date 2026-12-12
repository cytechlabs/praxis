"""Patch update reboot service (PRA-172 slice 1).

Builds and maintains the reboot queue that sits on top of a
:class:`PatchUpdateExecution`: it computes per-host reboot
eligibility from the execution's policy snapshot and the host's
own answer, persists one :class:`PatchUpdateExecutionReboot` row
per execution-host, schedules eligible rows into the reboot window,
and exposes the idempotent reconcile and read APIs the route layer
consumes. Sending, verifying and operator controls live in the
sibling reboot services.

The reconcile pass is idempotent: re-running it does not overwrite
runtime fields, and it never changes a row whose reboot has been
sent or that an operator has decided. It only refreshes the
decision columns (``state``, ``decision_code``,
``decision_details``, ``reboot_required_fact``,
``reboot_policy_snapshot``, ``reboot_window_id_snapshot``,
``system_id_snapshot``, ``system_hostname_snapshot``,
``wave_index``).

The decision logic:

* If the execution-host did not succeed (state is anything other
  than ``succeeded``) -> ``skipped``, decision
  ``host_did_not_succeed``.
* Otherwise if the policy is ``never`` -> ``skipped``, decision
  ``policy_never``.
* Otherwise if the policy is ``always`` -> ``pending``, decision
  ``policy_always``.
* Otherwise if the policy is ``if_required``, the decision is made
  from freshly collected authoritative evidence (see
  ``reboot_evidence_service``), never from the stored inventory
  fact:
    * a fresh successful positive observation -> ``pending``,
      decision ``host_fact_reboot_required``.
    * a fresh successful negative observation -> ``not_required``,
      decision ``fact_not_required``.
    * anything else (missing, stale, unsupported, timed out,
      malformed, or failed collection) -> ``pending``, decision
      ``reboot_evidence_unknown``. Unknown evidence never becomes
      ``not_required``: an unanswered question about whether a host
      needs a reboot leaves the host in the queue for an operator,
      and keeps dependent waves blocked. Such a row is never scheduled.
* If the policy snapshot is missing -> ``skipped``, decision
  ``policy_missing``. If the policy snapshot is present but the
  value is not one of {never, if_required, always} -> ``skipped``,
  decision ``policy_invalid``.

Reboot-window context (``reboot_window_id`` from the policy
snapshot or the plan's own ``reboot_window_id`` override) is
recorded on every row, including ``pending`` rows whose window
context is null. The detail key ``reboot_window_status`` carries
``set`` / ``unset`` so the later slice that schedules into windows
can decide whether to fall back to maintenance-window context or
refuse the queue entry; this slice never silently fails — missing
window context is surfaced, never suppressed.

Reconciliation failures are surfaced rather than only logged. A
reconcile pass that raises records a structured failure marker on the
parent execution, emits a failure audit, and notifies operators. The
queue read reports the resulting coverage gap so an execution whose
final wave never produced its reboot rows is visibly incomplete even
when there is no later wave to block.
"""

from __future__ import annotations

import contextlib
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import func as _sa_func
from sqlalchemy.orm import Session

func_count = _sa_func.count

from ..core.redaction import redact_text
from ..db.models import (
    MaintenanceWindow,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionReboot,
    PatchUpdatePlan,
    System,
)
from . import notification_events, reboot_evidence_service
from .audit_event_service import safe_emit
from .patch_execution_service import (
    EXECUTION_HOST_STATE_SUCCEEDED,
    TERMINAL_EXECUTION_STATES,
)
from .scheduler_lock import claim_scheduler_job

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Vocabularies (mirror the DB CHECK constraints).
# ---------------------------------------------------------------------------

REBOOT_STATE_NOT_REQUIRED = "not_required"
REBOOT_STATE_PENDING = "pending"
REBOOT_STATE_SCHEDULED = "scheduled"
REBOOT_STATE_REBOOTING = "rebooting"
REBOOT_STATE_VERIFYING = "verifying"
REBOOT_STATE_HEALTHY = "healthy"
REBOOT_STATE_FAILED = "failed"
REBOOT_STATE_SKIPPED = "skipped"

VALID_REBOOT_STATES = frozenset(
    {
        REBOOT_STATE_NOT_REQUIRED,
        REBOOT_STATE_PENDING,
        REBOOT_STATE_SCHEDULED,
        REBOOT_STATE_REBOOTING,
        REBOOT_STATE_VERIFYING,
        REBOOT_STATE_HEALTHY,
        REBOOT_STATE_FAILED,
        REBOOT_STATE_SKIPPED,
    }
)

# Slice 1 only writes these three states; the remainder are reserved
# for later PRA-172 slices.
SLICE1_REBOOT_STATES = frozenset(
    {
        REBOOT_STATE_NOT_REQUIRED,
        REBOOT_STATE_PENDING,
        REBOOT_STATE_SKIPPED,
    }
)

REBOOT_POLICY_NEVER = "never"
REBOOT_POLICY_IF_REQUIRED = "if_required"
REBOOT_POLICY_ALWAYS = "always"
REBOOT_POLICY_UNKNOWN = "unknown"

VALID_REBOOT_POLICY_INPUTS = frozenset(
    {REBOOT_POLICY_NEVER, REBOOT_POLICY_IF_REQUIRED, REBOOT_POLICY_ALWAYS}
)


# Decision codes carried on every queue row. Short, machine-readable;
# detail context lives in ``decision_details`` JSONB.
REBOOT_DECISION_HOST_FACT_REBOOT_REQUIRED = "host_fact_reboot_required"
REBOOT_DECISION_POLICY_ALWAYS = "policy_always"
REBOOT_DECISION_FACT_NOT_REQUIRED = "fact_not_required"
REBOOT_DECISION_POLICY_NEVER = "policy_never"
REBOOT_DECISION_HOST_DID_NOT_SUCCEED = "host_did_not_succeed"
REBOOT_DECISION_POLICY_INVALID = "policy_invalid"
REBOOT_DECISION_POLICY_MISSING = "policy_missing"
# ``if_required`` could not obtain a fresh authoritative answer for the
# host. The row stays in the queue for an operator instead of claiming
# no reboot is needed, and keeps dependent waves blocked.
REBOOT_DECISION_EVIDENCE_UNKNOWN = "reboot_evidence_unknown"
# Operator decisions. A reconcile never revisits them.
REBOOT_DECISION_OPERATOR_SKIPPED = "operator_skipped"
REBOOT_DECISION_OPERATOR_CANCELED = "operator_canceled"
OPERATOR_DECISIONS = frozenset(
    {REBOOT_DECISION_OPERATOR_SKIPPED, REBOOT_DECISION_OPERATOR_CANCELED}
)

# Where a row records that a person has seen what it needs.
ACKNOWLEDGEMENT_DETAIL_KEY = "acknowledgement"

# Newest entries kept in a row's history.
MAX_HISTORY_ENTRIES = 50

# Key under ``decision_details`` carrying the observation the decision
# was made from: value, indicator, collection time, and probe outcome.
EVIDENCE_DETAIL_KEY = "reboot_evidence"

# Slice 2: scheduling-promotion outcomes, recorded under
# ``decision_details.scheduling`` so the operator UI can render the
# "why we picked / didn't pick this window" without parsing the
# row's history.
SCHEDULING_OUTCOME_SCHEDULED = "scheduled"
SCHEDULING_OUTCOME_WINDOW_UNSET = "window_unset"
SCHEDULING_OUTCOME_WINDOW_MISSING = "window_missing"
SCHEDULING_OUTCOME_WINDOW_DISABLED = "window_disabled"
SCHEDULING_OUTCOME_WINDOW_UNUSABLE = "window_unusable"
SCHEDULING_OUTCOME_WINDOW_CHANGED = "window_changed"
SCHEDULING_OUTCOME_EVIDENCE_UNKNOWN = "evidence_unknown"


# Slice 2 audit-event actions. Emitted via ``safe_emit`` without
# ``db=`` per ``feedback_safe_emit_session_boundary``.
AUDIT_REBOOT_QUEUED = "patch_update_execution_reboot.queued"
AUDIT_REBOOT_SCHEDULED = "patch_update_execution_reboot.scheduled"
AUDIT_REBOOT_SKIPPED = "patch_update_execution_reboot.skipped"
# Emitted with a failure outcome when a reconcile pass could not
# complete. The reboot queue for that execution is not trustworthy
# until the pass is re-run successfully.
AUDIT_REBOOT_RECONCILE_FAILED = "patch_update_execution_reboot.reconcile_failed"

# Key under ``PatchUpdateExecution.progress_summary`` carrying the last
# reconcile outcome so a failure survives the request that hit it and
# reaches the read API.
RECONCILIATION_SUMMARY_KEY = "reboot_reconciliation"

# Upper bound on the failure reason carried into the marker, the audit
# context, and the notification body.
MAX_RECONCILIATION_REASON_CHARS = 512

RECONCILIATION_STATUS_OK = "ok"
RECONCILIATION_STATUS_FAILED = "failed"
RECONCILIATION_STATUS_INCOMPLETE = "incomplete"


# ---------------------------------------------------------------------------
# Local exception
# ---------------------------------------------------------------------------


class PatchUpdateRebootError(ValueError):
    """Raised when a reboot-queue read / reconcile is rejected for
    semantic reasons (unknown execution id, execution not in a
    terminal state, etc.). Route layer maps "not found" to 404 and
    everything else to 422 via the standard error-to-HTTP helper."""


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def utc_iso(dt: Optional[datetime]) -> Optional[str]:
    """Serialize a datetime as an absolute-UTC ISO 8601 string.

    The patch-lifecycle DB convention is naive-UTC datetimes; this
    helper makes the wire shape unambiguous by appending ``Z`` for
    naive values and normalizing tz-aware values to ``...Z``. PRA-172
    review lock #2 requires persisted/detail/read payload timestamps
    to be absolute UTC so API consumers cannot mistake them for local
    time.
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.isoformat() + "Z"
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _require_execution(db: Session, execution_id: int) -> PatchUpdateExecution:
    execution = (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.id == execution_id)
        .first()
    )
    if execution is None:
        raise PatchUpdateRebootError(
            f"patch update execution id={execution_id} not found"
        )
    return execution


def _resolve_policy(
    policy_snapshot: Dict[str, Any],
) -> Tuple[str, Optional[str]]:
    """Return ``(snapshot_value_for_db, normalized_input_or_none)``.

    The DB column accepts ``never`` / ``if_required`` / ``always`` /
    ``unknown``. The normalized input is the same value when valid,
    or ``None`` when the policy snapshot is missing or malformed —
    so the caller can branch on validity without re-parsing.
    """
    raw = policy_snapshot.get("reboot_policy") if policy_snapshot else None
    if raw is None:
        return REBOOT_POLICY_UNKNOWN, None
    if not isinstance(raw, str):
        return REBOOT_POLICY_UNKNOWN, None
    if raw not in VALID_REBOOT_POLICY_INPUTS:
        return REBOOT_POLICY_UNKNOWN, None
    return raw, raw


def _resolve_reboot_window_id(
    execution: PatchUpdateExecution, plan: Optional[PatchUpdatePlan]
) -> Optional[int]:
    """Reboot-window context for the execution.

    Precedence:

    1. ``plan.reboot_window_id`` (the operator's plan-level override
       at plan-build time, also nullable).
    2. ``policy_snapshot.reboot_window_id`` (the policy snapshot the
       execution captured at start time).

    Either may be null; null is recorded as ``unset`` in the row's
    ``decision_details.reboot_window_status`` so downstream slices
    have a structured signal instead of silent absence.
    """
    # A direct update reboots only under the window of the policy it was
    # confirmed against.
    if (
        plan is not None
        and plan.reboot_window_id is not None
        and "direct_update" not in (plan.request_snapshot or {})
    ):
        return int(plan.reboot_window_id)
    snapshot = execution.policy_snapshot or {}
    value = snapshot.get("reboot_window_id")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _decide(
    *,
    host_state: str,
    policy_value: Optional[str],
    evidence: Optional[reboot_evidence_service.RebootEvidence],
) -> Tuple[str, str, Dict[str, Any]]:
    """Return ``(queue_state, decision_code, decision_extras)``.

    ``decision_extras`` is merged into the row's ``decision_details``
    JSONB alongside the caller-supplied policy/window context — it
    carries only the decision-local context (the observation the
    decision was made from).

    ``evidence`` is the freshly collected authoritative observation
    for this host, or ``None`` when none could be obtained. Under
    ``if_required`` only a conclusive observation decides the row:
    a positive one queues a reboot, a negative one clears the host,
    and anything else leaves the row queued as unknown.
    """
    if host_state != EXECUTION_HOST_STATE_SUCCEEDED:
        return (
            REBOOT_STATE_SKIPPED,
            REBOOT_DECISION_HOST_DID_NOT_SUCCEED,
            {"host_state": host_state},
        )

    if policy_value is None:
        # _resolve_policy returns None for both missing-from-snapshot
        # and malformed-value cases. The caller doesn't carry enough
        # info here to tell them apart, so we infer from policy_value
        # which is the original raw input — done in reconcile, not
        # here. Default to ``policy_missing``; reconcile overrides
        # to ``policy_invalid`` when the snapshot had a non-string
        # or out-of-vocab value.
        return (
            REBOOT_STATE_SKIPPED,
            REBOOT_DECISION_POLICY_MISSING,
            {},
        )

    if policy_value == REBOOT_POLICY_NEVER:
        return (
            REBOOT_STATE_SKIPPED,
            REBOOT_DECISION_POLICY_NEVER,
            {},
        )

    if policy_value == REBOOT_POLICY_ALWAYS:
        return (
            REBOOT_STATE_PENDING,
            REBOOT_DECISION_POLICY_ALWAYS,
            {"reboot_required_fact": _evidence_value(evidence)},
        )

    # if_required
    if evidence is not None and evidence.is_conclusive:
        if evidence.value is True:
            return (
                REBOOT_STATE_PENDING,
                REBOOT_DECISION_HOST_FACT_REBOOT_REQUIRED,
                {"reboot_required_fact": True},
            )
        return (
            REBOOT_STATE_NOT_REQUIRED,
            REBOOT_DECISION_FACT_NOT_REQUIRED,
            {"reboot_required_fact": False},
        )

    return (
        REBOOT_STATE_PENDING,
        REBOOT_DECISION_EVIDENCE_UNKNOWN,
        {
            "reboot_required_fact": None,
            "evidence_outcome": (
                evidence.outcome if evidence is not None else "not_collected"
            ),
        },
    )


def _evidence_value(
    evidence: Optional[reboot_evidence_service.RebootEvidence],
) -> Optional[bool]:
    """The observed value, or ``None`` when the observation did not
    conclude. Never infers a value from an inconclusive outcome."""
    if evidence is None or not evidence.is_conclusive:
        return None
    return evidence.value


def extended_history(
    history: Optional[List[Dict[str, Any]]],
    event: str,
    *,
    at: datetime,
    old_state: Optional[str],
    new_state: str,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    reason: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """``history`` with one more entry, newest last."""
    entry = {
        "at": utc_iso(at),
        "event": event,
        "actor_user_id": actor_user_id,
        "actor_username": actor_username,
        "reason": reason,
        "old_state": old_state,
        "new_state": new_state,
    }
    if details:
        entry["details"] = details
    return [*(history or []), entry][-MAX_HISTORY_ENTRIES:]


def append_history(
    row: PatchUpdateExecutionReboot,
    event: str,
    *,
    at: datetime,
    old_state: Optional[str],
    **fields: Any,
) -> None:
    """Record on the row what just happened to it."""
    row.history = extended_history(
        row.history,
        event,
        at=at,
        old_state=old_state,
        new_state=row.state,
        **fields,
    )


# Held while one process sends, verifies or changes one reboot row. The database
# releases it if that process dies.
_ROW_CLAIM_NAMESPACE = 0x5056


def claim_reboot_row(row_id: int) -> contextlib.AbstractContextManager:
    """Exclusive claim on one reboot row across every backend process. Yields
    False when another holder has it."""
    return claim_scheduler_job(row_id, namespace=_ROW_CLAIM_NAMESPACE)


# ---------------------------------------------------------------------------
# Public API — reconcile
# ---------------------------------------------------------------------------


def _existing_evidence(
    row: Optional[PatchUpdateExecutionReboot],
) -> Optional[reboot_evidence_service.RebootEvidence]:
    """The observation a prior reconcile pass already recorded on
    ``row``, or ``None`` when the row is new or carries none."""
    if row is None:
        return None
    return reboot_evidence_service.evidence_from_dict(
        (row.decision_details or {}).get(EVIDENCE_DETAIL_KEY)
    )


def _collect_host_evidence(
    db: Session,
    host: PatchUpdateExecutionHost,
    existing_row: Optional[PatchUpdateExecutionReboot],
    *,
    now: datetime,
    runner: reboot_evidence_service.ProbeRunner,
) -> reboot_evidence_service.RebootEvidence:
    """Return the observation the decision for ``host`` should use.

    Reuses the observation already on the row when it is still fresh
    for this host's completed package work, so repeated reconciles do
    not re-probe a host that has already answered. Otherwise collects
    a new one.

    A host that never succeeded, or whose system row is gone, is
    reported as not collected: there is no package mutation whose
    effect a probe would be measuring.
    """
    if host.state != EXECUTION_HOST_STATE_SUCCEEDED:
        return reboot_evidence_service.not_collected(
            reason="host did not complete its package work", now=now
        )
    if host.system_id_snapshot is None:
        return reboot_evidence_service.not_collected(
            reason="execution host has no system reference", now=now
        )

    system = db.query(System).filter(System.id == host.system_id_snapshot).first()
    if system is None:
        return reboot_evidence_service.not_collected(
            reason="system is no longer managed", now=now
        )
    existing = _existing_evidence(existing_row)
    if reboot_evidence_service.is_reusable(
        existing,
        family=reboot_evidence_service.resolve_family(db, system),
        now=now,
        not_before=host.completed_at,
    ):
        return existing
    return reboot_evidence_service.collect(db, system, runner=runner, now=now)


# States that only a row whose reboot has been sent reaches.
SENT_REBOOT_STATES = frozenset({"rebooting", "verifying", "healthy"})


def reboot_was_sent(row: "PatchUpdateExecutionReboot") -> bool:
    """Whether a reboot was ever claimed for sending on this row.

    The dispatch claim stamps ``started_at`` before the command leaves and
    nothing clears it, so the history survives a failed dispatch and a failed
    verification. Such a row is never queued again.
    """
    return row.started_at is not None or row.state in SENT_REBOOT_STATES


def reboot_is_settled(row: "PatchUpdateExecutionReboot") -> bool:
    """Whether a reconcile must leave the row as it is."""
    return reboot_was_sent(row) or row.decision_code in OPERATOR_DECISIONS


def _reconcile_hosts_into_reboot_rows(
    db: Session,
    execution: PatchUpdateExecution,
    plan: Optional[PatchUpdatePlan],
    hosts: List[PatchUpdateExecutionHost],
    *,
    now: datetime,
    before: Dict[int, Tuple[str, str]],
    evidence_runner: Optional[reboot_evidence_service.ProbeRunner] = None,
) -> List[PatchUpdateExecutionReboot]:
    """Shared per-host reconcile loop. Used by both the full
    ``reconcile_reboot_queue`` and the per-wave
    ``reconcile_wave_reboots``.

    Refreshes the decision columns on existing rows (matched by
    ``execution_host_id``) and creates new rows for hosts that don't
    have one yet. Never overwrites scheduling/runtime fields
    (``scheduled_for_at`` / ``started_at`` / ``completed_at`` /
    dispatch+verify columns).

    Under ``if_required`` each succeeded host is observed directly
    before its row is decided. ``evidence_runner`` lets a caller
    supply the transport that carries the probe; the default rides
    the same dispatch path the package command used. Every host is
    observed before any row changes, and the rows are then locked for
    the changes. ``before`` is filled with each row's state and decision
    as locked.
    """
    policy_snapshot = dict(execution.policy_snapshot or {})
    policy_snapshot_value, policy_normalized = _resolve_policy(policy_snapshot)
    policy_raw = policy_snapshot.get("reboot_policy") if policy_snapshot else None
    reboot_window_id_snapshot = _resolve_reboot_window_id(execution, plan)

    host_ids = [h.id for h in hosts]

    # Only ``if_required`` reads the host's answer. ``never`` and
    # ``always`` decide from the policy alone, so probing would add
    # host load without changing any row.
    collects_evidence = policy_normalized == REBOOT_POLICY_IF_REQUIRED
    runner = evidence_runner or reboot_evidence_service.dispatch_runner(db)

    # A probe commits the session, so a row changed between two probes would be
    # committed apart from its audit, and one read before a probe may be out of
    # date after it.
    observed: Dict[int, reboot_evidence_service.RebootEvidence] = {}
    if collects_evidence:
        observed = _observe_unsettled_hosts(
            db, execution.id, hosts, now=now, runner=runner
        )

    _lock_unsent_reboot_rows(db, execution.id)
    existing_rows = _reboot_rows_by_host(db, execution.id, host_ids)
    before.update(_row_states(db, execution.id))

    results: List[PatchUpdateExecutionReboot] = []

    for host in hosts:
        existing = existing_rows.get(host.id)
        # A row whose reboot has been sent is settled, whatever became of it.
        # Refreshing its decision would queue it again and reboot the host a
        # second time. A row that was sent while the hosts were observed and has
        # been refused since has no observation, and waits for the next pass.
        if existing is not None and (
            reboot_is_settled(existing)
            or (collects_evidence and host.id not in observed)
        ):
            results.append(existing)
            continue
        if collects_evidence:
            evidence = observed[host.id]
        else:
            evidence = reboot_evidence_service.not_collected(
                reason=f"reboot policy {policy_snapshot_value} does not "
                "depend on host state",
                now=now,
            )

        columns = _decision_columns(
            execution,
            host,
            evidence=evidence,
            policy_value=policy_normalized,
            policy_snapshot_value=policy_snapshot_value,
            policy_raw=policy_raw,
            reboot_window_id_snapshot=reboot_window_id_snapshot,
            now=now,
        )
        if existing is None:
            row = PatchUpdateExecutionReboot(
                execution_id=execution.id,
                execution_host_id=host.id,
                **columns,
            )
            db.add(row)
            results.append(row)
        else:
            _refresh_reboot_row(db, existing, columns, now=now)
            results.append(existing)

    db.flush()

    from . import patch_reboot_batch

    # A canceled batch takes in no further reboots.
    patch_reboot_batch.apply_cancellation(
        db, execution.id, [r for r in results if r.id not in before], now=now
    )
    return results


def _observe_unsettled_hosts(
    db: Session,
    execution_id: int,
    hosts: List[PatchUpdateExecutionHost],
    *,
    now: datetime,
    runner: reboot_evidence_service.ProbeRunner,
) -> Dict[int, reboot_evidence_service.RebootEvidence]:
    """Probe each host whose reboot row is missing or not yet settled, keyed by
    execution-host id."""
    seen = _reboot_rows_by_host(db, execution_id, [h.id for h in hosts])
    observed: Dict[int, reboot_evidence_service.RebootEvidence] = {}
    for host in hosts:
        row = seen.get(host.id)
        if row is None or not reboot_is_settled(row):
            observed[host.id] = _collect_host_evidence(
                db, host, row, now=now, runner=runner
            )
    return observed


def _decision_columns(
    execution: PatchUpdateExecution,
    host: PatchUpdateExecutionHost,
    *,
    evidence: reboot_evidence_service.RebootEvidence,
    policy_value: Optional[str],
    policy_snapshot_value: str,
    policy_raw: Any,
    reboot_window_id_snapshot: Optional[int],
    now: datetime,
) -> Dict[str, Any]:
    """The columns a reconcile owns on a host's reboot row, new or refreshed."""
    state, decision_code, decision_extras = _decide(
        host_state=host.state,
        policy_value=policy_value,
        evidence=evidence,
    )

    # Distinguish missing vs invalid policy at the decision-code level.
    # _decide returns ``policy_missing`` whenever ``policy_value`` is None;
    # reconcile owns the raw input so it can refine to ``policy_invalid`` when
    # the raw value was present but malformed.
    if decision_code == REBOOT_DECISION_POLICY_MISSING and policy_raw is not None:
        decision_code = REBOOT_DECISION_POLICY_INVALID

    reboot_required_fact = _evidence_value(evidence)

    decision_details: Dict[str, Any] = {
        "reboot_policy_raw": policy_raw,
        "reboot_window_status": (
            "set" if reboot_window_id_snapshot is not None else "unset"
        ),
        "evaluated_at": utc_iso(now),
        EVIDENCE_DETAIL_KEY: evidence.to_dict(),
    }
    decision_details.update(decision_extras)

    return {
        "plan_id_snapshot": execution.plan_id,
        "system_id_snapshot": host.system_id_snapshot,
        "system_hostname_snapshot": host.system_hostname_snapshot,
        "wave_index": host.wave_index,
        "state": state,
        "reboot_policy_snapshot": policy_snapshot_value,
        "reboot_window_id_snapshot": reboot_window_id_snapshot,
        "reboot_required_fact": reboot_required_fact,
        "decision_code": decision_code,
        "decision_details": decision_details,
    }


def _refresh_reboot_row(
    db: Session,
    row: PatchUpdateExecutionReboot,
    columns: Dict[str, Any],
    *,
    now: datetime,
) -> None:
    """Apply a fresh decision to an unsent row, keeping what the decision does
    not own."""
    previous_details = row.decision_details or {}
    decision_details = dict(columns["decision_details"])
    # Preserve any scheduling context a prior promote pass recorded; the
    # decision refresh owns the decision keys only.
    scheduling = previous_details.get("scheduling")
    if scheduling is not None:
        decision_details["scheduling"] = scheduling
    # An acknowledgement of an unanswered question stands while the question
    # does.
    acknowledged = previous_details.get(ACKNOWLEDGEMENT_DETAIL_KEY)
    if (
        acknowledged is not None
        and columns["decision_code"] == REBOOT_DECISION_EVIDENCE_UNKNOWN
    ):
        decision_details[ACKNOWLEDGEMENT_DETAIL_KEY] = acknowledged
    previous_state = row.state
    for name, value in {**columns, "decision_details": decision_details}.items():
        setattr(row, name, value)
    # A failed row that reaches here was refused before it was sent.
    if scheduling is not None and previous_state in (
        REBOOT_STATE_PENDING,
        REBOOT_STATE_SCHEDULED,
        REBOOT_STATE_FAILED,
    ):
        if previous_state == REBOOT_STATE_FAILED:
            row.completed_at = None
        _restore_schedule(
            db,
            row,
            was_scheduled=previous_state == REBOOT_STATE_SCHEDULED,
            now=now,
        )


def _reboot_rows_by_host(
    db: Session, execution_id: int, host_ids: List[int]
) -> Dict[int, PatchUpdateExecutionReboot]:
    if not host_ids:
        return {}
    return {
        row.execution_host_id: row
        for row in db.query(PatchUpdateExecutionReboot)
        .filter(
            PatchUpdateExecutionReboot.execution_id == execution_id,
            PatchUpdateExecutionReboot.execution_host_id.in_(host_ids),
        )
        .populate_existing()
        .all()
    }


def _lock_unsent_reboot_rows(db: Session, execution_id: int) -> None:
    """Hold, until commit, the rows a reconcile may change. The execution is
    locked first so passes over one execution apply their answers one at a time,
    including the rows they create. A sent row is left to dispatch and
    verification."""
    db.query(PatchUpdateExecution.id).filter(
        PatchUpdateExecution.id == execution_id
    ).with_for_update(key_share=True).one()
    db.query(PatchUpdateExecutionReboot).filter(
        PatchUpdateExecutionReboot.execution_id == execution_id,
        PatchUpdateExecutionReboot.started_at.is_(None),
    ).order_by(
        PatchUpdateExecutionReboot.id
    ).populate_existing().with_for_update().all()


def _hold_unknown(row: "PatchUpdateExecutionReboot", *, now: datetime) -> None:
    """Keep a row whose reboot question is unanswered out of the schedule."""
    row.state = REBOOT_STATE_PENDING
    row.scheduled_for_at = None
    row.decision_details = {
        **(row.decision_details or {}),
        "scheduling": {
            "outcome": SCHEDULING_OUTCOME_EVIDENCE_UNKNOWN,
            "evaluated_at": utc_iso(now),
        },
    }


def schedule_next_opening(
    db: Session, row: "PatchUpdateExecutionReboot", *, now: datetime
) -> None:
    """Schedule a ``pending`` row whose reboot is now known to be needed, as a
    reconcile would."""
    _restore_schedule(db, row, was_scheduled=False, now=now)


def _restore_schedule(
    db: Session,
    row: "PatchUpdateExecutionReboot",
    *,
    was_scheduled: bool,
    now: datetime,
) -> None:
    """Schedule a refreshed row again when its reboot is known to be needed.

    Only rows a promote pass has already tried to schedule reach this. A row
    that was scheduled keeps its time. A row left pending, because its answer
    was unknown or its window unusable, takes the next opening. An unknown
    answer takes the row out of the schedule.
    """
    if row.decision_code == REBOOT_DECISION_EVIDENCE_UNKNOWN:
        _hold_unknown(row, now=now)
        return
    if row.state != REBOOT_STATE_PENDING:
        return
    if not was_scheduled or row.scheduled_for_at is None:
        scheduled_for_at, outcome, ctx = _resolve_window_for_row(db, row, now=now)
        row.decision_details = {
            **row.decision_details,
            "scheduling": {"outcome": outcome, "evaluated_at": utc_iso(now), **ctx},
        }
        if outcome != SCHEDULING_OUTCOME_SCHEDULED:
            return
        row.scheduled_for_at = scheduled_for_at
    row.state = REBOOT_STATE_SCHEDULED


def completed_wave_indexes(db: Session, execution_id: int) -> List[int]:
    """The waves of an execution in which every host has reached a terminal
    state. Their reboots can proceed while later waves have not run."""
    # Lazy-import the dispatcher helpers to avoid a circular reference.
    from .patch_execution_dispatch_service import (
        _wave_indexes_for_execution,
        _wave_is_complete,
    )

    return [
        wave
        for wave in _wave_indexes_for_execution(db, execution_id)
        if _wave_is_complete(db, execution_id, wave)
    ]


def require_reboot_phase(
    db: Session,
    execution: PatchUpdateExecution,
    *,
    open_states: Tuple[str, ...],
    action: str,
) -> Optional[List[int]]:
    """Refuse reboot work an execution is not ready for.

    A terminal execution is ready as a whole and returns ``None``. An execution
    in one of ``open_states`` is ready for its completed waves, which are
    returned, so a staged rollout can finish one ring's reboots before the next
    ring runs.
    """
    if execution.state in TERMINAL_EXECUTION_STATES:
        return None
    waves = (
        completed_wave_indexes(db, execution.id)
        if execution.state in open_states
        else []
    )
    if not waves:
        raise PatchUpdateRebootError(
            f"execution {execution.id} is in state {execution.state!r}; only "
            f"terminal executions, or completed rollout waves of an execution "
            f"in state {' or '.join(repr(s) for s in open_states)}, can {action}"
        )
    return waves


def _row_states(db: Session, execution_id: int) -> Dict[int, Tuple[str, str]]:
    return {
        row_id: (state, code)
        for row_id, state, code in db.query(
            PatchUpdateExecutionReboot.id,
            PatchUpdateExecutionReboot.state,
            PatchUpdateExecutionReboot.decision_code,
        ).filter(PatchUpdateExecutionReboot.execution_id == execution_id)
    }


def reconcile_reboot_queue(
    db: Session,
    execution_id: int,
    *,
    now: Optional[datetime] = None,
    evidence_runner: Optional[reboot_evidence_service.ProbeRunner] = None,
    promote: bool = False,
    actor: Optional[Dict[str, Any]] = None,
) -> List[PatchUpdateExecutionReboot]:
    """Initialize or refresh the reboot queue for an execution.

    Idempotent: re-running after a prior call only refreshes the
    Slice-1 decision columns and never overwrites the
    scheduling/runtime fields (``scheduled_for_at`` / ``started_at``
    / ``completed_at``) that later slices own. Existing rows are
    looked up by ``(execution_id, execution_host_id)``.

    A terminal execution (``succeeded`` / ``failed`` / ``canceled``) is
    reconciled as a whole. A running or paused one is reconciled for its
    completed waves only, and a row new to the schedule is promoted into it.
    ``promote`` schedules every eligible pending row in the same transaction.
    """
    execution = _require_execution(db, execution_id)
    waves = require_reboot_phase(
        db,
        execution,
        open_states=("running", "paused"),
        action="have their reboot queue reconciled",
    )

    plan = (
        db.query(PatchUpdatePlan)
        .filter(PatchUpdatePlan.id == execution.plan_id)
        .first()
    )

    hosts: List[PatchUpdateExecutionHost] = (
        db.query(PatchUpdateExecutionHost)
        .filter(PatchUpdateExecutionHost.execution_id == execution_id)
        .order_by(
            PatchUpdateExecutionHost.wave_index.asc(),
            PatchUpdateExecutionHost.system_id_snapshot.asc().nullsfirst(),
            PatchUpdateExecutionHost.id.asc(),
        )
        .all()
    )

    if waves is not None:
        hosts = [h for h in hosts if h.wave_index in waves]

    current_now = now or datetime.utcnow()
    before: Dict[int, Tuple[str, str]] = {}
    results = _reconcile_hosts_into_reboot_rows(
        db,
        execution,
        plan,
        hosts,
        now=current_now,
        before=before,
        evidence_runner=evidence_runner,
    )
    if promote or waves is not None:
        promote_pending_to_scheduled(
            db, execution.id, now=current_now, only_unattempted=not promote
        )
    _commit_reconcile(db, execution, before, actor)
    return results


def _commit_reconcile(
    db: Session,
    execution: PatchUpdateExecution,
    before: Dict[int, Tuple[str, str]],
    actor: Optional[Dict[str, Any]],
) -> None:
    from . import direct_update_service

    # A direct update records its reboot audit with the rows it describes.
    direct = direct_update_service.stage_reboot_audit(db, execution, before, actor)
    # A pass that got this far rebuilt the rows it was asked for, so a
    # marker left by an earlier failed pass no longer describes the
    # queue and must not keep blocking dependent waves.
    clear_reconciliation_failure(db, execution.id)
    db.commit()
    if direct is not None:
        direct_update_service.flush_audit(db, direct)


def reconcile_wave_reboots(
    db: Session,
    execution_id: int,
    wave_index: int,
    *,
    now: Optional[datetime] = None,
    evidence_runner: Optional[reboot_evidence_service.ProbeRunner] = None,
    promote: bool = False,
    actor: Optional[Dict[str, Any]] = None,
) -> List[PatchUpdateExecutionReboot]:
    """PRA-172 Slice 5: per-wave reboot queue reconcile.

    Creates or refreshes the reboot queue rows for one specific
    wave's hosts on a still-running execution. Used by the
    dependent-wave gate: each wave's reboot rows must exist
    before the dispatcher can decide whether the next wave is
    safe to start.

    The wave must be fully complete (every host in
    ``terminal`` state). Non-complete waves raise so the gate
    can't false-positive. The parent execution is NOT required
    to be terminal — that's the whole point of this entry
    point vs. ``reconcile_reboot_queue``.

    Idempotent: like the full reconcile, re-running only
    refreshes Slice-1 decision columns on existing rows.
    """
    execution = _require_execution(db, execution_id)

    # Lazy-import the dispatcher helper to avoid a circular
    # reference at module-import time.
    from .patch_execution_dispatch_service import _wave_is_complete

    if not _wave_is_complete(db, execution_id, wave_index):
        raise PatchUpdateRebootError(
            f"execution {execution_id} wave={wave_index} is not complete; "
            f"per-wave reboot reconcile requires every host in the wave to "
            f"be in a terminal state"
        )

    plan = (
        db.query(PatchUpdatePlan)
        .filter(PatchUpdatePlan.id == execution.plan_id)
        .first()
    )

    hosts: List[PatchUpdateExecutionHost] = (
        db.query(PatchUpdateExecutionHost)
        .filter(
            PatchUpdateExecutionHost.execution_id == execution_id,
            PatchUpdateExecutionHost.wave_index == wave_index,
        )
        .order_by(
            PatchUpdateExecutionHost.system_id_snapshot.asc().nullsfirst(),
            PatchUpdateExecutionHost.id.asc(),
        )
        .all()
    )

    current_now = now or datetime.utcnow()
    before: Dict[int, Tuple[str, str]] = {}
    results = _reconcile_hosts_into_reboot_rows(
        db,
        execution,
        plan,
        hosts,
        now=current_now,
        before=before,
        evidence_runner=evidence_runner,
    )
    if promote:
        promote_pending_to_scheduled(
            db, execution.id, now=current_now, wave_index=wave_index
        )
    _commit_reconcile(db, execution, before, actor)
    return results


# ---------------------------------------------------------------------------
# Slice 5: dependent-wave reboot gate
# ---------------------------------------------------------------------------

# Reboot-row states that are considered "safe" for the purposes of
# letting a dependent wave continue. Any other state on a prior-wave
# row blocks the next wave from starting.
WAVE_GATE_SAFE_STATES = frozenset(
    {
        REBOOT_STATE_NOT_REQUIRED,
        REBOOT_STATE_HEALTHY,
        REBOOT_STATE_SKIPPED,
    }
)

# Structured blocker codes the dispatcher records on the execution
# when the gate refuses to advance to a new wave.
WAVE_GATE_REASON_REBOOTS_IN_PROGRESS = "prior_wave_reboots_in_progress"
WAVE_GATE_REASON_REBOOT_FAILURES = "prior_wave_reboot_failures"
# PRA-172 Slice 5a: fail-closed reason when prior wave
# has execution hosts that should have produced reboot queue rows
# but the rows are missing — likely the per-wave reconcile hook
# rolled back due to a transient error. Treat as a blocker so a
# silent per-wave reconcile failure cannot let a dependent wave
# proceed without proving the prior wave's reboot health.
WAVE_GATE_REASON_REBOOT_ROWS_MISSING = "prior_wave_reboot_rows_missing"
# A reconcile pass for this execution recorded a failure. Rows may all
# be present and still not reflect the run, so no prior wave can be
# treated as proven safe until a clean pass clears the marker.
WAVE_GATE_REASON_RECONCILE_FAILED = "reboot_reconcile_failed"
# An operator canceled the reboot batch. Its unsent reboots never happened, so
# the waves that depend on them do not start.
WAVE_GATE_REASON_REBOOTS_CANCELED = "prior_wave_reboots_canceled"


def _recorded_reconcile_failure(
    db: Session, execution_id: int
) -> Optional[Dict[str, Any]]:
    """The reconcile failure recorded on an execution, if one stands."""
    summary = (
        db.query(PatchUpdateExecution.progress_summary)
        .filter(PatchUpdateExecution.id == execution_id)
        .scalar()
    ) or {}
    recorded = summary.get(RECONCILIATION_SUMMARY_KEY)
    return recorded if isinstance(recorded, dict) else None


def _prior_wave_counts(
    db: Session, model: Any, execution_id: int, wave_index: int
) -> Dict[int, int]:
    """Rows of ``model`` per wave, for the execution's waves before
    ``wave_index``."""
    return dict(
        db.query(model.wave_index, func_count(model.id))
        .filter(model.execution_id == execution_id, model.wave_index < wave_index)
        .group_by(model.wave_index)
        .all()
    )


def _prior_waves_missing_reboot_rows(
    db: Session, execution_id: int, wave_index: int
) -> Dict[int, Dict[str, int]]:
    """Fail-closed coverage check.

    Compares the count of execution-host rows in each prior wave against the
    count of reboot queue rows in that same wave. If any prior wave has fewer
    reboot rows than execution-host rows, the gate must NOT pass: per-wave
    reconcile likely failed (or never ran), so there is no complete picture of
    the prior wave's reboot health.
    """
    host_counts = _prior_wave_counts(
        db, PatchUpdateExecutionHost, execution_id, wave_index
    )
    row_counts = _prior_wave_counts(
        db, PatchUpdateExecutionReboot, execution_id, wave_index
    )
    missing_by_wave: Dict[int, Dict[str, int]] = {}
    for wave, host_count in host_counts.items():
        rebooted = row_counts.get(wave, 0)
        if rebooted < host_count:
            missing_by_wave[wave] = {
                "host_count": host_count,
                "reboot_row_count": rebooted,
                "missing_row_count": host_count - rebooted,
            }
    return missing_by_wave


def is_wave_blocked_by_reboot_gate(
    db: Session, execution_id: int, wave_index: int
) -> Optional[Dict[str, Any]]:
    """PRA-172 Slice 5: gate check before dispatching wave_index.

    Returns ``None`` when the wave is safe to start, or a
    structured blocker dict when any prior wave is NOT proven
    safe. Three blocker codes:

    * ``prior_wave_reboots_in_progress`` — at least one prior-
      wave row is in ``pending`` / ``scheduled`` / ``rebooting``
      / ``verifying``.
    * ``prior_wave_reboot_failures`` — at least one prior-wave
      row is ``failed``.
    * ``prior_wave_reboot_rows_missing`` — a prior wave has
      execution-host rows but is missing one or more reboot
      queue rows (per-wave reconcile likely rolled back or
      never ran). Fail-closed so a silent reconcile failure
      cannot let a dependent wave dispatch package work.
    * ``reboot_reconcile_failed``: a reconcile pass recorded a
      failure for this execution. The rows that do exist cannot
      be trusted to describe the run, so no prior wave counts as
      proven safe until a clean pass clears the marker.
    * ``prior_wave_reboots_canceled``: a prior-wave reboot was
      dropped by canceling the reboot batch.

    Safe states: ``not_required`` / ``healthy`` / ``skipped``,
    except a skip made by canceling the batch.

    The blocker dict is the structured pause context the
    dispatcher records on the batch summary so the operator UI
    can render the wait + the reason.
    """
    if wave_index <= 0:
        # Wave 0 has no prior wave; nothing to gate.
        return None

    # A reconcile pass that failed leaves the queue an unreliable
    # account of the run, whatever rows happen to be present.
    recorded_failure = _recorded_reconcile_failure(db, execution_id)
    if recorded_failure is not None:
        return {
            "reason": WAVE_GATE_REASON_RECONCILE_FAILED,
            "blocked_wave_index": wave_index,
            "reconciliation_failure": recorded_failure,
            "evaluated_at": utc_iso(datetime.utcnow()),
        }

    missing_by_wave = _prior_waves_missing_reboot_rows(db, execution_id, wave_index)
    if missing_by_wave:
        return {
            "reason": WAVE_GATE_REASON_REBOOT_ROWS_MISSING,
            "blocked_wave_index": wave_index,
            "missing_by_wave": missing_by_wave,
            "evaluated_at": utc_iso(datetime.utcnow()),
        }

    # Coverage is complete (or every prior wave is genuinely
    # empty). Aggregate the reboot-row states across prior waves
    # to decide whether to block on in-progress / failed rows.
    rows: List[Tuple[str, int, str]] = (
        db.query(
            PatchUpdateExecutionReboot.state,
            PatchUpdateExecutionReboot.id,
            PatchUpdateExecutionReboot.decision_code,
        )
        .filter(
            PatchUpdateExecutionReboot.execution_id == execution_id,
            PatchUpdateExecutionReboot.wave_index < wave_index,
        )
        .all()
    )
    if not rows:
        # No prior-wave rows AND no prior-wave hosts (otherwise
        # missing_by_wave above would have caught it). Nothing
        # to gate on.
        return None

    state_counts: Dict[str, int] = {}
    failed_ids: List[int] = []
    in_progress_ids: List[int] = []
    canceled_ids: List[int] = []
    for state, row_id, decision_code in rows:
        state_counts[state] = state_counts.get(state, 0) + 1
        if decision_code == REBOOT_DECISION_OPERATOR_CANCELED:
            canceled_ids.append(row_id)
        if state == REBOOT_STATE_FAILED:
            failed_ids.append(row_id)
        elif state in (
            REBOOT_STATE_PENDING,
            REBOOT_STATE_SCHEDULED,
            REBOOT_STATE_REBOOTING,
            REBOOT_STATE_VERIFYING,
        ):
            in_progress_ids.append(row_id)

    if not failed_ids and not in_progress_ids and not canceled_ids:
        # All prior-wave rows are safe.
        return None

    if failed_ids:
        reason = WAVE_GATE_REASON_REBOOT_FAILURES
    elif canceled_ids:
        reason = WAVE_GATE_REASON_REBOOTS_CANCELED
    else:
        reason = WAVE_GATE_REASON_REBOOTS_IN_PROGRESS
    return {
        "reason": reason,
        "blocked_wave_index": wave_index,
        "prior_wave_state_counts": state_counts,
        "in_progress_row_count": len(in_progress_ids),
        "failed_row_count": len(failed_ids),
        "canceled_row_count": len(canceled_ids),
        "evaluated_at": utc_iso(datetime.utcnow()),
    }


# ---------------------------------------------------------------------------
# Reconciliation health
#
# A reconcile pass that never completed leaves an execution with fewer
# reboot rows than it has hosts that finished their package work. The
# dependent-wave gate catches that for every wave that has a successor;
# the final wave has none, so the gap is reported on the read surface
# instead of being visible only as a wave that never dispatched.
# ---------------------------------------------------------------------------


def _operator_safe_reason(reason: Optional[str]) -> str:
    """Make a raised exception's text safe to persist and show.

    The reason is whatever the failing call raised. A database error
    embeds its connection URL, a transport error can echo remote output,
    so the text is redacted before it reaches the execution row, the audit
    context, or an operator notification, then bounded.
    """
    redacted = redact_text(reason or "")
    return redacted[:MAX_RECONCILIATION_REASON_CHARS]


def _lock_summary(db: Session, execution_id: int) -> Optional[PatchUpdateExecution]:
    """Lock the execution row and read its ``progress_summary`` as committed,
    so a marker written or cleared here never puts back keys another session
    changed meanwhile (wave markers, counts, pause context). The lock is the
    one the dispatcher takes for its own summary writes; pending changes are
    flushed first, since the row is read again."""
    db.flush()
    return (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.id == execution_id)
        .with_for_update(key_share=True)
        .populate_existing()
        .first()
    )


def record_reconciliation_failure(
    db: Session,
    execution_id: int,
    *,
    reason: str,
    phase: str,
    wave_index: Optional[int] = None,
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    """Persist a reconcile failure on the execution and return it.

    Written to ``progress_summary`` so the failure reaches the read
    API and survives the request that hit it. Callers roll their
    session back before recording, so the marker is the only pending
    work this commit carries.

    Returns ``None`` when the marker could not be written; recording a
    failure must never raise over the failure it is describing.
    """
    marker = {
        "status": RECONCILIATION_STATUS_FAILED,
        "phase": phase,
        "reason": _operator_safe_reason(reason),
        "wave_index": wave_index,
        "failed_at": utc_iso(now or datetime.utcnow()),
    }
    try:
        execution = _lock_summary(db, execution_id)
        if execution is None:
            return None
        summary = dict(execution.progress_summary or {})
        summary[RECONCILIATION_SUMMARY_KEY] = marker
        execution.progress_summary = summary
        db.commit()
    except Exception as exc:  # pylint: disable=broad-except
        # Category only. The marker write is what failed, so there is no
        # redacted copy of this text anywhere; logging it raw would be the
        # one place a secret could still land.
        logger.warning(
            "could not record reboot reconciliation failure for execution=%d: %s",
            execution_id,
            type(exc).__name__,
        )
        try:
            db.rollback()
        except Exception:  # pylint: disable=broad-except
            pass
        return None
    return marker


def reconciliation_failed(execution: PatchUpdateExecution) -> bool:
    """Whether a recorded reconcile failure leaves the queue untrustworthy."""
    return isinstance(
        (execution.progress_summary or {}).get(RECONCILIATION_SUMMARY_KEY), dict
    )


def clear_reconciliation_failure(db: Session, execution_id: int) -> None:
    """Drop a previously recorded failure marker after a clean pass.

    Shares the caller's session: the successful pass that clears the
    marker is the same unit of work that proved the queue is complete.
    """
    execution = _lock_summary(db, execution_id)
    if execution is None:
        return
    summary = dict(execution.progress_summary or {})
    if RECONCILIATION_SUMMARY_KEY not in summary:
        return
    summary.pop(RECONCILIATION_SUMMARY_KEY, None)
    execution.progress_summary = summary


def evaluate_reconciliation(db: Session, execution_id: int) -> Dict[str, Any]:
    """Report whether the reboot queue for ``execution_id`` is complete.

    ``status`` is:

    * ``failed``: the last reconcile pass recorded a failure.
    * ``incomplete``: hosts that finished their package work have no
      reboot row, so the queue does not describe the whole run.
    * ``ok``: every such host has a row and no failure is recorded.

    ``action_required`` is true for anything but ``ok``: the queue
    cannot be read as "no reboots outstanding" until the pass is
    re-run successfully.
    """
    expected = (
        db.query(func_count(PatchUpdateExecutionHost.id))
        .filter(
            PatchUpdateExecutionHost.execution_id == execution_id,
            PatchUpdateExecutionHost.state == EXECUTION_HOST_STATE_SUCCEEDED,
        )
        .scalar()
        or 0
    )
    covered = (
        db.query(func_count(PatchUpdateExecutionReboot.id))
        .join(
            PatchUpdateExecutionHost,
            PatchUpdateExecutionHost.id == PatchUpdateExecutionReboot.execution_host_id,
        )
        .filter(
            PatchUpdateExecutionReboot.execution_id == execution_id,
            PatchUpdateExecutionHost.state == EXECUTION_HOST_STATE_SUCCEEDED,
        )
        .scalar()
        or 0
    )
    missing = max(int(expected) - int(covered), 0)

    last_failure = (
        db.query(PatchUpdateExecution.progress_summary)
        .filter(PatchUpdateExecution.id == execution_id)
        .scalar()
    ) or {}
    last_failure = last_failure.get(RECONCILIATION_SUMMARY_KEY)
    if not isinstance(last_failure, dict):
        last_failure = None

    if last_failure is not None:
        status = RECONCILIATION_STATUS_FAILED
    elif missing:
        status = RECONCILIATION_STATUS_INCOMPLETE
    else:
        status = RECONCILIATION_STATUS_OK

    return {
        "status": status,
        "action_required": status != RECONCILIATION_STATUS_OK,
        "succeeded_host_count": int(expected),
        "reboot_row_count": int(covered),
        "missing_row_count": missing,
        "last_failure": last_failure,
    }


def _aggregate_reconciliation(blocks: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Roll several per-execution reports into one plan-level report.

    The worst status wins so a plan cannot look healthy because most
    of its executions are.
    """
    if not blocks:
        return {
            "status": RECONCILIATION_STATUS_OK,
            "action_required": False,
            "succeeded_host_count": 0,
            "reboot_row_count": 0,
            "missing_row_count": 0,
            "execution_ids_action_required": [],
        }
    severity = {
        RECONCILIATION_STATUS_OK: 0,
        RECONCILIATION_STATUS_INCOMPLETE: 1,
        RECONCILIATION_STATUS_FAILED: 2,
    }
    worst = max(blocks, key=lambda b: severity.get(b["status"], 0))["status"]
    return {
        "status": worst,
        "action_required": worst != RECONCILIATION_STATUS_OK,
        "succeeded_host_count": sum(b["succeeded_host_count"] for b in blocks),
        "reboot_row_count": sum(b["reboot_row_count"] for b in blocks),
        "missing_row_count": sum(b["missing_row_count"] for b in blocks),
        "execution_ids_action_required": sorted(
            b["execution_id"] for b in blocks if b["action_required"]
        ),
    }


# ---------------------------------------------------------------------------
# Public API — read
# ---------------------------------------------------------------------------


def list_reboot_rows_for_execution(
    db: Session, execution_id: int
) -> List[PatchUpdateExecutionReboot]:
    """Return the reboot queue rows for an execution, ordered by
    ``(wave_index, system_id_snapshot NULLS FIRST, id)``. Raises
    :class:`PatchUpdateRebootError` when the execution id does not
    exist (route layer maps to 404 via "not found" wording)."""
    if (
        db.query(PatchUpdateExecution.id)
        .filter(PatchUpdateExecution.id == execution_id)
        .first()
        is None
    ):
        raise PatchUpdateRebootError(
            f"patch update execution id={execution_id} not found"
        )
    return (
        db.query(PatchUpdateExecutionReboot)
        .filter(PatchUpdateExecutionReboot.execution_id == execution_id)
        .order_by(
            PatchUpdateExecutionReboot.wave_index.asc(),
            PatchUpdateExecutionReboot.system_id_snapshot.asc().nullsfirst(),
            PatchUpdateExecutionReboot.id.asc(),
        )
        .all()
    )


def build_reboot_summary(
    rows: List[PatchUpdateExecutionReboot],
    *,
    reconciliation: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Return the canonical summary payload for a reboot-queue read.

    Stable ordering so polling responses don't diff-churn; every
    state is included in ``state_counts`` even when zero so the
    operator UI doesn't have to defensively check for missing keys.

    ``reconciliation`` carries the completeness report for the scope
    being read (see :func:`evaluate_reconciliation`) so a caller
    cannot read the counts as "nothing outstanding" while a reconcile
    pass is known to have failed or to have left hosts uncovered.
    """
    state_counts: Dict[str, int] = {s: 0 for s in sorted(VALID_REBOOT_STATES)}
    decision_counts: Dict[str, int] = {}
    for row in rows:
        state_counts[row.state] = state_counts.get(row.state, 0) + 1
        decision_counts[row.decision_code] = (
            decision_counts.get(row.decision_code, 0) + 1
        )
    return {
        "row_count": len(rows),
        "state_counts": state_counts,
        "decision_counts": dict(sorted(decision_counts.items())),
        "reconciliation": reconciliation,
    }


def get_reboot_queue(
    db: Session, execution_id: int
) -> Tuple[PatchUpdateExecution, List[PatchUpdateExecutionReboot], Dict[str, Any]]:
    """Return ``(execution, rows, summary)`` for the read endpoint.

    Raises :class:`PatchUpdateRebootError` when the execution id
    does not exist.
    """
    execution = _require_execution(db, execution_id)
    rows = (
        db.query(PatchUpdateExecutionReboot)
        .filter(PatchUpdateExecutionReboot.execution_id == execution_id)
        .order_by(
            PatchUpdateExecutionReboot.wave_index.asc(),
            PatchUpdateExecutionReboot.system_id_snapshot.asc().nullsfirst(),
            PatchUpdateExecutionReboot.id.asc(),
        )
        .all()
    )
    summary = build_reboot_summary(
        rows, reconciliation=evaluate_reconciliation(db, execution_id)
    )
    return execution, rows, summary


def get_plan_reboot_queue(db: Session, plan_id: int) -> Tuple[
    PatchUpdatePlan,
    List[PatchUpdateExecution],
    List[PatchUpdateExecutionReboot],
    Dict[str, Any],
]:
    """Return ``(plan, executions, rows, aggregate_summary)`` for the
    plan-scoped reboot read endpoint.

    Walks every :class:`PatchUpdateExecution` that has been started
    for ``plan_id`` and collects the union of queue rows. The
    aggregate summary rolls across every execution so the plan-detail
    UI can render one "reboots pending across the plan" number; the
    per-execution breakdown stays available via the returned
    ``executions`` list. Rows are ordered by
    ``(execution_id, wave_index, system_id_snapshot, id)`` for
    deterministic polling responses.

    Raises :class:`PatchUpdateRebootError` when the plan id does
    not exist; the route layer maps "not found" to 404. Empty plans
    (no executions, or executions with no reconciled queue rows)
    return zero-count summaries rather than refusing — the plan
    surface is read-only and must not require a reconcile to render.
    """
    plan = db.query(PatchUpdatePlan).filter(PatchUpdatePlan.id == plan_id).first()
    if plan is None:
        raise PatchUpdateRebootError(f"patch update plan id={plan_id} not found")

    executions: List[PatchUpdateExecution] = (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.plan_id == plan_id)
        .order_by(PatchUpdateExecution.id.asc())
        .all()
    )
    if not executions:
        return plan, [], [], build_reboot_summary([], reconciliation=None)

    execution_ids = [e.id for e in executions]
    rows: List[PatchUpdateExecutionReboot] = (
        db.query(PatchUpdateExecutionReboot)
        .filter(PatchUpdateExecutionReboot.execution_id.in_(execution_ids))
        .order_by(
            PatchUpdateExecutionReboot.execution_id.asc(),
            PatchUpdateExecutionReboot.wave_index.asc(),
            PatchUpdateExecutionReboot.system_id_snapshot.asc().nullsfirst(),
            PatchUpdateExecutionReboot.id.asc(),
        )
        .all()
    )
    per_execution = []
    for execution in executions:
        block = evaluate_reconciliation(db, execution.id)
        block["execution_id"] = execution.id
        per_execution.append(block)
    aggregate_summary = build_reboot_summary(
        rows, reconciliation=_aggregate_reconciliation(per_execution)
    )
    return plan, executions, rows, aggregate_summary


# ---------------------------------------------------------------------------
# Slice 2 — window resolution + scheduling promotion + auto-reconcile.
#
# Slice 2 only moves the substrate one step further: eligible
# ``pending`` rows pick up a ``scheduled_for_at`` from the policy /
# plan reboot window and transition to ``scheduled``. No real reboot
# command is dispatched here; ``scheduled`` is metadata-only, not a
# transport authorization.
# ---------------------------------------------------------------------------


def parse_window_schedule(raw: Optional[str]) -> Optional[Dict[str, Any]]:
    """Parse a ``MaintenanceWindow.schedule`` JSON blob.

    Returns ``None`` for an absent or unparseable schedule. A dict is
    returned as is, not copied.

    Mirrors the parsing in ``maintenance_window_service._parse_schedule``;
    factored locally so PRA-172's narrow scheduling use case doesn't
    drag the full MW service surface into this module. A later slice
    can refactor both onto a shared evaluator (TODO: see also
    ``maintenance_window_service.get_next_window`` for the per-system
    variant)."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None


def next_window_start(
    window: MaintenanceWindow, *, now: datetime, days_ahead: int = 14
) -> Optional[datetime]:
    """Return the next naive-UTC datetime ``window`` opens after ``now``.

    Returns ``None`` when the window is disabled, has no parseable
    schedule, or has no opening within ``days_ahead`` days. The
    schedule shape mirrors the existing ``MaintenanceWindow``
    convention (``day_of_week: List[int]`` 0=Mon..6=Sun,
    ``start_time: "HH:MM"``).
    """
    if not window.enabled:
        return None
    schedule = parse_window_schedule(window.schedule)
    if not schedule:
        return None
    day_of_week = schedule.get("day_of_week") or []
    if not day_of_week:
        return None
    start_time_str = schedule.get("start_time", "00:00")
    try:
        start_h, start_m = map(int, start_time_str.split(":"))
    except (ValueError, AttributeError):
        return None
    # Range-validate before handing to ``datetime.replace`` — operator-
    # edited schedules can carry out-of-range values like ``25:00`` or
    # ``00:75`` that would otherwise raise ``ValueError`` from
    # ``replace(hour=..., minute=...)``. The caller treats ``None``
    # here as ``window_unusable`` and surfaces the structured pending
    # outcome, so we must not let an out-of-range value crash the
    # reboot reconcile pass.
    if not (0 <= start_h <= 23 and 0 <= start_m <= 59):
        return None

    for offset in range(days_ahead + 1):
        candidate = now + timedelta(days=offset)
        if candidate.weekday() not in day_of_week:
            continue
        candidate_start = candidate.replace(
            hour=start_h, minute=start_m, second=0, microsecond=0
        )
        if candidate_start <= now:
            continue
        return candidate_start
    return None


def _resolve_window_for_row(
    db: Session, row: PatchUpdateExecutionReboot, *, now: datetime
) -> Tuple[Optional[datetime], str, Dict[str, Any]]:
    """Return ``(scheduled_for_at, outcome_code, context)`` for a row.

    Outcome codes:

    * ``window_unset`` — row's ``reboot_window_id_snapshot`` is null
      (the policy/plan never declared a reboot window). Row stays
      ``pending``; context is the unset signal.
    * ``window_missing`` — row points at a window id that no longer
      exists (later cleanup or DELETE). Row stays ``pending``;
      context names the missing id.
    * ``window_disabled`` — window exists but is disabled. Row stays
      ``pending``; context names the window id + reason.
    * ``window_unusable`` — schedule JSON unparseable / empty
      ``day_of_week`` / no opening in the search horizon. Row stays
      ``pending``; context preserves the schedule preview for the
      operator UI.
    * ``scheduled`` — found a valid next opening; row moves to
      ``scheduled`` with ``scheduled_for_at`` set.
    """
    window_id = row.reboot_window_id_snapshot
    if window_id is None:
        return None, SCHEDULING_OUTCOME_WINDOW_UNSET, {}

    window = (
        db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window_id).first()
    )
    if window is None:
        return (
            None,
            SCHEDULING_OUTCOME_WINDOW_MISSING,
            {"window_id": window_id},
        )
    if not window.enabled:
        return (
            None,
            SCHEDULING_OUTCOME_WINDOW_DISABLED,
            {"window_id": window_id, "window_name": window.name},
        )

    from . import direct_update_service

    change = direct_update_service.reboot_window_change(db, row, window)
    if change is not None:
        return (
            None,
            SCHEDULING_OUTCOME_WINDOW_CHANGED,
            {"window_id": window_id, "window_name": window.name, "message": change},
        )

    next_start = next_window_start(window, now=now)
    if next_start is None:
        return (
            None,
            SCHEDULING_OUTCOME_WINDOW_UNUSABLE,
            {
                "window_id": window_id,
                "window_name": window.name,
            },
        )
    return (
        next_start,
        SCHEDULING_OUTCOME_SCHEDULED,
        {
            "window_id": window_id,
            "window_name": window.name,
        },
    )


def reboot_audit_event(
    *,
    action: str,
    row: PatchUpdateExecutionReboot,
    actor_user_id: Optional[int],
    actor_username: Optional[str],
    actor_ip: Optional[str],
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The audit event describing a reboot row as it is now."""
    context: Dict[str, Any] = {
        "execution_id": row.execution_id,
        "execution_host_id": row.execution_host_id,
        "plan_id": row.plan_id_snapshot,
        "system_id": row.system_id_snapshot,
        "wave_index": row.wave_index,
        "state": row.state,
        "decision_code": row.decision_code,
        "reboot_policy_snapshot": row.reboot_policy_snapshot,
        "reboot_window_id_snapshot": row.reboot_window_id_snapshot,
        "scheduled_for_at": utc_iso(row.scheduled_for_at),
        # The observation the decision was made from, so the audit
        # record answers "why" without a follow-up query.
        EVIDENCE_DETAIL_KEY: (row.decision_details or {}).get(EVIDENCE_DETAIL_KEY),
    }
    if extra:
        context.update(extra)
    return {
        "action": action,
        "outcome": "success",
        "actor_user_id": actor_user_id,
        "actor_username": actor_username,
        "actor_ip": actor_ip,
        "target_system_id": row.system_id_snapshot,
        "target_kind": "patch_update_execution_reboot",
        "target_id": str(row.id),
        "context": context,
    }


def _emit_reboot_audit(**kwargs: Any) -> None:
    """Emit a reboot lifecycle audit via ``safe_emit`` no ``db=``.

    Session-boundary lock (``feedback_safe_emit_session_boundary``):
    the caller has already committed its own DB work, so safe_emit
    opens its own ``SessionLocal()`` and is independent of the
    reboot reconcile commit. We never pass ``db=`` here.
    """
    safe_emit(**reboot_audit_event(**kwargs))


def promote_pending_to_scheduled(
    db: Session,
    execution_id: int,
    *,
    now: Optional[datetime] = None,
    wave_index: Optional[int] = None,
    only_unattempted: bool = False,
) -> List[PatchUpdateExecutionReboot]:
    """Promote eligible ``pending`` queue rows to ``scheduled``.

    For every row in ``pending`` state with a usable reboot window,
    set ``scheduled_for_at`` to the next opening (naive-UTC) and
    transition to ``scheduled``. Rows with no usable window stay
    ``pending`` and gain structured ``decision_details.scheduling``
    context so later slices / UI can render the "why no schedule"
    reason without re-querying. A row whose reboot evidence is unknown is
    never promoted. ``wave_index`` limits the pass to one wave and
    ``only_unattempted`` to rows no earlier pass has considered.

    Returns the rows the call touched (both promoted-to-scheduled
    and pending-with-updated-scheduling-context); the caller decides
    which transitions to audit (this function does not emit audits
    directly, so callers can batch emission after their own commit
    via the session-boundary convention).
    """
    current_now = now or datetime.utcnow()
    query = db.query(PatchUpdateExecutionReboot).filter(
        PatchUpdateExecutionReboot.execution_id == execution_id,
        PatchUpdateExecutionReboot.state == REBOOT_STATE_PENDING,
        PatchUpdateExecutionReboot.started_at.is_(None),
    )
    if wave_index is not None:
        query = query.filter(PatchUpdateExecutionReboot.wave_index == wave_index)
    rows: List[PatchUpdateExecutionReboot] = query.all()
    touched: List[PatchUpdateExecutionReboot] = []
    for row in rows:
        if only_unattempted and (row.decision_details or {}).get("scheduling"):
            continue
        if row.decision_code == REBOOT_DECISION_EVIDENCE_UNKNOWN:
            _hold_unknown(row, now=current_now)
            touched.append(row)
            continue
        scheduled_for_at, outcome, ctx = _resolve_window_for_row(
            db, row, now=current_now
        )
        scheduling_block: Dict[str, Any] = {
            "outcome": outcome,
            "evaluated_at": utc_iso(current_now),
        }
        scheduling_block.update(ctx)

        new_details = dict(row.decision_details or {})
        new_details["scheduling"] = scheduling_block
        row.decision_details = new_details

        if outcome == SCHEDULING_OUTCOME_SCHEDULED:
            row.state = REBOOT_STATE_SCHEDULED
            row.scheduled_for_at = scheduled_for_at
        touched.append(row)
    db.flush()
    return touched


def _announce_reconciled_rows(
    db: Session,
    rows: List[PatchUpdateExecutionReboot],
    *,
    existing_ids: Set[int],
    promoted_ids: Set[int],
    direct: bool,
    actor: Dict[str, Any],
) -> None:
    """Emit the lifecycle audits and notifications for the rows an automatic
    reconcile created or promoted. Call only after that work is committed."""
    for row in rows:
        if row.id in existing_ids and row.id not in promoted_ids:
            continue
        db.refresh(row)
        newly_created = row.id not in existing_ids

        # A newly-created row that the promote pass also touched
        # was pending at promote time (promote filters strictly by
        # state == pending). Emit ``queued`` first, then
        # ``scheduled`` so the audit trail mirrors the actual
        # lifecycle transitions even when they collapse into a
        # single auto-reconcile pass.
        if newly_created and (
            row.id in promoted_ids
            or row.state in (REBOOT_STATE_PENDING, REBOOT_STATE_SCHEDULED)
        ):
            if not direct:
                _emit_reboot_audit(
                    action=AUDIT_REBOOT_QUEUED,
                    row=row,
                    **actor,
                )
            # Emit patch.reboot_required beside the
            # ``queued`` audit so operators get one notification per
            # newly-queued host. Fires only for new rows so repeated
            # reconciles do not re-notify.
            notification_events.emit_patch_reboot_required(
                db,
                execution_id=row.execution_id,
                system_id=row.system_id_snapshot,
                system_hostname=row.system_hostname_snapshot,
                evidence_unknown=(
                    row.decision_code == REBOOT_DECISION_EVIDENCE_UNKNOWN
                ),
            )
        elif newly_created and row.state == REBOOT_STATE_SKIPPED and not direct:
            _emit_reboot_audit(
                action=AUDIT_REBOOT_SKIPPED,
                row=row,
                **actor,
            )
        if row.id in promoted_ids and row.state == REBOOT_STATE_SCHEDULED:
            _emit_reboot_audit(
                action=AUDIT_REBOOT_SCHEDULED,
                row=row,
                **actor,
            )


def auto_reconcile_on_terminal(
    db: Session,
    execution_id: int,
    *,
    actor_user_id: Optional[int],
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    evidence_runner: Optional[reboot_evidence_service.ProbeRunner] = None,
) -> bool:
    """Reconcile + promote a terminal execution's reboot queue.

    Returns whether the queue was reconciled, so a caller that must see it done
    can try again later; a pass is safe to repeat, since rows already queued
    are refreshed rather than queued or announced again.

    Shares the caller's session. Per
    ``feedback_safe_emit_session_boundary``, the caller is expected
    to have committed its terminal-state change before invoking
    this so the queue work that follows operates on stable state.

    Best-effort: any internal exception does NOT propagate, so a
    reboot-queue failure cannot retroactively invalidate the
    just-committed terminal transition. On error the session is
    rolled back to discard any partial queue work (the caller's
    already-committed terminal state survives) and the failure is
    recorded on the execution, audited, and notified. A failed pass
    leaves the queue untrustworthy, which the read surface reports
    and the dependent-wave gate honors; it is never only logged.

    After running, emits Slice 2 reboot-lifecycle audits for the
    rows that changed:

    * ``patch_update_execution_reboot.queued`` — newly-created
      ``pending`` rows.
    * ``patch_update_execution_reboot.scheduled`` — rows that just
      promoted from ``pending`` to ``scheduled``.
    * ``patch_update_execution_reboot.skipped`` — newly-created
      ``skipped`` rows.

    ``not_required`` rows are NOT audited individually (they are
    high-volume and represent absence of action); the operator UI
    still sees them via the queue read API.
    """
    try:
        execution = (
            db.query(PatchUpdateExecution)
            .filter(PatchUpdateExecution.id == execution_id)
            .first()
        )
        if execution is None:
            logger.warning(
                "auto_reconcile_on_terminal: execution id=%d not found",
                execution_id,
            )
            return False
        if execution.state not in TERMINAL_EXECUTION_STATES:
            logger.warning(
                "auto_reconcile_on_terminal: execution id=%d state=%s is not terminal",
                execution_id,
                execution.state,
            )
            return False

        # Snapshot existing row ids so we can tell newly-created rows
        # (queued / skipped audits) apart from pre-existing rows the
        # reconcile pass merely refreshed.
        existing_ids = {
            r.id
            for r in db.query(PatchUpdateExecutionReboot.id)
            .filter(PatchUpdateExecutionReboot.execution_id == execution_id)
            .all()
        }

        from . import direct_update_service

        # A direct update schedules and records its audit in the reconcile
        # transaction itself, so there is nothing left to promote or emit here.
        direct = direct_update_service.is_direct_execution(db, execution)
        rows = reconcile_reboot_queue(
            db,
            execution_id,
            evidence_runner=evidence_runner,
            promote=direct,
            actor={
                "actor_user_id": actor_user_id,
                "actor_username": actor_username,
                "actor_ip": actor_ip,
            },
        )
        promoted = [] if direct else promote_pending_to_scheduled(db, execution_id)
        db.commit()

        _announce_reconciled_rows(
            db,
            rows,
            existing_ids=existing_ids,
            promoted_ids={r.id for r in promoted},
            direct=direct,
            actor={
                "actor_user_id": actor_user_id,
                "actor_username": actor_username,
                "actor_ip": actor_ip,
            },
        )
    except Exception as exc:  # pylint: disable=broad-except
        # Category only. The operator-safe reason is redacted and then
        # recorded on the execution, audited, and notified below.
        logger.warning(
            "auto_reconcile_on_terminal failed for execution=%d: %s",
            execution_id,
            type(exc).__name__,
        )
        try:
            db.rollback()
        except Exception:  # pylint: disable=broad-except
            pass
        surface_reconciliation_failure(
            db,
            execution_id,
            reason=str(exc),
            phase="auto_reconcile",
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
        )
        return False
    return True


def surface_reconciliation_failure(
    db: Session,
    execution_id: int,
    *,
    reason: str,
    phase: str,
    wave_index: Optional[int] = None,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
) -> None:
    """Make one reconcile failure visible to operators.

    Records the failure on the execution so the read API reports the
    queue as untrustworthy, emits a failure audit, and raises an
    operator notification. Every step is independently guarded: a
    failure in one surface must not suppress the others, and none of
    them may raise over the failure being reported.
    """
    safe_reason = _operator_safe_reason(reason)
    marker = record_reconciliation_failure(
        db, execution_id, reason=safe_reason, phase=phase, wave_index=wave_index
    )
    plan_id = None
    try:
        plan_id = (
            db.query(PatchUpdateExecution.plan_id)
            .filter(PatchUpdateExecution.id == execution_id)
            .scalar()
        )
    except Exception:  # pylint: disable=broad-except
        plan_id = None

    safe_emit(
        action=AUDIT_REBOOT_RECONCILE_FAILED,
        outcome="failure",
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        target_kind="patch_update_execution",
        target_id=str(execution_id),
        context={
            "execution_id": execution_id,
            "plan_id": plan_id,
            "phase": phase,
            "wave_index": wave_index,
            "reason": safe_reason,
            "recorded": marker is not None,
        },
    )

    try:
        notification_events.emit_patch_reboot_reconcile_failed(
            db,
            execution_id=execution_id,
            plan_id=plan_id,
            reason=safe_reason,
        )
    except Exception as exc:  # pylint: disable=broad-except
        # Category only; the failure itself is already recorded and audited.
        logger.warning(
            "could not notify reboot reconciliation failure for execution=%d: %s",
            execution_id,
            type(exc).__name__,
        )
