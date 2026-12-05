"""Governed direct and bulk package updates.

A direct update is not a path of its own to a host. Each accepted request is a
durable :class:`DirectPackageOperation` plus one ordinary patch plan per
effective patch policy, and the existing plan, approval, execution, reboot queue
and audit machinery carries the work:

* **Preview** is read only and shows, per host, the packages that would change,
  the approval, window and reboot policy that apply, and whether the work runs
  now or waits.
* **Frozen scope.** The plan holds exactly the packages and revisions of the
  request, its concurrency limit, failure threshold and window definitions, and
  the policy's security-only limit. It cannot be refreshed, it can be executed
  once, and no start may override what was confirmed.
* **No bypass.** Approval is requested whenever the policy requires it and is
  never recorded on the requester's behalf. The maintenance window, the
  requester's role and fleet scope, the policy and the package state are checked
  again immediately before a host is changed, whoever drives the run.
* **No duplicates.** A request key replays its operation. Overlapping requests
  for a host and package reuse the work already in progress. Host claims in the
  dispatcher keep one command per planned host.
* **Background execution.** A submission returns once the operation is durable.
  A bounded in-process runner carries the work, and the scheduled reconcile
  picks up whatever a restart or a full queue left behind.
* **Verification.** Package history, the before and after host readings and the
  post-update rescan decide what changed. A host that did not reach every
  confirmed version has failed, whatever the command's exit status.
* **Audit.** Each audit event is stored with the state change it describes and
  delivered afterwards, so an interruption delays it and does not lose it.

Reboots follow the policy frozen in the plan through the patch reboot queue.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from sqlalchemy import text as sa_text
from sqlalchemy.orm import Session

from ..core.redaction import redact_text
from ..db.models import (
    DirectPackageAuditOutbox,
    DirectPackageOperation,
    DirectPackageRequestKey,
    HostFacts,
    MaintenanceWindow,
    Package,
    PackageHistory,
    PackageUpdate,
    PatchApproval,
    PatchPolicy,
    PatchUpdateExecution,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionHostPackage,
    PatchUpdateExecutionReboot,
    PatchUpdatePlan,
    PatchUpdatePlanApproval,
    PatchUpdatePlanHost,
    PatchUpdatePlanSelectedPackage,
    System,
    User,
)
from . import audit_event_service
from . import direct_update_builds as builds
from . import direct_update_runner, notification_events
from . import patch_execution_dispatch_service as dispatch
from . import patch_execution_service as executions
from . import (
    patch_policy_service,
    patch_reboot_batch,
    patch_reboot_dispatch_service,
    patch_reboot_service,
    patch_reboot_verify_service,
)
from . import patch_remediation_rules_service as authority
from . import patch_remediation_service as remediation
from . import patch_update_plan_service as plans
from . import reboot_evidence_service, transport_control
from .content_profile_service import ContentProfileService
from .package_service import PackageService, _host_worklock

logger = logging.getLogger(__name__)

SCOPE_KIND = "direct_update"

# What will happen, or happened, to one host of a request.
RUN_NOW = "immediate"
NEEDS_APPROVAL = "approval_required"
WAITS_FOR_WINDOW = "waiting_window"
WAITS_FOR_WAVE = "waiting_wave"
BLOCKED = "blocked"
NO_CHANGES = "no_changes"
IN_PROGRESS = "already_in_progress"
PLANNED_DISPOSITIONS = frozenset(
    {RUN_NOW, NEEDS_APPROVAL, WAITS_FOR_WINDOW, WAITS_FOR_WAVE}
)

PACKAGE_SELECTED = "selected"
PACKAGE_HELD = "held"
PACKAGE_UNAVAILABLE = "unavailable"
PACKAGE_BLOCKED = "blocked"
PACKAGE_IN_PROGRESS = "in_progress"

CODE_NO_POLICY = "no_effective_policy"
CODE_POLICY_CONFLICT = "policy_conflict"
CODE_POLICY_DISABLED = "policy_disabled"
CODE_UNSUPPORTED = "unsupported_distribution"
CODE_NO_SELECTABLE = "no_selectable_packages"
CODE_PREVIEW_STALE = "preview_stale"
CODE_KEY_REUSED = "request_key_reused"
CODE_AT_CAPACITY = "operation_at_capacity"
CODE_VERSION_NOT_REACHED = "version_not_reached"
CODE_UNVERIFIED = "verification_unavailable"
CODE_SEND_UNCONFIRMED = "send_unconfirmed"
CODE_NOT_UNRESOLVED = "not_unresolved"
CODE_PACKAGE_WORK_RUNNING = "package_work_running"
CODE_CLOSED_UNRESOLVED = "closed_unresolved"
CODE_DELIVERY_CONFIRMATION = "delivery_confirmation_required"
# A command written to an SSH connection has no queue to wait in, so a host
# showing no package work shows that it is not coming. Any other transport, or
# one that was never recorded, can deliver after the host has been found idle.
_EVIDENCE_TRANSPORTS = frozenset({"ssh"})
_UNCONFIRMED_MESSAGE = (
    "The command was sent and its result has not arrived. It is not sent again. "
    "The host stays unresolved and keeps its place in this operation until no "
    "package work is running on it and its installed versions are read, or an "
    "administrator closes it."
)
_UNDELIVERED_MESSAGE = (
    "The command was recorded as sent and its result has not arrived. It is not "
    "sent again. Praxis cannot rule out that it is still queued for delivery, for "
    "example by the agent transport, so reading the host cannot settle it: the "
    "host stays unresolved and keeps its place in this operation until an "
    "administrator resolves it."
)

ACTIVITY_IDLE = "idle"
ACTIVITY_BUSY = "busy"
ACTIVITY_UNKNOWN = "unknown"
ACTIVITY_UNREADABLE = "versions_unreadable"
ACTIVITY_UNDELIVERED = "delivery_unconfirmed"
_ACTIVITY_END = "PRAXIS_PKG_ACTIVITY_END"
_ACTIVITY_PROCESSES_MAX = 20
# Lists package managers in the process table, and a ``sudo`` still holding one
# of their commands. It fails when the table of other users cannot be read.
_ACTIVITY_SCRIPT = (
    ": PRAXIS_PKG_ACTIVITY; [ -r /proc/1/comm ] || exit 3; "
    "for d in /proc/[0-9]*; do "
    'read -r c 2>/dev/null < "$d/comm" || continue; '
    'case "$c" in '
    'apt|apt-get|aptitude|dpkg|dnf|dnf-3|dnf5|yum|rpm) echo "$c ${d#/proc/}" ;; '
    "sudo) a=$(tr '\\0' ' ' 2>/dev/null < \"$d/cmdline\"); "
    'case "$a" in *PRAXIS_PKG_ACTIVITY*) ;; '
    '*apt-get*|*dnf*) echo "sudo ${d#/proc/}" ;; esac ;; '
    "esac; done; echo " + _ACTIVITY_END
)
PACKAGE_ACTIVITY_ARGV = ("sh", "-c", _ACTIVITY_SCRIPT)
RESOLUTION_REASON_MIN = 10

VERIFY_PASSED = "passed"
VERIFY_PARTIAL = "partial"
VERIFY_FAILED = "failed"
VERIFY_UNAVAILABLE = "unavailable"
VERIFY_NOT_RUN = "not_run"

AUDIT_SUBMITTED = "package.direct_update.submitted"
AUDIT_CANCELED = "package.direct_update.canceled"
AUDIT_REBOOT_RECONCILED = "package.direct_update.reboot_reconciled"
AUDIT_RESOLUTION = "package.direct_update.unresolved_host_resolution"

MAX_PARALLEL = 10
MAX_SYSTEMS = 200
MAX_BATCHES_PER_DRIVE = 250
MAX_PLANS_PER_PASS = 100
MAX_AUDIT_PER_FLUSH = 1000

# Policy fields a frozen plan depends on. A change to any of them is outside what
# was requested or approved, so the work does not run.
_GOVERNANCE_FIELDS = (
    "requires_approval",
    "required_approvals",
    "reboot_policy",
    "maintenance_window_id",
    "reboot_window_id",
    "failure_policy",
)

_AUDIT_PACKAGE_NAMES_MAX = 50
_AUDIT_REASON_MAX = 512

_LOCK_NAMESPACE = 0x50445500
_HOST_LOCK_NAMESPACE = 0x50445501
_PLANNING_LOCK = 0

REBOOT_DECISION_PENDING = "reboot_decision_pending"

_EVIDENCE_BEHAVIOR = {
    "never": {
        "positive": "No reboot is queued. The result still reports that the host "
        "needs one.",
        "negative": "No reboot is queued.",
        "unknown": "No reboot is queued.",
    },
    "if_required": {
        "positive": "A reboot is queued for the reboot window.",
        "negative": "No reboot is queued.",
        "unknown": "The host is never treated as not requiring a reboot. It is "
        "queued as unknown and is neither scheduled nor rebooted until a "
        "reconcile of the reboot queue gets an answer.",
    },
    "always": {
        "positive": "A reboot is queued for the reboot window.",
        "negative": "A reboot is queued for the reboot window.",
        "unknown": "A reboot is queued for the reboot window.",
    },
}


class DirectUpdateError(ValueError):
    """A request that cannot be honored, with a stable ``code``."""

    def __init__(
        self, message: str, code: str, details: Optional[Dict[str, Any]] = None
    ) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}


def _stage_audit(db: Session, operation_id: int, **event: Any) -> None:
    """Add an audit event to the caller's transaction. It is stored with the
    state it describes and delivered by :func:`flush_audit`."""
    db.add(DirectPackageAuditOutbox(operation_id=operation_id, event=event))


def flush_audit(db: Session, operation_id: Optional[int] = None) -> int:
    """Move stored events into the audit log, oldest first, and return how many
    moved. The caller's session must hold nothing uncommitted.

    Each event leaves the outbox in the transaction that writes it to the log,
    so it is recorded exactly once. One that cannot be written stays for a later
    pass."""
    delivered = 0
    last = 0
    for _ in range(MAX_AUDIT_PER_FLUSH):
        query = db.query(DirectPackageAuditOutbox).filter(
            DirectPackageAuditOutbox.id > last
        )
        if operation_id is not None:
            query = query.filter(DirectPackageAuditOutbox.operation_id == operation_id)
        item = (
            query.order_by(DirectPackageAuditOutbox.id)
            .with_for_update(skip_locked=True)
            .first()
        )
        if item is None:
            break
        last = item.id
        event = dict(item.event)
        try:
            db.delete(item)
            audit_event_service.emit(db, **event)
            delivered += 1
        except Exception as exc:  # pylint: disable=broad-except
            db.rollback()
            logger.warning(
                "direct update audit event %s is waiting: %s", last, type(exc).__name__
            )
    db.commit()
    return delivered


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


def _digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


@contextlib.contextmanager
def _locked(db: Session, key: int) -> Iterator[None]:
    """Hold a database advisory lock on its own connection, so commits made by
    the work inside it do not release it."""
    bind = db.get_bind()
    engine = getattr(bind, "engine", bind)
    with engine.connect() as conn:
        params = {"ns": _LOCK_NAMESPACE, "key": key}
        conn.execute(sa_text("SELECT pg_advisory_lock(:ns, :key)"), params)
        try:
            yield
        finally:
            conn.execute(sa_text("SELECT pg_advisory_unlock(:ns, :key)"), params)
            conn.commit()


@contextlib.contextmanager
def _host_claim(db: Session, system_id: int) -> Iterator[bool]:
    """Claim a host's direct update work across workers. Yields False when
    another dispatcher holds it. The database releases the claim of a process
    that dies, so a held claim means the command is still being waited on."""
    bind = db.get_bind()
    engine = getattr(bind, "engine", bind)
    with engine.connect() as conn:
        params = {"ns": _HOST_LOCK_NAMESPACE, "key": system_id}
        held = bool(
            conn.execute(
                sa_text("SELECT pg_try_advisory_lock(:ns, :key)"), params
            ).scalar()
        )
        conn.commit()
        try:
            yield held
        finally:
            if held:
                conn.execute(sa_text("SELECT pg_advisory_unlock(:ns, :key)"), params)
                conn.commit()


def is_direct_plan(plan: Optional[PatchUpdatePlan]) -> bool:
    return bool(plan is not None and (plan.request_snapshot or {}).get(SCOPE_KIND))


def _is_direct_row(selected: PatchUpdatePlanSelectedPackage) -> bool:
    return (selected.details or {}).get("scope_kind") == SCOPE_KIND


# -- request ----------------------------------------------------------------------


def _normalize_request(
    system_ids: Sequence[int],
    package_names: Optional[Sequence[str]],
    security_only: bool,
    max_parallel: Optional[int],
    bulk: bool,
) -> Dict[str, Any]:
    ids = sorted(set(system_ids))
    if not ids:
        raise DirectUpdateError("At least one system ID is required", "invalid")
    if len(ids) > MAX_SYSTEMS:
        raise DirectUpdateError(
            f"At most {MAX_SYSTEMS} systems may be updated in one request", "invalid"
        )
    parallel = max_parallel or 1
    if not 1 <= parallel <= MAX_PARALLEL:
        raise DirectUpdateError(
            f"max_parallel must be between 1 and {MAX_PARALLEL}", "invalid"
        )
    return {
        "system_ids": ids,
        "package_names": sorted(set(package_names)) if package_names else None,
        "security_only": bool(security_only),
        "max_parallel": parallel,
        "bulk": bool(bulk),
    }


def _request_digest(request: Dict[str, Any]) -> str:
    return _digest({k: v for k, v in request.items() if k != "bulk"})


# -- selection --------------------------------------------------------------------


def _installed_packages(db: Session, system_id: int) -> Dict[str, Package]:
    """One stored package per name, preferring a held row."""
    installed: Dict[str, Package] = {}
    for pkg in (
        db.query(Package).filter(Package.system_id == system_id).order_by(Package.id)
    ):
        held = installed.get(pkg.name)
        if held is None or (pkg.is_held and not held.is_held):
            installed[pkg.name] = pkg
    return installed


def _pending_updates(
    db: Session, system_id: int
) -> Tuple[Dict[str, List[PackageUpdate]], Dict[int, Package]]:
    """The stored pending updates by package name, and their packages by id."""
    updates: Dict[str, List[PackageUpdate]] = {}
    packages: Dict[int, Package] = {}
    for upd, pkg in (
        db.query(PackageUpdate, Package)
        .join(Package, Package.id == PackageUpdate.package_id)
        .filter(PackageUpdate.system_id == system_id, Package.system_id == system_id)
        .order_by(PackageUpdate.id)
    ):
        updates.setdefault(pkg.name, []).append(upd)
        packages[pkg.id] = pkg
    return updates, packages


def _requested_names(
    package_names: Optional[Sequence[str]],
    updates: Dict[str, List[PackageUpdate]],
    security_only: bool,
) -> List[str]:
    if package_names:
        return list(package_names)
    return sorted(
        name
        for name, offered in updates.items()
        if not security_only or any(u.update_type == "security" for u in offered)
    )


def _new_package_row(
    name: str,
    pkg: Optional[Package],
    offered: List[PackageUpdate],
    packages: Dict[int, Package],
) -> Dict[str, Any]:
    """A selectable row for what ``offered`` would install."""
    found = builds.from_updates((u, packages[u.package_id]) for u in offered)
    return {
        "name": name,
        "installed_version": builds.installed_revision(pkg) if pkg else None,
        "target_version": (
            builds.offered_revision(offered[0], packages[offered[0].package_id])
            if offered
            else None
        ),
        "update_type": offered[0].update_type if offered else None,
        "builds": found,
        "state": PACKAGE_SELECTED,
        "message": None,
        "advisory": None,
    }


def _offer_refusal(
    policy: Dict[str, Any],
    pkg: Optional[Package],
    pending: List[PackageUpdate],
    offered: List[PackageUpdate],
    security_only: bool,
) -> Optional[Tuple[str, str]]:
    """``(state, message)`` when the package is held or nothing is offered."""
    if pkg is not None and pkg.is_held:
        return PACKAGE_HELD, "the package is held"
    if offered:
        return None
    if security_only and pending:
        limit = (
            "the effective patch policy covers security updates only"
            if policy.get("scope_kind") == "security_only"
            else "only security updates were requested"
        )
        return (
            PACKAGE_BLOCKED,
            f"{limit}, and the pending update is not classified as one",
        )
    return (
        PACKAGE_UNAVAILABLE,
        "no pending update is recorded for this package; scan the host first",
    )


def _eligibility_refusal(
    scope_problem: Optional[str],
    active: Any,
    found: List[Dict[str, Any]],
    unclassified_sibling: bool,
) -> Optional[Tuple[str, str]]:
    """``(state, message)`` when an offered update may not be selected."""
    if scope_problem is not None:
        return PACKAGE_BLOCKED, scope_problem
    if active is not None:
        return (
            PACKAGE_IN_PROGRESS,
            "CVE remediation work for this package is already in progress",
        )
    if builds.unusable(found) is not None:
        return PACKAGE_BLOCKED, builds.unusable(found)
    if builds.revisions_differ(found) is not None:
        return PACKAGE_BLOCKED, builds.revisions_differ(found)
    if unclassified_sibling:
        return (
            PACKAGE_BLOCKED,
            "the pending update of another installed architecture of this package "
            "is not classified as security",
        )
    return None


def _apply_advisory(
    row: Dict[str, Any],
    shared: Optional[List[Dict[str, Any]]],
    version: Optional[str],
) -> None:
    """Attach the advisory a security-only row is selected under, or block it."""
    advisory, reason = _selecting_advisory(shared, version)
    if advisory is None:
        row.update(state=PACKAGE_BLOCKED, message=reason)
    row["advisory"] = advisory


def _package_rows(
    db: Session,
    system_id: int,
    policy: Dict[str, Any],
    package_names: Optional[Sequence[str]],
    security_only: bool,
) -> List[Dict[str, Any]]:
    """Every package the request concerns on one host, with whether it can be
    selected. Reads stored inventory only.

    A security-only update is a pending update classified as security that a
    security-only patch plan would also select from an active applicable
    advisory."""
    installed = _installed_packages(db, system_id)
    updates, packages = _pending_updates(db, system_id)
    names = _requested_names(package_names, updates, security_only)

    advisories = plans.security_selection(db, system_id) if security_only else {}
    rows: List[Dict[str, Any]] = []
    for name in names:
        pkg = installed.get(name)
        pending = updates.get(name) or []
        offered = pending
        if security_only:
            offered = [u for u in offered if u.update_type == "security"]
        row = _new_package_row(name, pkg, offered, packages)
        other_builds = {u.package_id for u in pending} - {u.package_id for u in offered}
        scope_problem = remediation.policy_scope_problem(
            policy.get("scope_kind"), policy.get("scope_packages"), name
        )
        active = remediation.active_item(db, system_id, name)
        refusal = _offer_refusal(
            policy, pkg, pending, offered, security_only
        ) or _eligibility_refusal(
            scope_problem, active, row["builds"], bool(security_only and other_builds)
        )
        if refusal is not None:
            row.update(state=refusal[0], message=refusal[1])
        elif security_only:
            _apply_advisory(row, advisories.get(name), offered[0].available_version)
        rows.append(row)
    return rows


def _selecting_advisory(
    shared: Optional[List[Dict[str, Any]]], version: Optional[str]
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """The advisory under which a security-only plan would install exactly
    ``version``, or why none does."""
    reasons: List[str] = []
    for row in shared or []:
        details = row.get("details") or {}
        if row["state"] != plans.SELECTION_STATE_SELECTED:
            reasons.append(details.get("message") or "an advisory does not select it")
        elif row["available_version_snapshot"] != version:
            reasons.append(
                "the advisory selects revision "
                f"{row['available_version_snapshot']}, not this one"
            )
        else:
            return {
                **(details.get("advisory") or {}),
                "origin": details.get("advisory_origin"),
                "required_version": details.get("required_version"),
            }, None
    if not reasons:
        return None, (
            "no active applicable security advisory covers this package on this host"
        )
    return None, "; ".join(reasons)[:1000]


def _selection_advisory(
    advisory: Optional[Dict[str, Any]],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """The details and snapshot columns a plan row keeps for its advisory."""
    if advisory is None:
        return {}, plans.advisory_snapshot(None)
    identity = {
        k: v for k, v in advisory.items() if k not in ("origin", "required_version")
    }
    details = {
        "advisory": identity,
        # Decides which candidate policy path applies to the row.
        "advisory_origin": advisory["origin"],
        "required_version": advisory["required_version"],
    }
    snapshot = {
        "advisory_id_snapshot": identity.get("id"),
        "advisory_source_kind_snapshot": identity.get("source_kind"),
        "advisory_class_snapshot": identity.get("advisory_class"),
        "advisory_severity_snapshot": identity.get("severity"),
    }
    return details, snapshot


def _still_confirmed(
    row: Dict[str, Any],
    revision: str,
    confirmed_builds: Optional[List[Dict[str, Any]]],
) -> bool:
    """Whether a package is still selectable at exactly what was confirmed."""
    return (
        row["state"] == PACKAGE_SELECTED
        and row["target_version"] == revision
        and builds.identity(row["builds"]) == builds.identity(confirmed_builds)
    )


def _selection_reason(usable: bool, entry: Dict[str, Any]) -> str:
    if not usable:
        return plans.SELECTION_REASON_NO_AVAILABLE_UPDATE
    if entry.get("security_only"):
        return plans.SELECTION_REASON_POLICY_SECURITY_ADVISORY
    return plans.SELECTION_REASON_POLICY_FULL


def _selection_row(
    name: str,
    row: Dict[str, Any],
    entry: Dict[str, Any],
    revision: str,
    usable: bool,
) -> Dict[str, Any]:
    """One plan selection row for a frozen package."""
    advisory_details, advisory_columns = _selection_advisory(
        row["advisory"] if usable else None
    )
    details: Dict[str, Any] = {
        "scope_kind": SCOPE_KIND,
        "update_type": row["update_type"],
        "builds": row["builds"] if usable else [],
        **advisory_details,
    }
    if not usable:
        details["message"] = row["message"] or (
            "the offered revision changed while the request was being planned"
        )
    reason = _selection_reason(usable, entry)
    # The plan columns keep the listed form the shared plan checks compare;
    # the confirmed revision is in the row's builds.
    rpm = any(b["rpm"] for b in row["builds"])
    return {
        "package_name": name,
        "installed_version_snapshot": (
            builds.listed(row["installed_version"], rpm)
            if row["installed_version"]
            else None
        ),
        "available_version_snapshot": (
            builds.listed(revision, rpm) if usable else None
        ),
        "selection_reason": reason,
        "state": (
            plans.SELECTION_STATE_SELECTED
            if usable
            else plans.SELECTION_STATE_UNRESOLVABLE
        ),
        "details": details,
        **advisory_columns,
    }


def selection_rows(
    db: Session, system_id: int, entry: Dict[str, Any], policy: PatchPolicy
) -> List[Dict[str, Any]]:
    """Plan selection rows for one host of a direct update plan: exactly the
    packages and revisions the request froze. A package whose offered revision
    moved while the plan was being written is not selected."""
    wanted: Dict[str, str] = entry.get("packages") or {}
    confirmed_builds: Dict[str, List[Dict[str, Any]]] = entry.get("builds") or {}
    view = {
        "scope_kind": policy.scope_kind,
        "scope_packages": list(policy.scope_packages or []),
    }
    current = {
        row["name"]: row
        for row in _package_rows(
            db,
            system_id,
            view,
            sorted(wanted),
            bool(entry.get("security_only")),
        )
    }
    rows: List[Dict[str, Any]] = []
    for name in sorted(wanted):
        row = current[name]
        usable = _still_confirmed(row, wanted[name], confirmed_builds.get(name))
        rows.append(_selection_row(name, row, entry, wanted[name], usable))
    return rows


def package_family(db: Session, system_id: int) -> str:
    """The package family from the managed distribution, for a host whose facts
    have not been collected."""
    system = db.query(System).filter(System.id == system_id).first()
    if system is None:
        return plans.PACKAGE_MANAGER_FAMILY_UNKNOWN
    try:
        service = PackageService(db)
        # pylint: disable-next=protected-access
        manager = service._get_pkg_manager(system)
    except ValueError:
        return plans.PACKAGE_MANAGER_FAMILY_UNKNOWN
    return "apt" if manager == "apt" else "dnf"


# -- activity ---------------------------------------------------------------------


def _latest_execution(db: Session, plan_id: int) -> Optional[PatchUpdateExecution]:
    return (
        db.query(PatchUpdateExecution)
        .filter(PatchUpdateExecution.plan_id == plan_id)
        .order_by(PatchUpdateExecution.id.desc())
        .first()
    )


def _approval(db: Session, plan: PatchUpdatePlan) -> Optional[PatchApproval]:
    return (
        db.query(PatchApproval)
        .join(
            PatchUpdatePlanApproval,
            PatchUpdatePlanApproval.approval_id == PatchApproval.id,
        )
        .filter(PatchUpdatePlanApproval.plan_id == plan.id)
        .order_by(PatchUpdatePlanApproval.id.desc())
        .first()
    )


def _approval_expired(approval: Optional[PatchApproval], now: datetime) -> bool:
    if approval is None:
        return False
    if approval.status == "expired":
        return True
    return bool(
        approval.status == "pending"
        and approval.expires_at is not None
        and approval.expires_at <= now
    )


def _work_is_open(
    db: Session, plan: PatchUpdatePlan, plan_host: PatchUpdatePlanHost
) -> bool:
    """Whether this plan host may still send, or be sending, its package work."""
    execution = _latest_execution(db, plan.id)
    if execution is not None:
        host = (
            db.query(PatchUpdateExecutionHost)
            .filter(
                PatchUpdateExecutionHost.execution_id == execution.id,
                PatchUpdateExecutionHost.plan_host_id == plan_host.id,
            )
            .first()
        )
        if host is None:
            return False
        if host.state == "running":
            return True
        if execution.state not in executions.NON_TERMINAL_EXECUTION_STATES:
            return False
        return host.state in ("pending", "paused")
    if plan.archived_at is not None or plan.state in ("canceled", "superseded"):
        return False
    if plan.state == "blocked":
        return False
    if plan.state == "awaiting_approval":
        return not _approval_expired(_approval(db, plan), datetime.utcnow())
    return True


def _open_work(db: Session, system_ids: Sequence[int]) -> Dict[Tuple[int, str], int]:
    """``(system_id, package) -> operation id`` for direct work still open."""
    rows = (
        db.query(PatchUpdatePlan, PatchUpdatePlanHost, PatchUpdatePlanSelectedPackage)
        .join(PatchUpdatePlanHost, PatchUpdatePlanHost.plan_id == PatchUpdatePlan.id)
        .join(
            PatchUpdatePlanSelectedPackage,
            PatchUpdatePlanSelectedPackage.plan_host_id == PatchUpdatePlanHost.id,
        )
        .filter(
            PatchUpdatePlan.request_snapshot.has_key(SCOPE_KIND),
            PatchUpdatePlanHost.system_id.in_(list(system_ids)),
            PatchUpdatePlanSelectedPackage.state == plans.SELECTION_STATE_SELECTED,
        )
        .all()
    )
    open_hosts: Dict[int, bool] = {}
    out: Dict[Tuple[int, str], int] = {}
    for plan, host, selected in rows:
        if host.id not in open_hosts:
            open_hosts[host.id] = _work_is_open(db, plan, host)
        if open_hosts[host.id]:
            operation_id = plan.request_snapshot[SCOPE_KIND]["operation_id"]
            out[(host.system_id, selected.package_name)] = operation_id
    return out


# -- preview ----------------------------------------------------------------------


def _window_view(db: Session, window_id: Optional[int]) -> Optional[Dict[str, Any]]:
    if window_id is None:
        return None
    window = (
        db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window_id).first()
    )
    if window is None:
        return {"id": window_id, "name": None, "next_open_at": None, "usable": False}
    next_start = (
        patch_reboot_service.next_window_start(window, now=datetime.utcnow())
        if window.enabled
        else None
    )
    return {
        "id": window_id,
        "name": window.name,
        "next_open_at": _iso(next_start),
        "usable": next_start is not None,
    }


def window_definition(
    db: Session, window_id: Optional[int]
) -> Optional[Dict[str, Any]]:
    """Everything about a window that a confirmation relies on."""
    if window_id is None:
        return None
    window = (
        db.query(MaintenanceWindow)
        .filter(MaintenanceWindow.id == window_id)
        .populate_existing()
        .first()
    )
    if window is None:
        return {"id": window_id, "missing": True}
    schedule = patch_reboot_service.parse_window_schedule(window.schedule)
    return {
        "id": window.id,
        "enabled": bool(window.enabled),
        "schedule": schedule if schedule is not None else window.schedule,
        "target_type": window.target_type,
        "target_id": window.target_id,
    }


def failure_threshold(failure_policy: Optional[str]) -> Optional[int]:
    """The failure percentage a policy tolerates before the run pauses."""
    return 0 if failure_policy == "pause_fleet" else None


def _evidence_snapshot(db: Session, system_id: int) -> Dict[str, Any]:
    """The stored evidence the preview rests on, as it was when shown."""
    scanned = (
        db.query(Package.last_audited)
        .filter(Package.system_id == system_id, Package.last_audited.isnot(None))
        .order_by(Package.last_audited.desc())
        .first()
    )
    facts = db.query(HostFacts).filter(HostFacts.system_id == system_id).first()
    return {
        "inventory_scanned_at": _iso(scanned[0]) if scanned else None,
        "reboot_required_fact": facts.reboot_required if facts else None,
        "facts_collected_at": _iso(facts.collected_at) if facts else None,
    }


def _blank_preview(
    db: Session, system: System, request: Dict[str, Any]
) -> Dict[str, Any]:
    return {
        "system_id": system.id,
        "hostname": system.hostname,
        "disposition": BLOCKED,
        "code": None,
        "message": None,
        "policy": None,
        "approval_required": False,
        "maintenance_window": None,
        "reboot_window": None,
        "reboot": None,
        "security_only": request["security_only"],
        "failure_threshold_percent": None,
        "window_definitions": None,
        "wave_index": 0,
        "packages": [],
        "evidence": _evidence_snapshot(db, system.id),
        "operation_id": None,
    }


def _blocked_preview(out: Dict[str, Any], code: str, message: str) -> Dict[str, Any]:
    out.update(disposition=BLOCKED, code=code, message=message)
    return out


def _governing_policy(
    db: Session, system_id: int
) -> Tuple[Optional[PatchPolicy], Optional[str], Optional[Tuple[str, str]]]:
    """``(policy, resolution, refusal)``: the effective policy of a supported
    host, or the ``(code, message)`` that blocks it."""
    if package_family(db, system_id) == plans.PACKAGE_MANAGER_FAMILY_UNKNOWN:
        return (
            None,
            None,
            (
                CODE_UNSUPPORTED,
                "package updates are supported on the deb and EL families only",
            ),
        )
    try:
        policy, resolution = patch_policy_service.resolve_effective_policy(
            db, system_id
        )
    except patch_policy_service.EffectivePolicyConflict:
        return (
            None,
            None,
            (
                CODE_POLICY_CONFLICT,
                "more than one patch policy applies to this host at the same tier",
            ),
        )
    if policy is None:
        return (
            None,
            None,
            (
                CODE_NO_POLICY,
                "no patch policy applies to this host. Package updates run as "
                "governed patch plans: bind a patch policy to the host or mark one "
                "as the fleet default, then submit again.",
            ),
        )
    return policy, resolution, None


def _reboot_behavior(policy: PatchPolicy) -> Dict[str, Any]:
    """What a policy does about reboots, as shown before confirmation."""
    reboot: Dict[str, Any] = {
        "policy": policy.reboot_policy,
        **_EVIDENCE_BEHAVIOR[policy.reboot_policy],
        "note": None,
    }
    if policy.reboot_policy != "never":
        if policy.reboot_window_id is None:
            reboot["note"] = (
                "This policy has no reboot window, so a queued reboot stays "
                "pending and Praxis does not schedule it."
            )
        else:
            reboot["note"] = (
                "A queued reboot is scheduled for the next opening of the reboot "
                "window. An operator sends due reboots while that window is open "
                "and verifies them."
            )
    return reboot


def _preview_governance(
    db: Session,
    out: Dict[str, Any],
    policy: PatchPolicy,
    resolution: Optional[str],
    now: datetime,
) -> Dict[str, Any]:
    """Fill in the governance a policy applies to a host preview, and return the
    maintenance window decision."""
    window_id = policy.maintenance_window_id
    window = remediation.window_decision(db, window_id, now=now)
    out["policy"] = {
        "id": policy.id,
        "slug": policy.slug,
        "name": policy.name,
        "resolution": resolution,
        "rollout_cadence": policy.rollout_cadence,
        "failure_policy": policy.failure_policy,
        "scope_kind": policy.scope_kind,
        "required_approvals": policy.required_approvals,
        **{field: getattr(policy, field) for field in _GOVERNANCE_FIELDS},
    }
    out["security_only"] = out["security_only"] or policy.scope_kind == "security_only"
    out["failure_threshold_percent"] = failure_threshold(policy.failure_policy)
    out["window_definitions"] = {
        "maintenance": window_definition(db, window_id),
        "reboot": window_definition(db, policy.reboot_window_id),
    }
    out["approval_required"] = bool(policy.requires_approval)
    out["maintenance_window"] = window
    out["reboot_window"] = _window_view(db, policy.reboot_window_id)
    out["reboot"] = _reboot_behavior(policy)
    return window


def _preview_packages(
    db: Session,
    out: Dict[str, Any],
    policy: PatchPolicy,
    package_names: Optional[Sequence[str]],
    open_work: Dict[Tuple[int, str], int],
) -> List[Dict[str, Any]]:
    """Fill in the package rows of a host preview, marking those covered by open
    work or refused as plan candidates."""
    system_id = out["system_id"]
    rows = _package_rows(
        db,
        system_id,
        {
            "scope_kind": policy.scope_kind,
            "scope_packages": list(policy.scope_packages or []),
        },
        package_names,
        out["security_only"],
    )
    for row in rows:
        operation_id = open_work.get((system_id, row["name"]))
        if operation_id is not None and row["state"] == PACKAGE_SELECTED:
            row.update(
                state=PACKAGE_IN_PROGRESS,
                message=f"direct update operation {operation_id} already covers "
                "this package",
            )
            out["operation_id"] = operation_id
    refusals = plans.candidate_refusals(
        db, system_id, [r["name"] for r in rows if r["state"] == PACKAGE_SELECTED]
    )
    for row in rows:
        if row["name"] in refusals:
            row.update(state=PACKAGE_BLOCKED, message=refusals[row["name"]])
    out["packages"] = rows
    return rows


def _nothing_selected(
    out: Dict[str, Any], package_names: Optional[Sequence[str]]
) -> Dict[str, Any]:
    """The disposition of a host preview with no selectable package."""
    rows = out["packages"]
    if any(r["state"] == PACKAGE_IN_PROGRESS for r in rows):
        out.update(
            disposition=IN_PROGRESS,
            code=IN_PROGRESS,
            message="an update for these packages is already in progress",
        )
        return out
    if all(r["state"] == PACKAGE_HELD for r in rows) and rows:
        out.update(disposition=NO_CHANGES, message="All requested packages are held")
        return out
    if not package_names and not rows:
        what = "security updates" if out["security_only"] else "updates"
        out.update(disposition=NO_CHANGES, message=f"No {what} to apply")
        return out
    reasons = "; ".join(f"{r['name']}: {r['message']}" for r in rows[:10])
    return _blocked_preview(
        out, CODE_NO_SELECTABLE, f"no requested package can be updated: {reasons}"
    )


def _planned_host(
    db: Session, system: System, policy: PatchPolicy
) -> Tuple[int, Optional[Tuple[str, str]]]:
    """``(wave index, refusal)``: where the patch policy would plan a host, or
    the ``(code, message)`` explaining why it cannot."""
    ordered: List[Any] = []
    if policy.rollout_cadence == "staged":
        ordered = patch_policy_service.list_policy_rings(db, policy.id)
    enabled = [r for _b, r in ordered if r.enabled]
    host_row = plans._resolve_host_row(  # pylint: disable=protected-access
        db,
        host=system,
        policy=policy,
        enabled_ring_order=enabled,
        enabled_ring_index={r.id: i for i, r in enumerate(enabled)},
        profile_service=ContentProfileService(db),
        explicit_target=True,
    )
    plan_level = plans._plan_level_block_reasons(  # pylint: disable=protected-access
        policy=policy, ordered_rings=ordered, target_hosts=[system]
    )
    reasons = list(plan_level) + list(host_row.get("block_reasons") or [])
    if host_row["state"] == plans.PLAN_HOST_STATE_BLOCKED or plan_level:
        codes = ", ".join(str(r.get("code")) for r in reasons)
        return 0, (
            str(reasons[0].get("code")) if reasons else BLOCKED,
            f"the patch policy cannot plan this host: {codes}",
        )
    return host_row["wave_index"], None


def _runnable_preview(
    out: Dict[str, Any], policy: PatchPolicy, window: Dict[str, Any]
) -> Dict[str, Any]:
    """When a plannable host's work would run under its window and approvals."""
    if not window["usable"]:
        return _blocked_preview(out, "window_" + window["state"], window["message"])
    if policy.requires_approval:
        out.update(
            disposition=NEEDS_APPROVAL,
            message=f"Waits for {policy.required_approvals} approval(s) before it "
            "can run",
        )
    elif window["state"] == "closed":
        out.update(
            disposition=WAITS_FOR_WINDOW,
            message="Waits for the maintenance window to open",
        )
    else:
        out.update(disposition=RUN_NOW, message="Runs immediately on confirmation")
    return out


def _host_preview(
    db: Session,
    system: System,
    request: Dict[str, Any],
    open_work: Dict[Tuple[int, str], int],
    now: datetime,
) -> Dict[str, Any]:
    out = _blank_preview(db, system, request)
    policy, resolution, refusal = _governing_policy(db, system.id)
    if refusal is not None:
        return _blocked_preview(out, *refusal)
    window = _preview_governance(db, out, policy, resolution, now)
    if not policy.enabled:
        return _blocked_preview(
            out, CODE_POLICY_DISABLED, "the effective patch policy is disabled"
        )

    rows = _preview_packages(db, out, policy, request["package_names"], open_work)
    if not any(r["state"] == PACKAGE_SELECTED for r in rows):
        return _nothing_selected(out, request["package_names"])

    wave_index, refusal = _planned_host(db, system, policy)
    if refusal is not None:
        return _blocked_preview(out, *refusal)
    out["wave_index"] = wave_index
    return _runnable_preview(out, policy, window)


def _scope_digest(request: Dict[str, Any], hosts: List[Dict[str, Any]]) -> str:
    """What confirmation binds to: the hosts, the packages and revisions, the
    limits and the governance that applies, including how each window is
    defined. The time of day is deliberately not part of it."""
    return _digest(
        {
            "max_parallel": request["max_parallel"],
            "security_only": request["security_only"],
            "hosts": [
                {
                    "system_id": h["system_id"],
                    "planned": h["disposition"] in PLANNED_DISPOSITIONS,
                    "policy": h["policy"],
                    "wave": h["wave_index"],
                    "security_only": h["security_only"],
                    "failure_threshold": h["failure_threshold_percent"],
                    "windows": h["window_definitions"],
                    "packages": [
                        (
                            p["name"],
                            p["state"],
                            p["target_version"],
                            builds.identity(p.get("builds")),
                        )
                        for p in h["packages"]
                    ],
                }
                for h in hosts
            ],
        }
    )


def _build_preview(db: Session, request: Dict[str, Any]) -> Dict[str, Any]:
    now = datetime.utcnow()
    systems = {
        s.id: s for s in db.query(System).filter(System.id.in_(request["system_ids"]))
    }
    missing = [i for i in request["system_ids"] if i not in systems]
    if missing:
        raise DirectUpdateError(f"Systems not found: {missing}", "not_found")
    open_work = _open_work(db, request["system_ids"])
    hosts = [
        _host_preview(db, systems[i], request, open_work, now)
        for i in request["system_ids"]
    ]
    first_wave: Dict[int, int] = {}
    for host in hosts:
        if host["disposition"] in PLANNED_DISPOSITIONS:
            pid = host["policy"]["id"]
            first_wave[pid] = min(
                first_wave.get(pid, host["wave_index"]), host["wave_index"]
            )
    for host in hosts:
        if (
            host["disposition"] == RUN_NOW
            and host["wave_index"] > first_wave[host["policy"]["id"]]
        ):
            host.update(
                disposition=WAITS_FOR_WAVE,
                message="Runs after earlier rollout waves and their reboots finish",
            )
    return {
        "request": request,
        "hosts": hosts,
        "preview_digest": _scope_digest(request, hosts),
    }


def preview(
    db: Session,
    *,
    system_ids: Sequence[int],
    package_names: Optional[Sequence[str]] = None,
    security_only: bool = False,
    max_parallel: Optional[int] = None,
) -> Dict[str, Any]:
    """What a submission would do now. Changes nothing."""
    request = _normalize_request(
        system_ids, package_names, security_only, max_parallel, len(set(system_ids)) > 1
    )
    return _build_preview(db, request)


# -- submit -----------------------------------------------------------------------


def _replay_for_open_work(
    db: Session, hosts: List[Dict[str, Any]], digest: str
) -> Optional[DirectPackageOperation]:
    """The operation an identical request is already running, when every host of
    this one is covered by it."""
    if not hosts or any(h["disposition"] != IN_PROGRESS for h in hosts):
        return None
    ids = {h["operation_id"] for h in hosts}
    if len(ids) != 1 or None in ids:
        return None
    operation = get_operation_row(db, ids.pop())
    if operation is None or operation.request_digest != digest:
        return None
    return operation


def submit(
    db: Session,
    *,
    actor: User,
    actor_ip: Optional[str],
    system_ids: Sequence[int],
    package_names: Optional[Sequence[str]] = None,
    security_only: bool = False,
    max_parallel: Optional[int] = None,
    request_key: Optional[str] = None,
    preview_digest: Optional[str] = None,
    bulk: bool = False,
) -> Tuple[DirectPackageOperation, bool]:
    """Accept a direct or bulk update and queue the work policy allows now.

    Returns ``(operation, replayed)`` as soon as the operation, its plans and
    any approval requests are durable. No host is changed by this call.
    ``replayed`` means an earlier operation answered the request and nothing new
    was planned.
    """
    request = _normalize_request(
        system_ids, package_names, security_only, max_parallel, bulk
    )
    digest = _request_digest(request)
    actor_id, actor_name = actor.id, actor.username
    emits: List[Callable[[], None]] = []
    with _locked(db, _PLANNING_LOCK):
        db.commit()
        if request_key:
            known = (
                db.query(DirectPackageRequestKey)
                .filter(
                    DirectPackageRequestKey.requested_by == actor_id,
                    DirectPackageRequestKey.request_key == request_key,
                )
                .first()
            )
            if known is not None:
                if known.request_digest != digest:
                    raise DirectUpdateError(
                        "this request key was already used for a different request",
                        CODE_KEY_REUSED,
                        {"operation_id": known.operation_id},
                    )
                existing = get_operation_row(db, known.operation_id)
                schedule_work(db, list(existing.plan_ids))
                return existing, True
        current = _build_preview(db, request)
        replay = _replay_for_open_work(db, current["hosts"], digest)
        if replay is not None:
            try:
                _accept_joined(
                    db,
                    replay,
                    current["hosts"],
                    actor_id=actor_id,
                    actor_name=actor_name,
                    actor_ip=actor_ip,
                    request_key=request_key,
                    digest=digest,
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
            flush_audit(db, replay.id)
            schedule_work(db, list(replay.plan_ids))
            return replay, True
        if preview_digest and preview_digest != current["preview_digest"]:
            raise DirectUpdateError(
                "the affected packages or governance changed since the preview; "
                "review the new preview and confirm again",
                CODE_PREVIEW_STALE,
                {"preview": current},
            )
        try:
            operation = DirectPackageOperation(
                requested_by=actor_id,
                requested_username=actor_name,
                actor_ip=actor_ip,
                request_digest=digest,
                request=request,
                hosts=[],
                plan_ids=[],
            )
            db.add(operation)
            db.flush()
            _remember_key(db, operation.id, actor_id, request_key, digest)
            # Assigned after planning, which records each host's plan id.
            plan_ids = _create_plans(db, operation, current["hosts"], emits)
            empty = _carry_plan_refusals(db, current["hosts"])
            operation.plan_ids = [i for i in plan_ids if i not in empty]
            operation.hosts = current["hosts"]
            _stage_submission(db, operation)
            db.commit()
        except Exception:
            db.rollback()
            raise
        for plan_id in sorted(empty):
            plans.cancel_plan(
                db,
                plan_id,
                actor_user_id=actor_id,
                actor_username=actor_name,
                actor_ip=actor_ip,
            )
    for emit in emits:
        emit()
    operation_id, plan_ids = operation.id, list(operation.plan_ids)
    flush_audit(db, operation_id)
    for plan_id in plan_ids:
        try:
            open_approval(db, plan_id)
        except Exception as exc:  # pylint: disable=broad-except
            # The operation is durable; the scheduled reconcile retries this.
            db.rollback()
            logger.warning(
                "direct update plan %s approval did not open: %s",
                plan_id,
                type(exc).__name__,
            )
    schedule_work(db, plan_ids)
    db.refresh(operation)
    return operation, False


def _remember_key(
    db: Session,
    operation_id: int,
    caller_id: int,
    request_key: Optional[str],
    digest: str,
) -> None:
    if request_key:
        db.add(
            DirectPackageRequestKey(
                requested_by=caller_id,
                request_key=request_key,
                request_digest=digest,
                operation_id=operation_id,
            )
        )


def _accept_joined(
    db: Session,
    operation: DirectPackageOperation,
    hosts: List[Dict[str, Any]],
    *,
    actor_id: int,
    actor_name: str,
    actor_ip: Optional[str],
    request_key: Optional[str],
    digest: str,
) -> None:
    """Record a submission answered by work already open: the caller's key and
    who asked, in the caller's transaction."""
    _remember_key(db, operation.id, actor_id, request_key, digest)
    for host in hosts:
        _stage_audit(
            db,
            operation.id,
            action=AUDIT_SUBMITTED,
            outcome="success",
            actor_user_id=actor_id,
            actor_username=actor_name,
            actor_ip=actor_ip,
            target_system_id=host["system_id"],
            target_kind="system",
            target_id=str(host["system_id"]),
            context={
                "operation_id": operation.id,
                "hostname": host["hostname"],
                "disposition": IN_PROGRESS,
                "joined": True,
            },
        )


def schedule_work(db: Session, plan_ids: Sequence[int]) -> None:  # noqa: ARG001
    """Hand plans to the background runner. ``db`` is the caller's session,
    which the runner never shares."""
    for plan_id in plan_ids:
        direct_update_runner.schedule(plan_id)


def _plan_selection(
    db: Session, plan_id: int, system_id: int
) -> Dict[str, PatchUpdatePlanSelectedPackage]:
    """The rows a generated plan holds for one host, by package name."""
    return {
        sp.package_name: sp
        for sp in db.query(PatchUpdatePlanSelectedPackage)
        .join(
            PatchUpdatePlanHost,
            PatchUpdatePlanHost.id == PatchUpdatePlanSelectedPackage.plan_host_id,
        )
        .filter(
            PatchUpdatePlanHost.plan_id == plan_id,
            PatchUpdatePlanHost.system_id == system_id,
        )
    }


def _block_unplanned_packages(
    host: Dict[str, Any], rows: Dict[str, PatchUpdatePlanSelectedPackage]
) -> None:
    """Block the confirmed packages the generated plan did not select."""
    for package in host["packages"]:
        row = rows.get(package["name"])
        if package["state"] != PACKAGE_SELECTED or (
            row is not None and row.state == plans.SELECTION_STATE_SELECTED
        ):
            continue
        package.update(
            state=PACKAGE_BLOCKED,
            message=((row.details or {}).get("message") if row else None)
            or "the generated plan did not select this package",
        )


def _block_refused_host(host: Dict[str, Any]) -> None:
    reasons = "; ".join(f"{p['name']}: {p['message']}" for p in host["packages"][:10])
    host.update(
        disposition=BLOCKED,
        code=CODE_NO_SELECTABLE,
        message=f"no requested package can be updated: {reasons}",
    )
    del host["plan_id"]


def _carry_plan_refusals(db: Session, hosts: List[Dict[str, Any]]) -> Set[int]:
    """Copy into the host rows what the generated plans did not select, which
    happens when evidence changes while a request is being planned. A host left
    with nothing is blocked. Returns the plans left with nothing to run."""
    planned = [h for h in hosts if h.get("plan_id") is not None]
    runnable: Set[int] = set()
    refused: List[Dict[str, Any]] = []
    for host in planned:
        _block_unplanned_packages(
            host, _plan_selection(db, host["plan_id"], host["system_id"])
        )
        if any(p["state"] == PACKAGE_SELECTED for p in host["packages"]):
            runnable.add(host["plan_id"])
        else:
            refused.append(host)
    empty = {h["plan_id"] for h in planned} - runnable
    for host in refused:
        _block_refused_host(host)
    return empty


def _create_plans(
    db: Session,
    operation: DirectPackageOperation,
    hosts: List[Dict[str, Any]],
    emits: List[Callable[[], None]],
) -> List[int]:
    by_policy: Dict[int, List[Dict[str, Any]]] = {}
    for host in hosts:
        if host["disposition"] in PLANNED_DISPOSITIONS:
            by_policy.setdefault(host["policy"]["id"], []).append(host)
    plan_ids: List[int] = []
    request = operation.request
    for policy_id, group in sorted(by_policy.items()):
        label = group[0]["hostname"] if len(group) == 1 else f"{len(group)} hosts"
        frozen = {
            str(h["system_id"]): {
                "packages": {
                    p["name"]: p["target_version"]
                    for p in h["packages"]
                    if p["state"] == PACKAGE_SELECTED
                },
                "builds": {
                    p["name"]: p["builds"]
                    for p in h["packages"]
                    if p["state"] == PACKAGE_SELECTED
                },
                "security_only": h["security_only"],
                "evidence": h["evidence"],
            }
            for h in group
        }
        plan = plans.create_plan(
            db,
            actor_user_id=operation.requested_by,
            actor_username=operation.requested_username,
            actor_ip=operation.actor_ip,
            policy_id=policy_id,
            name=f"Direct update on {label}"[:128],
            description=f"Generated for direct update operation {operation.id}",
            target_system_ids=sorted(h["system_id"] for h in group),
            direct_update={
                "operation_id": operation.id,
                "max_parallel": request["max_parallel"],
                "failure_threshold_percent": group[0]["failure_threshold_percent"],
                "windows": group[0]["window_definitions"],
                "hosts": frozen,
            },
            after_commit=emits,
        )
        plan_ids.append(plan.id)
        for host in group:
            host["plan_id"] = plan.id
    return plan_ids


def _stage_submission(db: Session, operation: DirectPackageOperation) -> None:
    for host in operation.hosts:
        planned = host["disposition"] in PLANNED_DISPOSITIONS
        selected = [
            p["name"] for p in host["packages"] if p["state"] == PACKAGE_SELECTED
        ]
        _stage_audit(
            db,
            operation.id,
            action=AUDIT_SUBMITTED,
            outcome="success" if host["disposition"] != BLOCKED else "denied",
            actor_user_id=operation.requested_by,
            actor_username=operation.requested_username,
            actor_ip=operation.actor_ip,
            target_system_id=host["system_id"],
            target_kind="system",
            target_id=str(host["system_id"]),
            context={
                "operation_id": operation.id,
                "plan_id": host.get("plan_id"),
                "hostname": host["hostname"],
                "disposition": host["disposition"],
                "reason_code": host["code"],
                "policy_id": (host["policy"] or {}).get("id"),
                "reboot_policy": (host["policy"] or {}).get("reboot_policy"),
                "approval_required": host["approval_required"],
                "package_names": (
                    selected[:_AUDIT_PACKAGE_NAMES_MAX] if planned else []
                ),
                "package_count": len(selected) if planned else 0,
            },
        )
        if not planned and host["disposition"] != IN_PROGRESS:
            _stage_unplanned_outcome(db, operation, host)


def _stage_unplanned_outcome(
    db: Session, operation: DirectPackageOperation, host: Dict[str, Any]
) -> None:
    """A host that gets no plan has its final ``package.update`` outcome now."""
    names = operation.request.get("package_names")
    context: Dict[str, Any] = {
        "operation_id": operation.id,
        "hostname": host["hostname"],
        "package_names": names[:_AUDIT_PACKAGE_NAMES_MAX] if names else None,
        "package_count": len(names) if names else 0,
    }
    if host["disposition"] == NO_CHANGES:
        outcome = "success"
        context.update(
            result="no_change",
            packages_updated=0,
            packages_skipped=sum(
                1 for p in host["packages"] if p["state"] == PACKAGE_HELD
            ),
            packages_failed=0,
            packages_unrecorded=0,
        )
    else:
        outcome = "denied"
        context.update(reason_code=host["code"], reason=host["message"])
    _stage_audit(
        db,
        operation.id,
        action="package.update",
        outcome=outcome,
        actor_user_id=operation.requested_by,
        actor_username=operation.requested_username,
        actor_ip=operation.actor_ip,
        target_system_id=host["system_id"],
        target_kind="system",
        target_id=str(host["system_id"]),
        context=context,
    )


# -- driving ----------------------------------------------------------------------


def window_problem(
    db: Session, plan: PatchUpdatePlan, *, now: Optional[datetime] = None
) -> Optional[Dict[str, Any]]:
    """Why the maintenance window does not allow package work now, or ``None``.

    The window frozen from the policy always applies, and only while it is still
    defined as it was confirmed. A window set on the plan itself can only add a
    restriction."""
    approved = ((plan.request_snapshot or {}).get(SCOPE_KIND) or {}).get("windows")
    frozen = (approved or {}).get("maintenance")
    if frozen is not None and window_definition(db, frozen["id"]) != frozen:
        decision = remediation.window_decision(db, frozen["id"], now=now)
        if decision["state"] in ("open", "closed"):
            return {
                "code": "window_changed",
                "message": "the maintenance window changed since the request was "
                "confirmed; submit a new update",
                "window": decision,
            }
    ids = [
        (plan.policy_snapshot or {}).get("maintenance_window_id"),
        plan.maintenance_window_id,
    ]
    for window_id in dict.fromkeys(i for i in ids if i is not None):
        decision = remediation.window_decision(db, window_id, now=now)
        if decision["state"] != "open":
            return {
                "code": "window_" + decision["state"],
                "message": decision["message"],
                "window": decision,
            }
    return None


def _plan_context(
    db: Session, plan_id: int
) -> Optional[Tuple[PatchUpdatePlan, DirectPackageOperation, User]]:
    plan = db.query(PatchUpdatePlan).filter(PatchUpdatePlan.id == plan_id).first()
    if not is_direct_plan(plan):
        return None
    operation = get_operation_row(db, plan.request_snapshot[SCOPE_KIND]["operation_id"])
    actor = (
        db.query(User).filter(User.id == operation.requested_by).first()
        if operation is not None
        else None
    )
    return (plan, operation, actor) if actor is not None else None


def _open_approval(
    db: Session, plan: PatchUpdatePlan, operation: DirectPackageOperation, actor: User
) -> None:
    """Request the approval the policy requires, or approve a plan whose policy
    requires none."""
    if (
        plan.archived_at is not None
        or plan.state != "draft"
        or _approval(db, plan) is not None
    ):
        return
    systems = {h.system_id for h in plan.hosts if h.system_id is not None}
    if authority.user_authority_problem(db, actor.id, systems):
        return
    open_it = (
        plans.request_approval
        if (plan.policy_snapshot or {}).get("requires_approval")
        else plans.approve_directly
    )
    open_it(
        db,
        plan.id,
        actor_user_id=actor.id,
        actor_username=actor.username,
        actor_ip=operation.actor_ip,
        comment=f"direct update operation {operation.id}",
    )
    db.refresh(plan)


def open_approval(db: Session, plan_id: int) -> None:
    with _locked(db, plan_id):
        db.commit()
        context = _plan_context(db, plan_id)
        if context is not None:
            _open_approval(db, *context)


def advance_plan(
    db: Session,
    plan_id: int,
    *,
    dispatch_callable: Optional[Any] = None,
    clock: Optional[Callable[[], datetime]] = None,
) -> int:
    """Move one direct update plan as far as policy allows now, and return how
    many hosts were dispatched. Safe to repeat from any worker and after any
    restart."""
    clock = clock or datetime.utcnow
    with _locked(db, plan_id):
        db.commit()
        context = _plan_context(db, plan_id)
        if context is None:
            return 0
        plan, operation, actor = context
        _open_approval(db, plan, operation, actor)
        systems = {h.system_id for h in plan.hosts if h.system_id is not None}
        if (
            plan.archived_at is None
            and plan.state in ("approved", "scheduled")
            and _latest_execution(db, plan.id) is None
            and window_problem(db, plan, now=clock()) is None
            and not authority.user_authority_problem(db, actor.id, systems)
        ):
            try:
                executions.start_execution(
                    db,
                    plan_id=plan.id,
                    actor_user_id=actor.id,
                    actor_username=actor.username,
                    actor_ip=operation.actor_ip,
                    now=clock(),
                )
            except executions.PatchUpdateExecutionError as exc:
                db.rollback()
                logger.info("direct update plan %s did not start: %s", plan_id, exc)
        operation_ip = operation.actor_ip
        actor_id, actor_name = actor.id, actor.username
    return _drive(
        db,
        plan_id,
        actor_user_id=actor_id,
        actor_username=actor_name,
        actor_ip=operation_ip,
        dispatch_callable=dispatch_callable,
        clock=clock,
    )


def process_plan(
    db: Session,
    plan_id: int,
    *,
    dispatch_callable: Optional[Any] = None,
    clock: Optional[Callable[[], datetime]] = None,
) -> int:
    """One unit of background work: deliver waiting audit, settle hosts an
    interruption left unresolved, and move the plan on. Returns the number of
    hosts settled."""
    clock = clock or datetime.utcnow
    plan = db.query(PatchUpdatePlan).filter(PatchUpdatePlan.id == plan_id).first()
    if not is_direct_plan(plan):
        return 0
    operation_id = plan.request_snapshot[SCOPE_KIND]["operation_id"]
    flush_audit(db, operation_id)
    execution = _latest_execution(db, plan_id)
    settled = (
        settle_interrupted(
            db, execution, now=clock(), dispatch_callable=dispatch_callable
        )
        if execution is not None
        else 0
    )
    if advance_plan(db, plan_id, dispatch_callable=dispatch_callable, clock=clock):
        # Capacity this plan used may be what its siblings are waiting for.
        _wake_siblings(db, operation_id, plan_id)
    return settled


def _wake_siblings(db: Session, operation_id: int, plan_id: int) -> None:
    operation = get_operation_row(db, operation_id)
    if operation is None:
        return
    waiting = [
        row[0]
        for row in db.query(PatchUpdateExecution.plan_id)
        .join(
            PatchUpdateExecutionHost,
            PatchUpdateExecutionHost.execution_id == PatchUpdateExecution.id,
        )
        .filter(
            PatchUpdateExecution.plan_id.in_(
                [i for i in operation.plan_ids if i != plan_id]
            ),
            PatchUpdateExecution.state == executions.EXECUTION_STATE_RUNNING,
            PatchUpdateExecutionHost.state == "pending",
        )
        .distinct()
    ]
    if waiting:
        schedule_work(db, waiting)


def _drive(
    db: Session,
    plan_id: int,
    *,
    actor_user_id: int,
    actor_username: str,
    actor_ip: Optional[str],
    dispatch_callable: Optional[Any],
    clock: Callable[[], datetime],
) -> int:
    """Dispatch batches of a running execution until it finishes or has to wait."""
    dispatched = 0
    for _ in range(MAX_BATCHES_PER_DRIVE):
        db.expire_all()
        execution = _latest_execution(db, plan_id)
        if execution is None or execution.state != executions.EXECUTION_STATE_RUNNING:
            break
        plan = db.query(PatchUpdatePlan).filter(PatchUpdatePlan.id == plan_id).first()
        pending = (
            db.query(PatchUpdateExecutionHost.id)
            .filter(
                PatchUpdateExecutionHost.execution_id == execution.id,
                PatchUpdateExecutionHost.state == "pending",
            )
            .first()
        )
        if pending is not None and window_problem(db, plan, now=clock()) is not None:
            break
        try:
            summary = dispatch.dispatch_next_batch(
                db,
                execution.id,
                actor_user_id=actor_user_id,
                actor_username=actor_username,
                actor_ip=actor_ip,
                dispatch_callable=dispatch_callable,
                clock=clock,
            )
        except executions.PatchUpdateExecutionError as exc:
            db.rollback()
            logger.info("direct update plan %s did not dispatch: %s", plan_id, exc)
            break
        dispatched += summary.dispatched_count
        if summary.no_pending or summary.finalized_state or summary.pause_reason:
            break
    return dispatched


def reconcile(
    db: Session,
    *,
    dispatch_callable: Optional[Any] = None,
    clock: Optional[Callable[[], datetime]] = None,
    schedule: Optional[Callable[[int], Any]] = None,
) -> Dict[str, int]:
    """One idempotent pass over open direct update work: deliver waiting audit,
    start what approval or a window was holding, continue running executions,
    and settle hosts an interruption left unresolved. With ``schedule`` the plan
    work is handed over instead of being done in this pass."""
    clock = clock or datetime.utcnow
    report = {"examined": 0, "settled_hosts": 0, "audit_delivered": flush_audit(db)}
    # A verification that stopped part way is made available again.
    patch_reboot_verify_service.release_abandoned_claims(db)
    live = db.query(PatchUpdateExecution.plan_id).filter(
        PatchUpdateExecution.state.in_(executions.NON_TERMINAL_EXECUTION_STATES)
    )
    # A canceled run can still hold a command that was sent before the cancel.
    sending = (
        db.query(PatchUpdateExecution.plan_id)
        .join(
            PatchUpdateExecutionHost,
            PatchUpdateExecutionHost.execution_id == PatchUpdateExecution.id,
        )
        .filter(PatchUpdateExecutionHost.state == "running")
    )
    unstarted = ~PatchUpdatePlan.id.in_(db.query(PatchUpdateExecution.plan_id))
    candidates = [
        row[0]
        for row in db.query(PatchUpdatePlan.id)
        .filter(
            PatchUpdatePlan.request_snapshot.has_key(SCOPE_KIND),
            (
                PatchUpdatePlan.id.in_(live)
                | PatchUpdatePlan.id.in_(sending)
                | (
                    unstarted
                    & PatchUpdatePlan.archived_at.is_(None)
                    & PatchUpdatePlan.state.in_(("draft", "approved", "scheduled"))
                )
            ),
        )
        .order_by(PatchUpdatePlan.updated_at.asc(), PatchUpdatePlan.id.asc())
        .limit(MAX_PLANS_PER_PASS)
    ]
    for plan_id in candidates:
        report["examined"] += 1
        # Examined plans go to the back, so a bounded pass reaches every plan.
        db.query(PatchUpdatePlan).filter(PatchUpdatePlan.id == plan_id).update(
            {PatchUpdatePlan.updated_at: datetime.utcnow()}, synchronize_session=False
        )
        db.commit()
        try:
            if schedule is not None:
                schedule(plan_id)
            else:
                report["settled_hosts"] += process_plan(
                    db, plan_id, dispatch_callable=dispatch_callable, clock=clock
                )
        except Exception as exc:  # pylint: disable=broad-except
            db.rollback()
            logger.warning(
                "direct update plan %s pass failed: %s", plan_id, type(exc).__name__
            )
    return report


def settle_interrupted(
    db: Session,
    execution: PatchUpdateExecution,
    *,
    now: datetime,
    dispatch_callable: Optional[Any] = None,
) -> int:
    """Resolve hosts left ``running`` with nobody waiting for them: after a
    restart, or after a command whose result never arrived. A host with nothing
    recorded as sent is given back. Any other is judged from what it reports once
    its package work has ended, and nothing is sent again."""
    running = (
        db.query(PatchUpdateExecutionHost)
        .filter(
            PatchUpdateExecutionHost.execution_id == execution.id,
            PatchUpdateExecutionHost.state == "running",
        )
        .all()
    )
    settled = 0
    for host in running:
        selected = dispatch.selected_packages_for_host(db, host.plan_host_id)
        if not selected or not _is_direct_row(selected[0]):
            continue
        if host.system_id_snapshot is None:
            continue
        with _host_claim(db, host.system_id_snapshot) as abandoned:
            if not abandoned:
                continue
            db.refresh(host)
            if host.state != "running":
                continue
            if not (host.mutation_intent or {}).get("recorded_at"):
                dispatch.release_unsent_host(db, execution, host)
            else:
                settled += _settle_host(
                    db,
                    execution,
                    host,
                    selected,
                    now=now,
                    dispatch_callable=dispatch_callable,
                )
    return settled


def _settle_host(
    db: Session,
    execution: PatchUpdateExecution,
    host: PatchUpdateExecutionHost,
    selected: Sequence[PatchUpdatePlanSelectedPackage],
    *,
    now: datetime,
    dispatch_callable: Optional[Any] = None,
    decided: bool = False,
) -> int:
    """Settle one abandoned host. Returns 0 while the evidence to do so is
    still missing.

    The evidence is a process table that shows no package work, followed by a
    reading of the installed versions. Elapsed time is never evidence: a command
    that outlived its connection may still be running, so the host stays
    ``running``, holding its place in the operation. A command that may still be
    queued for delivery is not settled by that evidence at all, whatever the
    host shows, until an administrator has ``decided`` it cannot arrive.
    History, the host and package results, the verification evidence and the
    audit events are stored in one transaction."""
    intent = dict(host.mutation_intent)
    system = db.query(System).filter(System.id == host.system_id_snapshot).first()
    if system is None:
        return 0
    host_id = host.id
    activity, processes = package_activity(db, system, dispatch_callable)
    if activity != ACTIVITY_IDLE:
        _keep_unresolved(db, host_id, activity, processes, now)
        return 0
    if not decided and not host_evidence_settles(intent.get("delivery")):
        _keep_unresolved(db, host_id, ACTIVITY_UNDELIVERED, [], now)
        return 0
    versions_after = observe(db, system)
    if versions_after is None:
        _keep_unresolved(db, host_id, ACTIVITY_UNREADABLE, [], now)
        return 0
    reached = not builds.lagging(selected, versions_after)
    versions_before = intent.get("versions_before")
    _rescan(db, system.id)
    reboot_evidence = _reboot_need(
        db, execution, system, selected, versions_before, versions_after
    )
    # The host has been read. What follows is one transaction.
    host = _locked_host(db, host_id)
    if host.state != "running":
        db.rollback()
        return 0
    verification = _judge(
        db,
        system.id,
        selected,
        intent.get("history_ids") or [],
        versions_before,
        versions_after,
    )
    verification.update(interrupted=True, command_succeeded=reached)
    if not reached:
        described = builds.describe_lagging(selected, versions_after)
        verification["message"] = (
            "The result of the command was never received, no package work is "
            "running on the host and these packages are not at the confirmed "
            f"version: {', '.join(described[:20])}"
        )
    if reboot_evidence is not None:
        verification["reboot_evidence"] = reboot_evidence
    dispatch.settle_interrupted_host(
        db, host, selected, succeeded=reached, now=now, commit=False
    )
    _stage_settled_host(db, execution, host)
    finish_host(db, execution, host, selected, verification)
    # pylint: disable-next=protected-access
    dispatch._record_cve_status_for_host(db, host)
    _decide_late_reboot(db, execution)
    return 1


def _decide_late_reboot(db: Session, execution: PatchUpdateExecution) -> None:
    """A result that arrives after its run was canceled gets the reboot
    decision of any host that finished before the cancel. A run still open
    reaches it when its wave completes."""
    db.refresh(execution)
    if execution.state not in patch_reboot_service.TERMINAL_EXECUTION_STATES:
        return
    operation = _operation_of(db, _plan_of(db, execution))
    patch_reboot_service.auto_reconcile_on_terminal(
        db,
        execution.id,
        actor_user_id=operation.requested_by,
        actor_username=operation.requested_username,
        actor_ip=operation.actor_ip,
    )


def _locked_host(db: Session, host_id: int) -> PatchUpdateExecutionHost:
    return (
        db.query(PatchUpdateExecutionHost)
        .filter(PatchUpdateExecutionHost.id == host_id)
        .with_for_update()
        .populate_existing()
        .one()
    )


def host_evidence_settles(delivery: Optional[str]) -> bool:
    """Whether an idle, readable host can settle a command with no result that
    went over ``delivery``."""
    return delivery in _EVIDENCE_TRANSPORTS


def record_delivery(db: Session, host_id: int, transport: str) -> None:
    """Keep the transport chosen for a claimed host's command, and commit, before
    anything is written to it."""
    host = _locked_host(db, host_id)
    host.mutation_intent = {**(host.mutation_intent or {}), "delivery": transport}
    db.commit()


def _unconfirmed_message(intent: Dict[str, Any]) -> str:
    if host_evidence_settles(intent.get("delivery")):
        return _UNCONFIRMED_MESSAGE
    return _UNDELIVERED_MESSAGE


def _unresolved_message(intent: Dict[str, Any]) -> str:
    check = intent.get("last_check") or {}
    found = check.get("state")
    if found == ACTIVITY_BUSY:
        running = check.get("processes") or []
        why = f"Package work is still running on the host ({', '.join(running)}). "
    elif found == ACTIVITY_UNKNOWN:
        why = (
            "The host's process list cannot be read, so the command may still be "
            "running. "
        )
    elif found == ACTIVITY_UNREADABLE:
        why = (
            "No package work was found on the host, but its installed versions "
            "cannot be read. "
        )
    elif found == ACTIVITY_UNDELIVERED:
        why = "No package work is running on the host now. "
    else:
        why = ""
    return why + _unconfirmed_message(intent)


def _keep_unresolved(
    db: Session, host_id: int, found: str, processes: List[str], now: datetime
) -> None:
    """Record why a host is still unresolved, and commit. It stays ``running``."""
    host = _locked_host(db, host_id)
    if host.state != "running":
        db.rollback()
        return
    intent = dict(host.mutation_intent or {})
    intent.setdefault("unconfirmed", {"code": "interrupted", "at": _iso(now)})
    intent["last_check"] = {"state": found, "processes": processes, "at": _iso(now)}
    host.mutation_intent = intent
    host.error_details = {
        **(host.error_details or {}),
        "code": CODE_SEND_UNCONFIRMED,
        "message": _unresolved_message(intent),
    }
    db.commit()


def unresolved_send(db: Session, system_id: int) -> bool:
    """Whether a direct update's package command was recorded as sent to this
    host and has no result yet, so it may still be running there."""
    return (
        db.query(PatchUpdateExecutionHost.id)
        .join(
            PatchUpdateExecution,
            PatchUpdateExecution.id == PatchUpdateExecutionHost.execution_id,
        )
        .join(PatchUpdatePlan, PatchUpdatePlan.id == PatchUpdateExecution.plan_id)
        .filter(
            PatchUpdateExecutionHost.system_id_snapshot == system_id,
            PatchUpdateExecutionHost.state == "running",
            PatchUpdateExecutionHost.mutation_intent.has_key("recorded_at"),
            PatchUpdatePlan.request_snapshot.has_key(SCOPE_KIND),
        )
        .first()
        is not None
    )


def _unresolved_host(
    db: Session, operation: DirectPackageOperation, system_id: int
) -> Optional[Tuple[PatchUpdateExecution, PatchUpdateExecutionHost]]:
    for plan_id in operation.plan_ids:
        execution = _latest_execution(db, plan_id)
        if execution is None:
            continue
        host = (
            db.query(PatchUpdateExecutionHost)
            .filter(
                PatchUpdateExecutionHost.execution_id == execution.id,
                PatchUpdateExecutionHost.system_id_snapshot == system_id,
                PatchUpdateExecutionHost.state == "running",
            )
            .populate_existing()
            .first()
        )
        if host is not None and (host.mutation_intent or {}).get("unconfirmed"):
            return execution, host
    return None


def _confirmed_reason(reason: str, no_package_work_confirmed: bool) -> str:
    """The redacted reason of a decision whose confirmation was given."""
    if not no_package_work_confirmed:
        raise DirectUpdateError(
            "confirm that you checked the host and no package work is running",
            "confirmation_required",
        )
    reason = redact_text(reason.strip())
    if len(reason) < RESOLUTION_REASON_MIN:
        raise DirectUpdateError("a reason is required", "confirmation_required")
    return reason


def _resolution_target(
    db: Session,
    operation: DirectPackageOperation,
    system_id: int,
    no_queued_delivery_confirmed: bool,
) -> Tuple[PatchUpdateExecution, PatchUpdateExecutionHost, Optional[str]]:
    """The unresolved host a decision applies to and how its command was sent.
    A command that may still arrive needs its own confirmation."""
    found = _unresolved_host(db, operation, system_id)
    if found is None:
        raise DirectUpdateError(
            "this host has no command with an unknown result", CODE_NOT_UNRESOLVED
        )
    execution, host = found
    delivery = (host.mutation_intent or {}).get("delivery")
    if not host_evidence_settles(delivery) and not no_queued_delivery_confirmed:
        raise DirectUpdateError(
            "this command may still be queued for delivery; confirm that it can "
            "no longer reach the host",
            CODE_DELIVERY_CONFIRMATION,
        )
    return execution, host, delivery


def _last_check(db: Session, host_id: int) -> Tuple[str, List[str]]:
    """The ``(activity, processes)`` last recorded for an unresolved host, read
    under its row lock, which the commit here releases."""
    host = _locked_host(db, host_id)
    check = (host.mutation_intent or {}).get("last_check") or {}
    db.commit()
    return check.get("state") or ACTIVITY_UNKNOWN, check.get("processes") or []


def resolve_unresolved_host(
    db: Session,
    operation: DirectPackageOperation,
    system_id: int,
    *,
    actor: User,
    actor_ip: Optional[str],
    reason: str,
    no_package_work_confirmed: bool,
    no_queued_delivery_confirmed: bool = False,
    dispatch_callable: Optional[Any] = None,
    clock: Optional[Callable[[], datetime]] = None,
) -> None:
    """An administrator's decision about a host whose command result never
    arrived. A command that may still be queued for delivery also needs the
    administrator to confirm it can no longer arrive. The host is checked next:
    running package work refuses the decision, and a host that can be read in
    full is settled from what it reports. Otherwise it is closed as failed with
    its outcome unknown. Nothing is sent to change the host, and success is never
    recorded without evidence."""
    clock = clock or datetime.utcnow
    reason = _confirmed_reason(reason, no_package_work_confirmed)
    execution, host, delivery = _resolution_target(
        db, operation, system_id, no_queued_delivery_confirmed
    )
    operation_id, plan_id, host_id = operation.id, execution.plan_id, host.id
    admin = {
        "actor_user_id": actor.id,
        "actor_username": actor.username,
        "actor_ip": actor_ip,
    }

    def record(result: str, activity: str, outcome: str) -> None:
        _stage_audit(
            db,
            operation_id,
            action=AUDIT_RESOLUTION,
            outcome=outcome,
            target_system_id=system_id,
            target_kind="patch_update_execution_host",
            target_id=str(host_id),
            context={
                "operation_id": operation_id,
                "plan_id": plan_id,
                "result": result,
                "host_check": activity,
                "delivery": delivery,
                "queued_delivery_confirmed": bool(no_queued_delivery_confirmed),
                "reason": reason[:_AUDIT_REASON_MAX],
            },
            **admin,
        )

    with _host_claim(db, system_id) as claimed:
        if not claimed:
            raise DirectUpdateError(
                "the host is being checked right now; try again",
                "host_being_checked",
            )
        host = _locked_host(db, host_id)
        if host.state != "running":
            db.rollback()
            raise DirectUpdateError(
                "this host has no command with an unknown result", CODE_NOT_UNRESOLVED
            )
        db.commit()
        system = db.query(System).filter(System.id == system_id).first()
        selected = dispatch.selected_packages_for_host(db, host.plan_host_id)
        activity, processes = (
            package_activity(db, system, dispatch_callable)
            if system is not None
            else (ACTIVITY_UNKNOWN, [])
        )
        if activity == ACTIVITY_IDLE:
            host = _locked_host(db, host_id)
            db.commit()
            if _settle_host(
                db,
                execution,
                host,
                selected,
                now=clock(),
                dispatch_callable=dispatch_callable,
                decided=True,
            ):
                record("settled_from_host", activity, "success")
                db.commit()
                flush_audit(db, operation_id)
                schedule_work(db, [plan_id])
                return
            # What stopped the settlement, which looks at the host afresh.
            activity, processes = _last_check(db, host_id)
        if activity == ACTIVITY_BUSY:
            _keep_unresolved(db, host_id, activity, processes, clock())
            record("refused_package_work_running", activity, "denied")
            db.commit()
            flush_audit(db, operation_id)
            raise DirectUpdateError(
                "package work is still running on the host ("
                + ", ".join(processes)
                + "); the host stays unresolved",
                CODE_PACKAGE_WORK_RUNNING,
            )
        host = _locked_host(db, host_id)
        if host.state != "running":
            db.rollback()
            raise DirectUpdateError(
                "the host was settled while it was being checked", CODE_NOT_UNRESOLVED
            )
        record("closed_unresolved", activity, "success")
        _close_unresolved(db, execution, host, selected, now=clock())
    schedule_work(db, [plan_id])


def _close_unresolved(
    db: Session,
    execution: PatchUpdateExecution,
    host: PatchUpdateExecutionHost,
    selected: Sequence[PatchUpdatePlanSelectedPackage],
    *,
    now: datetime,
) -> None:
    """Record a host an administrator closed without evidence: failed, with
    nothing claimed about what is installed. Commits."""
    message = (
        "Closed by an administrator without a result from the command or a "
        "reading of the host, so what is installed is unknown"
    )
    for entry in _history_entries(db, host.mutation_intent or {}):
        entry.status = "failed"
        entry.error_message = message
    dispatch.settle_interrupted_host(
        db, host, selected, succeeded=False, now=now, commit=False
    )
    host.error_details = {"code": CODE_CLOSED_UNRESOLVED, "message": message}
    _stage_settled_host(db, execution, host)
    finish_host(
        db,
        execution,
        host,
        selected,
        {
            "status": VERIFY_UNAVAILABLE,
            "command_succeeded": False,
            "interrupted": True,
            "closed_by_administrator": True,
            "missed": None,
            "message": message,
            "packages_updated": None,
            "packages_failed": None,
            "packages_unrecorded": None,
            "installed": {},
        },
    )
    # pylint: disable-next=protected-access
    dispatch._record_cve_status_for_host(db, host)


def _stage_settled_host(
    db: Session, execution: PatchUpdateExecution, host: PatchUpdateExecutionHost
) -> None:
    """The execution's host result event, for a host settled after the fact."""
    operation = _operation_of(db, _plan_of(db, execution))
    _stage_audit(
        db,
        operation.id,
        action=(
            dispatch.AUDIT_EXECUTION_HOST_SUCCEEDED
            if host.state == "succeeded"
            else dispatch.AUDIT_EXECUTION_HOST_FAILED
        ),
        outcome="success",
        actor_user_id=operation.requested_by,
        actor_username=operation.requested_username,
        actor_ip=operation.actor_ip,
        target_system_id=host.system_id_snapshot,
        target_kind="patch_update_execution_host",
        target_id=str(host.id),
        context={
            "execution_id": execution.id,
            "plan_id": execution.plan_id,
            "wave_index": host.wave_index,
            "system_id": host.system_id_snapshot,
            "system_hostname": host.system_hostname_snapshot,
            "interrupted": True,
        },
    )


def send_is_unconfirmed(result: Any) -> bool:
    """Whether a command may have reached the host without a result coming back:
    the transport says so, or the channel closed without an exit status. A
    connection that was never opened is not one of these."""
    if result.unconfirmed or result.error == dispatch.ERROR_CODE_TIMEOUT:
        return True
    return not result.error and result.exit_code == -1


def hold_unconfirmed(db: Session, host: PatchUpdateExecutionHost, result: Any) -> None:
    """Keep a host whose command result never arrived as running, and commit."""
    intent = dict(host.mutation_intent or {})
    intent.setdefault("delivery", result.transport_name)
    intent["unconfirmed"] = {
        "code": result.error or "no_exit_status",
        "at": datetime.utcnow().isoformat() + "Z",
    }
    host.mutation_intent = intent
    host.error_details = {
        "code": CODE_SEND_UNCONFIRMED,
        "message": _unconfirmed_message(intent),
        "transport": intent["delivery"],
    }
    db.commit()


def discard_history(db: Session, intent: Optional[Dict[str, Any]]) -> None:
    """Drop the history entries added for a command that was never sent."""
    ids = (intent or {}).get("history_ids") or []
    if ids:
        db.query(PackageHistory).filter(
            PackageHistory.id.in_(ids), PackageHistory.status == "running"
        ).delete(synchronize_session=False)


# -- dispatch hooks ---------------------------------------------------------------


def _blocker(code: str, message: str) -> Dict[str, str]:
    return {"code": code, "message": message}


def _authority_blockers(
    db: Session,
    system: System,
    actor_user_id: Optional[int],
    operation: Optional[DirectPackageOperation],
) -> List[Dict[str, str]]:
    """The first lack of authority among the actor and the requester."""
    people = {actor_user_id, operation.requested_by if operation else None}
    for user_id in people:
        problem = authority.user_authority_problem(db, user_id, {system.id})
        if problem is not None:
            return [_blocker("actor_authority", problem)]
    return []


def _policy_blockers(
    plan: PatchUpdatePlan,
    policy: Optional[PatchPolicy],
    selected: PatchUpdatePlanSelectedPackage,
) -> List[Dict[str, str]]:
    """How the policy that applies now differs from the one confirmed."""
    if policy is None or policy.id != plan.policy_id or not policy.enabled:
        return [
            _blocker(
                "policy_changed",
                "the policy the request was made under no longer applies to this host",
            )
        ]
    frozen = plan.policy_snapshot or {}
    blockers: List[Dict[str, str]] = []
    changed = [
        f
        for f in _GOVERNANCE_FIELDS
        if f != "required_approvals" or policy.requires_approval
        if getattr(policy, f) != frozen.get(f)
    ]
    if changed:
        blockers.append(
            _blocker(
                "policy_changed",
                "the patch policy changed since the request ("
                + ", ".join(changed)
                + ")",
            )
        )
    problem = remediation.policy_scope_problem(
        policy.scope_kind, policy.scope_packages, selected.package_name
    )
    if problem is not None:
        blockers.append(_blocker("policy_changed", problem))
    return blockers


def _confirmed_security_only(
    plan: PatchUpdatePlan, system: System, policy: Optional[PatchPolicy]
) -> bool:
    """Whether the confirmation or the current policy limits a host to security
    updates."""
    confirmed = (plan.request_snapshot[SCOPE_KIND].get("hosts") or {}).get(
        str(system.id)
    ) or {}
    return bool(confirmed.get("security_only")) or bool(
        policy is not None and policy.scope_kind == "security_only"
    )


def _package_state(
    db: Session, system: System, selected: PatchUpdatePlanSelectedPackage
) -> Tuple[List[Package], List[Tuple[PackageUpdate, Package]]]:
    """The stored packages of a frozen row's name, and their pending updates."""
    rows = (
        db.query(Package)
        .filter(Package.system_id == system.id, Package.name == selected.package_name)
        .all()
    )
    pending = (
        db.query(PackageUpdate, Package)
        .join(Package, Package.id == PackageUpdate.package_id)
        .filter(
            PackageUpdate.system_id == system.id, Package.name == selected.package_name
        )
        .all()
    )
    return rows, pending


def _build_blockers(
    approved: Sequence[Dict[str, Any]],
    rows: Sequence[Package],
    pending: Sequence[Tuple[PackageUpdate, Package]],
    security_only: bool,
) -> Tuple[List[Dict[str, str]], bool]:
    """Blockers for the approved builds, and whether a security-limited one is no
    longer classified as security."""
    blockers: List[Dict[str, str]] = []
    unclassified = False
    for build in approved:
        arch = build["installed_architecture"]
        label = f" for {arch}" if arch else ""
        matching = [p for p in rows if arch is None or p.architecture == arch]
        if not any(
            builds.installed_revision(p) == build["installed_version"] for p in matching
        ):
            blockers.append(
                _blocker(
                    "installed_version_changed",
                    f"the installed version{label} is no longer the one the request "
                    "started from",
                )
            )
        kinds = {
            upd.update_type
            for upd, pkg in pending
            if pkg in matching
            and builds.offered_revision(upd, pkg) == build["target_version"]
        }
        if not kinds:
            blockers.append(
                _blocker(
                    "candidate_changed",
                    f"the requested revision is no longer the pending update{label}",
                )
            )
        elif security_only and "security" not in kinds:
            unclassified = True
    return blockers, unclassified


def _architecture_blockers(
    approved: Sequence[Dict[str, Any]],
    pending: Sequence[Tuple[PackageUpdate, Package]],
) -> List[Dict[str, str]]:
    """Pending builds of architectures the request did not include."""
    arches = {b["installed_architecture"] for b in approved}
    if None in arches:
        return []
    return [
        _blocker(
            "architecture_added",
            f"an update for the {arch or 'unnamed'} build is now pending that "
            "the request did not include",
        )
        for arch in sorted({pkg.architecture or "" for _u, pkg in pending} - arches)
    ]


def _advisory_blockers(
    db: Session,
    system: System,
    selected: PatchUpdatePlanSelectedPackage,
    readings: Optional[Dict[str, Any]],
) -> List[Dict[str, str]]:
    """Whether an advisory still selects a security-limited row's revision."""
    readings = {} if readings is None else readings
    if "advisories" not in readings:
        readings["advisories"] = plans.security_selection(db, system.id)
    advisory, reason = _selecting_advisory(
        readings["advisories"].get(selected.package_name),
        selected.available_version_snapshot,
    )
    if advisory is not None:
        return []
    return [
        _blocker(
            "advisory_changed",
            "the update is limited to security updates and no advisory "
            f"selects the requested revision any more: {reason}",
        )
    ]


def revalidate_row(
    db: Session,
    system: System,
    selected: PatchUpdatePlanSelectedPackage,
    actor_user_id: Optional[int],
    readings: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, str]]:
    """Blockers for a frozen row, from state as it is now. Called before
    dispatch, whoever drives the execution, and again after the host has been
    read. ``readings`` carries what the rows of one such check share."""
    db.expire_all()
    plan = (
        db.query(PatchUpdatePlan)
        .join(PatchUpdatePlanHost, PatchUpdatePlanHost.plan_id == PatchUpdatePlan.id)
        .filter(PatchUpdatePlanHost.id == selected.plan_host_id)
        .first()
    )
    if plan is None:
        return [_blocker("plan_gone", "the plan no longer exists")]
    operation = get_operation_row(db, plan.request_snapshot[SCOPE_KIND]["operation_id"])
    blockers = _authority_blockers(db, system, actor_user_id, operation)
    try:
        policy, _kind = patch_policy_service.resolve_effective_policy(db, system.id)
    except patch_policy_service.EffectivePolicyConflict:
        policy = None
    blockers += _policy_blockers(plan, policy, selected)
    security_only = _confirmed_security_only(plan, system, policy)
    rows, pending = _package_state(db, system, selected)
    if any(p.is_held for p in rows):
        blockers.append(
            _blocker("held_package", "the package was held after the request")
        )
    approved = builds.of_row(selected)
    found, unclassified = _build_blockers(approved, rows, pending, security_only)
    blockers += found
    blockers += _architecture_blockers(approved, pending)
    if unclassified:
        blockers.append(
            _blocker(
                "classification_changed",
                "the update is limited to security updates and the requested "
                "revision is no longer classified as one",
            )
        )
    elif security_only and not any(b["code"] == "candidate_changed" for b in blockers):
        blockers += _advisory_blockers(db, system, selected, readings)
    return blockers


@contextlib.contextmanager
def host_guard(db: Session, execution_host: PatchUpdateExecutionHost) -> Iterator[bool]:
    """Yields False when other package work holds a direct update host."""
    selected = dispatch.selected_packages_for_host(db, execution_host.plan_host_id)
    system_id = execution_host.system_id_snapshot
    if not selected or not _is_direct_row(selected[0]) or system_id is None:
        yield True
        return
    lock = _host_worklock(system_id)
    if not lock.acquire(blocking=False):
        yield False
        return
    try:
        with _host_claim(db, system_id) as claimed:
            yield claimed
    finally:
        lock.release()


def dispatch_deferral(
    db: Session,
    execution: PatchUpdateExecution,
    selected: Sequence[PatchUpdatePlanSelectedPackage],
    *,
    now: datetime,
) -> Optional[Dict[str, Any]]:
    """Why a claimed direct update host must stay pending, or ``None``."""
    if not selected or not _is_direct_row(selected[0]):
        return None
    plan = (
        db.query(PatchUpdatePlan)
        .filter(PatchUpdatePlan.id == execution.plan_id)
        .populate_existing()
        .first()
    )
    return window_problem(db, plan, now=now)


def _opening_judgement(
    db: Session, window_ids: Sequence[Optional[int]]
) -> Callable[[datetime], Optional[str]]:
    """Read the windows now and return a judgement of a moment against them
    that reads nothing more: the window that is not open then, or ``None``. A
    window that cannot be read or evaluated is never open."""
    read: List[Tuple[str, Optional[Dict[str, Any]]]] = []
    for window_id in dict.fromkeys(i for i in window_ids if i is not None):
        window = (
            db.query(MaintenanceWindow)
            .filter(MaintenanceWindow.id == window_id)
            .populate_existing()
            .first()
        )
        schedule = (
            patch_reboot_service.parse_window_schedule(window.schedule)
            if window is not None and window.enabled
            else None
        )
        read.append((window.name if window is not None else str(window_id), schedule))

    def judge(moment: datetime) -> Optional[str]:
        for name, schedule in read:
            # pylint: disable-next=protected-access
            if schedule is None or remediation._open_now(schedule, moment) is None:
                return name
        return None

    return judge


def command_window_gate(
    db: Session,
    execution: PatchUpdateExecution,
    selected: Sequence[PatchUpdatePlanSelectedPackage],
) -> Callable[[datetime], Optional[Dict[str, Any]]]:
    """The maintenance windows of a package command, judged at the instant it is
    written, after everything else has been checked and committed."""
    if not selected or not _is_direct_row(selected[0]):
        return lambda _moment: None
    plan = _plan_of(db, execution)
    judge = _opening_judgement(
        db,
        [
            (plan.policy_snapshot or {}).get("maintenance_window_id"),
            plan.maintenance_window_id,
        ],
    )

    def closed(moment: datetime) -> Optional[Dict[str, Any]]:
        name = judge(moment)
        if name is None:
            return None
        return {
            "code": "window_closed",
            "message": f"the maintenance window {name} closed before the command "
            "was sent",
        }

    return closed


def reboot_window_gate(
    db: Session, execution: PatchUpdateExecution
) -> Callable[[datetime], Optional[Dict[str, Any]]]:
    """The confirmed reboot window, judged at the instant the reboot is sent."""
    plan = _plan_of(db, execution)
    if not is_direct_plan(plan):
        return lambda _moment: None
    frozen = (plan.request_snapshot[SCOPE_KIND].get("windows") or {}).get("reboot")
    judge = _opening_judgement(db, [(frozen or {}).get("id")])

    def closed(moment: datetime) -> Optional[Dict[str, Any]]:
        name = judge(moment)
        if frozen is not None and name is None:
            return None
        return {
            "code": "reboot_window_closed",
            "message": "the reboot window closed before the reboot was sent",
        }

    return closed


def prepare_history(
    db: Session,
    execution: PatchUpdateExecution,
    system: System,
    selected: Sequence[PatchUpdatePlanSelectedPackage],
) -> List[int]:
    """Add a running history entry for each build about to be submitted. The
    caller commits them together with the mutation intent."""
    requester = _requester_id(db, execution)
    entries: List[PackageHistory] = []
    for sp in selected:
        for build in builds.of_row(sp):
            query = db.query(Package).filter(
                Package.system_id == system.id, Package.name == sp.package_name
            )
            if build["installed_architecture"]:
                query = query.filter(
                    Package.architecture == build["installed_architecture"]
                )
            package = query.order_by(Package.id).first()
            if package is None:
                continue
            entry = PackageHistory(
                package_id=package.id,
                system_id=system.id,
                operation="update",
                old_version=build["installed_version"],
                new_version=build["target_version"],
                status="running",
                performed_at=datetime.utcnow(),
                performed_by=requester,
            )
            db.add(entry)
            entries.append(entry)
    db.flush()
    return [e.id for e in entries]


def observe(db: Session, system: System) -> Optional[builds.Observed]:
    """Installed revisions by name and architecture as the host reports them
    now, or ``None``."""
    service = PackageService(db)
    try:
        # pylint: disable=protected-access
        manager = service._get_pkg_manager(system)
        with transport_control.watchdog(
            transport_control.PROBE_SECONDS + 30,
            service.ssh_service.close_all_connections,
        ):
            packages = service._observe_installed_packages(
                system.id, manager, service._get_commands(manager)
            )
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.warning(
            "package listing for system %s failed: %s", system.id, type(exc).__name__
        )
        return None
    return None if packages is None else builds.observed(packages)


def package_activity(
    db: Session, system: System, dispatch_callable: Optional[Any] = None
) -> Tuple[str, List[str]]:
    """Whether the host's process table shows package work in progress:
    ``idle``, ``busy`` with the processes found, or ``unknown`` when it could
    not be read in full."""
    run = dispatch_callable or (
        lambda host, cmd: dispatch.default_dispatch(db, host, cmd)
    )
    try:
        with transport_control.controlled(transport_control.PROBE_SECONDS):
            result = run(system, list(PACKAGE_ACTIVITY_ARGV))
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.warning(
            "process listing for system %s failed: %s", system.id, type(exc).__name__
        )
        return ACTIVITY_UNKNOWN, []
    lines = [line.strip() for line in (result.stdout or "").splitlines()]
    lines = [line for line in lines if line]
    if result.error or result.exit_code != 0 or lines[-1:] != [_ACTIVITY_END]:
        return ACTIVITY_UNKNOWN, []
    processes = lines[:-1][:_ACTIVITY_PROCESSES_MAX]
    return (ACTIVITY_BUSY if processes else ACTIVITY_IDLE), processes


def _rescan(db: Session, system_id: int) -> None:
    """Bring the stored inventory up to what the host holds now. The package
    metadata is refreshed too: a cached listing cannot vouch for repository
    candidates, and would block the next security-only update of the host."""
    service = PackageService(db)
    try:
        with transport_control.watchdog(
            transport_control.SCAN_SECONDS,
            service.ssh_service.close_all_connections,
        ):
            service.scan_packages(system_id, refresh=True)
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.warning(
            "post-update scan of system %s failed: %s", system_id, type(exc).__name__
        )


def _reboot_need(
    db: Session,
    execution: PatchUpdateExecution,
    system: System,
    selected: Sequence[PatchUpdatePlanSelectedPackage],
    versions_before: Optional[builds.Observed],
    versions_after: Optional[builds.Observed],
) -> Optional[Dict[str, Any]]:
    """Ask a changed host whether it needs a reboot, where the reboot queue will
    not. Reads the host, so it runs before the results are written."""
    reached = versions_after is not None and not builds.lagging(
        selected, versions_after
    )
    if versions_after is None:
        changed = True
    elif versions_before is None:
        changed = reached
    else:
        changed = any(
            name in versions_after and versions_after[name] != version
            for name, version in versions_before.items()
        )
    queued = (execution.policy_snapshot or {}).get("reboot_policy") == "if_required"
    if not changed or (reached and queued):
        return None
    service = PackageService(db)
    with transport_control.watchdog(
        transport_control.PROBE_SECONDS,
        service.ssh_service.close_all_connections,
    ):
        # pylint: disable-next=protected-access
        return service._collect_reboot_evidence(system)


def verify_host(
    db: Session,
    execution: PatchUpdateExecution,
    system: System,
    selected: Sequence[PatchUpdatePlanSelectedPackage],
    history_ids: List[int],
    versions_before: Optional[builds.Observed],
    result: Any,
) -> Dict[str, Any]:
    """Settle history from the command result and the host's own readings, and
    rescan the inventory. After a command that ran, the settled history is left
    for :func:`finish_host` to commit with the host's result."""
    if result.error or result.exit_code != 0:
        service = PackageService(db)
        entries = _history_entries(db, {"history_ids": history_ids})
        # pylint: disable=protected-access
        message = service._fail_history_entries(
            entries,
            "Update failed",
            {
                "stderr": result.stderr,
                "error_message": result.error,
                "exit_code": result.exit_code,
            },
        )
        return {
            "status": VERIFY_NOT_RUN,
            "command_succeeded": False,
            "message": f"Update failed: {message}"[:2000],
            "packages_updated": 0,
            # A command that never returned an exit status measured nothing.
            "packages_failed": None if result.error else len(entries),
            "packages_unrecorded": None,
        }
    system_id = system.id
    _rescan(db, system_id)
    versions_after = observe(db, system)
    reboot_evidence = _reboot_need(
        db, execution, system, selected, versions_before, versions_after
    )
    verification = _judge(
        db, system_id, selected, history_ids, versions_before, versions_after
    )
    if reboot_evidence is not None:
        verification["reboot_evidence"] = reboot_evidence
    return verification


def _judge(
    db: Session,
    system_id: int,
    selected: Sequence[PatchUpdatePlanSelectedPackage],
    history_ids: List[int],
    versions_before: Optional[builds.Observed],
    versions_after: Optional[builds.Observed],
) -> Dict[str, Any]:
    """What the readings show happened, applied to history and inventory in the
    caller's transaction. Each approved architecture is judged on its own."""
    service = PackageService(db)
    entries = _history_entries(db, {"history_ids": history_ids})
    names = [e.package.name for e in entries]
    completed, failed = builds.settle_history(
        entries, selected, versions_before, versions_after
    )
    attributable = versions_before is not None and versions_after is not None
    unrecorded = (
        builds.unapproved_changes(selected, versions_before, versions_after)
        if attributable
        else None
    )
    installed: Dict[str, Optional[str]] = {}
    missed: Optional[List[str]] = None
    behind: Dict[str, List[Dict[str, Any]]] = {}
    if versions_after is not None:
        installed = {
            sp.package_name: builds.reported_version(sp, versions_after)
            for sp in selected
        }
        behind = builds.lagging(selected, versions_after)
        missed = sorted(behind)
    db.flush()
    # pylint: disable-next=protected-access
    service._cleanup_applied_updates(system_id, names)
    if missed == []:
        system = db.query(System).filter(System.id == system_id).first()
        system.last_successful_update = datetime.utcnow()
    message = None
    if missed is None:
        status = VERIFY_UNAVAILABLE
        message = (
            "The installed versions could not be read after the command, so the "
            "update is not confirmed"
        )
    elif missed:
        total = sum(len(builds.of_row(sp)) for sp in selected)
        reached = total - sum(len(b) for b in behind.values())
        status = VERIFY_PARTIAL if reached else VERIFY_FAILED
        described = builds.describe_lagging(selected, versions_after)
        message = (
            "The command succeeded, but these packages are not at the confirmed "
            f"version: {', '.join(described[:20])}"
        )
    elif not attributable:
        status = VERIFY_UNAVAILABLE
    else:
        status = VERIFY_PASSED
    return {
        "status": status,
        "command_succeeded": True,
        "missed": missed,
        "message": message,
        "packages_updated": completed,
        "packages_failed": failed,
        "packages_unrecorded": unrecorded,
        "installed": installed,
    }


def verification_failure(
    verification: Dict[str, Any],
) -> Optional[Tuple[str, str]]:
    """``(code, message)`` when a command that exited cleanly must still fail
    its host: a confirmed version was not reached, or nothing could prove it
    was."""
    if not verification.get("command_succeeded"):
        return None
    missed = verification.get("missed")
    if missed is None:
        return CODE_UNVERIFIED, verification["message"]
    if missed:
        return CODE_VERSION_NOT_REACHED, verification["message"]
    return None


def finish_host(
    db: Session,
    execution: PatchUpdateExecution,
    execution_host: PatchUpdateExecutionHost,
    selected: Sequence[PatchUpdatePlanSelectedPackage],
    verification: Dict[str, Any],
) -> None:
    """Record verification and the host's ``package.update`` outcome, and commit
    them with the host's result and anything else already in the transaction."""
    installed = verification.get("installed") or {}
    missed = set(verification.get("missed") or [])
    for row in db.query(PatchUpdateExecutionHostPackage).filter(
        PatchUpdateExecutionHostPackage.execution_host_id == execution_host.id
    ):
        if verification["status"] == VERIFY_NOT_RUN:
            continue
        observed = installed.get(row.package_name)
        row.installed_version_after = observed
        if row.package_name in missed:
            row.outcome, row.error_code = "failed", CODE_VERSION_NOT_REACHED
        elif observed is None:
            row.outcome, row.error_code = "unknown", CODE_UNVERIFIED
    operation_id = _stage_package_update(
        db, execution, execution_host, selected, verification, None
    )
    execution_host.error_details = {
        **(execution_host.error_details or {}),
        SCOPE_KIND: verification,
    }
    db.commit()
    flush_audit(db, operation_id)
    if verification["status"] in (VERIFY_FAILED, VERIFY_PARTIAL, VERIFY_UNAVAILABLE):
        notification_events.emit_package_verification_problem(
            db,
            execution_id=execution.id,
            system_id=execution_host.system_id_snapshot,
            system_hostname=execution_host.system_hostname_snapshot,
            status=verification["status"],
        )


def refuse_host(
    db: Session,
    execution: PatchUpdateExecution,
    execution_host: PatchUpdateExecutionHost,
    selected: Sequence[PatchUpdatePlanSelectedPackage],
    failures: List[Dict[str, Any]],
) -> None:
    """Commit a host refused before any change together with its
    ``package.update`` outcome."""
    reasons = "; ".join(
        f"{f['package']}: {b['message']}" for f in failures for b in f["blockers"]
    )
    operation_id = _stage_package_update(
        db,
        execution,
        execution_host,
        selected,
        {
            "status": VERIFY_NOT_RUN,
            "message": f"Nothing was installed: {reasons}",
            "packages_failed": len(selected),
        },
        "denied",
    )
    db.commit()
    flush_audit(db, operation_id)


def _requester_id(db: Session, execution: PatchUpdateExecution) -> Optional[int]:
    plan = (
        db.query(PatchUpdatePlan)
        .filter(PatchUpdatePlan.id == execution.plan_id)
        .first()
    )
    return plan.created_by if plan is not None else execution.started_by


def _history_entries(db: Session, intent: Dict[str, Any]) -> List[PackageHistory]:
    ids = intent.get("history_ids") or []
    if not ids:
        return []
    return (
        db.query(PackageHistory)
        .filter(PackageHistory.id.in_(ids))
        .order_by(PackageHistory.id)
        .all()
    )


def classify_package_update(
    result: Dict[str, Any],
) -> Optional[Tuple[str, Dict[str, Any]]]:
    """Classify one host's update result into a ``package.update`` outcome.

    Returns ``(outcome, context_fields)``, or ``None`` when the request did no
    work and therefore owns no event.

    The outcome follows what verification proved, not the transport exit code.
    Only a run whose attempted packages all moved to their new version is a
    success, and a version change the history had no row for still counts as an
    update because it is read from the before and after host readings. A run with
    some packages unmoved is ``partial``, including when the version change that
    was verified is one the history had no row for. A request with nothing to
    apply is a ``no_change`` only when the host was left alone or the readings
    taken before and after the command prove nothing moved; when either reading
    is missing the result is ``unverified`` and is never reported as a success.

    A count the service did not measure is ``None`` rather than ``0``: a command
    that exited nonzero says nothing reliable about how many packages changed.
    """
    status = result.get("status")
    if status == "already_running":
        return None

    def _count(key: str) -> Optional[int]:
        value = result.get(key)
        return int(value) if value is not None else None

    if status != "success":
        reason = redact_text(str(result.get("message") or "Update failed"))
        return "failure", {
            "result": "failed",
            "packages_updated": None,
            "packages_skipped": _count("packages_skipped"),
            "packages_failed": _count("packages_failed"),
            "packages_unrecorded": None,
            "reason": reason[:_AUDIT_REASON_MAX],
        }

    failed = _count("packages_failed")
    base: Dict[str, Any] = {"packages_skipped": _count("packages_skipped") or 0}

    if result.get("verification") == "unavailable":
        # Host evidence from this operation was missing, so no version outcome
        # is asserted: counts that need it stay unknown rather than zero.
        return "failure", {
            **base,
            "result": "unverified",
            "packages_updated": None,
            "packages_failed": failed,
            "packages_unrecorded": None,
        }

    updated = _count("packages_updated") or 0
    unrecorded = _count("packages_unrecorded") or 0
    fields: Dict[str, Any] = {
        **base,
        "packages_updated": updated,
        "packages_failed": failed or 0,
        "packages_unrecorded": unrecorded,
    }

    if (failed or 0) > 0:
        # A verified change next to a tracked failure is a partial result.
        fields["result"] = "partial" if updated + unrecorded > 0 else "failed"
        return "failure", fields
    if updated + unrecorded > 0:
        fields["result"] = "updated"
        return "success", fields
    fields["result"] = "no_change"
    return "success", fields


def _result_fields(verification: Dict[str, Any], succeeded: bool) -> Dict[str, Any]:
    """Verification in the shape of the update response."""
    out: Dict[str, Any] = {
        "status": "success" if succeeded else "error",
        "message": verification.get("message"),
        "packages_updated": verification.get("packages_updated", 0),
        "packages_failed": verification.get("packages_failed"),
    }
    if succeeded:
        out["packages_unrecorded"] = verification.get("packages_unrecorded")
        out["verification"] = _verification_label(verification)
    return out


def _verification_label(verification: Dict[str, Any]) -> str:
    if verification.get("status") == VERIFY_UNAVAILABLE:
        return "unavailable"
    return "complete"


def _stage_package_update(
    db: Session,
    execution: PatchUpdateExecution,
    execution_host: PatchUpdateExecutionHost,
    selected: Sequence[PatchUpdatePlanSelectedPackage],
    verification: Dict[str, Any],
    outcome_override: Optional[str],
) -> int:
    """Stage the host's ``package.update`` outcome and return the operation id."""
    plan = (
        db.query(PatchUpdatePlan)
        .filter(PatchUpdatePlan.id == execution.plan_id)
        .first()
    )
    operation = get_operation_row(db, plan.request_snapshot[SCOPE_KIND]["operation_id"])
    host = _operation_host(operation, execution_host.system_id_snapshot)
    # A command that exited cleanly is judged on what verification counted.
    succeeded = outcome_override is None and bool(
        verification.get("command_succeeded") or execution_host.state == "succeeded"
    )
    result = _result_fields(verification, succeeded)
    result["packages_skipped"] = _held_count(host)
    classified = classify_package_update(result)
    if classified is None:
        return operation.id
    outcome, fields = classified
    names = operation.request.get("package_names")
    _stage_audit(
        db,
        operation.id,
        action="package.update",
        outcome=outcome_override or outcome,
        actor_user_id=operation.requested_by,
        actor_username=operation.requested_username,
        actor_ip=operation.actor_ip,
        target_system_id=execution_host.system_id_snapshot,
        target_kind="system",
        target_id=str(execution_host.system_id_snapshot),
        context={
            "hostname": execution_host.system_hostname_snapshot,
            "package_names": names[:_AUDIT_PACKAGE_NAMES_MAX] if names else None,
            "package_count": len(names) if names else 0,
            "operation_id": operation.id,
            "plan_id": plan.id,
            "execution_id": execution.id,
            "selected_packages": [sp.package_name for sp in selected][
                :_AUDIT_PACKAGE_NAMES_MAX
            ],
            **fields,
        },
    )
    return operation.id


def is_direct_execution(db: Session, execution: PatchUpdateExecution) -> bool:
    return is_direct_plan(_plan_of(db, execution))


def _plan_of(db: Session, execution: PatchUpdateExecution) -> Optional[PatchUpdatePlan]:
    return (
        db.query(PatchUpdatePlan)
        .filter(PatchUpdatePlan.id == execution.plan_id)
        .first()
    )


def _operation_of(
    db: Session, plan: Optional[PatchUpdatePlan]
) -> Optional[DirectPackageOperation]:
    if not is_direct_plan(plan):
        return None
    return get_operation_row(db, plan.request_snapshot[SCOPE_KIND]["operation_id"])


# -- concurrency ------------------------------------------------------------------


def _in_flight(db: Session, operation: DirectPackageOperation) -> int:
    """Hosts of one operation that are being updated or rebooted now."""
    runs = db.query(PatchUpdateExecution.id).filter(
        PatchUpdateExecution.plan_id.in_(list(operation.plan_ids))
    )
    updating = (
        db.query(PatchUpdateExecutionHost.id)
        .filter(
            PatchUpdateExecutionHost.execution_id.in_(runs),
            PatchUpdateExecutionHost.state == "running",
        )
        .count()
    )
    rebooting = (
        db.query(PatchUpdateExecutionReboot.id)
        .filter(
            PatchUpdateExecutionReboot.execution_id.in_(runs),
            PatchUpdateExecutionReboot.state.in_(("rebooting", "verifying")),
        )
        .count()
    )
    return updating + rebooting


def _capacity_message(operation: DirectPackageOperation) -> str:
    return (
        f"At most {operation.request['max_parallel']} host(s) of this request are "
        "updated or rebooted at the same time. Waiting for one of them to finish; "
        "a sent reboot finishes when it is verified."
    )


def capacity_hold(
    db: Session, execution: PatchUpdateExecution
) -> Optional[Dict[str, Any]]:
    """Why a direct update has no room for another host, or ``None``.

    The operation row stays locked until the caller's transaction ends, so the
    answer holds for a claim made in that transaction, whichever of the
    operation's plans the other claimants belong to."""
    operation = _operation_of(db, _plan_of(db, execution))
    if operation is None:
        return None
    operation = (
        db.query(DirectPackageOperation)
        .filter(DirectPackageOperation.id == operation.id)
        .with_for_update(key_share=True)
        .populate_existing()
        .one()
    )
    if _in_flight(db, operation) < operation.request["max_parallel"]:
        return None
    return {"code": CODE_AT_CAPACITY, "message": _capacity_message(operation)}


# -- reboots ----------------------------------------------------------------------


def reboot_window_change(
    db: Session, row: PatchUpdateExecutionReboot, window: MaintenanceWindow
) -> Optional[str]:
    """Why a direct update may not schedule against this reboot window."""
    plan = (
        db.query(PatchUpdatePlan)
        .filter(PatchUpdatePlan.id == row.plan_id_snapshot)
        .first()
    )
    if not is_direct_plan(plan):
        return None
    frozen = (plan.request_snapshot[SCOPE_KIND].get("windows") or {}).get("reboot")
    if frozen is None or window_definition(db, window.id) != frozen:
        return "the reboot window changed since the request was confirmed"
    return None


def _sender_hold(
    db: Session,
    execution: PatchUpdateExecution,
    system_id: int,
    sender_user_id: int,
) -> Optional[Dict[str, Any]]:
    """Whether the sender and the requester still have authority over a host."""
    for user_id in (sender_user_id, _requester_id(db, execution)):
        problem = authority.user_authority_problem(db, user_id, {system_id})
        if problem is not None:
            return _blocker("actor_authority", problem)
    return None


def _host_reboot_hold(
    db: Session, plan: PatchUpdatePlan, system_id: int
) -> Optional[Dict[str, Any]]:
    """Whether a host's unresolved package work or its present policy forbids the
    reboot."""
    frozen_policy = plan.policy_snapshot or {}
    if unresolved_send(db, system_id):
        return _blocker(
            "package_work_unresolved",
            "a package command sent to this host has no result yet, so the "
            "host is not rebooted",
        )
    try:
        policy, _kind = patch_policy_service.resolve_effective_policy(db, system_id)
    except patch_policy_service.EffectivePolicyConflict:
        policy = None
    if (
        policy is None
        or policy.id != plan.policy_id
        or not policy.enabled
        or policy.reboot_policy != frozen_policy.get("reboot_policy")
        or policy.reboot_window_id != frozen_policy.get("reboot_window_id")
    ):
        return _blocker(
            "reboot_policy_changed",
            "the patch policy that authorized this reboot changed or no "
            "longer applies, so it is not sent",
        )
    return None


def _reboot_window_hold(
    db: Session, plan: PatchUpdatePlan, now: datetime
) -> Optional[Dict[str, Any]]:
    """Whether the confirmed reboot window forbids sending at ``now``."""
    frozen = (plan.request_snapshot[SCOPE_KIND].get("windows") or {}).get("reboot")
    if frozen is None:
        return _blocker(
            "reboot_window_unset", "no reboot window was confirmed for this update"
        )
    decision = remediation.window_decision(db, frozen["id"], now=now)
    if decision["state"] != "open":
        return _blocker("reboot_window_" + decision["state"], decision["message"])
    if window_definition(db, frozen["id"]) != frozen:
        return _blocker(
            "reboot_window_changed",
            "the reboot window changed since the request was confirmed, so the "
            "reboot is not sent",
        )
    return None


def reboot_hold(
    db: Session,
    execution: PatchUpdateExecution,
    row: PatchUpdateExecutionReboot,
    *,
    now: datetime,
    sender_user_id: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Why a direct update's reboot may not be sent now, or ``None``.

    The confirmed policy authorizes the reboot only while it still applies
    unchanged, and only inside the confirmed reboot window while that window is
    enabled, open and defined as it was confirmed."""
    plan = _plan_of(db, execution)
    if not is_direct_plan(plan):
        return None
    if sender_user_id is not None and row.system_id_snapshot is not None:
        hold = _sender_hold(db, execution, row.system_id_snapshot, sender_user_id)
        if hold is not None:
            return hold
    if row.system_id_snapshot is not None:
        hold = _host_reboot_hold(db, plan, row.system_id_snapshot)
        if hold is not None:
            return hold
    return _reboot_window_hold(db, plan, now)


def reboots_verified(db: Session, execution: PatchUpdateExecution) -> None:
    """Continue a run that was waiting on the reboots just verified."""
    if execution.state != executions.EXECUTION_STATE_RUNNING:
        return
    operation = _operation_of(db, _plan_of(db, execution))
    if operation is not None:
        schedule_work(db, list(operation.plan_ids))


def stage_reboot_audit(
    db: Session,
    execution: PatchUpdateExecution,
    before: Dict[int, Tuple[str, str]],
    actor: Optional[Dict[str, Any]],
) -> Optional[int]:
    """Stage an audit event, in the reconcile transaction, for every reboot row
    a direct update's reconcile created or changed. ``before`` maps row ids to
    their earlier state and decision. Returns the operation id, or ``None`` for
    an execution that is not a direct update."""
    operation = _operation_of(db, _plan_of(db, execution))
    if operation is None:
        return None
    who = (
        actor
        if actor and actor.get("actor_user_id")
        else {
            "actor_user_id": operation.requested_by,
            "actor_username": operation.requested_username,
            "actor_ip": operation.actor_ip,
        }
    )
    db.flush()
    for row in db.query(PatchUpdateExecutionReboot).filter(
        PatchUpdateExecutionReboot.execution_id == execution.id
    ):
        earlier = before.get(row.id)
        # A reconcile never changes a sent row: dispatch and verification
        # audit those.
        if earlier == (row.state, row.decision_code) or (
            patch_reboot_service.reboot_was_sent(row)
        ):
            continue
        events: List[str] = []
        extra: Dict[str, Any] = {"operation_id": operation.id}
        if earlier is None:
            if row.state in ("pending", "scheduled"):
                events.append(patch_reboot_service.AUDIT_REBOOT_QUEUED)
            if row.state == "scheduled":
                events.append(patch_reboot_service.AUDIT_REBOOT_SCHEDULED)
            if row.state == "skipped":
                events.append(patch_reboot_service.AUDIT_REBOOT_SKIPPED)
        else:
            extra.update(previous_state=earlier[0], previous_decision_code=earlier[1])
            events.append(
                patch_reboot_service.AUDIT_REBOOT_SCHEDULED
                if row.state == "scheduled" and earlier[0] != "scheduled"
                else AUDIT_REBOOT_RECONCILED
            )
        for action in events:
            _stage_audit(
                db,
                operation.id,
                **patch_reboot_service.reboot_audit_event(
                    action=action, row=row, extra=extra, **who
                ),
            )
    return operation.id


def notify_queued_reboot(
    db: Session, execution: PatchUpdateExecution, row: PatchUpdateExecutionReboot
) -> None:
    """Tell operators that a direct update left a reboot waiting for them."""
    plan = (
        db.query(PatchUpdatePlan)
        .filter(PatchUpdatePlan.id == execution.plan_id)
        .first()
    )
    if plan is None or SCOPE_KIND not in (plan.request_snapshot or {}):
        return
    notification_events.emit_patch_reboot_required(
        db,
        execution_id=execution.id,
        system_id=row.system_id_snapshot,
        system_hostname=row.system_hostname_snapshot,
        evidence_unknown=row.decision_code
        == patch_reboot_service.REBOOT_DECISION_EVIDENCE_UNKNOWN,
    )


def _operation_host(
    operation: DirectPackageOperation, system_id: Optional[int]
) -> Dict[str, Any]:
    for host in operation.hosts or []:
        if host["system_id"] == system_id:
            return host
    return {"packages": []}


def _held_count(host: Dict[str, Any]) -> int:
    return sum(1 for p in host.get("packages") or [] if p["state"] == PACKAGE_HELD)


# -- operation record -------------------------------------------------------------


def get_operation_row(
    db: Session, operation_id: Optional[int]
) -> Optional[DirectPackageOperation]:
    if operation_id is None:
        return None
    return (
        db.query(DirectPackageOperation)
        .filter(DirectPackageOperation.id == operation_id)
        .first()
    )


def operation_system_ids(operation: DirectPackageOperation) -> Set[int]:
    return set(operation.request.get("system_ids") or [])


def _action(code: str, message: str) -> Dict[str, str]:
    return {"code": code, "message": message}


def _reboot_fields(
    row: PatchUpdateExecutionReboot, details: Dict[str, Any]
) -> Dict[str, Any]:
    return {
        "state": row.state,
        "decision_code": row.decision_code,
        "policy": row.reboot_policy_snapshot,
        "reboot_required": row.reboot_required_fact,
        "evidence": details.get("reboot_evidence"),
        # A time left on a row that no longer needs a reboot is not shown.
        "scheduled_for_at": (
            None
            if row.state in ("not_required", "skipped")
            else _iso(row.scheduled_for_at)
        ),
        "sent_at": _iso(row.started_at),
        "verified_at": _iso(row.verified_at),
    }


def _pending_reboot_action(
    unknown: bool, scheduling: Optional[str], queue: str, rings: str
) -> Dict[str, str]:
    if unknown:
        return _action(
            "resolve_reboot_evidence",
            "Whether the host needs a reboot is unknown, so none is scheduled. Fix "
            f"why it cannot answer, then re-check its evidence in {queue}.{rings}",
        )
    if scheduling == "window_unset":
        return _action(
            "reboot_window_unset",
            "A reboot is needed and the policy has no reboot window, so Praxis "
            "does not send it. Reboot the host through your change process, then "
            f"reconcile {queue}.{rings}",
        )
    if scheduling == "window_changed":
        return _action(
            "reboot_window_changed",
            "The reboot window changed since the request was confirmed, so Praxis "
            f"does not send this reboot. Handle it through your change process.{rings}",
        )
    return _action(
        "reboot_pending",
        "A reboot is pending and not scheduled. Check the reboot window, then "
        f"reconcile {queue}.{rings}",
    )


def _scheduled_reboot_action(
    hold: Optional[Dict[str, Any]], queue: str, rings: str
) -> Dict[str, str]:
    if hold is not None:
        return _action(
            hold["code"], f"The reboot is not sent now: {hold['message']}.{rings}"
        )
    return _action(
        "dispatch_reboot",
        "Praxis sends this reboot once the scheduled time is reached, while the "
        f"reboot window is open. It can be changed in {queue}.{rings}",
    )


def _failed_reboot_action(
    row: PatchUpdateExecutionReboot,
    holds_later_rings: bool,
    queue: str,
    rings: str,
) -> Dict[str, str]:
    if row.started_at is None:
        return _action(
            "reboot_not_sent",
            "The reboot was refused before anything was sent. Set a valid sudo "
            f"method on the host's credential, then reset it in {queue}.{rings}",
        )
    return _action(
        "reboot_failed",
        "A reboot was sent and it or its verification failed. It is not sent "
        f"again on its own. Check the host, then retry verification in {queue}, "
        "or reset the reboot once the host shows it never rebooted."
        + (
            " Later rollout rings do not run; cancel the operation to close it."
            if holds_later_rings
            else ""
        ),
    )


def _reboot_action(
    row: PatchUpdateExecutionReboot,
    details: Dict[str, Any],
    hold: Optional[Dict[str, Any]],
    holds_later_rings: bool,
) -> Optional[Dict[str, str]]:
    """What a reboot row waits for, or ``None``."""
    unknown = row.decision_code == patch_reboot_service.REBOOT_DECISION_EVIDENCE_UNKNOWN
    scheduling = (details.get("scheduling") or {}).get("outcome")
    queue = f"the reboot queue of execution {row.execution_id}"
    rings = " Later rollout rings wait for this host." if holds_later_rings else ""
    action = None
    if row.decision_code == patch_reboot_service.REBOOT_DECISION_OPERATOR_CANCELED:
        if holds_later_rings:
            action = _action(
                "reboot_canceled",
                "The reboot batch was canceled, so this host is not rebooted. Later "
                "rollout rings do not run; cancel the operation to close it.",
            )
    elif row.state == "pending":
        action = _pending_reboot_action(unknown, scheduling, queue, rings)
    elif row.state == "scheduled":
        action = _scheduled_reboot_action(hold, queue, rings)
    elif row.state in ("rebooting", "verifying"):
        action = _action(
            "verify_reboot",
            "Praxis verifies this reboot once the grace period has passed, from "
            f"facts collected from the host. It can be asked now from {queue}.{rings}",
        )
    elif row.state == "failed":
        action = _failed_reboot_action(row, holds_later_rings, queue, rings)
    return action


def _reboot_view(
    row: Optional[PatchUpdateExecutionReboot],
    hold: Optional[Dict[str, Any]] = None,
    holds_later_rings: bool = False,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, str]]]:
    """The reboot of one host and what it waits for. ``hold`` is why a due
    reboot may not be sent now."""
    if row is None:
        return None, None
    details = row.decision_details or {}
    return _reboot_fields(row, details), _reboot_action(
        row, details, hold, holds_later_rings
    )


def _current_hold(
    db: Session,
    execution: PatchUpdateExecution,
    row: Optional[PatchUpdateExecutionReboot],
) -> Optional[Dict[str, Any]]:
    """Why a scheduled reboot would not be sent, as things stand: at its
    scheduled time while that is ahead, and now once it has passed."""
    if row is None or row.state != "scheduled" or row.scheduled_for_at is None:
        return None
    batch = patch_reboot_batch.send_hold(db, execution.id)
    if batch is not None:
        return batch
    now = datetime.utcnow()
    due = row.scheduled_for_at <= now
    at = now if due else row.scheduled_for_at + timedelta(seconds=1)
    held = reboot_hold(db, execution, row, now=at)
    if held is not None:
        return held
    # What only an attempt to send can find out is reported from the last one.
    recorded = (row.decision_details or {}).get("dispatch_hold")
    baseline = patch_reboot_dispatch_service.PAUSE_REASON_BASELINE_UNAVAILABLE
    if recorded and recorded.get("code") == baseline:
        return recorded
    operation = _operation_of(db, _plan_of(db, execution)) if due else None
    if (
        operation is None
        or _in_flight(db, operation) < operation.request["max_parallel"]
    ):
        return None
    return {"code": "waiting_capacity", "message": _capacity_message(operation)}


_PRE_RUN_ACTIONS = {
    "pending_approval": "Waiting for approval of the generated patch plan.",
    "approval_expired": "The approval request expired. Cancel this operation and "
    "submit again.",
    "rejected": "The approval was rejected. Nothing was changed.",
}


def _blank_record(frozen: Dict[str, Any]) -> Dict[str, Any]:
    """A host record as its request froze it, before any later state."""
    return {
        "system_id": frozen["system_id"],
        "hostname": frozen["hostname"],
        "status": frozen["disposition"],
        "message": frozen["message"],
        "code": frozen["code"],
        "policy": frozen["policy"],
        "approval_required": frozen["approval_required"],
        "maintenance_window": frozen["maintenance_window"],
        "reboot_window": frozen["reboot_window"],
        "reboot_behavior": frozen["reboot"],
        "evidence": frozen["evidence"],
        "plan_id": frozen.get("plan_id"),
        "plan_state": None,
        "approval": None,
        "execution_id": None,
        "execution_state": None,
        "packages": [
            dict(p, outcome=None, installed_after=None) for p in frozen["packages"]
        ],
        "verification": {"status": VERIFY_NOT_RUN},
        "reboot": None,
        "reboot_evidence": None,
        "pending_action": None,
        "host_check": None,
        "delivery": None,
        "delivery_confirmation_required": False,
    }


def _unplanned_action(frozen: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """The pending action of a host that was given no plan."""
    if frozen["disposition"] == IN_PROGRESS:
        return _action(
            IN_PROGRESS,
            f"Follow operation {frozen.get('operation_id')}, which covers "
            "these packages.",
        )
    if frozen["disposition"] == BLOCKED:
        return _action(frozen["code"] or BLOCKED, frozen["message"])
    return None


def _wait_for_window(record: Dict[str, Any], problem: Dict[str, Any]) -> None:
    record["maintenance_window"] = problem["window"]
    record["pending_action"] = _action(problem["code"], problem["message"])


def _ready_status(
    db: Session,
    operation: DirectPackageOperation,
    record: Dict[str, Any],
    plan: PatchUpdatePlan,
) -> str:
    """The status of a plan that is ready but has no execution yet."""
    problem = window_problem(db, plan)
    if problem is not None:
        _wait_for_window(record, problem)
        return WAITS_FOR_WINDOW
    trouble = authority.user_authority_problem(
        db, operation.requested_by, {record["system_id"]}
    )
    if trouble is not None:
        record["pending_action"] = _action("actor_authority", trouble)
    return "queued"


def _apply_unstarted(
    db: Session,
    operation: DirectPackageOperation,
    record: Dict[str, Any],
    plan: PatchUpdatePlan,
    approval: Optional[PatchApproval],
) -> None:
    """Complete the record of a host whose plan has not started running."""
    record["message"] = None
    if plan.archived_at is not None or plan.state in ("canceled", "superseded"):
        status = "canceled"
        if approval is not None and approval.status == "pending":
            record["approval"]["status"] = "withdrawn"
    elif plan.state == "blocked":
        status = "rejected" if approval is not None else BLOCKED
    elif plan.state == "awaiting_approval":
        status = (
            "approval_expired"
            if _approval_expired(approval, datetime.utcnow())
            else "pending_approval"
        )
    else:
        status = _ready_status(db, operation, record, plan)
    record["status"] = status
    if status in _PRE_RUN_ACTIONS:
        record["pending_action"] = _action(status, _PRE_RUN_ACTIONS[status])


def _pending_status(
    db: Session,
    operation: DirectPackageOperation,
    record: Dict[str, Any],
    plan: PatchUpdatePlan,
    execution: PatchUpdateExecution,
    host: PatchUpdateExecutionHost,
) -> str:
    """The status of a host its execution has not claimed, noting in the record
    what it waits for."""
    problem = window_problem(db, plan)
    if execution.state == "paused":
        record["pending_action"] = _action(
            "execution_paused",
            "The execution is paused. Resume or cancel it on the plan.",
        )
        return "paused"
    if execution.state == "canceled":
        return "canceled"
    if problem is not None:
        _wait_for_window(record, problem)
        return WAITS_FOR_WINDOW
    gate = patch_reboot_service.is_wave_blocked_by_reboot_gate(
        db, execution.id, host.wave_index
    )
    if gate is not None:
        record["pending_action"] = _action(
            "waiting_earlier_ring",
            "Waiting for the reboots of an earlier rollout ring. See that "
            "host for what is pending.",
        )
    elif _in_flight(db, operation) >= operation.request["max_parallel"]:
        record["pending_action"] = _action(
            "waiting_capacity", _capacity_message(operation)
        )
    return "queued"


def _apply_package_results(db: Session, record: Dict[str, Any], host_id: int) -> None:
    results = {
        r.package_name: r
        for r in db.query(PatchUpdateExecutionHostPackage).filter(
            PatchUpdateExecutionHostPackage.execution_host_id == host_id
        )
    }
    for package in record["packages"]:
        result = results.get(package["name"])
        if result is not None and package["state"] == PACKAGE_SELECTED:
            package["outcome"] = result.outcome
            package["installed_after"] = result.installed_version_after


def _apply_running(record: Dict[str, Any], intent: Dict[str, Any]) -> None:
    """What is known about a command that has no result yet."""
    record["host_check"] = intent.get("last_check")
    record["delivery"] = intent.get("delivery")
    record["delivery_confirmation_required"] = bool(
        intent.get("unconfirmed")
    ) and not host_evidence_settles(intent.get("delivery"))
    record["pending_action"] = (
        _action(CODE_SEND_UNCONFIRMED, _unresolved_message(intent))
        if intent.get("unconfirmed")
        else _action(
            "running",
            "The package command is running. It is not sent again if the run "
            "is interrupted by a restart.",
        )
    )


def _apply_host_result(
    record: Dict[str, Any], host: PatchUpdateExecutionHost
) -> Optional[Dict[str, Any]]:
    """Fill in what the execution host reports, and return its verification."""
    details = host.error_details or {}
    verification = details.get(SCOPE_KIND)
    if verification:
        record["verification"] = verification
        record["message"] = verification.get("message")
    elif host.state == "failed":
        failures = details.get("failures") or []
        record["message"] = "; ".join(
            f"{f['package']}: {b['message']}" for f in failures for b in f["blockers"]
        ) or details.get("message")
    elif host.state == "running":
        _apply_running(record, host.mutation_intent or {})
    return verification


def _apply_reboot(
    db: Session,
    record: Dict[str, Any],
    execution: PatchUpdateExecution,
    host: PatchUpdateExecutionHost,
    verification: Optional[Dict[str, Any]],
) -> None:
    """Fill in a host's reboot, and the action it or a missing decision needs."""
    reboot_row = (
        db.query(PatchUpdateExecutionReboot)
        .filter(PatchUpdateExecutionReboot.execution_host_id == host.id)
        .first()
    )
    execution_open = execution.state in executions.NON_TERMINAL_EXECUTION_STATES
    holds_later_rings = execution_open and (
        db.query(PatchUpdateExecutionHost.id)
        .filter(
            PatchUpdateExecutionHost.execution_id == execution.id,
            PatchUpdateExecutionHost.state == "pending",
            PatchUpdateExecutionHost.wave_index > host.wave_index,
        )
        .first()
        is not None
    )
    record["reboot"], reboot_action = _reboot_view(
        reboot_row, _current_hold(db, execution, reboot_row), holds_later_rings
    )
    record["reboot_evidence"] = (record["reboot"] or {}).get("evidence")
    if (verification or {}).get("reboot_evidence"):
        record["reboot_evidence"] = verification["reboot_evidence"]
    if reboot_action is not None:
        record["pending_action"] = reboot_action
    elif reboot_row is None and host.state == "succeeded":
        record["pending_action"] = _undecided_reboot_action(execution_open)


def _undecided_reboot_action(execution_open: bool) -> Dict[str, str]:
    if execution_open:
        return _action(
            REBOOT_DECISION_PENDING,
            "The reboot decision is recorded when the rollout wave finishes.",
        )
    return _action(
        "reconcile_reboot_queue",
        "No reboot decision is recorded yet. If this does not clear, "
        "reconcile the reboot queue.",
    )


def _followup_action(
    state: str, verification: Dict[str, Any]
) -> Optional[Dict[str, str]]:
    """What a host whose result needs attention asks of an operator."""
    if verification.get("closed_by_administrator"):
        return _action(
            CODE_CLOSED_UNRESOLVED,
            "An administrator closed this host without knowing what is "
            "installed, and no reboot is queued for it. Check the host, scan "
            "it, check whether it needs a reboot and submit a new update.",
        )
    if state == "failed" and verification.get("command_succeeded"):
        return _action(
            "update_unconfirmed",
            "The installed versions do not confirm the update, so the host "
            "failed and no reboot is queued for it. Scan the host, check "
            "whether it needs a reboot, and submit a new update.",
        )
    if state == "failed":
        return _action(
            "update_failed",
            "The update did not complete. Fix the cause, scan the host and "
            "submit a new update.",
        )
    if verification.get("status") in (
        VERIFY_FAILED,
        VERIFY_PARTIAL,
        VERIFY_UNAVAILABLE,
    ):
        return _action(
            "verification_" + verification["status"],
            "The installed versions do not confirm the whole update. Scan the "
            "host and review its packages.",
        )
    return None


def _host_record(
    db: Session, operation: DirectPackageOperation, frozen: Dict[str, Any]
) -> Dict[str, Any]:
    record = _blank_record(frozen)
    if record["plan_id"] is None:
        record["pending_action"] = _unplanned_action(frozen)
        return record
    plan = (
        db.query(PatchUpdatePlan)
        .filter(PatchUpdatePlan.id == record["plan_id"])
        .first()
    )
    if plan is None:
        record["status"] = "canceled"
        record["message"] = "The generated plan was removed."
        return record
    record["plan_state"] = plan.state
    approval = _approval(db, plan)
    if approval is not None:
        record["approval"] = {
            "id": approval.id,
            "status": approval.status,
            "required_approvals": approval.required_approvals,
        }
    plan_host = (
        db.query(PatchUpdatePlanHost)
        .filter(
            PatchUpdatePlanHost.plan_id == plan.id,
            PatchUpdatePlanHost.system_id == frozen["system_id"],
        )
        .first()
    )
    execution = _latest_execution(db, plan.id)
    if execution is None or plan_host is None:
        _apply_unstarted(db, operation, record, plan, approval)
        return record

    record["execution_id"] = execution.id
    record["execution_state"] = execution.state
    host = (
        db.query(PatchUpdateExecutionHost)
        .filter(
            PatchUpdateExecutionHost.execution_id == execution.id,
            PatchUpdateExecutionHost.plan_host_id == plan_host.id,
        )
        .first()
    )
    if host is None:
        return record
    record["message"] = None
    status = host.state
    if host.state == "pending":
        status = _pending_status(db, operation, record, plan, execution, host)
    record["status"] = status

    _apply_package_results(db, record, host.id)
    verification = _apply_host_result(record, host)
    _apply_reboot(db, record, execution, host, verification)
    if record["pending_action"] is None:
        record["pending_action"] = _followup_action(host.state, verification or {})
    return record


def _overall_status(hosts: List[Dict[str, Any]]) -> str:
    statuses = {h["status"] for h in hosts}
    # A host whose packages finished while its wave is still being closed out is
    # not done: no reboot decision exists for it yet.
    if any(
        (h["pending_action"] or {}).get("code") == REBOOT_DECISION_PENDING
        and h["execution_state"] == executions.EXECUTION_STATE_RUNNING
        for h in hosts
    ):
        statuses.add("running")
    for status in (
        "running",
        "pending_approval",
        WAITS_FOR_WINDOW,
        "paused",
        "queued",
        "pending",
    ):
        if status in statuses:
            return status
    bad = {"failed", BLOCKED, "rejected", "approval_expired", "canceled"}
    unverified = any(
        h["verification"]["status"]
        in (VERIFY_FAILED, VERIFY_PARTIAL, VERIFY_UNAVAILABLE)
        for h in hosts
    )
    if statuses and statuses <= bad:
        return "failed" if "failed" in statuses else sorted(statuses)[0]
    if statuses & bad:
        return "partial"
    if unverified:
        return "verification_incomplete"
    if any(h["pending_action"] for h in hosts):
        return "action_required"
    return "completed"


def operation_record(db: Session, operation: DirectPackageOperation) -> Dict[str, Any]:
    """One record of the request, its package outcomes, reboot decision, pending
    operator action and verification, read from the plans that carry it."""
    hosts = [_host_record(db, operation, h) for h in operation.hosts or []]
    return {
        "id": operation.id,
        "requested_by": operation.requested_by,
        "requested_username": operation.requested_username,
        "created_at": _iso(operation.created_at),
        "request": operation.request,
        "plan_ids": operation.plan_ids,
        "status": _overall_status(hosts),
        "hosts": hosts,
    }


def list_operations(
    db: Session,
    *,
    scope: Optional[Set[int]],
    system_id: Optional[int] = None,
    limit: int = 50,
    requested_by: Optional[int] = None,
    request_key: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Newest first. A scoped caller sees only operations whose every host is in
    scope. A request key finds only the caller's own submission."""
    out: List[Dict[str, Any]] = []
    query = db.query(DirectPackageOperation)
    if request_key is not None:
        query = query.filter(
            DirectPackageOperation.id.in_(
                db.query(DirectPackageRequestKey.operation_id).filter(
                    DirectPackageRequestKey.requested_by == requested_by,
                    DirectPackageRequestKey.request_key == request_key,
                )
            )
        )
    for operation in query.order_by(DirectPackageOperation.id.desc()).yield_per(200):
        ids = operation_system_ids(operation)
        if scope is not None and not (ids and ids <= scope):
            continue
        if system_id is not None and system_id not in ids:
            continue
        out.append(operation)
        if len(out) >= limit:
            break
    return [operation_record(db, o) for o in out]


def _reboot_outcome(record: Dict[str, Any]) -> Dict[str, Any]:
    """The reboot fields of a response for a host that may have changed."""
    verification = record["verification"]
    evidence = record["reboot_evidence"]
    changed = (
        (verification.get("packages_updated") or 0) > 0
        or (verification.get("packages_unrecorded") or 0) > 0
        or verification.get("status") == VERIFY_UNAVAILABLE
    )
    if not changed:
        return {}
    if not evidence or evidence.get("outcome") == "not_collected":
        evidence = reboot_evidence_service.not_collected(
            reason="no reboot observation is recorded"
        ).to_dict()
    return {"reboot_required": evidence.get("value"), "reboot_evidence": evidence}


def _finished_response(
    response: Dict[str, Any], record: Dict[str, Any]
) -> Dict[str, Any]:
    """Complete the response for a host that succeeded or failed."""
    status = record["status"]
    verification = record["verification"]
    response.update(
        {
            k: v
            for k, v in _result_fields(verification, status == "succeeded").items()
            if not (k == "message" and v is None)
        }
    )
    # A command that exited cleanly may have changed the host even when
    # verification then failed it, so what is known about that is reported.
    ran = status == "succeeded" or bool(verification.get("command_succeeded"))
    if status == "failed":
        response.setdefault("message", record["message"] or "Update failed")
        if not ran:
            return response
        response["packages_unrecorded"] = verification.get("packages_unrecorded")
        response["verification"] = _verification_label(verification)
    else:
        response["applied_at"] = datetime.utcnow().isoformat()
    response.update(_reboot_outcome(record))
    return response


def _waiting_message(operation_id: int, record: Dict[str, Any]) -> str:
    """What an unfinished host is waiting for."""
    status = record["status"]
    waiting = {
        "queued": "accepted and queued; follow its record for the outcome",
        "running": "the package command is running; follow its record for the "
        "outcome",
    }
    action = record["pending_action"]
    reason = (action or {}).get("message") or record["message"] or waiting.get(status)
    reason = reason or status
    if status == BLOCKED:
        return reason
    return f"Operation {operation_id}: {reason}"


def update_response(
    db: Session, operation: DirectPackageOperation, system_id: int
) -> Dict[str, Any]:
    """One host of an operation in the shape of the update response."""
    record = _host_record(db, operation, _operation_host(operation, system_id))
    frozen = _operation_host(operation, system_id)
    held = _held_count(frozen)
    status = record["status"]
    response: Dict[str, Any] = {
        "system_id": system_id,
        "hostname": record["hostname"],
        "operation_id": operation.id,
        "plan_id": record["plan_id"],
        "execution_id": record["execution_id"],
        "packages_updated": 0,
        "packages_skipped": held,
        "pending_action": record["pending_action"],
    }
    if status == NO_CHANGES:
        response.update(status="success", message=record["message"])
    elif status in ("succeeded", "failed"):
        return _finished_response(response, record)
    elif status == IN_PROGRESS:
        response.update(
            status="already_running",
            message="A package operation is already running for this host; "
            "follow its operation record.",
            operation_id=frozen.get("operation_id") or operation.id,
        )
    else:
        response.update(status=status, message=_waiting_message(operation.id, record))
    return response


def cancel_operation(
    db: Session,
    operation: DirectPackageOperation,
    *,
    actor: User,
    actor_ip: Optional[str],
) -> None:
    """Withdraw work that has not been sent to a host. A command already running
    is not interrupted."""
    args = {
        "actor_user_id": actor.id,
        "actor_username": actor.username,
        "actor_ip": actor_ip,
    }
    operation_id = operation.id
    changed: List[int] = []
    for plan_id in list(operation.plan_ids):
        with _locked(db, plan_id):
            db.commit()
            plan = (
                db.query(PatchUpdatePlan).filter(PatchUpdatePlan.id == plan_id).first()
            )
            if plan is None:
                continue
            execution = _latest_execution(db, plan.id)
            if execution is not None:
                if execution.state not in executions.NON_TERMINAL_EXECUTION_STATES:
                    continue
            elif plan.state not in ("draft", "blocked", *plans.SUPERSEDE_FROM_STATES):
                continue
            # Staged first: the cancellation's own commit stores these with it.
            for system_id in sorted({h.system_id for h in plan.hosts if h.system_id}):
                _stage_audit(
                    db,
                    operation_id,
                    action=AUDIT_CANCELED,
                    outcome="success",
                    target_system_id=system_id,
                    target_kind="system",
                    target_id=str(system_id),
                    context={"operation_id": operation_id, "plan_ids": [plan_id]},
                    **args,
                )
            if execution is not None:
                executions.cancel_execution(
                    db, execution.id, cancel_reason="direct update canceled", **args
                )
            elif plan.state in ("draft", "blocked"):
                plans.cancel_plan(db, plan.id, **args)
            else:
                plans.supersede_plan(
                    db, plan.id, comment="direct update canceled", **args
                )
            changed.append(plan_id)
    flush_audit(db, operation_id)
    if not changed:
        raise DirectUpdateError(
            "nothing in this operation can still be canceled", "not_cancelable"
        )
