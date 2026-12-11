"""
Job scheduling service for creating, managing, and executing jobs.
"""

import json
import logging
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any, Dict, List, Optional, Set

from croniter import croniter
from sqlalchemy import distinct, func
from sqlalchemy.orm import Session, joinedload

from ..db.models import (
    Group,
    Job,
    JobHistory,
    Package,
    PackageHistory,
    System,
    Tag,
    system_tag,
)
from ..db.session import SessionLocal
from .job_timers import cron_trigger, reconcile_timer, timer_inputs
from .notification_service import create_notification

logger = logging.getLogger(__name__)


class JobNotFound(ValueError):
    """Raised when a job/history is missing OR not visible in the caller's fleet
    scope. PRA-281: out-of-scope jobs are indistinguishable from nonexistent ones
    (non-disclosing) — this subclasses ValueError so existing not-found handling
    keeps working, while routes can map it to a 404 explicitly."""


def _utc_iso(dt: Optional[datetime]) -> Optional[str]:
    """Format a datetime as ISO string with Z suffix for UTC."""
    if dt is None:
        return None
    return dt.isoformat() + "Z"


# --- Per-system concurrency locks (PRA-76) ---
_system_locks: Dict[int, threading.Lock] = {}
_locks_lock = threading.Lock()  # protects _system_locks dict


def _get_system_lock(system_id: int) -> threading.Lock:
    """Get or create a lock for a system."""
    with _locks_lock:
        if system_id not in _system_locks:
            _system_locks[system_id] = threading.Lock()
        return _system_locks[system_id]


# --- Running job tracking for cancellation (PRA-77) ---
_running_jobs: Dict[int, Dict[str, Any]] = {}  # job_id -> {"cancelled": Event}
_running_jobs_lock = threading.Lock()

# Scheduled-run maintenance-window policy by job type. Only read/refresh jobs
# may run outside a window: package scans can refresh APT metadata, while
# inventory audits use cached lists. Other jobs stay window-governed. This is an explicit
# allowlist so an unknown/future job type FAILS CLOSED (stays window-governed).
_READ_REFRESH_JOB_TYPES = frozenset({"package_scan", "audit"})


def job_type_respects_maintenance_window(job_type: str) -> bool:
    """Whether a SCHEDULED job of ``job_type`` must run inside a maintenance window.

    Only ``package_scan``/``audit`` (read/refresh) may run any time; every other
    type — including unknown/future ones — stays window-governed (fail closed).
    Manual "Run now" already bypasses windows regardless of type.
    """
    return job_type not in _READ_REFRESH_JOB_TYPES


# Marker a pre-upgrade run stored, as a "skipped" host, when it was cancelled
# before the host started. Runs now record that host as "cancelled".
LEGACY_CANCEL_MARKER = "Cancelled before execution"


def host_outcome(entry: Any) -> Optional[str]:
    """Normalized outcome of one per-system result entry: ``skipped`` (busy or
    outside a window), ``cancelled`` (not started because the run was cancelled)
    or the recorded status. Reads results stored before the upgrade, which
    recorded a cancelled-before-start host as ``skipped`` with an exact marker."""
    if not isinstance(entry, dict) or not isinstance(entry.get("result"), dict):
        return None
    result = entry["result"]
    status = result.get("status")
    if status == "skipped" and result.get("message") == LEGACY_CANCEL_MARKER:
        return "cancelled"
    if status in ("maintenance_skipped", "already_running"):
        # ``already_running`` is how a pre-upgrade run recorded a busy host.
        return "skipped"
    return status


def count_host_results(entries: Any, outcome: str) -> Optional[int]:
    """How many per-system result entries ended in ``outcome`` (see
    ``host_outcome``).

    ``None`` when the run recorded no per-system results (still in flight, or
    abandoned), because the count is then unknown rather than zero.
    """
    if not isinstance(entries, list):
        return None
    return sum(1 for entry in entries if host_outcome(entry) == outcome)


def recorded_failures(failed: Optional[int], entries: Any) -> Optional[int]:
    """Failed hosts for a run, without hosts it only counted as failed because
    they were busy.

    A pre-upgrade run counted an ``already_running`` host in its failed total;
    that host was not acted on, so it is reported as skipped and not here too.
    The stored column is left as recorded.
    """
    if failed is None or not isinstance(entries, list):
        return failed
    legacy_busy = sum(
        1
        for entry in entries
        if isinstance(entry, dict)
        and isinstance(entry.get("result"), dict)
        and entry["result"].get("status") == "already_running"
    )
    return max(failed - legacy_busy, 0)


def history_status_for_chaining(history: JobHistory) -> str:
    """The status a dependent job's chain condition is judged against.

    A run recorded as ``completed`` before skipped runs had their own status may
    have acted on no host at all. When its stored counts show zero successful
    hosts it is ``skipped``, so it cannot launch an ``on_success`` child. When
    the counts are absent the recorded status stands.
    """
    if history.status == "completed" and history.systems_completed == 0:
        return "skipped"
    return history.status


def _skip_summary(busy: int, outside_window: int, not_run: int) -> List[str]:
    """Operator wording for the hosts a run did not act on, by reason."""
    parts = []
    if busy:
        parts.append(f"{busy} systems skipped (busy)")
    if outside_window:
        parts.append(f"{outside_window} systems skipped (outside maintenance window)")
    if not_run:
        parts.append(f"{not_run} systems not run (cancelled)")
    return parts


class JobService:
    """Service for managing scheduled jobs."""

    def __init__(self, db: Session, scope: Optional[Set[int]] = None):
        """``scope`` (PRA-281) is the caller's fleet scope: ``None`` = tenant-wide
        admin (no filtering, unchanged behavior); otherwise the set of system ids
        the caller may access. Job visibility/enforcement is derived from a job's
        resolved target systems relative to this scope."""
        self.db = db
        self.scope = scope
        self._vis_cache: Dict[int, bool] = {}

    def _get_job_or_raise(self, job_id: int) -> Job:
        """Get a job by ID or raise ValueError (existence only; no scope check)."""
        job = self.db.query(Job).filter(Job.id == job_id).first()
        if not job:
            raise ValueError(f"Job with ID {job_id} not found")
        return job

    # --- PRA-281: fleet-scope visibility/enforcement -----------------------

    def _resolve_target_system_ids(self, job: Job) -> Set[int]:
        """The set of ACTIVE system ids a job currently resolves to."""
        return {s.id for s in self._resolve_target_systems(job)}

    def _compute_visible(self, job: Job) -> bool:
        """A job is visible to a scoped caller only when its whole target is
        authorized — fail closed for out-of-scope-only and mixed-scope jobs."""
        if job.target_type == "system":
            # Declared ids are system ids: require every one in scope so an
            # out-of-scope declared id can never leak (even if inactive/unresolved).
            try:
                raw = set(json.loads(job.target_ids)) if job.target_ids else set()
            except (json.JSONDecodeError, TypeError):
                return False
            return bool(raw) and raw.issubset(self.scope)
        # all / group / tag / smart_group: visible only when the resolved active
        # targets are non-empty AND entirely in scope (a group/tag containing any
        # out-of-scope system is hidden — its id, hostnames, and counts stay hidden).
        resolved = self._resolve_target_system_ids(job)
        return bool(resolved) and resolved.issubset(self.scope)

    def notification_hosts(self, job: Job) -> Set[int]:
        """The hosts a notification about ``job`` that has no run of its own (a
        cancellation) concerns: the systems it targets now. A notification about
        a run or a rollback records the hosts actually acted on instead. Empty
        when none resolve, which leaves the notification to tenant-wide readers,
        as a job with no resolvable target is."""
        hosts = self._resolve_target_system_ids(job)
        if job.target_type == "system" and job.target_ids:
            try:
                hosts |= {int(i) for i in json.loads(job.target_ids)}
            except (TypeError, ValueError):  # JSONDecodeError is a ValueError
                pass
        return hosts

    def is_job_visible(self, job: Job) -> bool:
        """Whether ``job`` is visible/operable in the caller's fleet scope.

        Admins (``scope is None``) always see everything. Result is cached per
        job id for the life of this service instance (list/history endpoints
        check many rows that share jobs)."""
        if self.scope is None:
            return True
        if job.id is not None and job.id in self._vis_cache:
            return self._vis_cache[job.id]
        visible = self._compute_visible(job)
        if job.id is not None:
            self._vis_cache[job.id] = visible
        return visible

    def _get_visible_job_or_raise(self, job_id: int) -> Job:
        """Get a job by id, or raise ``JobNotFound`` if it does not exist OR is
        not visible in the caller's scope (the two are indistinguishable)."""
        job = self.db.query(Job).filter(Job.id == job_id).first()
        if not job or not self.is_job_visible(job):
            raise JobNotFound(f"Job with ID {job_id} not found")
        return job

    def _enforce_target_scope(
        self,
        target_type: str,
        target_ids: Optional[List[int]],
        tag_match_logic: str = "or",
    ) -> None:
        """Reject create/update targets that could execute outside the caller's
        fleet scope. No-op for admins (``scope is None``)."""
        if self.scope is None:
            return
        if target_type == "all":
            raise ValueError(
                "target_type 'all' is not permitted within your access scope"
            )
        if target_type == "system":
            req = set(target_ids or [])
            if not req or not req.issubset(self.scope):
                # Generic: never reveal which id is out of scope vs nonexistent.
                raise ValueError(
                    "one or more target systems are outside your access scope"
                )
            return
        # group / tag / smart_group: resolve now; require a non-empty target set
        # fully inside scope (fail closed otherwise).
        probe = Job(
            target_type=target_type,
            target_ids=(json.dumps(list(target_ids)) if target_ids else None),
            tag_match_logic=tag_match_logic or "or",
        )
        resolved = self._resolve_target_system_ids(probe)
        if not resolved or not resolved.issubset(self.scope):
            raise ValueError("resolved target systems are outside your access scope")

    # One branch per target type keeps target resolution in one place; skipcq: PY-R1000
    def _resolve_target_systems(self, job: Job) -> List[System]:
        """Convert target_type/target_ids to a list of System objects."""
        if job.target_type == "all":
            return self.db.query(System).filter(System.status == "Active").all()

        if not job.target_ids:
            return []

        try:
            ids = json.loads(job.target_ids)
        except (json.JSONDecodeError, TypeError):
            logger.warning("Invalid target_ids JSON for job %d", job.id)
            return []

        if job.target_type == "system":
            return (
                self.db.query(System)
                .filter(System.id.in_(ids), System.status == "Active")
                .all()
            )

        if job.target_type == "group":
            # PRA-106: Resolve group hierarchy — include descendant groups
            all_group_ids = set(ids)
            queue = list(ids)
            while queue:
                current_id = queue.pop(0)
                children = (
                    self.db.query(Group.id).filter(Group.parent_id == current_id).all()
                )
                for (child_id,) in children:
                    if child_id not in all_group_ids:
                        all_group_ids.add(child_id)
                        queue.append(child_id)

            return (
                self.db.query(System)
                .filter(
                    System.group_id.in_(list(all_group_ids)),
                    System.status == "Active",
                )
                .distinct()
                .all()
            )

        if job.target_type == "tag":
            # PRA-102: Tag-based targeting
            match_logic = getattr(job, "tag_match_logic", "or") or "or"

            if match_logic == "and":
                # Systems must have ALL specified tags
                tag_count = len(ids)
                system_ids_query = (
                    self.db.query(system_tag.c.system_id)
                    .filter(system_tag.c.tag_id.in_(ids))
                    .group_by(system_tag.c.system_id)
                    .having(
                        func.count(  # pylint: disable=not-callable
                            distinct(system_tag.c.tag_id)
                        )
                        == tag_count
                    )
                    .subquery()
                )
                return (
                    self.db.query(System)
                    .filter(
                        System.id.in_(self.db.query(system_ids_query.c.system_id)),
                        System.status == "Active",
                    )
                    .all()
                )
            else:
                # Systems with ANY of the specified tags
                tagged_system_ids = (
                    self.db.query(distinct(system_tag.c.system_id))
                    .filter(system_tag.c.tag_id.in_(ids))
                    .all()
                )
                sid_list = [row[0] for row in tagged_system_ids]
                if not sid_list:
                    return []
                return (
                    self.db.query(System)
                    .filter(
                        System.id.in_(sid_list),
                        System.status == "Active",
                    )
                    .all()
                )

        if job.target_type == "smart_group":
            # PRA-126: Smart group targeting — use cached membership
            from ..db.models import SmartGroupMembership

            member_sids = (
                self.db.query(SmartGroupMembership.system_id)
                .filter(SmartGroupMembership.smart_group_id.in_(ids))
                .distinct()
                .all()
            )
            sid_list = [row[0] for row in member_sids]
            if not sid_list:
                return []
            return (
                self.db.query(System)
                .filter(
                    System.id.in_(sid_list),
                    System.status == "Active",
                )
                .all()
            )

        return []

    @staticmethod
    def _validate_cron(expression: str) -> bool:
        """Validate a cron expression. Raises ValueError if invalid.

        The expression must also be one the scheduler can register; otherwise the
        job would be saved with a schedule that never fires.
        """
        if not croniter.is_valid(expression):
            raise ValueError(f"Invalid cron expression: {expression}")
        try:
            cron_trigger(expression)
        except ValueError as e:
            raise ValueError(f"Invalid cron expression: {expression}") from e
        return True

    @staticmethod
    def _calculate_next_run(cron_expression: str) -> datetime:
        """Calculate the next run time from a cron expression."""
        cron = croniter(cron_expression, datetime.utcnow())
        return cron.get_next(datetime)

    def _job_to_dict(self, job: Job, include_systems: bool = False) -> Dict[str, Any]:
        """Convert a Job model to a dictionary."""
        result = {
            "id": job.id,
            "name": job.name,
            "description": job.description,
            "job_type": job.job_type,
            "schedule": job.schedule,
            "is_recurring": job.is_recurring,
            "status": job.status,
            "target_type": job.target_type,
            "target_ids": (json.loads(job.target_ids) if job.target_ids else None),
            "package_filter": (
                json.loads(job.package_filter) if job.package_filter else None
            ),
            "last_run": _utc_iso(job.last_run),
            "next_run": _utc_iso(job.next_run),
            "created_at": _utc_iso(job.created_at),
            "created_by": job.created_by,
            "updated_at": _utc_iso(job.updated_at),
            "tag_match_logic": job.tag_match_logic,
            "max_parallel": job.max_parallel,
            "depends_on_job_id": job.depends_on_job_id,
            "chain_condition": job.chain_condition,
            "dependency_name": None,
        }

        # Resolve dependency job name. PRA-281: for a scoped caller, a visible job
        # must not leak an out-of-scope parent — hide BOTH the dependency id and
        # name unless the dependency job is itself visible in the same scope.
        if job.depends_on_job_id:
            dep = self.db.query(Job).filter(Job.id == job.depends_on_job_id).first()
            if dep and self.is_job_visible(dep):
                result["dependency_name"] = dep.name
            elif self.scope is not None:
                # Hidden or missing dependency for a scoped caller: null it out.
                result["depends_on_job_id"] = None

        if include_systems:
            systems = self._resolve_target_systems(job)
            result["systems"] = [
                {
                    "id": s.id,
                    "hostname": s.hostname,
                    "ip_address": str(s.ip_address),
                    "status": s.status,
                }
                for s in systems
            ]

        return result

    @staticmethod
    def _history_to_dict(history: JobHistory) -> Dict[str, Any]:
        """Convert a JobHistory model to a dictionary."""
        entries = json.loads(history.result) if history.result else None
        result = {
            "id": history.id,
            "job_id": history.job_id,
            "start_time": _utc_iso(history.start_time),
            "end_time": _utc_iso(history.end_time),
            "status": history.status,
            "result": entries,
            "error_message": history.error_message,
            "systems_targeted": history.systems_targeted,
            "systems_completed": history.systems_completed,
            "systems_failed": recorded_failures(history.systems_failed, entries),
            "systems_skipped": count_host_results(entries, "skipped"),
            "systems_cancelled": count_host_results(entries, "cancelled"),
            "created_at": _utc_iso(history.created_at),
        }
        # Include job details if relationship is loaded
        if history.job:
            result["job_name"] = history.job.name
            result["job_type"] = history.job.job_type
        else:
            result["job_name"] = f"Job #{history.job_id}"
            result["job_type"] = "unknown"
        return result

    # All inputs are validated together before the job is stored; skipcq: PY-R1000
    def create_job(self, data: Dict[str, Any], user_id: int) -> Dict[str, Any]:
        """Create a new job."""
        valid_types = {"update", "security_update", "audit", "package_scan"}
        if data.get("job_type") not in valid_types:
            raise ValueError(
                f"Invalid job_type. Must be one of: {', '.join(sorted(valid_types))}"
            )

        valid_targets = {"system", "group", "tag", "all"}
        if data.get("target_type") not in valid_targets:
            raise ValueError(
                f"Invalid target_type. Must be one of: "
                f"{', '.join(sorted(valid_targets))}"
            )

        if data.get("target_type") != "all" and not data.get("target_ids"):
            raise ValueError("target_ids is required when target_type is not 'all'")

        # PRA-281: a scoped caller may not create a job that could execute on
        # systems outside their fleet scope. Checked before existence validation
        # so an out-of-scope id reads the same as a nonexistent one.
        self._enforce_target_scope(
            data["target_type"],
            data.get("target_ids"),
            data.get("tag_match_logic", "or"),
        )

        is_recurring = data.get("is_recurring", False)
        schedule = data.get("schedule")

        if is_recurring and not schedule:
            raise ValueError("schedule is required for recurring jobs")

        next_run = None
        if schedule:
            self._validate_cron(schedule)
            next_run = self._calculate_next_run(schedule)

        # Validate target_ids exist
        target_ids = data.get("target_ids")
        if target_ids:
            if data["target_type"] == "system":
                existing = (
                    self.db.query(System.id).filter(System.id.in_(target_ids)).all()
                )
                existing_ids = {row[0] for row in existing}
                missing = set(target_ids) - existing_ids
                if missing:
                    raise ValueError(f"Systems not found: {sorted(missing)}")
            elif data["target_type"] == "group":
                existing = (
                    self.db.query(Group.id).filter(Group.id.in_(target_ids)).all()
                )
                existing_ids = {row[0] for row in existing}
                missing = set(target_ids) - existing_ids
                if missing:
                    raise ValueError(f"Groups not found: {sorted(missing)}")
            elif data["target_type"] == "tag":
                existing = self.db.query(Tag.id).filter(Tag.id.in_(target_ids)).all()
                existing_ids = {row[0] for row in existing}
                missing = set(target_ids) - existing_ids
                if missing:
                    raise ValueError(f"Tags not found: {sorted(missing)}")

        package_filter = data.get("package_filter")

        tag_match_logic = data.get("tag_match_logic", "or")
        if tag_match_logic not in ("or", "and"):
            raise ValueError("tag_match_logic must be 'or' or 'and'")

        max_parallel = data.get("max_parallel", 1) or 1
        if not isinstance(max_parallel, int) or max_parallel < 1 or max_parallel > 50:
            raise ValueError("max_parallel must be an integer between 1 and 50")

        # PRA-81: Job chaining
        depends_on_job_id = data.get("depends_on_job_id")
        chain_condition = data.get("chain_condition", "on_success") or "on_success"
        if chain_condition not in ("on_success", "on_complete", "on_failure"):
            raise ValueError(
                "chain_condition must be 'on_success', 'on_complete', or 'on_failure'"
            )
        if depends_on_job_id is not None:
            dep = self.db.query(Job).filter(Job.id == depends_on_job_id).first()
            # PRA-281: a scoped caller may only depend on a job that is itself
            # visible in scope. Missing and out-of-scope are one generic,
            # non-disclosing error (never reveals the hidden job's name/existence).
            if self.scope is not None:
                if not dep or not self.is_job_visible(dep):
                    raise ValueError("dependency job is outside your access scope")
            elif not dep:
                raise ValueError(f"Dependency job {depends_on_job_id} not found")

        job = Job(
            name=data["name"],
            description=data.get("description"),
            job_type=data["job_type"],
            schedule=schedule,
            is_recurring=is_recurring,
            status="scheduled",
            target_type=data["target_type"],
            target_ids=(json.dumps(target_ids) if target_ids else None),
            package_filter=(json.dumps(package_filter) if package_filter else None),
            tag_match_logic=tag_match_logic,
            max_parallel=max_parallel,
            next_run=next_run,
            created_by=user_id,
            depends_on_job_id=depends_on_job_id,
            chain_condition=chain_condition,
        )
        self.db.add(job)
        self.db.commit()
        self.db.refresh(job)
        reconcile_timer(job.id)

        logger.info("Created job %d: %s", job.id, job.name)

        return {
            "status": "success",
            "message": f"Job '{job.name}' created successfully",
            "job": self._job_to_dict(job),
        }

    # The merged target and schedule are revalidated before any write; skipcq: PY-R1000
    def update_job(
        self, job_id: int, data: Dict[str, Any], user_id: int
    ) -> Dict[str, Any]:
        """Update an existing job."""
        # PRA-281: caller must be able to see the job (out-of-scope → non-disclosing
        # not-found), and the resulting target must stay within scope so the job
        # cannot be repointed to execute out-of-scope.
        job = self._get_visible_job_or_raise(job_id)
        previous_timer_inputs = timer_inputs(job)
        eff_target_type = data.get("target_type", job.target_type)
        if "target_ids" in data:
            eff_target_ids = data["target_ids"]
        else:
            eff_target_ids = json.loads(job.target_ids) if job.target_ids else None
        eff_tag_logic = data.get("tag_match_logic", job.tag_match_logic)
        self._enforce_target_scope(eff_target_type, eff_target_ids, eff_tag_logic)

        if "job_type" in data:
            valid_types = {
                "update",
                "security_update",
                "audit",
                "package_scan",
            }
            if data["job_type"] not in valid_types:
                raise ValueError(
                    f"Invalid job_type. Must be one of: "
                    f"{', '.join(sorted(valid_types))}"
                )
            job.job_type = data["job_type"]

        if "target_type" in data:
            valid_targets = {"system", "group", "tag", "all"}
            if data["target_type"] not in valid_targets:
                raise ValueError(
                    f"Invalid target_type. Must be one of: "
                    f"{', '.join(sorted(valid_targets))}"
                )
            job.target_type = data["target_type"]

        if "name" in data:
            job.name = data["name"]
        if "description" in data:
            job.description = data["description"]
        if "is_recurring" in data:
            job.is_recurring = data["is_recurring"]
        if "status" in data:
            job.status = data["status"]

        if "target_ids" in data:
            target_ids = data["target_ids"]
            job.target_ids = json.dumps(target_ids) if target_ids else None

        if "package_filter" in data:
            pf = data["package_filter"]
            job.package_filter = json.dumps(pf) if pf else None

        if "tag_match_logic" in data:
            if data["tag_match_logic"] not in ("or", "and"):
                raise ValueError("tag_match_logic must be 'or' or 'and'")
            job.tag_match_logic = data["tag_match_logic"]

        if "max_parallel" in data:
            mp = data["max_parallel"] or 1
            if not isinstance(mp, int) or mp < 1 or mp > 50:
                raise ValueError("max_parallel must be an integer between 1 and 50")
            job.max_parallel = mp

        # PRA-81: Job chaining
        if "depends_on_job_id" in data:
            dep_id = data["depends_on_job_id"]
            if dep_id is not None:
                if dep_id == job_id:
                    raise ValueError("A job cannot depend on itself")
                dep = self.db.query(Job).filter(Job.id == dep_id).first()
                # PRA-281: a scoped caller may only repoint a dependency to a job
                # that is itself visible in scope (generic, non-disclosing error).
                if self.scope is not None:
                    if not dep or not self.is_job_visible(dep):
                        raise ValueError("dependency job is outside your access scope")
                elif not dep:
                    raise ValueError(f"Dependency job {dep_id} not found")
                # Circular dependency check
                visited = {job_id}
                current = dep
                while current and current.depends_on_job_id:
                    if current.depends_on_job_id in visited:
                        raise ValueError("Circular dependency detected")
                    visited.add(current.depends_on_job_id)
                    current = (
                        self.db.query(Job)
                        .filter(Job.id == current.depends_on_job_id)
                        .first()
                    )
            job.depends_on_job_id = dep_id

        if "chain_condition" in data:
            cc = data["chain_condition"] or "on_success"
            if cc not in ("on_success", "on_complete", "on_failure"):
                raise ValueError(
                    "chain_condition must be 'on_success', 'on_complete', or 'on_failure'"
                )
            job.chain_condition = cc

        if "schedule" in data:
            schedule = data["schedule"]
            if schedule:
                self._validate_cron(schedule)
                job.schedule = schedule
                job.next_run = self._calculate_next_run(schedule)
            else:
                job.schedule = None
                job.next_run = None

        if job.is_recurring and not job.schedule:
            raise ValueError("schedule is required for recurring jobs")

        job.updated_at = datetime.utcnow()
        self.db.commit()
        self.db.refresh(job)
        reconcile_timer(job.id, replace=timer_inputs(job) != previous_timer_inputs)

        logger.info("Updated job %d: %s", job.id, job.name)

        return {
            "status": "success",
            "message": f"Job '{job.name}' updated successfully",
            "job": self._job_to_dict(job),
        }

    def delete_job(self, job_id: int) -> Dict[str, Any]:
        """Delete a job and its history."""
        job = self._get_visible_job_or_raise(job_id)
        job_name = job.name

        self.db.delete(job)
        self.db.commit()
        reconcile_timer(job_id)

        logger.info("Deleted job %d: %s", job_id, job_name)

        return {
            "status": "success",
            "message": f"Job '{job_name}' deleted successfully",
        }

    def get_job(self, job_id: int) -> Dict[str, Any]:
        """Get job details including resolved systems."""
        job = self._get_visible_job_or_raise(job_id)
        return {
            "status": "success",
            "job": self._job_to_dict(job, include_systems=True),
        }

    def list_jobs(
        self,
        status: Optional[str] = None,
        job_type: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """List jobs with optional filtering and pagination."""
        query = self.db.query(Job)

        if status:
            query = query.filter(Job.status == status)
        if job_type:
            query = query.filter(Job.job_type == job_type)

        if self.scope is None:
            total = query.count()
            jobs = (
                query.order_by(Job.created_at.desc()).offset(offset).limit(limit).all()
            )
        else:
            # PRA-281: visibility depends on resolved targets, so filter in Python
            # and paginate the visible set (total reflects visible jobs only).
            ordered = query.order_by(Job.created_at.desc()).all()
            visible = [j for j in ordered if self.is_job_visible(j)]
            total = len(visible)
            jobs = visible[offset : offset + limit]

        return {
            "status": "success",
            "total": total,
            "limit": limit,
            "offset": offset,
            "jobs": [self._job_to_dict(j) for j in jobs],
        }

    def get_active_jobs(self) -> List[Dict[str, Any]]:
        """Get all currently running jobs with progress."""
        running_jobs = self.db.query(Job).filter(Job.status == "running").all()
        result = []
        for job in running_jobs:
            # PRA-281: hide running jobs the caller cannot fully see.
            if not self.is_job_visible(job):
                continue
            history = (
                self.db.query(JobHistory)
                .filter(
                    JobHistory.job_id == job.id,
                    JobHistory.status == "running",
                )
                .order_by(JobHistory.id.desc())
                .first()
            )

            job_dict = self._job_to_dict(job)
            if history:
                targeted = max(history.systems_targeted, 1)
                done = (history.systems_completed or 0) + (history.systems_failed or 0)
                job_dict["current_run"] = {
                    "history_id": history.id,
                    "start_time": _utc_iso(history.start_time),
                    "systems_targeted": history.systems_targeted,
                    "systems_completed": history.systems_completed,
                    "systems_failed": history.systems_failed,
                    "progress_pct": round(done / targeted * 100),
                }
            result.append(job_dict)
        return result

    def get_failed_jobs(self, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        """Get failed job runs with pagination."""
        query = self.db.query(JobHistory).filter(JobHistory.status == "failed")

        if self.scope is None:
            total = query.count()
            history = (
                query.order_by(JobHistory.start_time.desc())
                .offset(offset)
                .limit(limit)
                .all()
            )
        else:
            history, total = self._scoped_history_page(query, limit, offset)

        return {
            "status": "success",
            "total": total,
            "limit": limit,
            "offset": offset,
            "history": [self._history_to_dict(h) for h in history],
        }

    def start_job(self, job_id: int) -> int:
        """Validate and mark a job as running. Returns history_id.

        PRA-281: uses the scope-aware lookup so runtime execution re-checks fleet
        scope against the CURRENT resolved target (grants/targets may have changed
        since create) — an out-of-scope or mixed-scope job is rejected fail-closed,
        indistinguishable from a nonexistent job."""
        job = self._get_visible_job_or_raise(job_id)
        if job.status == "running":
            raise ValueError(f"Job '{job.name}' is already running")
        systems = self._resolve_target_systems(job)
        if not systems:
            raise ValueError(f"No active systems found for job '{job.name}'")
        return self.open_run(job, systems).id

    def open_run(self, job: Job, systems: Optional[List[System]] = None) -> JobHistory:
        """Record a run of ``job`` as started and commit."""
        if systems is None:
            systems = self._resolve_target_systems(job)
        history = JobHistory(
            job_id=job.id,
            start_time=datetime.utcnow(),
            status="running",
            systems_targeted=len(systems),
            systems_completed=0,
            systems_failed=0,
        )
        self.db.add(history)
        job.status = "running"
        self.db.commit()
        self.db.refresh(history)
        return history

    # Window gating, per-host execution and run recording share one run; skipcq: PY-R1000
    def run_job(
        self,
        job_id: int,
        user_id: int,
        ignore_maintenance_window: bool = False,
    ) -> Dict[str, Any]:
        """Execute a job (call from background thread).

        Args:
            job_id: The job to run.
            user_id: Who triggered the run.
            ignore_maintenance_window: If True, skip maintenance window
                enforcement (used for manual/on-demand runs).
        """
        from .package_service import PackageService

        job = self._get_job_or_raise(job_id)
        systems = self._resolve_target_systems(job)

        # Find the latest running history record
        history = (
            self.db.query(JobHistory)
            .filter(
                JobHistory.job_id == job_id,
                JobHistory.status == "running",
            )
            .order_by(JobHistory.id.desc())
            .first()
        )
        if not history:
            # Fallback: create one if called directly
            history = self.open_run(job, systems)

        # Register cancel event for this job (PRA-77)
        cancel_event = threading.Event()
        with _running_jobs_lock:
            _running_jobs[job_id] = {"cancelled": cancel_event}

        logger.info(
            "Running job %d (%s) on %d systems",
            job.id,
            job.name,
            len(systems),
        )

        # Parse package filter
        package_filter = None
        if job.package_filter:
            try:
                package_filter = json.loads(job.package_filter)
            except (json.JSONDecodeError, TypeError):
                pass

        completed = 0
        failed = 0
        skipped = 0
        maintenance_skipped = 0
        not_run = 0
        cancelled = False
        results = []

        # PRA-101: Parallel execution with configurable concurrency
        max_parallel = max(1, getattr(job, "max_parallel", 1) or 1)
        logger.info(
            "Job %d executing with max_parallel=%d on %d systems",
            job.id,
            max_parallel,
            len(systems),
        )

        # Snapshot per-system info before parallelizing (avoid SA session reuse)
        system_info = [(s.id, s.hostname) for s in systems]

        # Only mutating job types are maintenance-window governed on a scheduled
        # run; read/refresh jobs (package_scan/audit) run any time.
        enforce_maintenance_window = (
            not ignore_maintenance_window
            and job_type_respects_maintenance_window(job.job_type)
        )

        def _worker(system_id: int, hostname: str) -> Dict[str, Any]:
            """Run job on one system in its own DB session."""
            if cancel_event.is_set():
                return {
                    "system_id": system_id,
                    "hostname": hostname,
                    "result": {
                        "status": "cancelled",
                        "message": "Cancelled before execution",
                    },
                }

            # Maintenance-window enforcement — scheduled runs of mutating job
            # types only (read/refresh jobs and manual runs skip it).
            if enforce_maintenance_window:
                from .maintenance_window_service import (
                    get_next_window,
                    is_in_maintenance_window,
                )

                mw_db = SessionLocal()
                try:
                    in_window, _ = is_in_maintenance_window(mw_db, system_id)
                    if not in_window:
                        next_win = get_next_window(mw_db, system_id)
                        next_msg = ""
                        if next_win:
                            next_msg = (
                                f" Next window: {next_win['window_name']}"
                                f" at {next_win['next_start']}"
                            )
                        return {
                            "system_id": system_id,
                            "hostname": hostname,
                            "result": {
                                "status": "maintenance_skipped",
                                "message": (
                                    "Skipped — outside maintenance window." + next_msg
                                ),
                            },
                        }
                finally:
                    mw_db.close()

            lock = _get_system_lock(system_id)
            if not lock.acquire(timeout=2):
                return {
                    "system_id": system_id,
                    "hostname": hostname,
                    "result": {
                        "status": "skipped",
                        "message": "System busy - another job is running",
                    },
                }

            worker_db = SessionLocal()
            try:
                worker_pkg_service = PackageService(worker_db)
                worker_system = (
                    worker_db.query(System).filter(System.id == system_id).first()
                )
                if not worker_system:
                    return {
                        "system_id": system_id,
                        "hostname": hostname,
                        "result": {
                            "status": "error",
                            "message": "System not found",
                        },
                    }
                result = self._execute_on_system(
                    worker_pkg_service,
                    job.job_type,
                    worker_system,
                    user_id,
                    package_filter,
                    history_id=history.id,
                )
                # Another package operation holds the host, so nothing was done
                # to it: that is a busy skip, not a failure of this run.
                if result.get("status") == "already_running":
                    result = {**result, "status": "skipped"}
                return {
                    "system_id": system_id,
                    "hostname": hostname,
                    "result": result,
                }
            except Exception as e:  # pylint: disable=broad-except
                logger.error(
                    "Job %d failed on system %d: %s", job.id, system_id, str(e)
                )
                return {
                    "system_id": system_id,
                    "hostname": hostname,
                    "result": {"status": "error", "message": str(e)},
                }
            finally:
                worker_db.close()
                lock.release()

        with ThreadPoolExecutor(max_workers=max_parallel) as executor:
            future_to_sys = {
                executor.submit(_worker, sid, hostname): (sid, hostname)
                for sid, hostname in system_info
            }
            for future in as_completed(future_to_sys):
                if cancel_event.is_set() and not cancelled:
                    cancelled = True
                    logger.info("Job %d cancelled, stopping execution", job.id)

                entry = future.result()
                results.append(entry)
                status = entry["result"].get("status")
                if status == "success":
                    completed += 1
                elif status == "maintenance_skipped":
                    maintenance_skipped += 1
                elif status == "skipped":
                    skipped += 1
                elif status == "cancelled":
                    not_run += 1
                else:
                    failed += 1

                # Update progress in history (main thread session)
                history.systems_completed = completed
                history.systems_failed = failed
                self.db.commit()

        # Clean up running job tracking (PRA-77)
        with _running_jobs_lock:
            _running_jobs.pop(job_id, None)

        # Update history
        history.end_time = datetime.utcnow()
        history.systems_completed = completed
        history.systems_failed = failed
        history.result = json.dumps(results)

        # A run is only "completed" when at least one host action succeeded and
        # none failed. With nothing attempted successfully or unsuccessfully
        # (every host skipped, or no target at all) it is "skipped", which
        # satisfies neither the on_success nor the on_failure chain condition.
        if cancelled:
            history.status = "cancelled"
        elif failed:
            history.status = "failed"
        elif completed:
            history.status = "completed"
        else:
            history.status = "skipped"

        notes = []
        if cancelled:
            notes.append("Cancelled by user")
        elif failed == len(systems) and failed:
            notes.append(f"All {failed} systems failed")
        elif failed:
            notes.append(f"{failed} of {len(systems)} systems failed")
        elif not systems:
            notes.append("No active systems matched the job target")
        skip_notes = _skip_summary(skipped, maintenance_skipped, not_run)
        notes.extend(skip_notes)
        history.error_message = "; ".join(notes) or None

        # Update job. It may have been edited while the run was in progress, so
        # settle it from its saved state, and leave a paused job paused.
        self.db.refresh(job, with_for_update=True)
        if job.status != "paused":
            if job.is_recurring:
                job.status = "scheduled"
            else:
                job.status = "cancelled" if cancelled else "completed"
        job.last_run = datetime.utcnow()
        if job.is_recurring and job.schedule:
            job.next_run = self._calculate_next_run(job.schedule)

        self.db.commit()
        self.db.refresh(history)
        reconcile_timer(job.id)

        # Create notification (PRA-78)
        if cancelled:
            notif_type = "job_cancelled"
            notif_title = f"Job '{job.name}' cancelled"
            notif_message = "Job was cancelled by user"
            notif_severity = "warning"
        elif history.status == "completed":
            notif_type = "job_completed"
            notif_title = f"Job '{job.name}' completed"
            notif_message = (
                "; ".join(
                    [f"{completed} of {len(systems)} systems completed successfully"]
                    + skip_notes
                )
                if skip_notes
                else f"All {completed} systems completed successfully"
            )
            notif_severity = "info"
        elif history.status == "skipped":
            # Delivered as job_completed (the run finished) so existing alert
            # subscriptions and preferences still apply; title and severity
            # state that no host was acted on.
            notif_type = "job_completed"
            notif_title = f"Job '{job.name}' skipped"
            notif_message = "; ".join(["No systems were run"] + notes)
            notif_severity = "warning"
        else:
            notif_type = "job_failed"
            notif_title = f"Job '{job.name}' failed"
            notif_message = "; ".join(
                [f"{completed} systems completed, {failed} failed"] + skip_notes
            )
            notif_severity = "error"

        create_notification(
            self.db,
            type=notif_type,
            title=notif_title,
            message=notif_message,
            severity=notif_severity,
            related_job_id=job.id,
            user_id=user_id,
            scope_system_ids={sys_row.id for sys_row in systems},
        )

        # PRA-81: Trigger dependent jobs (job chaining)
        if not cancelled:
            self._trigger_dependent_jobs(job.id, history.status, user_id)

        outcome = history.status if history.status in ("cancelled", "skipped") else None
        logger.info(
            "Job %d finished: %d succeeded, %d failed, %d skipped, "
            "%d maintenance-skipped%s",
            job.id,
            completed,
            failed,
            skipped,
            maintenance_skipped,
            " (cancelled)" if cancelled else "",
        )

        return {
            "status": "success",
            "message": (
                f"Job '{job.name}' {outcome or 'completed'}: "
                f"{completed} succeeded, {failed} failed, {skipped} skipped"
                + (
                    f", {maintenance_skipped} outside maintenance window"
                    if maintenance_skipped > 0
                    else ""
                )
                + (f", {not_run} not run (cancelled)" if not_run else "")
            ),
            "history": self._history_to_dict(history),
        }

    @staticmethod
    def _execute_on_system(
        pkg_service: Any,
        job_type: str,
        system: System,
        user_id: int,
        package_filter: Optional[Dict[str, Any]] = None,
        history_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Execute a job type on a single system."""
        if job_type == "package_scan":
            return pkg_service.scan_packages(system.id)
        elif job_type == "update":
            package_names = None
            if package_filter and package_filter.get("names"):
                package_names = package_filter["names"]
            return pkg_service.apply_updates(
                system.id,
                package_names=package_names,
                user_id=user_id,
                job_history_id=history_id,
            )
        elif job_type == "security_update":
            return pkg_service.apply_security_updates(
                system.id,
                user_id=user_id,
                job_history_id=history_id,
            )
        elif job_type == "audit":
            # An audit reads inventory only; it never refreshes upstream
            # metadata, so a scheduled audit cannot run a privileged apt update.
            return pkg_service.scan_packages(system.id, refresh=False)
        else:
            raise ValueError(f"Unsupported job type: {job_type}")

    def dry_run_job(self, job_id: int) -> Dict[str, Any]:
        """Preview what a job would do without executing it."""
        from .package_service import PackageService

        # Fail closed for out-of-scope or mixed-scope jobs; a visible job's
        # resolved targets are all in scope, so the preview never exposes
        # out-of-scope hostnames or package operations.
        job = self._get_visible_job_or_raise(job_id)
        systems = self._resolve_target_systems(job)

        package_filter = None
        if job.package_filter:
            try:
                package_filter = json.loads(job.package_filter)
            except (json.JSONDecodeError, TypeError):
                pass

        pkg_service = PackageService(self.db)
        preview = [
            {
                "system_id": system.id,
                "hostname": system.hostname,
                **self._preview_system(
                    job.job_type, system, pkg_service, package_filter
                ),
            }
            for system in systems
        ]

        return {
            "status": "success",
            "dry_run": True,
            "job_id": job.id,
            "job_name": job.name,
            "job_type": job.job_type,
            "systems_targeted": len(systems),
            "total_packages_affected": sum(
                len(entry["packages_affected"]) for entry in preview
            ),
            "preview": preview,
        }

    def _preview_system(
        self,
        job_type: str,
        system: System,
        pkg_service: Any,
        package_filter: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """What ``job_type`` would do on ``system``, read from stored inventory.

        Never contacts the host and writes nothing. Held packages are never
        previewed as affected.
        """
        if job_type in ("package_scan", "audit"):
            return {
                "action": "Would scan packages",
                "installed_packages": (
                    self.db.query(Package)
                    .filter(Package.system_id == system.id)
                    .count()
                ),
                "packages_affected": [],
            }

        if job_type == "update":
            updates = pkg_service.get_updates(system_id=system.id)
            if package_filter and package_filter.get("names"):
                names_filter = set(package_filter["names"])
                updates = [u for u in updates if u["package_name"] in names_filter]
            action = "Would update packages"
        elif job_type == "security_update":
            updates = pkg_service.get_security_updates(system_id=system.id)
            action = "Would apply security updates"
        else:
            return {
                "action": f"Unknown job type: {job_type}",
                "packages_affected": [],
            }

        held = self._held_package_names(system.id)
        return {
            "action": action,
            "packages_affected": [
                {
                    "name": u["package_name"],
                    "from_version": u["installed_version"],
                    "to_version": u["available_version"],
                    "type": u["update_type"],
                }
                for u in updates
                if u["package_name"] not in held
            ],
        }

    def _held_package_names(self, system_id: int) -> Set[str]:
        """Names of the packages on ``system_id`` that are held back."""
        return {
            p.name
            for p in self.db.query(Package)
            .filter(Package.system_id == system_id, Package.is_held.is_(True))
            .all()
        }

    def rollback_job_history(self, history_id: int, user_id: int) -> Dict[str, Any]:
        """Roll back the packages updated by a job execution."""
        from .package_service import PackageService

        job = self._get_rollback_job(history_id)
        by_system = self._rollback_versions_by_system(history_id)

        # Defense in depth: never partially roll back out-of-scope package
        # operations for a scoped caller. If the history touched any system now
        # outside scope (e.g. grants changed since the run), fail closed.
        if self.scope is not None and not set(by_system).issubset(self.scope):
            raise JobNotFound(f"Job history {history_id} not found")

        pkg_service = PackageService(self.db)
        results = []
        total_rolled_back = 0
        total_failed = 0

        for system_id, pkg_versions in by_system.items():
            system = self.db.query(System).filter(System.id == system_id).first()
            if not system:
                continue
            # Install, record and count inside one boundary: a host whose
            # result cannot be accounted for gets an error entry and the
            # remaining hosts are still rolled back.
            try:
                result = pkg_service.install_specific_versions(
                    system_id=system_id,
                    package_versions=pkg_versions,
                    user_id=user_id,
                )
                results.append(
                    {
                        "system_id": system_id,
                        "hostname": system.hostname,
                        "result": result,
                    }
                )
                if result.get("status") == "success":
                    total_rolled_back += result.get("packages_rolled_back", 0)
                else:
                    total_failed += 1
            except Exception as e:  # pylint: disable=broad-except
                logger.error("Rollback failed on system %d: %s", system_id, str(e))
                results.append(
                    {
                        "system_id": system_id,
                        "hostname": system.hostname,
                        "result": {"status": "error", "message": str(e)},
                    }
                )
                total_failed += 1

        create_notification(
            self.db,
            type="job_rollback",
            title=f"Job '{job.name}' rolled back",
            message=(
                f"Rolled back {total_rolled_back} packages "
                f"across {len(by_system)} system(s)"
            ),
            severity="warning" if total_failed == 0 else "error",
            related_job_id=job.id,
            user_id=user_id,
            scope_system_ids=set(by_system),
        )

        return {
            "status": "success",
            "history_id": history_id,
            "job_id": job.id,
            "total_systems": len(by_system),
            "total_rolled_back": total_rolled_back,
            "total_failed": total_failed,
            "results": results,
        }

    def _get_rollback_job(self, history_id: int) -> Job:
        """The job behind ``history_id``, if the caller may roll it back.

        A scoped caller may only roll back a history whose job is fully in
        scope; an out-of-scope, mixed-scope or orphaned history is
        indistinguishable from a nonexistent one. Only update and
        security_update jobs have anything to roll back.
        """
        history = self.db.query(JobHistory).filter(JobHistory.id == history_id).first()
        if not history:
            raise ValueError(f"Job history {history_id} not found")

        job = self.db.query(Job).filter(Job.id == history.job_id).first()
        if self.scope is not None and (not job or not self.is_job_visible(job)):
            raise JobNotFound(f"Job history {history_id} not found")
        if not job or job.job_type not in ("update", "security_update"):
            raise ValueError("Rollback only supported for update/security_update jobs")
        return job

    def _rollback_versions_by_system(self, history_id: int) -> Dict[int, List[tuple]]:
        """Pre-update versions to restore, as ``{system_id: [(name, version)]}``,
        from the completed updates recorded for this job execution."""
        package_ops = (
            self.db.query(PackageHistory)
            .filter(
                PackageHistory.job_history_id == history_id,
                PackageHistory.status == "completed",
                PackageHistory.operation == "update",
                PackageHistory.old_version.isnot(None),
            )
            .all()
        )
        if not package_ops:
            raise ValueError(
                "No rollback-eligible package operations found for this job"
            )

        by_system: Dict[int, List[tuple]] = {}
        for op in package_ops:
            pkg = self.db.query(Package).filter(Package.id == op.package_id).first()
            if pkg:
                by_system.setdefault(op.system_id, []).append(
                    (pkg.name, op.old_version)
                )
        return by_system

    def cancel_job_run(self, job_id: int) -> Dict[str, Any]:
        """Cancel a running job by job ID."""
        # PRA-281: enforce scope BEFORE any side effect — a scoped caller must not
        # be able to signal cancellation of an out-of-scope job. Out-of-scope →
        # non-disclosing not-found.
        job = self._get_visible_job_or_raise(job_id)

        # Signal the running thread to stop (PRA-77)
        with _running_jobs_lock:
            running = _running_jobs.get(job_id)

        if running:
            running["cancelled"].set()
            logger.info("Sent cancel signal for job %d", job_id)

        if job.status != "running":
            raise ValueError(f"Job '{job.name}' is not currently running")

        # Find and update the running history entry
        history = (
            self.db.query(JobHistory)
            .filter(
                JobHistory.job_id == job_id,
                JobHistory.status == "running",
            )
            .order_by(JobHistory.id.desc())
            .first()
        )

        if history:
            history.status = "cancelled"
            history.end_time = datetime.utcnow()
            history.error_message = "Cancelled by user"

        job.status = "scheduled" if job.is_recurring else "cancelled"

        # Create cancellation notification (PRA-78)
        create_notification(
            self.db,
            type="job_cancelled",
            title=f"Job '{job.name}' cancelled",
            message="Job was cancelled by user",
            severity="warning",
            related_job_id=job.id,
            scope_system_ids=self.notification_hosts(job),
        )
        reconcile_timer(job_id)

        logger.info("Cancelled job %d: %s", job_id, job.name)

        result = {
            "status": "success",
            "message": f"Job '{job.name}' cancelled",
        }
        if history:
            result["history"] = self._history_to_dict(history)
        return result

    def get_job_history(
        self, job_id: int, limit: int = 50, offset: int = 0
    ) -> Dict[str, Any]:
        """Get execution history for a specific job."""
        # PRA-281: out-of-scope job → non-disclosing not-found; a visible job's
        # histories are all for in-scope systems.
        self._get_visible_job_or_raise(job_id)

        total = self.db.query(JobHistory).filter(JobHistory.job_id == job_id).count()
        history = (
            self.db.query(JobHistory)
            .options(joinedload(JobHistory.job))
            .filter(JobHistory.job_id == job_id)
            .order_by(JobHistory.start_time.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )

        return {
            "status": "success",
            "total": total,
            "limit": limit,
            "offset": offset,
            "history": [self._history_to_dict(h) for h in history],
        }

    def get_all_history(self, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        """Get all job execution history with pagination."""
        query = self.db.query(JobHistory).options(joinedload(JobHistory.job))

        if self.scope is None:
            total = self.db.query(JobHistory).count()
            history = (
                query.order_by(JobHistory.start_time.desc())
                .offset(offset)
                .limit(limit)
                .all()
            )
        else:
            history, total = self._scoped_history_page(query, limit, offset)

        return {
            "status": "success",
            "total": total,
            "limit": limit,
            "offset": offset,
            "history": [self._history_to_dict(h) for h in history],
        }

    def _scoped_history_page(self, query, limit: int, offset: int):
        """PRA-281: order+filter a JobHistory query to histories whose job is
        visible in the caller's scope, then paginate. Histories whose job is
        deleted (unresolvable target) are hidden fail-closed. Returns
        ``(page_rows, visible_total)``."""
        ordered = query.order_by(JobHistory.start_time.desc()).all()
        job_cache: Dict[int, bool] = {}
        visible = []
        for h in ordered:
            jid = h.job_id
            if jid not in job_cache:
                job = h.job or self.db.query(Job).filter(Job.id == jid).first()
                job_cache[jid] = bool(job) and self.is_job_visible(job)
            if job_cache[jid]:
                visible.append(h)
        return visible[offset : offset + limit], len(visible)

    # --- PRA-81: Job chaining ---

    def _trigger_dependent_jobs(
        self, completed_job_id: int, completion_status: str, user_id: int
    ):
        """After a job completes, check for and trigger dependent jobs."""
        dependents = (
            self.db.query(Job)
            .filter(
                Job.depends_on_job_id == completed_job_id,
                Job.status.in_(["scheduled", "completed"]),
            )
            .all()
        )

        for dep_job in dependents:
            condition = dep_job.chain_condition or "on_success"
            should_run = False

            if condition == "on_complete":
                should_run = True
            elif condition == "on_success" and completion_status == "completed":
                should_run = True
            elif condition == "on_failure" and completion_status == "failed":
                should_run = True

            if should_run:
                logger.info(
                    "Chain trigger: job %d -> job %d (%s) [condition=%s, status=%s]",
                    completed_job_id,
                    dep_job.id,
                    dep_job.name,
                    condition,
                    completion_status,
                )
                try:
                    self.run_job(dep_job.id, user_id)
                except Exception as e:  # pylint: disable=broad-except
                    logger.error(
                        "Failed to trigger dependent job %d: %s",
                        dep_job.id,
                        str(e),
                    )
            else:
                logger.info(
                    "Chain skip: job %d condition '%s' not met (parent status=%s)",
                    dep_job.id,
                    condition,
                    completion_status,
                )

    def get_job_chains(self) -> List[Dict[str, Any]]:
        """Return all job chains (jobs with dependencies, shown as a tree)."""
        all_jobs = self.db.query(Job).all()
        if self.scope is not None:
            # PRA-281: drop jobs the caller cannot fully see; a child whose parent
            # is out of scope is handled as an orphan dependent by the logic below.
            all_jobs = [j for j in all_jobs if self.is_job_visible(j)]
        dep_ids = {
            j.depends_on_job_id for j in all_jobs if j.depends_on_job_id is not None
        }
        chain_job_ids = dep_ids | {
            j.id for j in all_jobs if j.depends_on_job_id is not None
        }

        if not chain_job_ids:
            return []

        chains = []
        visited = set()

        for job in all_jobs:
            if (
                job.id in dep_ids
                and job.depends_on_job_id is None
                and job.id not in visited
            ):
                chain = self._build_chain(job, all_jobs, visited)
                chains.append(chain)

        # Also include orphan dependents (parent deleted)
        for job in all_jobs:
            if job.depends_on_job_id is not None and job.id not in visited:
                chains.append(
                    {
                        "id": job.id,
                        "name": job.name,
                        "status": job.status,
                        "chain_condition": job.chain_condition,
                        "depends_on_job_id": job.depends_on_job_id,
                        "children": [],
                    }
                )
                visited.add(job.id)

        # PRA-281: a visible orphan dependent whose parent was filtered out (hidden)
        # must not expose the hidden parent id. Null any depends_on_job_id that does
        # not reference a job in the visible set.
        if self.scope is not None:
            visible_ids = {j.id for j in all_jobs}
            for chain in chains:
                self._sanitize_chain_parents(chain, visible_ids)

        return chains

    def _sanitize_chain_parents(
        self, node: Dict[str, Any], visible_ids: Set[int]
    ) -> None:
        """Null ``depends_on_job_id`` on any chain node that references a job not in
        the visible set, so a hidden parent id never leaks (recurses children)."""
        if node.get("depends_on_job_id") not in visible_ids:
            node["depends_on_job_id"] = None
        for child in node.get("children", []):
            self._sanitize_chain_parents(child, visible_ids)

    def _build_chain(
        self, root: Job, all_jobs: List[Job], visited: set
    ) -> Dict[str, Any]:
        """Recursively build a chain tree from a root job."""
        visited.add(root.id)
        children = []
        for job in all_jobs:
            if job.depends_on_job_id == root.id and job.id not in visited:
                children.append(self._build_chain(job, all_jobs, visited))

        return {
            "id": root.id,
            "name": root.name,
            "status": root.status,
            "chain_condition": root.chain_condition,
            "depends_on_job_id": root.depends_on_job_id,
            "children": children,
        }
