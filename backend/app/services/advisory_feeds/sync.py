"""Scheduled and on-demand publisher advisory refresh.

Contract:

* **Single flight.** A per-source session advisory lock plus a partial unique
  index allow one running refresh per source across every worker. A second
  caller gets ``already_running`` and does no work.
* **Last good snapshot.** A full-catalog source (Debian tracker, Ubuntu OVAL)
  is parsed completely and then applied, with its withdrawals, in one
  transaction; any failure rolls back and leaves the previous snapshot and
  ``last_success_at`` untouched. An incremental source (Red Hat CSAF) commits
  per batch with a resume cursor, so each advisory is individually consistent
  and an interrupted run continues where it stopped.
* **Interruption.** A run whose heartbeat lapsed is closed as ``interrupted``
  by the next claim, so a crashed worker never blocks a source.
* **Offline mode.** ``ADVISORY_FEEDS_OFFLINE`` records a ``skipped_offline`` run
  and makes no request. Manual JSON import is unaffected.
* **Freshness.** Derived from ``last_success_at`` and the configured interval
  at read time, and persisted by a watchdog that does not depend on refresh
  runs existing, so a stopped scheduler is still detected.
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import re
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from sqlalchemy import update as sql_update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ...core.redaction import redact_text
from ...db.models import (
    CisaKevEntry,
    PatchAdvisory,
    PatchAdvisoryFeedRun,
    PatchAdvisoryFeedSource,
    PatchAdvisoryFixedPackage,
)
from ..audit_event_service import safe_emit
from ..cve_enrichment_service import enqueue_hosts_for_keys, record_counts
from ..patch_advisory_service import (
    SOURCE_KIND_DEBIAN_SECURITY,
    SOURCE_KIND_REDHAT_UPDATEINFO,
    SOURCE_KIND_UBUNTU_USN,
    VALID_SOURCE_KINDS,
    PatchAdvisoryError,
    drain_recompute_queue,
    enqueue_hosts_for_targets,
    mark_vendor_observed,
    upsert_payload,
    withdraw_feed_advisories,
)
from ..scheduler_lock import claim_scheduler_job
from . import cve_list, debian_tracker, freshness_notices, kev, redhat_csaf, ubuntu_oval
from .common import (
    FeedError,
    FeedParseError,
    FeedPlan,
    allow_private_targets,
    is_offline_mode,
    validate_base_url,
)
from .cve_list import SOURCE_KIND_CVE_LIST_V5
from .fetcher import Fetcher
from .freshness_state import (  # noqa: F401; pylint: disable=unused-import
    FRESHNESS_GRACE_FACTOR,
    derive_freshness,
    freshness_deadline,
    stale_after,
)
from .kev import SOURCE_KIND_CISA_KEV
from .scope import default_scope, effective_scope

logger = logging.getLogger(__name__)

# ASCII "AF" namespace for the per-source advisory lock key space.
FEED_LOCK_NAMESPACE = 0x4146

AUDIT_FEED_CONFIGURED = "patch_advisory_feed.configured"
AUDIT_FEED_SYNC_REQUESTED = "patch_advisory_feed.sync_requested"
AUDIT_FEED_REFRESHED = "patch_advisory_feed.refresh_completed"
AUDIT_FEED_FAILED = "patch_advisory_feed.refresh_failed"
AUDIT_FEED_SKIPPED = "patch_advisory_feed.refresh_skipped"
AUDIT_FEED_STALE = "patch_advisory_feed.stale"
AUDIT_FEED_RECOVERED = "patch_advisory_feed.recovered"
AUDIT_FEED_IMPORTED = "patch_advisory_feed.imported"

# Sources that enrich advisories rather than provide them. They share the
# schedule, freshness, single-flight, offline and audit behavior of the advisory
# feeds, but apply what they read to their own stores.
ENRICHMENT_KINDS = frozenset({SOURCE_KIND_CISA_KEV, SOURCE_KIND_CVE_LIST_V5})
FEED_SOURCE_KINDS = frozenset(VALID_SOURCE_KINDS) | ENRICHMENT_KINDS

# A running refresh with no heartbeat for this long is considered dead.
RUN_HEARTBEAT_TIMEOUT = timedelta(minutes=15)
# After a failure the source is retried sooner than its normal interval.
FAILURE_RETRY = timedelta(minutes=30)
# A refresh that has more work queued continues shortly rather than waiting a
# whole interval.
BACKLOG_RETRY = timedelta(minutes=5)
# A snapshot that shrinks below this fraction of the last good one is refused
# rather than treated as the publisher withdrawing everything.
SHRINK_GUARD_FRACTION = 0.5
SHRINK_GUARD_MIN_EXISTING = 20

FEED_LABELS: Dict[str, Dict[str, str]] = {
    SOURCE_KIND_DEBIAN_SECURITY: {
        "label": "Debian Security Tracker",
        "publisher": "security-tracker.debian.org",
        "format": "Security Tracker JSON",
    },
    SOURCE_KIND_UBUNTU_USN: {
        "label": "Ubuntu USN OVAL",
        "publisher": "security-metadata.canonical.com",
        "format": "OVAL (bzip2 XML)",
    },
    SOURCE_KIND_REDHAT_UPDATEINFO: {
        "label": "Red Hat CSAF advisories",
        "publisher": "security.access.redhat.com",
        "format": "CSAF 2.0",
    },
    SOURCE_KIND_CISA_KEV: {
        "label": "CISA Known Exploited Vulnerabilities",
        "publisher": "www.cisa.gov",
        "format": "KEV catalog JSON",
    },
    SOURCE_KIND_CVE_LIST_V5: {
        "label": "CVE List V5 records",
        "publisher": "raw.githubusercontent.com",
        "format": "CVE Record Format 5 JSON",
    },
}
DEFAULT_INTERVAL_HOURS = {
    SOURCE_KIND_DEBIAN_SECURITY: 24,
    SOURCE_KIND_UBUNTU_USN: 24,
    SOURCE_KIND_REDHAT_UPDATEINFO: 12,
    SOURCE_KIND_CISA_KEV: 12,
    SOURCE_KIND_CVE_LIST_V5: 6,
}

_RELEASE_TOKEN = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


class FeedConfigError(ValueError):
    """Invalid operator configuration for a feed."""


class FeedBlocked(Exception):
    """A manual refresh cannot start; ``code`` says why."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclasses.dataclass
class RunResult:
    status: str
    run_id: Optional[int] = None
    already_running: bool = False
    imported: int = 0
    refreshed: int = 0
    unchanged: int = 0
    withdrawn: int = 0
    errors: int = 0
    error: Optional[str] = None


# -- configuration ----------------------------------------------------------


def _check_int(value: Any, name: str, low: int, high: int) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not low <= value <= high
    ):
        raise FeedConfigError(f"{name} must be an integer from {low} to {high}")
    return value


# The options each source kind accepts.
_ALLOWED_OPTIONS: Dict[str, Set[str]] = {
    SOURCE_KIND_DEBIAN_SECURITY: {"resolved_since_year", "base_url"},
    SOURCE_KIND_UBUNTU_USN: {"base_url"},
    SOURCE_KIND_REDHAT_UPDATEINFO: {
        "since_year",
        "types",
        "max_documents_per_run",
        "requests_per_second",
        "base_url",
    },
    SOURCE_KIND_CISA_KEV: {"base_url"},
    SOURCE_KIND_CVE_LIST_V5: {
        "since_year",
        "max_documents_per_run",
        "requests_per_second",
        "base_url",
    },
}


def _require_scope_object(kind: str, scope: Any) -> None:
    if kind not in FEED_SOURCE_KINDS:
        raise FeedConfigError("unknown source kind")
    if not isinstance(scope, dict):
        raise FeedConfigError("scope must be an object")
    extra = set(scope) - {"releases", "options"}
    if extra:
        raise FeedConfigError(f"unknown scope field(s): {sorted(extra)}")


def _clean_releases(kind: str, releases: Any) -> List[str]:
    """The distinct release names of an advisory feed; enrichment feeds have
    none."""
    if kind in ENRICHMENT_KINDS:
        if releases:
            raise FeedConfigError("this feed has no release scope")
        return []
    if releases is None:
        releases = default_scope(kind)["releases"]
    if not isinstance(releases, list) or not releases or len(releases) > 12:
        raise FeedConfigError("releases must be a list of 1 to 12 release names")
    cleaned: List[str] = []
    for item in releases:
        if not isinstance(item, str) or not _RELEASE_TOKEN.match(item):
            raise FeedConfigError(
                "release names may use letters, digits, '.', '_' and '-'"
            )
        if item not in cleaned:
            cleaned.append(item)
    return cleaned


def _requests_per_second(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FeedConfigError("requests_per_second must be a number")
    if not 0.5 <= float(value) <= 20:
        raise FeedConfigError("requests_per_second must be from 0.5 to 20")
    return float(value)


def _advisory_types(value: Any) -> List[str]:
    if not isinstance(value, list) or not value:
        raise FeedConfigError("types must be a non-empty list")
    bad = [t for t in value if t not in ("rhsa", "rhba", "rhea")]
    if bad:
        raise FeedConfigError("types may only contain rhsa, rhba, rhea")
    return sorted(set(value))


def _base_url_option(value: Any) -> str:
    try:
        return validate_base_url(value)
    except ValueError as exc:
        raise FeedConfigError(str(exc)) from exc


def _option_value(kind: str, key: str, value: Any) -> Any:
    """The normalized value of one option the kind accepts."""
    if key in ("resolved_since_year", "since_year"):
        return _check_int(value, key, 1999, 2100)
    if key == "max_documents_per_run":
        ceiling = (
            cve_list.HARD_MAX_DOCUMENTS
            if kind == SOURCE_KIND_CVE_LIST_V5
            else redhat_csaf.HARD_MAX_DOCUMENTS
        )
        return _check_int(value, key, 1, ceiling)
    if key == "requests_per_second":
        return _requests_per_second(value)
    if key == "types":
        return _advisory_types(value)
    return _base_url_option(value)


def validate_scope(kind: str, scope: Any) -> Dict[str, Any]:
    """Validate and normalize operator-supplied scope. Unknown keys are
    rejected so a typo never silently changes what is fetched."""
    _require_scope_object(kind, scope)
    cleaned = _clean_releases(kind, scope.get("releases"))
    options = scope.get("options") or {}
    if not isinstance(options, dict):
        raise FeedConfigError("options must be an object")
    unknown = set(options) - _ALLOWED_OPTIONS[kind]
    if unknown:
        raise FeedConfigError(f"unknown option(s): {sorted(unknown)}")
    out = {key: _option_value(kind, key, value) for key, value in options.items()}
    return {"releases": cleaned, "options": out}


def ensure_sources(db: Session) -> List[PatchAdvisoryFeedSource]:
    """Every source row, created disabled on first use."""
    rows = {r.source_kind: r for r in db.query(PatchAdvisoryFeedSource).all()}
    created = False
    for kind in sorted(FEED_SOURCE_KINDS):
        if kind not in rows:
            row = PatchAdvisoryFeedSource(
                source_kind=kind,
                enabled=False,
                interval_hours=DEFAULT_INTERVAL_HOURS[kind],
                freshness_state="disabled",
            )
            db.add(row)
            rows[kind] = row
            created = True
    if created:
        try:
            db.commit()
        except IntegrityError:
            # Another worker created the rows first; use theirs.
            db.rollback()
            return ensure_sources(db)
    return [rows[k] for k in sorted(rows)]


def get_source(db: Session, kind: str) -> PatchAdvisoryFeedSource:
    if kind not in FEED_SOURCE_KINDS:
        raise FeedConfigError("unknown source kind")
    ensure_sources(db)
    return (
        db.query(PatchAdvisoryFeedSource)
        .filter(PatchAdvisoryFeedSource.source_kind == kind)
        .one()
    )


def _merge_scope(
    source: PatchAdvisoryFeedSource, scope: Dict[str, Any]
) -> Dict[str, Any]:
    """Apply a partial scope update over the stored one.

    ``releases`` replaces the release list when supplied. ``options`` merges key
    by key, so a change to the releases from an ordinary edit form leaves the
    advanced options an operator set earlier alone; a key set to ``null`` removes
    that option.
    """
    if not isinstance(scope, dict):
        raise FeedConfigError("scope must be an object")
    stored = source.scope or {}
    merged_options = dict(stored.get("options") or {})
    supplied = scope.get("options")
    if supplied is not None:
        if not isinstance(supplied, dict):
            raise FeedConfigError("options must be an object")
        for key, value in supplied.items():
            if value is None:
                merged_options.pop(key, None)
            else:
                merged_options[key] = value
    extra = set(scope) - {"releases", "options"}
    if extra:
        raise FeedConfigError(f"unknown scope field(s): {sorted(extra)}")
    return {
        "releases": scope.get("releases", stored.get("releases")),
        "options": merged_options,
    }


_ADVISORY_ID_RH = re.compile(r"^RH([SBE])A-(\d{4}):\d+$")


def _red_hat_bound_reason(
    advisory_id: str, types: Set[str], since_year: Any
) -> Optional[str]:
    """Why a Red Hat advisory falls outside the type or year bound, if it does."""
    match = _ADVISORY_ID_RH.match(advisory_id)
    if not match:
        return None
    letter = {"S": "rhsa", "B": "rhba", "E": "rhea"}[match.group(1)]
    if types and letter not in types:
        return "advisory type is outside the configured scope"
    if since_year is not None and int(match.group(2)) < int(since_year):
        return "advisory year is outside the configured scope"
    return None


def _release_key(kind: str, release: str) -> str:
    """The form a target release takes in the scope: Red Hat is scoped by major."""
    if kind == SOURCE_KIND_REDHAT_UPDATEINFO:
        return release.split(".", maxsplit=1)[0]
    return release


def _narrow_advisory(
    db: Session,
    advisory: PatchAdvisory,
    allowed: Set[str],
    reason: Optional[str],
    touched: Set[Tuple[str, str, str]],
    now: datetime,
) -> bool:
    """Delete one advisory's out-of-scope targets and withdraw it when nothing
    in scope remains or ``reason`` already excludes it. True when withdrawn."""
    targets = (
        db.query(PatchAdvisoryFixedPackage)
        .filter(PatchAdvisoryFixedPackage.advisory_id == advisory.id)
        .all()
    )
    doomed = [
        t
        for t in targets
        if _release_key(advisory.source_kind, t.distro_release) not in allowed
    ]
    for target in doomed:
        touched.add((target.distro_id, target.distro_release, target.package_name))
        db.delete(target)
    if doomed or reason is not None:
        # The stored copy no longer matches what the publisher serves, so
        # the same bytes read again under a wider scope are a refresh that
        # restores the removed targets, not an unchanged advisory.
        advisory.digest = hashlib.sha256(
            f"scope-narrowed:{advisory.digest}".encode()
        ).hexdigest()
    if reason is None and doomed and len(doomed) == len(targets):
        reason = "no release of this advisory is inside the configured scope"
    if reason is None:
        return False
    for target in targets:
        touched.add((target.distro_id, target.distro_release, target.package_name))
    advisory.withdrawn_at = now
    advisory.withdrawn_reason = reason
    return True


def _withdraw_outside_scope(
    db: Session,
    kind: str,
    scope: Dict[str, Any],
    touched: Set[Tuple[str, str, str]],
    now: datetime,
) -> int:
    """Remove what a narrowed scope no longer covers from the catalog.

    Targets for releases outside the scope are deleted, and a feed advisory left
    with no target, or outside a Red Hat year or type bound, is withdrawn with
    its reason. Operator-imported advisories are never touched. The caller
    commits this together with the configuration change.
    """
    red_hat = kind == SOURCE_KIND_REDHAT_UPDATEINFO
    allowed = {_release_key(kind, r) for r in scope["releases"]}
    options = (scope.get("options") or {}) if red_hat else {}
    since_year = options.get("since_year")
    types = {t.lower() for t in options.get("types") or ()}
    withdrawn = 0

    advisories = (
        db.query(PatchAdvisory)
        .filter(
            PatchAdvisory.source_kind == kind,
            PatchAdvisory.origin == "feed",
            PatchAdvisory.withdrawn_at.is_(None),
        )
        .all()
    )
    for advisory in advisories:
        reason = None
        if red_hat:
            reason = _red_hat_bound_reason(
                advisory.source_advisory_id, types, since_year
            )
        if _narrow_advisory(db, advisory, allowed, reason, touched, now):
            withdrawn += 1
    return withdrawn


def _change_interval(
    source: PatchAdvisoryFeedSource, interval_hours: int, changes: Dict[str, Any]
) -> None:
    interval_hours = _check_int(interval_hours, "interval_hours", 1, 168)
    if interval_hours != source.interval_hours:
        changes["interval_hours"] = [source.interval_hours, interval_hours]
        source.interval_hours = interval_hours


def _change_scope(
    db: Session,
    source: PatchAdvisoryFeedSource,
    scope: Dict[str, Any],
    changes: Dict[str, Any],
    touched: Set[Tuple[str, str, str]],
    now: datetime,
) -> None:
    kind = source.source_kind
    cleaned = validate_scope(kind, _merge_scope(source, scope))
    previous = validate_scope(kind, source.scope) if source.scope else None
    if cleaned == previous:
        return
    changes["scope"] = cleaned
    source.scope = cleaned
    source.config_generation = (source.config_generation or 1) + 1
    source.validators = None
    # One snapshot may be smaller than the last under the new scope. A
    # record stream has no snapshot to shrink and simply starts over.
    source.cursor = None if kind == SOURCE_KIND_CVE_LIST_V5 else {"allow_shrink": True}
    if source.enabled:
        source.next_due_at = now
    if kind not in ENRICHMENT_KINDS:
        withdrawn = _withdraw_outside_scope(db, kind, cleaned, touched, now)
        if withdrawn:
            changes["withdrawn_for_scope"] = withdrawn


def _change_enabled(
    source: PatchAdvisoryFeedSource,
    enabled: bool,
    changes: Dict[str, Any],
    now: datetime,
) -> None:
    if enabled == source.enabled:
        return
    changes["enabled"] = [source.enabled, enabled]
    source.enabled = enabled
    if enabled:
        source.enabled_at = now
        source.freshness_changed_at = now
        source.next_due_at = now
    else:
        source.enabled_at = None
        source.next_due_at = None


def configure_source(
    db: Session,
    kind: str,
    *,
    enabled: Optional[bool] = None,
    interval_hours: Optional[int] = None,
    scope: Optional[Dict[str, Any]] = None,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    now: Optional[datetime] = None,
) -> PatchAdvisoryFeedSource:
    """Apply operator configuration and audit it.

    ``scope`` is a partial update merged over the stored scope. Changing the
    scope clears the resume cursor and validators so the next refresh re-reads
    under the new scope, permits one snapshot that is smaller than the last, and
    withdraws, in the same transaction, what the narrowed scope no longer covers;
    the hosts that were affected are queued for recomputation.
    """
    now = now or datetime.utcnow()
    source = get_source(db, kind)
    # Serialize with refreshes and other edits, and read the stored scope after
    # the lock so a concurrent edit is merged over, never overwritten.
    db.query(PatchAdvisoryFeedSource).filter(
        PatchAdvisoryFeedSource.id == source.id
    ).with_for_update().one()
    db.refresh(source)
    changes: Dict[str, Any] = {}
    touched: Set[Tuple[str, str, str]] = set()
    if interval_hours is not None:
        _change_interval(source, interval_hours, changes)
    if scope is not None:
        _change_scope(db, source, scope, changes, touched, now)
    if enabled is not None:
        _change_enabled(source, enabled, changes, now)
    if not changes:
        return source
    source.config_updated_by = actor_user_id
    source.config_updated_at = now
    enqueue_hosts_for_targets(db, touched, "scope")
    db.commit()
    evaluate_freshness(db, source, now=now)
    safe_emit(
        action=AUDIT_FEED_CONFIGURED,
        outcome="success",
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        target_kind="patch_advisory_feed",
        target_id=kind,
        context={"source_kind": kind, "changes": changes},
    )
    return source


# -- freshness --------------------------------------------------------------


def evaluate_freshness(
    db: Session,
    source: PatchAdvisoryFeedSource,
    *,
    now: Optional[datetime] = None,
    emit: bool = True,
) -> str:
    """Derive the freshness state and, when it changed, persist the transition
    exactly once (compare-and-set) and audit stale/recovered edges."""
    now = now or datetime.utcnow()
    # Serialize with every other writer of this source (a refresh success, a
    # configuration change, another evaluation) and judge the row as it is now,
    # not as this worker loaded it, so a stale reading cannot be recorded over a
    # fresh one.
    source = freshness_notices.lock_source(db, source)
    derived = derive_freshness(source, now)
    previous = source.freshness_state
    if derived == previous:
        # No transition to record, but the outage record may still be behind: a
        # source already stale when announcements were introduced, or one held
        # idle while offline, is brought up to date here.
        db.commit()
        if emit:
            freshness_notices.reconcile(db, source, now=now)
        return derived
    values: Dict[str, Any] = {"freshness_state": derived, "freshness_changed_at": now}
    if derived == "stale":
        values["stale_since"] = now
    elif previous == "stale" and derived == "fresh":
        values["recovered_at"] = now
    result = db.execute(
        sql_update(PatchAdvisoryFeedSource)
        .where(
            PatchAdvisoryFeedSource.id == source.id,
            PatchAdvisoryFeedSource.freshness_state == previous,
        )
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    db.commit()
    db.refresh(source)
    if result.rowcount != 1:
        return source.freshness_state  # another worker recorded the transition
    if emit and derived == "stale":
        _emit_transition(AUDIT_FEED_STALE, source, now)
    elif emit and previous == "stale" and derived == "fresh":
        _emit_transition(AUDIT_FEED_RECOVERED, source, now)
    if emit:
        freshness_notices.reconcile(db, source, now=now)
    return derived


def _emit_transition(
    action: str, source: PatchAdvisoryFeedSource, now: datetime
) -> None:
    safe_emit(
        action=action,
        outcome="failure" if action == AUDIT_FEED_STALE else "success",
        target_kind="patch_advisory_feed",
        target_id=source.source_kind,
        context={
            "source_kind": source.source_kind,
            "last_success_at": (
                source.last_success_at.isoformat() if source.last_success_at else None
            ),
            "interval_hours": source.interval_hours,
            "stale_after_hours": source.interval_hours * FRESHNESS_GRACE_FACTOR,
            "offline": is_offline_mode(),
            "at": now.isoformat(),
        },
    )


def check_all_freshness(
    db: Session, *, now: Optional[datetime] = None
) -> Dict[str, str]:
    """Watchdog body: evaluate every source. Independent of refresh runs."""
    now = now or datetime.utcnow()
    return {
        s.source_kind: evaluate_freshness(db, s, now=now) for s in ensure_sources(db)
    }


# -- runs -------------------------------------------------------------------


def tracked_open_ids(db: Session, kind: str) -> Set[str]:
    """Active feed advisories that are followed: they hold a vendor-confirmed
    affected target now, or were followed while open (``raw.tracked``) and have
    since been fixed. Such an advisory is kept across every later snapshot while
    the publisher still lists it, so a fix published later is received, and the
    fix stays, even when the CVE is older than the history cutoff."""
    base = db.query(PatchAdvisory.source_advisory_id).filter(
        PatchAdvisory.source_kind == kind,
        PatchAdvisory.origin == "feed",
        PatchAdvisory.withdrawn_at.is_(None),
    )
    open_now = base.join(
        PatchAdvisoryFixedPackage,
        PatchAdvisoryFixedPackage.advisory_id == PatchAdvisory.id,
    ).filter(PatchAdvisoryFixedPackage.vendor_state == "affected")
    marked = base.filter(PatchAdvisory.raw["tracked"].astext == "true")
    return {r[0] for r in open_now.union(marked)}


class FeedConfigChanged(FeedError):
    """The feed's configuration changed while a refresh was running."""


_SUPERSEDED = (
    "the feed configuration changed during the refresh; its results were discarded"
)


def _fence(db: Session, source: PatchAdvisoryFeedSource, generation: int) -> None:
    """Lock the source row and refuse to continue under a stale configuration.

    A refresh reads its scope under one ``config_generation``. Every scope edit
    takes the same row lock and bumps the generation, so a batch either commits
    before the edit (which then clears the cursor and validators and withdraws
    what the new scope drops) or finds the generation moved and is discarded.
    The lock is held until the caller commits.
    """
    db.query(PatchAdvisoryFeedSource).filter(
        PatchAdvisoryFeedSource.id == source.id
    ).with_for_update().one()
    db.refresh(source)
    if (source.config_generation or 1) != generation:
        raise FeedConfigChanged(_SUPERSEDED)


def _drain_pending(db: Session) -> None:
    """Resume any interrupted catalog recomputation. Never raises: a host that
    cannot be recomputed stays queued with its error."""
    try:
        drain_recompute_queue(db)
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.warning("resuming queued applicability recompute failed: %s", exc)


def _adapter_plan(
    db: Session,
    kind: str,
    fetcher: Fetcher,
    source: PatchAdvisoryFeedSource,
    scope: Dict[str, Any],
) -> FeedPlan:
    validators = dict(source.validators or {})
    cursor = dict(source.cursor or {})
    if kind == SOURCE_KIND_CISA_KEV:
        return kev.build_plan(fetcher, scope, validators)
    if kind == SOURCE_KIND_CVE_LIST_V5:
        return cve_list.build_plan(
            fetcher,
            scope,
            validators,
            cursor,
            stored_ids=lambda ids: cve_list.stored_cve_ids(db, ids),
        )
    if kind == SOURCE_KIND_DEBIAN_SECURITY:
        return debian_tracker.build_plan(
            fetcher, scope, validators, tracked_open=tracked_open_ids(db, kind)
        )
    if kind == SOURCE_KIND_UBUNTU_USN:
        return ubuntu_oval.build_plan(fetcher, scope, validators)
    return redhat_csaf.build_plan(fetcher, scope, validators, cursor)


def _build_fetcher(kind: str, scope: Dict[str, Any]) -> Fetcher:
    options = scope.get("options") or {}
    rps = options.get("requests_per_second")
    interval = (1.0 / float(rps)) if rps else 0.5
    return Fetcher(allow_private=allow_private_targets(), min_interval=interval)


def _safe_error(exc: BaseException) -> str:
    if isinstance(exc, FeedError):
        text = str(exc)
    else:
        text = f"unexpected {type(exc).__name__}"
    return redact_text(text)[:500]


def _close_stale_runs(
    db: Session, source: PatchAdvisoryFeedSource, now: datetime
) -> None:
    stale = (
        db.query(PatchAdvisoryFeedRun)
        .filter(
            PatchAdvisoryFeedRun.source_id == source.id,
            PatchAdvisoryFeedRun.status == "running",
        )
        .all()
    )
    for run in stale:
        beat = run.heartbeat_at or run.started_at
        if now - beat >= RUN_HEARTBEAT_TIMEOUT:
            run.status = "interrupted"
            run.finished_at = now
            run.error = "refresh was interrupted before it finished"
            source.last_status = "interrupted"
            source.last_error = run.error
    db.commit()


def running_run(
    db: Session, source: PatchAdvisoryFeedSource
) -> Optional[PatchAdvisoryFeedRun]:
    return (
        db.query(PatchAdvisoryFeedRun)
        .filter(
            PatchAdvisoryFeedRun.source_id == source.id,
            PatchAdvisoryFeedRun.status == "running",
        )
        .first()
    )


def precheck_manual(db: Session, kind: str) -> PatchAdvisoryFeedSource:
    """Validate a manual refresh request. Raises ``FeedBlocked``."""
    source = get_source(db, kind)
    if not source.enabled:
        raise FeedBlocked("disabled", "this feed is disabled; enable it before syncing")
    if is_offline_mode():
        raise FeedBlocked(
            "offline", "offline mode is on; import advisories manually instead"
        )
    return source


def run_sync(
    db: Session,
    kind: str,
    *,
    trigger: str,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    fetcher: Optional[Fetcher] = None,
    now_fn: Callable[[], datetime] = datetime.utcnow,
) -> RunResult:
    """Refresh one feed. Never raises for publisher or parse failures; those
    are recorded on the run and the source."""
    source = get_source(db, kind)
    # Recomputation an earlier run left unfinished resumes first, whatever this
    # run finds: an unchanged publisher, offline mode or a disabled feed do not
    # excuse hosts that were queued but never reassessed.
    _drain_pending(db)
    if trigger == "scheduled" and not source.enabled:
        return RunResult(status="skipped_disabled")
    now = now_fn()

    if is_offline_mode():
        run = PatchAdvisoryFeedRun(
            source_id=source.id,
            trigger=trigger,
            triggered_by=actor_user_id,
            status="skipped_offline",
            started_at=now,
            finished_at=now,
            error="offline mode is on; no request was made",
        )
        db.add(run)
        source.last_attempt_at = now
        source.last_status = "skipped_offline"
        source.last_error = run.error
        source.last_run_id = None
        source.next_due_at = now + timedelta(hours=source.interval_hours)
        db.commit()
        source.last_run_id = run.id
        db.commit()
        safe_emit(
            action=AUDIT_FEED_SKIPPED,
            outcome="success",
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
            target_kind="patch_advisory_feed",
            target_id=kind,
            context={"source_kind": kind, "trigger": trigger, "reason": "offline"},
        )
        evaluate_freshness(db, source, now=now)
        return RunResult(status="skipped_offline", run_id=run.id)

    with claim_scheduler_job(source.id, namespace=FEED_LOCK_NAMESPACE) as acquired:
        if not acquired:
            return RunResult(status="running", already_running=True)
        _close_stale_runs(db, source, now)
        if running_run(db, source) is not None:
            return RunResult(status="running", already_running=True)
        run = PatchAdvisoryFeedRun(
            source_id=source.id,
            trigger=trigger,
            triggered_by=actor_user_id,
            status="running",
            started_at=now,
            heartbeat_at=now,
        )
        db.add(run)
        source.last_attempt_at = now
        source.last_run_id = None
        db.commit()
        source.last_run_id = run.id
        db.commit()
        return _execute_run(
            db,
            source,
            run,
            fetcher=fetcher,
            actor=(actor_user_id, actor_username, actor_ip),
            now_fn=now_fn,
        )


def _applied_status(result: RunResult) -> str:
    """The status of a refresh whose plan was applied without raising."""
    if not (result.imported or result.refreshed or result.withdrawn):
        return "unchanged"
    if result.errors and not (result.imported or result.refreshed or result.unchanged):
        return "failed"
    return "success"


def _drain_after_run(db: Session, kind: str, details: Dict[str, Any]) -> None:
    # Hosts affected by whatever was committed (including the batches of an
    # incremental refresh that later failed) were queued with that commit; work
    # not finished here stays queued and resumes on the next run.
    try:
        drain_recompute_queue(db)
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        logger.warning("applicability recompute after %s refresh failed: %s", kind, exc)
        details["recompute_error"] = _safe_error(exc)


def _execute_run(
    db: Session,
    source: PatchAdvisoryFeedSource,
    run: PatchAdvisoryFeedRun,
    *,
    fetcher: Optional[Fetcher],
    actor: Tuple[Optional[int], Optional[str], Optional[str]],
    now_fn: Callable[[], datetime],
    prebuilt_plan: Optional[FeedPlan] = None,
    origin: str = "feed",
) -> RunResult:
    kind = source.source_kind
    # The scope and the generation it belongs to are read from one row state.
    db.refresh(source)
    generation = source.config_generation or 1
    scope = effective_scope(source, now_fn())
    result = RunResult(status="running", run_id=run.id)
    plan: Optional[FeedPlan] = None
    details: Dict[str, Any] = {}
    try:
        plan = prebuilt_plan or _adapter_plan(
            db, kind, fetcher or _build_fetcher(kind, scope), source, scope
        )
        run.bytes_fetched = plan.bytes_fetched
        if plan.unchanged:
            result.status = "unchanged"
        else:
            if kind in ENRICHMENT_KINDS:
                _apply_enrichment(
                    db, source, run, plan, result, now_fn, details, generation, origin
                )
            else:
                _apply_plan(db, source, run, plan, result, now_fn, details, generation)
            run.bytes_fetched = plan.bytes_fetched
            result.status = _applied_status(result)
    except Exception as exc:  # pylint: disable=broad-except
        db.rollback()
        if not isinstance(exc, FeedError):
            logger.exception("advisory feed %s refresh failed", kind)
        result.status = "failed"
        result.error = _safe_error(exc)

    _drain_after_run(db, kind, details)
    _finish_run(
        db,
        source,
        run,
        plan,
        result,
        details,
        now_fn(),
        actor,
        generation,
        imported=origin == "import",
    )
    return result


def _tally(result: RunResult, actions: List[str]) -> None:
    for action in actions:
        if action == "imported":
            result.imported += 1
        elif action == "refreshed":
            result.refreshed += 1
        else:
            result.unchanged += 1


@dataclasses.dataclass
class _AppliedBatches:
    """What the batches of one plan have accumulated so far."""

    present: Set[str] = dataclasses.field(default_factory=set)
    skipped: int = 0
    errors: List[Dict[str, str]] = dataclasses.field(default_factory=list)
    # Held back until a full snapshot is applied as a whole.
    snapshot_actions: List[str] = dataclasses.field(default_factory=list)
    snapshot_touched: Set[Tuple[str, str, str]] = dataclasses.field(default_factory=set)
    manual_collisions: List[str] = dataclasses.field(default_factory=list)


def _upsert_batch(
    db: Session, kind: str, batch: Any, applied: _AppliedBatches
) -> Tuple[List[str], Set[Tuple[str, str, str]], int]:
    """Write one batch without committing. Returns ``(actions, touched_targets,
    corrected_away)``."""
    applied.skipped += batch.skipped
    actions: List[str] = []
    touched: Set[Tuple[str, str, str]] = set()
    for payload in batch.advisories:
        action, _advisory, moved = upsert_payload(db, payload)
        applied.present.add(payload.source_advisory_id)
        touched |= moved
        if action == "skipped_manual":
            applied.manual_collisions.append(payload.source_advisory_id)
            continue
        actions.append(action)
    corrected_away = 0
    if batch.withdraw_ids:
        corrected_away, moved_out = withdraw_feed_advisories(
            db,
            source_kind=kind,
            source_advisory_ids=[
                i for i in batch.withdraw_ids if i not in applied.present
            ],
            reason="a corrected publisher document has no supported target",
        )
        touched |= moved_out
    applied.errors.extend(batch.errors[: max(0, 50 - len(applied.errors))])
    return actions, touched, corrected_away


def _merge_batch_cursor(
    source: PatchAdvisoryFeedSource, cursor: Optional[Dict[str, Any]]
) -> None:
    if cursor is None:
        return
    merged = {**(source.cursor or {}), **cursor}
    merged.pop("allow_shrink", None)
    source.cursor = merged


def _record_progress(
    run: PatchAdvisoryFeedRun, result: RunResult, actions: List[str], errors: int
) -> None:
    """The run's counts as they will stand once the pending batch commits."""
    run.imported_count = result.imported + actions.count("imported")
    run.refreshed_count = result.refreshed + actions.count("refreshed")
    run.unchanged_count = result.unchanged + actions.count("unchanged")
    run.error_count = result.errors + errors


def _commit_incremental_batch(
    db: Session,
    source: PatchAdvisoryFeedSource,
    run: PatchAdvisoryFeedRun,
    batch: Any,
    result: RunResult,
    now_fn: Callable[[], datetime],
    actions: List[str],
    touched: Set[Tuple[str, str, str]],
) -> None:
    kind = source.source_kind
    committed_at = now_fn()
    # Only the documents this batch read are dated, with the time this batch
    # commits: earlier batches keep theirs, and a document that fails later
    # in the run is never dated at all.
    mark_vendor_observed(
        db,
        source_kind=kind,
        when=committed_at,
        source_advisory_ids=[p.source_advisory_id for p in batch.advisories],
    )
    run.heartbeat_at = committed_at
    _merge_batch_cursor(source, batch.cursor)
    _record_progress(run, result, actions, len(batch.errors))
    enqueue_hosts_for_targets(db, touched, "catalog")
    db.commit()


def _apply_publisher_deletions(
    db: Session,
    source: PatchAdvisoryFeedSource,
    plan: FeedPlan,
    result: RunResult,
    now_fn: Callable[[], datetime],
    details: Dict[str, Any],
) -> None:
    """Withdraw what an incremental publisher deleted and advance the deletion
    cursor, both left for the caller to commit together."""
    count, moved = withdraw_feed_advisories(
        db,
        source_kind=source.source_kind,
        source_advisory_ids=plan.withdrawn_ids,
        reason="withdrawn by the publisher",
        now=now_fn(),
    )
    result.withdrawn += count
    if plan.deletions_cursor is not None:
        source.cursor = {
            **(source.cursor or {}),
            **plan.deletions_cursor,
            "deletions_backlog": plan.deletions_remaining,
        }
    if plan.withdrawn_ids:
        details["withdrawn_ids"] = plan.withdrawn_ids[:25]
    enqueue_hosts_for_targets(db, moved, "catalog")


def _record_plan_details(
    plan: FeedPlan, applied: _AppliedBatches, details: Dict[str, Any]
) -> None:
    details["skipped"] = applied.skipped
    if applied.manual_collisions:
        details["skipped_manual"] = sorted(applied.manual_collisions)[:50]
    if applied.errors:
        details["errors"] = applied.errors
    if plan.remaining or plan.deletions_remaining:
        details["remaining"] = plan.remaining
        details["deletions_remaining"] = plan.deletions_remaining


def _apply_plan(
    db: Session,
    source: PatchAdvisoryFeedSource,
    run: PatchAdvisoryFeedRun,
    plan: FeedPlan,
    result: RunResult,
    now_fn: Callable[[], datetime],
    details: Dict[str, Any],
    generation: int,
) -> None:
    """Apply the plan's batches.

    Every commit also queues the hosts its changes affect, so the catalog change
    and the recomputation it requires are recorded together. Counts are added
    only once their batch has committed (or, for a full snapshot, once the whole
    snapshot is applied). Deletions and their cursor commit in one transaction
    with the withdrawals they cause.
    """
    kind = source.source_kind
    applied = _AppliedBatches()

    for batch in plan.batches or []:
        actions, touched, corrected_away = _upsert_batch(db, kind, batch, applied)
        errors = len(batch.errors)
        if plan.complete:
            applied.snapshot_actions.extend(actions)
            applied.snapshot_touched |= touched
            result.errors += errors
            continue
        _fence(db, source, generation)
        _commit_incremental_batch(
            db, source, run, batch, result, now_fn, actions, touched
        )
        _tally(result, actions)
        result.withdrawn += corrected_away
        result.errors += errors

    _fence(db, source, generation)
    if plan.complete:
        _withdraw_absent(
            db, source, applied.present, result, applied.snapshot_touched, details
        )
        # Whatever remains active was listed by the snapshot being committed.
        mark_vendor_observed(db, source_kind=kind, when=now_fn())
        enqueue_hosts_for_targets(db, applied.snapshot_touched, "catalog")
    elif plan.withdrawn_ids or plan.deletions_cursor is not None:
        _apply_publisher_deletions(db, source, plan, result, now_fn, details)
    db.commit()
    _tally(result, applied.snapshot_actions)
    _record_plan_details(plan, applied, details)


def _apply_enrichment(
    db: Session,
    source: PatchAdvisoryFeedSource,
    run: PatchAdvisoryFeedRun,
    plan: FeedPlan,
    result: RunResult,
    now_fn: Callable[[], datetime],
    details: Dict[str, Any],
    generation: int,
    origin: str,
) -> None:
    """Apply what an enrichment source read. The KEV catalog is one complete
    snapshot applied in a single transaction; CVE records are applied in
    batches with a resume cursor, and every commit also queues the hosts whose
    candidates it changed."""
    if source.source_kind == SOURCE_KIND_CISA_KEV:
        _apply_kev(db, source, plan, result, now_fn, details, generation, origin)
    else:
        _apply_cve_records(
            db, source, run, plan, result, now_fn, details, generation, origin
        )


def _apply_kev(
    db: Session,
    source: PatchAdvisoryFeedSource,
    plan: FeedPlan,
    result: RunResult,
    now_fn: Callable[[], datetime],
    details: Dict[str, Any],
    generation: int,
    origin: str,
) -> None:
    catalog: kev.KevCatalog = plan.payload
    released = catalog.released_at
    previous = source.last_source_timestamp
    if released is not None and previous is not None and released < previous:
        raise FeedParseError(
            "catalog is older than the catalog already applied; it was not used"
        )
    allow = bool((source.cursor or {}).get("allow_shrink"))
    counts = kev.apply_catalog(
        db, catalog, now=now_fn(), origin=origin, allow_shrink=allow
    )
    _fence(db, source, generation)
    if allow:
        source.cursor = None
    result.imported += counts.imported
    result.refreshed += counts.refreshed
    result.unchanged += counts.unchanged
    result.withdrawn += counts.removed
    result.errors += len(catalog.errors)
    if catalog.errors:
        details["errors"] = catalog.errors
    db.flush()
    plan.coverage = {"catalog_version": catalog.revision, **kev.join_summary(db)}
    db.commit()


def _apply_cve_records(
    db: Session,
    source: PatchAdvisoryFeedSource,
    run: PatchAdvisoryFeedRun,
    plan: FeedPlan,
    result: RunResult,
    now_fn: Callable[[], datetime],
    details: Dict[str, Any],
    generation: int,
    origin: str,
) -> None:
    notes: List[str] = []
    rejected = 0
    batch_errors: List[Dict[str, str]] = []
    try:
        for batch in plan.batches or []:
            now = now_fn()
            actions: List[str] = []
            keys: Set[str] = set()
            for payload in batch.records:
                outcome = cve_list.upsert_record(db, payload, now=now, origin=origin)
                actions.append(outcome.action)
                keys |= outcome.keys
                if outcome.action != "unchanged" and payload.state == "rejected":
                    rejected += 1
                if outcome.note and len(notes) < 25:
                    notes.append(f"{payload.cve_id}: {outcome.note}")
            _fence(db, source, generation)
            errors = len(batch.errors)
            batch_errors.extend(batch.errors[: max(0, 50 - len(batch_errors))])
            run.heartbeat_at = now
            if batch.cursor is not None:
                merged = {**(source.cursor or {}), **batch.cursor}
                merged.pop("allow_shrink", None)
                source.cursor = merged
            run.imported_count = result.imported + actions.count("imported")
            run.refreshed_count = result.refreshed + actions.count("refreshed")
            run.unchanged_count = result.unchanged + actions.count("unchanged")
            run.error_count = result.errors + errors
            enqueue_hosts_for_keys(db, keys)
            db.commit()
            _tally(result, actions)
            result.errors += errors
    finally:
        if rejected:
            details["rejected_records"] = rejected
        if notes:
            details["notes"] = notes
        if batch_errors:
            details["errors"] = batch_errors
    if plan.remaining:
        details["remaining"] = plan.remaining
    plan.coverage = {**(plan.coverage or {}), "records": record_counts(db)}


def _withdraw_absent(
    db: Session,
    source: PatchAdvisoryFeedSource,
    present: Set[str],
    result: RunResult,
    touched: Set[Tuple[str, str, str]],
    details: Dict[str, Any],
) -> None:
    kind = source.source_kind
    existing = {
        row[0]
        for row in db.query(PatchAdvisory.source_advisory_id).filter(
            PatchAdvisory.source_kind == kind,
            PatchAdvisory.origin == "feed",
            PatchAdvisory.withdrawn_at.is_(None),
        )
    }
    missing = sorted(existing - present)
    allow = bool((source.cursor or {}).get("allow_shrink"))
    if (
        not allow
        and len(existing) >= SHRINK_GUARD_MIN_EXISTING
        and len(present) < len(existing) * SHRINK_GUARD_FRACTION
    ):
        raise FeedParseError(
            "snapshot is less than half the size of the last good snapshot; "
            "no advisories were withdrawn"
        )
    count, moved = withdraw_feed_advisories(
        db,
        source_kind=kind,
        source_advisory_ids=missing,
        reason="no longer present in the publisher snapshot",
    )
    result.withdrawn += count
    touched |= moved
    if count:
        details["withdrawn_ids"] = missing[:25]
    if allow:
        source.cursor = None


def _record_run_outcome(
    source: PatchAdvisoryFeedSource,
    run: PatchAdvisoryFeedRun,
    result: RunResult,
    now: datetime,
) -> None:
    run.status = result.status
    run.finished_at = now
    run.heartbeat_at = now
    run.imported_count = result.imported
    run.refreshed_count = result.refreshed
    run.unchanged_count = result.unchanged
    run.withdrawn_count = result.withdrawn
    run.error_count = result.errors
    run.error = result.error
    source.last_status = result.status
    source.last_error = result.error


def _record_success(
    source: PatchAdvisoryFeedSource, plan: FeedPlan, now: datetime
) -> None:
    """Advance the source to what a good refresh read, and schedule the next."""
    source.last_success_at = now
    if plan.source_timestamp is not None:
        source.last_source_timestamp = plan.source_timestamp
    if plan.revision is not None:
        source.last_revision = plan.revision
    source.validators = plan.validators or source.validators
    if plan.coverage:
        source.coverage = plan.coverage
    source.next_due_at = now + (
        BACKLOG_RETRY
        if (plan.remaining or plan.deletions_remaining)
        else timedelta(hours=source.interval_hours)
    )


def _record_source_result(
    source: PatchAdvisoryFeedSource,
    run: PatchAdvisoryFeedRun,
    plan: Optional[FeedPlan],
    details: Dict[str, Any],
    now: datetime,
    ok: bool,
    superseded: bool,
) -> None:
    if plan is not None:
        run.source_timestamp = plan.source_timestamp
        run.revision = plan.revision
        run.bytes_fetched = plan.bytes_fetched
        details["coverage"] = plan.coverage
    if ok and plan is not None:
        _record_success(source, plan, now)
    elif superseded:
        source.next_due_at = now  # re-read promptly under the new configuration
    else:
        source.next_due_at = now + min(
            FAILURE_RETRY, timedelta(hours=source.interval_hours)
        )


def _emit_run_audit(
    kind: str,
    run: PatchAdvisoryFeedRun,
    plan: Optional[FeedPlan],
    result: RunResult,
    actor: Tuple[Optional[int], Optional[str], Optional[str]],
    ok: bool,
    imported: bool,
) -> None:
    safe_emit(
        action=(
            (AUDIT_FEED_IMPORTED if imported else AUDIT_FEED_REFRESHED)
            if ok
            else AUDIT_FEED_FAILED
        ),
        outcome="success" if ok else "failure",
        actor_user_id=actor[0],
        actor_username=actor[1],
        actor_ip=actor[2],
        target_kind="patch_advisory_feed",
        target_id=kind,
        context={
            "source_kind": kind,
            "run_id": run.id,
            "trigger": run.trigger,
            "status": result.status,
            "imported": result.imported,
            "refreshed": result.refreshed,
            "unchanged": result.unchanged,
            "withdrawn": result.withdrawn,
            "errors": result.errors,
            "source_timestamp": (
                plan.source_timestamp.isoformat()
                if plan and plan.source_timestamp
                else None
            ),
            "revision": plan.revision if plan else None,
            "error": result.error,
            "import": imported,
        },
    )


def _finish_run(
    db: Session,
    source: PatchAdvisoryFeedSource,
    run: PatchAdvisoryFeedRun,
    plan: Optional[FeedPlan],
    result: RunResult,
    details: Dict[str, Any],
    now: datetime,
    actor: Tuple[Optional[int], Optional[str], Optional[str]],
    generation: int,
    imported: bool = False,
) -> None:
    kind = source.source_kind
    superseded = False
    try:
        _fence(db, source, generation)
    except FeedConfigChanged:
        superseded = True
        if result.status in ("success", "unchanged"):
            result.status = "failed"
            result.error = _SUPERSEDED
    _record_run_outcome(source, run, result, now)
    ok = result.status in ("success", "unchanged")
    if superseded:
        plan = None  # nothing it fetched (validators, coverage, revision) is kept
    _record_source_result(source, run, plan, details, now, ok, superseded)
    source.advisory_count, source.withdrawn_count = _source_counts(db, kind)
    run.details = details or None
    db.commit()
    evaluate_freshness(db, source, now=now)
    if ok and kind == "cisa_kev" and (result.imported or result.refreshed):
        # A changed exploitation catalog changes which findings a rule selects,
        # without any host recompute to carry the news.
        from .. import patch_remediation_rules_service

        patch_remediation_rules_service.evaluate_after_change(
            db, None, trigger="exploitation_catalog"
        )

    _emit_run_audit(kind, run, plan, result, actor, ok, imported)


def _source_counts(db: Session, kind: str) -> Tuple[int, int]:
    """``(active, withdrawn)`` records a source currently holds: advisories,
    KEV listings (withdrawn means delisted) or CVE records (withdrawn means
    rejected)."""
    if kind == SOURCE_KIND_CISA_KEV:
        base = db.query(CisaKevEntry)
        return (
            base.filter(CisaKevEntry.removed_at.is_(None)).count(),
            base.filter(CisaKevEntry.removed_at.isnot(None)).count(),
        )
    if kind == SOURCE_KIND_CVE_LIST_V5:
        counts = record_counts(db)
        return counts["published"], counts["rejected"]
    base = db.query(PatchAdvisory).filter(
        PatchAdvisory.source_kind == kind, PatchAdvisory.origin == "feed"
    )
    return (
        base.filter(PatchAdvisory.withdrawn_at.is_(None)).count(),
        base.filter(PatchAdvisory.withdrawn_at.isnot(None)).count(),
    )


def run_import(
    db: Session,
    kind: str,
    document: Any,
    *,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    now_fn: Callable[[], datetime] = datetime.utcnow,
) -> RunResult:
    """Load an enrichment document supplied by an operator (no network).

    The document goes through the same parse, bound, apply, provenance and audit
    path as a refresh, and is marked as imported. It works with the feed
    disabled and in offline mode. Raises ``FeedParseError`` for a document that
    is not usable, before anything is stored."""
    if kind not in ENRICHMENT_KINDS:
        raise FeedConfigError("only CISA KEV and CVE record sources accept an import")
    source = get_source(db, kind)
    if kind == SOURCE_KIND_CISA_KEV:
        catalog = kev.parse_catalog(document)
        plan = FeedPlan(
            complete=True,
            payload=catalog,
            source_timestamp=catalog.released_at,
            revision=catalog.revision,
        )
    else:
        plan = _import_records_plan(document, source)
    now = now_fn()
    with claim_scheduler_job(source.id, namespace=FEED_LOCK_NAMESPACE) as acquired:
        if not acquired:
            return RunResult(status="running", already_running=True)
        _close_stale_runs(db, source, now)
        if running_run(db, source) is not None:
            return RunResult(status="running", already_running=True)
        run = PatchAdvisoryFeedRun(
            source_id=source.id,
            trigger="manual",
            triggered_by=actor_user_id,
            status="running",
            started_at=now,
            heartbeat_at=now,
        )
        db.add(run)
        source.last_attempt_at = now
        source.last_run_id = None
        db.commit()
        source.last_run_id = run.id
        db.commit()
        return _execute_run(
            db,
            source,
            run,
            fetcher=None,
            actor=(actor_user_id, actor_username, actor_ip),
            now_fn=now_fn,
            prebuilt_plan=plan,
            origin="import",
        )


def _import_records_plan(document: Any, source: PatchAdvisoryFeedSource) -> FeedPlan:
    items = cve_list.records_from_document(document)
    payloads: List[cve_list.CveRecordPayload] = []
    errors: List[Dict[str, str]] = []
    for item in items:
        try:
            payloads.append(cve_list.normalize_cve_record(item))
        except FeedParseError as exc:
            errors.append(
                {"record": str(len(payloads) + len(errors)), "error": str(exc)[:200]}
            )
    if not payloads:
        raise FeedParseError("none of the supplied records is a usable CVE record")

    def batches():
        size = cve_list.BATCH_SIZE
        for start in range(0, len(payloads), size):
            yield cve_list.EnrichmentBatch(
                records=payloads[start : start + size],
                errors=errors if start == 0 else [],
            )

    # An import never moves the refresh position or its backlog schedule.
    return FeedPlan(
        batches=batches(),
        remaining=int((source.cursor or {}).get("backlog") or 0),
    )


def run_sync_in_background(
    kind: str,
    *,
    trigger: str,
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
) -> None:
    """Entry point for a request background task or the scheduler: owns its
    session and swallows nothing the run did not already record."""
    from ...db.session import SessionLocal

    db = SessionLocal()
    try:
        run_sync(
            db,
            kind,
            trigger=trigger,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
        )
    except PatchAdvisoryError as exc:
        logger.warning("advisory feed %s sync rejected: %s", kind, exc)
    except Exception:  # pylint: disable=broad-except
        logger.exception("advisory feed %s sync crashed", kind)
    finally:
        db.close()


def due_sources(db: Session, *, now: Optional[datetime] = None) -> List[str]:
    """Enabled sources whose next refresh is due."""
    now = now or datetime.utcnow()
    return [
        s.source_kind
        for s in ensure_sources(db)
        if s.enabled and (s.next_due_at is None or s.next_due_at <= now)
    ]


# -- reporting --------------------------------------------------------------


def source_status(
    db: Session, source: PatchAdvisoryFeedSource, *, now: Optional[datetime] = None
) -> Dict[str, Any]:
    """Operator view of one source, derived live so a stopped scheduler still
    reads as stale."""
    now = now or datetime.utcnow()
    # Run records are read first and the source row after them, so the source is
    # never older than the runs it is reported with: a run that finishes in
    # between shows as finished with its result, not as finished with a stale
    # "never refreshed" source.
    run = running_run(db, source)
    last = (
        db.query(PatchAdvisoryFeedRun)
        .filter(PatchAdvisoryFeedRun.source_id == source.id)
        .order_by(
            PatchAdvisoryFeedRun.started_at.desc(), PatchAdvisoryFeedRun.id.desc()
        )
        .first()
    )
    if source in db and source not in db.dirty and source not in db.new:
        db.refresh(source)
    state = evaluate_freshness(db, source, now=now)
    deadline = freshness_deadline(source)
    meta = FEED_LABELS[source.source_kind]
    return {
        "source_kind": source.source_kind,
        "label": meta["label"],
        "publisher": meta["publisher"],
        "format": meta["format"],
        "enabled": source.enabled,
        "interval_hours": source.interval_hours,
        "scope": effective_scope(source, now),
        "offline": is_offline_mode(),
        "freshness": {
            "state": state,
            "stale_after_hours": source.interval_hours * FRESHNESS_GRACE_FACTOR,
            "deadline_at": deadline,
            "overdue": bool(deadline and now > deadline),
            "stale_since": source.stale_since,
            "recovered_at": source.recovered_at,
            "changed_at": source.freshness_changed_at,
        },
        "schedule": {
            "expected_every_hours": source.interval_hours,
            "next_expected_at": source.next_due_at if source.enabled else None,
            "last_attempt_at": source.last_attempt_at,
        },
        "last_success_at": source.last_success_at,
        "last_source_timestamp": source.last_source_timestamp,
        "last_revision": source.last_revision,
        "last_status": source.last_status,
        "last_error": source.last_error,
        "counts": {
            "advisories": source.advisory_count,
            "withdrawn": source.withdrawn_count,
        },
        "coverage": source.coverage,
        "backlog": int((source.cursor or {}).get("backlog") or 0)
        + int((source.cursor or {}).get("deletions_backlog") or 0),
        "running_run_id": run.id if run else None,
        "last_run_id": last.id if last else None,
    }


def list_runs(
    db: Session, kind: Optional[str] = None, limit: int = 50
) -> List[PatchAdvisoryFeedRun]:
    query = db.query(PatchAdvisoryFeedRun)
    if kind is not None:
        source = get_source(db, kind)
        query = query.filter(PatchAdvisoryFeedRun.source_id == source.id)
    return (
        query.order_by(
            PatchAdvisoryFeedRun.started_at.desc(), PatchAdvisoryFeedRun.id.desc()
        )
        .limit(limit)
        .all()
    )
