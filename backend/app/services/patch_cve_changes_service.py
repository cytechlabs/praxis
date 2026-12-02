"""Durable history of CVE status changes, and the operator views built on it.

What is recorded
----------------
:func:`record_host` runs when a host's findings have just been observed. It adds
one ``PatchCveTransition`` row for each of these facts the first time it is true
of a host, a CVE and an occurrence:

* ``exposure_confirmed``: the host is confirmed affected.
* ``vendor_fix_published``: the vendor published a fix (or backport) for it.
* ``update_available``: a fresh listing of the host's own repositories offers a
  qualifying update.
* ``verification_pending`` / ``verified_fixed`` / ``still_affected``: where a
  governed update run stands once the host's packages were collected again.

The unique key on a row is the dedup rule: a feed refresh that changes nothing,
or an inventory scan that finds the same thing, finds every row already present
and writes nothing, however many scans run or how they interleave. A host seen
for the first time after this history existed is baselined: what it already
had is stored as silent baseline rows, so enabling it does not announce an
entire fleet as new.

What is shown
-------------
:func:`changes` groups the history by CVE for one viewer. Counts, times and the
latest state are computed only from the hosts in the viewer's fleet scope; a CVE
with no in-scope host is absent, never shown with a zero. Each transition keeps
the time Praxis first observed it and its meaning, while ``current`` is read from
the live findings, so a stale ``update_available`` is shown beside the host
having since been fixed.

What is announced
-----------------
:func:`dispatch_notices` turns unannounced rows into one stored notice per event
type (see ``operator_notice_service``) and one in-app notification per operator
who may see a host in it, never one per host. The notice stores the hosts; each
operator's text and counts are projected when the notification is read, from
that operator's fleet scope at that moment. Each row is claimed by a single
dispatcher run, so overlapping runs never announce it twice. External channels
get one generic alert per notice, with no host, count or CVE detail, and a
delivery the alert path did not accept is retried.

Remediation context
-------------------
A plan or execution that touches several hosts is hidden whole from a viewer who
cannot see all of them, so findings built for such a viewer carry no remediation.
Recording therefore reads findings with the exact internal context
(:func:`record_execution` for one execution, and the host observation), and only
the per-host result is stored. Reads project it again per authorized host.
"""

from __future__ import annotations

import logging
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import distinct, func, select
from sqlalchemy import update as sql_update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..db.models import (
    PatchCveTransition,
    PatchFindingTimeline,
    PatchUpdateExecutionHost,
    PatchUpdatePlanSelectedPackage,
    System,
)
from . import operator_notice_service as notices

logger = logging.getLogger(__name__)

KIND_BASELINE = "host_baseline"
KIND_EXPOSURE = "exposure_confirmed"
KIND_VENDOR_FIX = "vendor_fix_published"
KIND_UPDATE = "update_available"
KIND_VERIFICATION_PENDING = "verification_pending"
KIND_VERIFIED_FIXED = "verified_fixed"
KIND_STILL_AFFECTED = "still_affected"

KINDS = (
    KIND_EXPOSURE,
    KIND_VENDOR_FIX,
    KIND_UPDATE,
    KIND_VERIFICATION_PENDING,
    KIND_VERIFIED_FIXED,
    KIND_STILL_AFFECTED,
)

KIND_LABELS: Dict[str, str] = {
    KIND_EXPOSURE: "Exposure confirmed",
    KIND_VENDOR_FIX: "Vendor fix published",
    KIND_UPDATE: "Qualifying update available",
    KIND_VERIFICATION_PENDING: "Verification pending",
    KIND_VERIFIED_FIXED: "Verified fixed",
    KIND_STILL_AFFECTED: "Still affected after update",
}

EVENT_EXPOSURE = "cve.exposure_confirmed"
EVENT_FIX_PUBLISHED = "cve.fix_published"
EVENT_UPDATE_AVAILABLE = "cve.update_available"
EVENT_VERIFICATION = "cve.verification"

CVE_EVENT_TYPES: Tuple[str, ...] = (
    EVENT_EXPOSURE,
    EVENT_FIX_PUBLISHED,
    EVENT_UPDATE_AVAILABLE,
    EVENT_VERIFICATION,
)

_EVENT_FOR_KIND: Dict[str, str] = {
    KIND_EXPOSURE: EVENT_EXPOSURE,
    KIND_VENDOR_FIX: EVENT_FIX_PUBLISHED,
    KIND_UPDATE: EVENT_UPDATE_AVAILABLE,
    KIND_VERIFICATION_PENDING: EVENT_VERIFICATION,
    KIND_VERIFIED_FIXED: EVENT_VERIFICATION,
    KIND_STILL_AFFECTED: EVENT_VERIFICATION,
}

_EVENT_TITLES: Dict[str, str] = {
    EVENT_EXPOSURE: "Exposure confirmed",
    EVENT_FIX_PUBLISHED: "Vendor fix published",
    EVENT_UPDATE_AVAILABLE: "Qualifying update available",
    EVENT_VERIFICATION: "Update verification",
}

_EVENT_SEVERITY: Dict[str, str] = {
    EVENT_EXPOSURE: "warning",
    EVENT_FIX_PUBLISHED: "info",
    EVENT_UPDATE_AVAILABLE: "info",
    EVENT_VERIFICATION: "info",
}

# Where a transition leads: the exact-CVE page with the matching host view. The
# remediation views list exactly the findings whose update run stands there.
_VIEW_FOR_KIND: Dict[str, str] = {
    KIND_EXPOSURE: "verdict:confirmed_affected",
    KIND_VENDOR_FIX: "fix:published",
    KIND_UPDATE: "outcome:update_available",
    KIND_VERIFICATION_PENDING: "remediation:verification_pending",
    KIND_VERIFIED_FIXED: "remediation:verified_fixed",
    KIND_STILL_AFFECTED: "remediation:still_affected",
}

_REMEDIATION_KINDS = (
    KIND_VERIFICATION_PENDING,
    KIND_VERIFIED_FIXED,
    KIND_STILL_AFFECTED,
)

# History older than this is not listed unless the CVE changed again inside it.
WINDOW_DAYS = 30
MAX_CVES = 50
DEFAULT_CVES = 15

# A row is announced only once it has been quiet this long, so one refresh that
# touches many hosts is announced as one batch.
SETTLE = timedelta(minutes=2)
CLAIM_LIMIT = 5000
LISTED_CVES = 5
# Occurrence times listed with a change, the most recent ones.
LISTED_OCCURRENCES = 10

# Worst first: a host that has both an affected and a fixed package is affected.
_VERDICT_ORDER = (
    "confirmed_affected",
    "unknown",
    "potentially_vulnerable",
    "fixed",
    "not_applicable",
)


def cve_href(cve_id: str, kind: Optional[str] = None) -> str:
    """The exact-CVE page, narrowed to the hosts a transition is about."""
    base = f"/patch-priorities/cve/{cve_id}"
    view = _VIEW_FOR_KIND.get(kind or "")
    return f"{base}?view={view}" if view else base


# -- recording ------------------------------------------------------------------


def _facts(
    finding: Dict[str, Any],
    offer: Optional[Dict[str, Any]],
    now: datetime,
) -> List[Tuple[str, str, Dict[str, Any], datetime]]:
    """The change-worthy facts that are true of one finding right now, as
    ``(kind, basis, detail, observed_at)``."""
    out: List[Tuple[str, str, Dict[str, Any], datetime]] = []
    package = finding["package"]
    if finding["verdict"] == "confirmed_affected":
        out.append((KIND_EXPOSURE, "", {"package": package["name"]}, now))
        vendor = finding.get("vendor") or {}
        fixed = vendor.get("fixed_version")
        if fixed:
            out.append(
                (
                    KIND_VENDOR_FIX,
                    str(fixed)[:255],
                    {
                        "package": package["name"],
                        "fixed_version": fixed,
                        "backport_released": bool(finding.get("backport_released")),
                        "advisory": vendor.get("source_advisory_id"),
                    },
                    now,
                )
            )
        if offer is not None and offer.get("version"):
            out.append(
                (
                    KIND_UPDATE,
                    str(offer["version"])[:255],
                    {
                        "package": package["name"],
                        "candidate_version": offer["version"],
                    },
                    offer.get("observed_at") or now,
                )
            )
    remediation = finding.get("remediation") or {}
    kind = {
        "verification_pending": KIND_VERIFICATION_PENDING,
        "verified_fixed": KIND_VERIFIED_FIXED,
        "still_affected": KIND_STILL_AFFECTED,
    }.get(remediation.get("status"))
    if kind is not None:
        run = remediation.get("execution_id") or remediation.get("plan_id")
        out.append(
            (
                kind,
                f"run:{run}",
                {
                    "package": package["name"],
                    "plan_id": remediation.get("plan_id"),
                    "execution_id": remediation.get("execution_id"),
                },
                now,
            )
        )
    return out


def record_host(
    db: Session,
    system_id: int,
    findings: Iterable[Dict[str, Any]],
    fix_offers: Dict[Tuple[int, str, str, str], Dict[str, Any]],
    timelines: Dict[Tuple[int, str, str, str], Any],
    carried: Set[Tuple[int, str, str, str]],
    now: datetime,
    *,
    remediation_only: bool = False,
) -> int:
    """Store each fact of the host's findings that has no row yet.

    ``remediation_only`` stores just the update-run facts (pending, fixed, still
    affected), for the moment an execution finishes. It never baselines the host:
    that is decided by the host's own first observation.

    ``timelines`` are the host's finding timeline rows after the current
    observation and ``carried`` the slots that already had one before it began:
    a slot in ``carried`` on a host that has never been observed here is history
    the host arrived with, so its facts are stored as silent baseline rather
    than as new. Returns the number of rows written."""
    first_look = not remediation_only and (
        db.query(PatchCveTransition.id)
        .filter(
            PatchCveTransition.system_id == system_id,
            PatchCveTransition.kind == KIND_BASELINE,
        )
        .first()
        is None
    )
    rows: Dict[Tuple[str, str, str, int], Dict[str, Any]] = {}
    for finding in findings:
        if not finding.get("cve_id"):
            continue
        slot = (
            system_id,
            finding["finding_key"],
            finding["package"]["name"],
            finding["package"]["arch"] or "",
        )
        timeline = timelines.get(slot)
        episode = (timeline.episode if timeline is not None else None) or 1
        silent = first_look and slot in carried
        for kind, basis, detail, observed in _facts(finding, fix_offers.get(slot), now):
            if remediation_only and kind not in _REMEDIATION_KINDS:
                continue
            key = (finding["finding_key"], kind, basis, episode)
            if key in rows:
                continue
            rows[key] = {
                "system_id": system_id,
                "finding_key": finding["finding_key"],
                "kind": kind,
                "basis": basis,
                "episode": episode,
                "occurred_at": observed,
                "detail": detail,
                "baseline": silent,
                "notified_at": now if silent else None,
                "created_at": now,
                "updated_at": now,
            }
    if first_look:
        rows[("", KIND_BASELINE, "", 1)] = {
            "system_id": system_id,
            "finding_key": "",
            "kind": KIND_BASELINE,
            "basis": "",
            "episode": 1,
            "occurred_at": now,
            "detail": None,
            "baseline": True,
            "notified_at": now,
            "created_at": now,
            "updated_at": now,
        }
    if not rows:
        return 0
    result = db.execute(
        pg_insert(PatchCveTransition)
        .values(list(rows.values()))
        .on_conflict_do_nothing(constraint="uq_patch_cve_transitions_occurrence")
    )
    return max(int(result.rowcount or 0), 0)


def record_execution_host(
    db: Session, system_id: int, plan_host_id: int, *, now: Optional[datetime] = None
) -> int:
    """Record where one host of an execution stands after its update succeeded.

    The host is judged from the exact internal context of its own plan rows,
    never from what a scoped viewer could see, so one execution that spans hosts
    of several fleets records each host's real result. Called when the host
    completes, so the pending state exists before a later wave, scan or
    inventory can supersede it. Idempotent: rows already stored are kept.
    Returns rows written."""
    from . import patch_findings_service as findings_svc

    now = now or datetime.utcnow()
    exact = {
        row[0]
        for row in db.query(PatchUpdatePlanSelectedPackage.id).filter(
            PatchUpdatePlanSelectedPackage.plan_host_id == plan_host_id
        )
    }
    if not exact:
        return 0
    snap = findings_svc.build_snapshot(
        db,
        {system_id},
        now=now,
        viewer_scope=None,
        observing=True,
        exact_rows=exact,
    )
    timelines = {
        (r.system_id, r.finding_key, r.package_name, r.package_arch or ""): r
        for r in db.query(PatchFindingTimeline).filter(
            PatchFindingTimeline.system_id == system_id
        )
    }
    return record_host(
        db,
        system_id,
        snap.findings,
        snap.fix_offers,
        timelines,
        set(),
        now,
        remediation_only=True,
    )


def record_execution(
    db: Session, execution_id: int, *, now: Optional[datetime] = None
) -> int:
    """Record every succeeded host of an execution. A safety net behind the
    per-host recording done as each host completes: hosts already recorded keep
    their rows, and a host that failed, was skipped or was canceled records
    nothing, since it is not waiting for verification. Best effort per host;
    returns rows written."""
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
    written = 0
    for system_id, plan_host_id in hosts:
        try:
            written += record_execution_host(db, system_id, plan_host_id, now=now)
            db.commit()
        except Exception:  # pylint: disable=broad-except
            db.rollback()
            logger.exception("recording execution %s for host failed", execution_id)
    return written


# -- reading --------------------------------------------------------------------


def _empty(now: datetime) -> Dict[str, Any]:
    return {
        "window_days": WINDOW_DAYS,
        "total": 0,
        "items": [],
        "generated_at": now.isoformat() + "Z",
    }


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


def _visible(scope: Optional[Set[int]]) -> List[Any]:
    clauses = [
        PatchCveTransition.baseline.is_(False),
        PatchCveTransition.kind != KIND_BASELINE,
        System.status != "Decommissioned",
    ]
    if scope is not None:
        clauses.append(PatchCveTransition.system_id.in_(scope))
    return clauses


def _current_state(
    db: Session,
    cve_id: str,
    now: datetime,
    scope: Optional[Set[int]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Set[int]]]:
    """Where the CVE stands now, from the live findings of every host the viewer
    may see (``scope`` is ``None`` for a tenant-wide viewer).

    This never depends on stored history: a host whose findings exist but that
    has no transition row at all (it was assessed before history began, or the
    history was lost) is counted exactly as the CVE page lists it. The findings
    are built with the exact internal remediation context, so a plan or
    execution that also touched hosts the viewer cannot see still reports each
    visible host's own state, and nothing that describes the plan itself.
    Returns the summary and, per kind of change, the hosts for which it holds
    now, which are the hosts the link of that change opens."""
    from . import patch_findings_service as findings_svc

    snap = findings_svc.build_snapshot(
        db, scope, cve_id=cve_id, now=now, viewer_scope=None, redact_scope=scope
    )
    per_host: Dict[int, Dict[str, Any]] = {}
    still: Dict[str, Set[int]] = {kind: set() for kind in KINDS}
    remediation_hosts: Dict[str, Set[int]] = defaultdict(set)
    for finding in snap.findings:
        if finding["cve_id"] != cve_id:
            continue
        system_id = finding["system_id"]
        held = per_host.get(system_id)
        rank = _VERDICT_ORDER.index(finding["verdict"])
        if held is None or rank < held["rank"]:
            per_host[system_id] = {"rank": rank, "finding": finding}
        status = (finding.get("remediation") or {}).get("status") or "none"
        if status != "none":
            remediation_hosts[status].add(system_id)
        if finding["verdict"] == "confirmed_affected":
            still[KIND_EXPOSURE].add(system_id)
            if (finding.get("vendor") or {}).get("fixed_version"):
                still[KIND_VENDOR_FIX].add(system_id)
        if finding["next_action"]["state"] == "update_available":
            # The hosts the update link lists: the same field it filters on.
            still[KIND_UPDATE].add(system_id)
        if status == "verification_pending":
            still[KIND_VERIFICATION_PENDING].add(system_id)
        elif status == "verified_fixed":
            still[KIND_VERIFIED_FIXED].add(system_id)
        elif status == "still_affected":
            still[KIND_STILL_AFFECTED].add(system_id)
    verdicts: Counter = Counter()
    actions: Counter = Counter()
    for held in per_host.values():
        verdicts[held["finding"]["verdict"]] += 1
        actions[held["finding"]["next_action"]["state"]] += 1
    summary = {
        "hosts": len(per_host),
        "affected_hosts": verdicts.get("confirmed_affected", 0),
        "hosts_with_update_offer": len(still[KIND_UPDATE]),
        "by_verdict": dict(sorted(verdicts.items())),
        "by_remediation": {
            status: len(members)
            for status, members in sorted(remediation_hosts.items())
        },
        "by_next_action": dict(sorted(actions.items())),
    }
    return summary, still


def changes(
    db: Session,
    scope: Optional[Set[int]],
    *,
    limit: int = DEFAULT_CVES,
    cve_id: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Recent CVE status changes in the viewer's fleet scope, grouped by CVE.

    ``scope`` is ``None`` for a tenant-wide viewer, otherwise the hosts they may
    see; an empty scope reads as nothing and never as the whole fleet.

    Each transition reports ``hosts`` (how many of the viewer's hosts ever had
    it) beside ``current_hosts`` (how many still do), ``first_at`` (when it was
    first observed, however many times it repeated) and ``latest_at`` (the most
    recent occurrence). ``episodes`` is the most separate times it happened to
    any one host, ``occurrences`` the total across hosts, ``repeated_hosts`` how
    many hosts saw it more than once and ``occurrence_times`` the times of the
    most recent occurrences, oldest first. Two runs inside one episode are two
    occurrences. ``current_hosts`` and ``current`` come from the live findings of
    every host the viewer may see, whether or not any history exists for it, so
    they equal what the links open and can exceed ``hosts``, which counts only
    the history."""
    now = now or datetime.utcnow()
    if scope is not None and not scope:
        return _empty(now)
    limit = max(1, min(int(limit), MAX_CVES))
    since = now - timedelta(days=WINDOW_DAYS)
    visible = _visible(scope)
    recent = (
        db.query(
            PatchCveTransition.finding_key,
            func.max(PatchCveTransition.occurred_at).label("latest"),
        )
        .join(System, System.id == PatchCveTransition.system_id)
        .filter(*visible, PatchCveTransition.occurred_at >= since)
    )
    if cve_id is not None:
        recent = recent.filter(PatchCveTransition.finding_key == cve_id)
    recent = recent.group_by(PatchCveTransition.finding_key)
    total = recent.count()
    ordered = (
        recent.order_by(
            func.max(PatchCveTransition.occurred_at).desc(),
            PatchCveTransition.finding_key,
        )
        .limit(limit)
        .all()
    )
    keys = [row[0] for row in ordered]
    if not keys:
        return {**_empty(now), "total": total}
    grouped = (
        db.query(
            PatchCveTransition.finding_key,
            PatchCveTransition.kind,
            func.count(distinct(PatchCveTransition.system_id)),
            func.min(PatchCveTransition.occurred_at),
            func.max(PatchCveTransition.occurred_at),
        )
        .join(System, System.id == PatchCveTransition.system_id)
        .filter(*visible, PatchCveTransition.finding_key.in_(keys))
        .group_by(PatchCveTransition.finding_key, PatchCveTransition.kind)
        .all()
    )
    # Every stored row is one distinct occurrence (its key holds the episode and
    # the run or fix it is about), so two runs inside one episode count as two.
    # Per host and kind: how many times that host saw it.
    seen: Dict[Tuple[str, str], List[int]] = defaultdict(list)
    for key, kind, per_host_count in (
        db.query(
            PatchCveTransition.finding_key,
            PatchCveTransition.kind,
            func.count(PatchCveTransition.id),
        )
        .join(System, System.id == PatchCveTransition.system_id)
        .filter(*visible, PatchCveTransition.finding_key.in_(keys))
        .group_by(
            PatchCveTransition.finding_key,
            PatchCveTransition.kind,
            PatchCveTransition.system_id,
        )
        .all()
    ):
        seen[(key, kind)].append(int(per_host_count))
    # The most recent occurrences of each kind, newest first, for display.
    ranked = (
        db.query(
            PatchCveTransition.finding_key.label("finding_key"),
            PatchCveTransition.kind.label("kind"),
            PatchCveTransition.occurred_at.label("occurred_at"),
            func.row_number()
            .over(
                partition_by=(PatchCveTransition.finding_key, PatchCveTransition.kind),
                order_by=PatchCveTransition.occurred_at.desc(),
            )
            .label("place"),
        )
        .join(System, System.id == PatchCveTransition.system_id)
        .filter(*visible, PatchCveTransition.finding_key.in_(keys))
        .subquery()
    )
    times: Dict[Tuple[str, str], List[datetime]] = defaultdict(list)
    for key, kind, at in (
        db.query(ranked.c.finding_key, ranked.c.kind, ranked.c.occurred_at)
        .filter(ranked.c.place <= LISTED_OCCURRENCES)
        .order_by(ranked.c.occurred_at.asc())
        .all()
    ):
        times[(key, kind)].append(at)
    states = {key: _current_state(db, key, now, scope) for key in keys}
    transitions: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for key, kind, count, first, last in grouped:
        counts = seen[(key, kind)]
        transitions[key].append(
            {
                "kind": kind,
                "label": KIND_LABELS.get(kind, kind),
                "hosts": int(count),
                "current_hosts": len(states[key][1].get(kind, ())),
                "first_at": _iso(first),
                "latest_at": _iso(last),
                "episodes": max(counts, default=1),
                "occurrences": sum(counts),
                "occurrence_times": [_iso(at) for at in times[(key, kind)]],
                "repeated_hosts": sum(1 for n in counts if n > 1),
                "href": cve_href(key, kind),
            }
        )
    items = []
    for key, latest in ordered:
        rows = sorted(
            transitions[key],
            key=lambda t: (t["first_at"] or "", KINDS.index(t["kind"])),
        )
        items.append(
            {
                "cve_id": key,
                "latest_change_at": _iso(latest),
                "first_change_at": rows[0]["first_at"] if rows else None,
                "transitions": rows,
                "current": states[key][0],
                "href": cve_href(key),
            }
        )
    return {
        "window_days": WINDOW_DAYS,
        "total": total,
        "items": items,
        "generated_at": _iso(now),
    }


# -- announcing -----------------------------------------------------------------

_ALERT_TEXT = (
    "CVE status changes were recorded. Sign in to Praxis and open the activity "
    "menu to see the changes in your fleets."
)


def _claim(db: Session, now: datetime) -> List[Tuple[int, int, str, str, datetime]]:
    """Mark the settled, unannounced rows as announced and return them.

    The claim and the notices written from it share one transaction, and a row
    another dispatcher holds is skipped, so each row is announced once."""
    pending = (
        select(PatchCveTransition.id)
        .where(
            PatchCveTransition.notified_at.is_(None),
            PatchCveTransition.baseline.is_(False),
            PatchCveTransition.created_at <= now - SETTLE,
        )
        .order_by(PatchCveTransition.id)
        .limit(CLAIM_LIMIT)
        .with_for_update(skip_locked=True)
    )
    result = db.execute(
        sql_update(PatchCveTransition)
        .where(PatchCveTransition.id.in_(pending))
        .values(notified_at=now)
        .returning(
            PatchCveTransition.id,
            PatchCveTransition.system_id,
            PatchCveTransition.finding_key,
            PatchCveTransition.kind,
            PatchCveTransition.occurred_at,
        )
    )
    return [(row[0], row[1], row[2], row[3], row[4]) for row in result]


def dispatch_notices(db: Session, *, now: Optional[datetime] = None) -> Dict[str, int]:
    """Announce settled changes: one stored notice per event type, one
    notification per operator who may see a host in it, and one generic external
    alert per notice. Alerts the queue has not accepted are retried here too.

    Returns counts of rows claimed, notifications written and alerts sent. A
    failure while announcing leaves the rows unclaimed for the next run."""
    now = now or datetime.utcnow()
    out = {"claimed": 0, "notifications": 0, "alerts": 0}
    try:
        claimed = _claim(db, now)
        if claimed:
            decommissioned = {
                row[0]
                for row in db.query(System.id).filter(
                    System.id.in_({c[1] for c in claimed}),
                    System.status == "Decommissioned",
                )
            }
            hosts_by_event: Dict[str, Set[Tuple[str, int]]] = defaultdict(set)
            span: Dict[str, List[Any]] = defaultdict(list)
            for row_id, system_id, key, kind, occurred in claimed:
                if system_id in decommissioned:
                    continue
                event = _EVENT_FOR_KIND[kind]
                hosts_by_event[event].add((key, system_id))
                span[event].append((row_id, occurred))
            for event, hosts in sorted(hosts_by_event.items()):
                ids = [r[0] for r in span[event]]
                stamps = [r[1] for r in span[event]]
                notice_id = notices.create_notice(
                    db,
                    kind=notices.KIND_CVE,
                    event_type=event,
                    dedupe_key=f"cve:{event}:{min(ids)}:{max(ids)}:{len(ids)}",
                    payload={
                        "heading": _EVENT_TITLES[event],
                        "first_occurred_at": _iso(min(stamps)),
                        "last_occurred_at": _iso(max(stamps)),
                        "alert": {
                            "title": _EVENT_TITLES[event],
                            "message": _ALERT_TEXT,
                            "severity": _EVENT_SEVERITY[event],
                        },
                    },
                    hosts=hosts,
                    now=now,
                )
                if notice_id is None:
                    continue
                out["notifications"] += notices.notify_operators(
                    db,
                    notice_id,
                    event_type=event,
                    title=_EVENT_TITLES[event],
                    severity=_EVENT_SEVERITY[event],
                    systems={system_id for _, system_id in hosts},
                    tenant_wide_always=False,
                    now=now,
                )
            out["claimed"] = len(claimed)
        db.commit()
    except Exception:  # pylint: disable=broad-except
        db.rollback()
        logger.exception("CVE change dispatch failed")
        return {"claimed": 0, "notifications": 0, "alerts": 0}
    try:
        out["alerts"] = notices.deliver_pending_alerts(db)["handed_off"]
    except Exception:  # pylint: disable=broad-except
        db.rollback()
        logger.exception("notice alert delivery failed")
    return out
