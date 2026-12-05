"""Writing the change-worthy facts of a host's findings.

The findings service records through this leaf module; reading and announcing
the stored transitions stays in ``patch_cve_changes_service``, which builds on
the findings service.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..db.models import PatchCveTransition

KIND_BASELINE = "host_baseline"
KIND_EXPOSURE = "exposure_confirmed"
KIND_VENDOR_FIX = "vendor_fix_published"
KIND_UPDATE = "update_available"
KIND_VERIFICATION_PENDING = "verification_pending"
KIND_VERIFIED_FIXED = "verified_fixed"
KIND_STILL_AFFECTED = "still_affected"

REMEDIATION_KINDS = (
    KIND_VERIFICATION_PENDING,
    KIND_VERIFIED_FIXED,
    KIND_STILL_AFFECTED,
)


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


def _transition_row(
    system_id: int,
    key: Tuple[str, str, str, int],
    occurred_at: datetime,
    detail: Optional[Dict[str, Any]],
    silent: bool,
    now: datetime,
) -> Dict[str, Any]:
    """One stored occurrence, keyed ``(finding_key, kind, basis, episode)``. A
    silent row is baseline history and counts as already announced."""
    finding_key, kind, basis, episode = key
    return {
        "system_id": system_id,
        "finding_key": finding_key,
        "kind": kind,
        "basis": basis,
        "episode": episode,
        "occurred_at": occurred_at,
        "detail": detail,
        "baseline": silent,
        "notified_at": now if silent else None,
        "created_at": now,
        "updated_at": now,
    }


def _finding_rows(
    system_id: int,
    findings: Iterable[Dict[str, Any]],
    fix_offers: Dict[Tuple[int, str, str, str], Dict[str, Any]],
    timelines: Dict[Tuple[int, str, str, str], Any],
    silent_slots: Set[Tuple[int, str, str, str]],
    now: datetime,
    *,
    remediation_only: bool,
) -> Dict[Tuple[str, str, str, int], Dict[str, Any]]:
    """The rows the host's CVE findings call for, one per occurrence key; the
    first finding to state an occurrence wins."""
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
        for kind, basis, detail, observed in _facts(finding, fix_offers.get(slot), now):
            if remediation_only and kind not in REMEDIATION_KINDS:
                continue
            key = (finding["finding_key"], kind, basis, episode)
            if key not in rows:
                rows[key] = _transition_row(
                    system_id, key, observed, detail, slot in silent_slots, now
                )
    return rows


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
    rows = _finding_rows(
        system_id,
        findings,
        fix_offers,
        timelines,
        carried if first_look else set(),
        now,
        remediation_only=remediation_only,
    )
    if first_look:
        baseline = ("", KIND_BASELINE, "", 1)
        rows[baseline] = _transition_row(system_id, baseline, now, None, True, now)
    if not rows:
        return 0
    result = db.execute(
        pg_insert(PatchCveTransition)
        .values(list(rows.values()))
        .on_conflict_do_nothing(constraint="uq_patch_cve_transitions_occurrence")
    )
    return max(int(result.rowcount or 0), 0)
