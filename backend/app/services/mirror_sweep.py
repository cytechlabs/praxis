"""Sweep + claim orchestration for the mirror engine
(PRA-157 #2b, refactored in #2b-a).

Owns:
  * ``sweep_eligible_mirrors_query(db)`` — canonical filter for
    "mirrors the *sweep* should consider": not soft-deleted,
    enabled, ``source_mode='upstream_sync'``. Routes that surface
    mirror lists or accept on-demand actions should NOT use this
    blindly — disabled and imported_offline mirrors still appear in
    list/detail surfaces for operators to manage. The narrower
    sweep-eligibility name avoids that misuse.
  * ``recover_orphaned_runs`` -- flips orphaned ``running`` rows for a
    mirror to ``failed`` after our claim wins, leaving alone any row a
    transaction may still commit.
  * ``_persist_claim_for_mirror`` — under both per-mirror advisory
    lock AND global concurrency gate, do stale recovery, count
    running rows globally, **re-check mirror eligibility**, INSERT
    a new running run row, and update mirror state. Returns a
    ``ClaimResult`` distinguishing slot-taken / cap-reached /
    ineligible.
  * ``settle_crashed_run`` -- after an unexpected exception in a sync or
    sign-current handler, brings the run, the mirror summary and the
    published tree into line with what the database has committed.
  * ``claim_and_sync_one_mirror`` — the per-mirror end-to-end claim
    + sync flow. Sweep and on-demand POST both call into this so
    they share one safety surface.

The alert dispatch path runs on a **fresh** session decoupled from
the sync state's session. ``alert_service.send_alert`` commits
``AlertHistory`` rows; isolating it prevents alert configs from
prematurely committing sync finalization.
"""

from __future__ import annotations

import contextlib
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import NamedTuple, Optional

from ..db.models import MirrorRepo, MirrorSyncRun
from ..db.session import SessionLocal
from . import mirror_alerts
from .mirror_failures import MirrorFailure, log_unexpected_error
from .mirror_lock import claim_mirror_for_sync, global_claim_gate
from .mirror_paths import live_dir, max_concurrent_syncs
from .mirror_publication import recover
from .mirror_sync import service as sync_service

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Sweep-eligibility filter
# ---------------------------------------------------------------------------


def sweep_eligible_mirrors_query(db):
    """Mirrors the periodic sweep should consider for due-checking.

    Excludes soft-deleted, disabled, and ``imported_offline`` rows.
    Routes that need a wider view (e.g. PATCH a disabled mirror to
    re-enable it, or detail-view of an imported mirror) should query
    ``MirrorRepo`` directly with the soft-delete filter only.
    """
    return db.query(MirrorRepo).filter(
        MirrorRepo.deleted_at.is_(None),
        MirrorRepo.enabled.is_(True),
        MirrorRepo.source_mode == "upstream_sync",
    )


# ---------------------------------------------------------------------------
# Stale recovery + claim persistence
# ---------------------------------------------------------------------------


def _running_runs(db, mirror_id: int):
    return db.query(MirrorSyncRun).filter(
        MirrorSyncRun.mirror_repo_id == mirror_id,
        MirrorSyncRun.status == "running",
    )


def _record_unfinished_run_failed(
    db, mirror: Optional[MirrorRepo], run: MirrorSyncRun, failure, now: datetime
) -> None:
    """Record as failed a run the caller holds locked and found ``running``.

    The mirror summary is rewritten only if it still shows this run as in
    progress: only a sync claims the summary, and not once a newer sync has.
    """
    run.status = "failed"
    run.finished_at = now
    run.error_text = failure.value
    if mirror is None or run.run_kind != "sync" or mirror.last_sync_status != "running":
        return
    newer = (
        db.query(MirrorSyncRun.id)
        .filter(
            MirrorSyncRun.mirror_repo_id == mirror.id,
            MirrorSyncRun.run_kind == "sync",
            MirrorSyncRun.id > run.id,
        )
        .first()
    )
    if newer is None:
        mirror.last_sync_finished_at = now
        mirror.last_sync_status = "failed"
        mirror.last_sync_error = failure.value


def _stale_recover_running_runs_for_mirror(db, mirror_id: int, now: datetime) -> int:
    """Flip any pre-existing ``running`` rows for ``mirror_id`` to
    ``failed``. Caller commits.

    Called by the claim path AFTER acquiring the per-mirror advisory
    lock, so no handler is still working on these rows. A row held by a
    transaction may nevertheless be committed yet, successfully, so it is
    left alone; the rest are locked while they are judged.
    """
    stale = (
        _running_runs(db, mirror_id)
        .order_by(MirrorSyncRun.id)
        .populate_existing()
        .with_for_update(skip_locked=True, key_share=True)
        .all()
    )
    if not stale:
        return 0
    mirror = (
        db.query(MirrorRepo)
        .filter(MirrorRepo.id == mirror_id)
        .populate_existing()
        .with_for_update(key_share=True)
        .first()
    )
    for run in stale:
        _record_unfinished_run_failed(db, mirror, run, MirrorFailure.STALE, now)
    return len(stale)


def recover_orphaned_runs(db, mirror_id: int, now: datetime) -> bool:
    """Fail the runs earlier handlers left ``running``. Returns ``False`` if
    one is still held by a transaction that may commit it, in which case no new
    run may be claimed. Caller holds the per-mirror lock and commits.
    """
    _stale_recover_running_runs_for_mirror(db, mirror_id, now)
    # Production SessionLocal is autoflush=False (db/session.py). Without an
    # explicit flush the queries that follow still see those rows as running.
    db.flush()
    return _running_runs(db, mirror_id).count() == 0


@dataclass(frozen=True)
class ClaimResult:
    """Result of ``_persist_claim_for_mirror``.

    ``outcome`` is one of:
      * ``"slot_taken"`` — run row inserted, mirror state advanced
        to running. ``run_id`` is the new row's id; ``prior_status``
        is the mirror's last_sync_status BEFORE this claim mutated
        it (used by the orchestrator's recovery-alert transition
        gate).
      * ``"cap_reached"`` — global concurrency cap is full this
        tick. ``run_id`` and ``prior_status`` are None.
      * ``"unsettled"`` -- the outcome of an earlier run is still open.
        ``run_id`` and ``prior_status`` are None.
      * ``"ineligible"`` — mirror was deleted, disabled, or flipped
        to ``imported_offline`` between the caller's enumeration /
        preflight and this claim attempt. The caller's eligibility
        guarantee (sweep filter, on-demand 409 preflight) is not
        sufficient on its own — by the time we hold the lock, the
        operator may have changed state. Re-checking under the
        gate is the only correct moment.
    """

    outcome: str
    run_id: Optional[int] = None
    prior_status: Optional[str] = None


def _persist_claim_for_mirror(
    db, mirror_id: int, now: datetime, cap: int
) -> ClaimResult:
    if not recover_orphaned_runs(db, mirror_id, now):
        return ClaimResult(outcome="unsettled")

    running_count = (
        db.query(MirrorSyncRun).filter(MirrorSyncRun.status == "running").count()
    )
    if running_count >= cap:
        return ClaimResult(outcome="cap_reached")

    mirror_obj = db.query(MirrorRepo).filter(MirrorRepo.id == mirror_id).first()
    if mirror_obj is None:
        return ClaimResult(outcome="ineligible")

    # PRA-157 #2b-a: re-check eligibility AFTER the lock. The sweep's
    # ``sweep_eligible_mirrors_query`` and the on-demand route's 409
    # preflight both filter on (deleted_at IS NULL, enabled,
    # source_mode='upstream_sync'), but those checks happen BEFORE
    # the lock + global gate are acquired. An operator can disable /
    # soft-delete / flip the mode between enumeration and our claim;
    # we'd insert a running run row for an ineligible mirror.
    if (
        mirror_obj.deleted_at is not None
        or not mirror_obj.enabled
        or mirror_obj.source_mode != "upstream_sync"
    ):
        return ClaimResult(outcome="ineligible")

    # Capture BEFORE the mutation below — the orchestrator uses this
    # to gate the failed→ok recovery alert. Without capturing here,
    # the orchestrator would see ``last_sync_status == 'running'``
    # (set by the next two lines) and never fire recovery.
    prior_status = mirror_obj.last_sync_status

    new_run = MirrorSyncRun(
        mirror_repo_id=mirror_id,
        started_at=now,
        status="running",
    )
    db.add(new_run)
    mirror_obj.last_sync_started_at = now
    mirror_obj.last_sync_status = "running"

    # Flush so the auto-generated id is populated for the caller.
    db.flush()
    return ClaimResult(
        outcome="slot_taken", run_id=new_run.id, prior_status=prior_status
    )


def _belt_finalize_failed(db, mirror_id: int, run_id: int) -> Optional[str]:
    """Record the run as failed if, and only if, it is committed as
    ``running`` and nothing may still change that. Caller commits.

    Returns the status the run was found in, or ``None`` if it is gone. A
    ``running`` result has now been recorded as failed; ``ok`` and ``failed``
    are left exactly as committed, as is the mirror summary. Raises, having
    changed nothing, if a transaction that may still commit holds the run or
    its mirror.
    """
    run = (
        db.query(MirrorSyncRun)
        .filter(MirrorSyncRun.id == run_id)
        .populate_existing()
        .with_for_update(nowait=True, key_share=True)
        .first()
    )
    if run is None:
        return None
    found = run.status
    if found == "running":
        mirror = (
            db.query(MirrorRepo)
            .filter(MirrorRepo.id == mirror_id)
            .populate_existing()
            .with_for_update(nowait=True, key_share=True)
            .first()
        )
        _record_unfinished_run_failed(
            db, mirror, run, MirrorFailure.INTERNAL, datetime.utcnow()
        )
    return found


class Settlement(NamedTuple):
    """What could be settled after the handler of a run failed."""

    found: Optional[str] = None  # as ``_belt_finalize_failed``; None: unknown
    published: bool = False  # the published tree matches the records
    recovery_due: bool = False  # see ``mirror_publication.recover``

    @property
    def outcome(self) -> str:
        """``ok`` or ``failed`` only once records and tree both say so."""
        if self.found is None or not self.published:
            return "unsettled"
        return "ok" if self.found == "ok" else "failed"


def settle_crashed_run(mirror_id: int, run_id: int, slug: str) -> Settlement:
    """Bring the records and the published tree into line with what is
    committed, after the handler of a run failed. Caller still holds the
    per-mirror lock and has ended its own transaction.

    If the records cannot be judged, nothing is written. If the generation they
    call for cannot be published, the journal and both generations stay. Either
    way a later claim settles it. Does not raise.
    """
    try:
        db = SessionLocal()
        try:
            found = _belt_finalize_failed(db, mirror_id, run_id)
            db.commit()
        finally:
            db.close()
    except Exception as exc:  # pylint: disable=broad-except
        logger.error(
            "mirror run %s of %s: outcome cannot be told yet, left for a later "
            "claim: %s",
            run_id,
            slug,
            type(exc).__name__,
        )
        return Settlement()
    if found is None:
        return Settlement()
    try:
        due = recover(live_dir(slug))
    except OSError as exc:
        logger.error("publication of %s is still unsettled: %s", slug, exc)
        return Settlement(found)
    return Settlement(found, published=True, recovery_due=due)


def deliver_alerts(mirror_id: int, slug: str, events: list, now: datetime) -> None:
    """Fire ``events`` for the mirror on a session of their own. Best effort."""
    if not events:
        return
    alert_db = SessionLocal()
    try:
        # Re-fetch the mirror on the alert session so the ORM-managed object is
        # local to this transaction. The dedup-row INSERT/UPDATE needs a live
        # session, and alert_service.send_alert commits AlertHistory on this
        # session -- keep all of it local.
        mirror = alert_db.query(MirrorRepo).filter(MirrorRepo.id == mirror_id).first()
        if mirror is not None:
            mirror_alerts.dispatch_alert_events(alert_db, mirror, events, now=now)
            alert_db.commit()
        else:
            logger.warning(
                "mirror alerts: mirror=%s vanished before dispatch", mirror_id
            )
    except Exception as exc:  # pylint: disable=broad-except
        alert_db.rollback()
        logger.exception("mirror alerts: dispatch failed for %s: %s", slug, exc)
    finally:
        alert_db.close()


# ---------------------------------------------------------------------------
# End-to-end claim + sync entry point
# ---------------------------------------------------------------------------


def _after_crash(settled: Settlement, finished, recovery: list) -> list:
    """The alert events of a sync whose handler failed. They describe what is
    committed, and success is announced only once it is published. A run only
    now recorded as failed has none.
    """
    if settled.found not in ("ok", "failed"):
        return []
    ok = settled.found == "ok"
    if ok and not settled.published:
        return []
    if finished is not None and finished[0] == ok:
        return finished[1]
    return recovery if ok else []


def _with_owed(owed: list, events: list) -> list:
    """``events`` preceded by a recovery that fell due, announced once."""
    if not owed:
        return events
    due = owed[0]
    return [due] + [e for e in events if e.event_type != due.event_type]


def _claim_slot(
    mirror_id: int, slug: str, now: datetime, cap: int
) -> Optional[ClaimResult]:
    """Persist the claim under the global gate. ``None`` if that failed."""
    with global_claim_gate():
        short_db = SessionLocal()
        try:
            claim = _persist_claim_for_mirror(short_db, mirror_id, now, cap)
            short_db.commit()
        except Exception as exc:  # pylint: disable=broad-except
            short_db.rollback()
            # A database error can quote the whole row, so only its type
            # is logged.
            logger.error(
                "mirror claim persistence failed for %s: %s",
                slug,
                type(exc).__name__,
            )
            claim = None
        finally:
            short_db.close()
    return claim


def _refused_claim_outcome(claim: Optional[ClaimResult], slug: str) -> str:
    """The entry point's result for a claim that did not take a slot."""
    if claim is None:
        return "vanished"
    if claim.outcome == "cap_reached":
        return "capped"
    if claim.outcome == "ineligible":
        return "ineligible"
    if claim.outcome == "unsettled":
        logger.warning(
            "mirror sync: %s not claimed, the outcome of an earlier run "
            "is still open",
            slug,
        )
        return "unsettled"
    return "vanished"


def _sync_claimed_run(
    mirror_id: int, slug: str, claim: ClaimResult, now: datetime
) -> str:
    """Sync the claimed run and deliver its alerts. The caller holds the
    per-mirror lock.
    """
    run_id = claim.run_id
    prior_status = claim.prior_status

    # Sync orchestration on its own session. Alert events are collected here
    # and dispatched on a fresh session below, so alerting is never coupled to
    # the sync transaction.
    events: list = []
    owed: list = []  # a recovery that fell due while settling
    outcome = "failed"

    sync_db = SessionLocal()
    try:
        mirror = sync_db.query(MirrorRepo).filter(MirrorRepo.id == mirror_id).first()
        run = sync_db.query(MirrorSyncRun).filter(MirrorSyncRun.id == run_id).first()
        if mirror is None or run is None:
            logger.warning(
                "mirror sync: mirror=%s run=%s vanished before sync started",
                mirror_id,
                run_id,
            )
            return "vanished"

        # Captured now: the row cannot be relied on after a rollback.
        upstream = mirror.upstream_url
        completed = mirror_alerts.build_sync_completed_event(mirror)
        recovery = [completed] if prior_status == "failed" else []
        finished = None  # what the orchestrator returned, if it did
        try:
            finished = sync_service.perform_sync_for_mirror(
                sync_db, mirror, run, prior_status=prior_status, owed=owed
            )
            sync_db.commit()
            ok, events = finished
            outcome = "ok" if ok else "failed"
        except Exception as exc:  # pylint: disable=broad-except
            # The connection may be gone; the session is discarded anyway.
            with contextlib.suppress(Exception):
                sync_db.rollback()
            log_unexpected_error(logger, "mirror sync", slug, upstream, exc)
            settled = settle_crashed_run(mirror_id, run_id, slug)
            if settled.recovery_due:
                owed.append(completed)
            outcome = settled.outcome
            events = _after_crash(settled, finished, recovery)
    finally:
        sync_db.close()

    deliver_alerts(mirror_id, slug, _with_owed(owed, events), now)

    return outcome


def claim_and_sync_one_mirror(
    mirror_id: int,
    slug: str,
    *,
    now: Optional[datetime] = None,
) -> str:
    """Run the full claim → persist → sync → alert flow for one mirror.

    Returns one of:
      * ``"locked"`` — another worker is already syncing this mirror.
      * ``"capped"`` — global concurrency cap reached this tick.
      * ``"ineligible"`` — mirror was disabled / soft-deleted / flipped
        to ``imported_offline`` after enumeration but before our
        claim. Distinct from "vanished" so callers can log meaningfully.
      * ``"vanished"`` — mirror or run row went missing between claim
        and sync (rare; most state changes flow through ``ineligible``).
      * ``"ok"`` — sync ran and finalized as ``status='ok'``.
      * ``"failed"`` — sync ran and finalized as ``status='failed'``.
      * ``"unsettled"`` -- the outcome of this run, or of an earlier one,
        cannot be told yet, or the published tree could not be brought into line
        with it. A later claim settles it.

    Does NOT raise on operational failures — the orchestrator
    finalizes its own row, ``settle_crashed_run`` handles unexpected
    exceptions, and the alert dispatch is best-effort on a separate
    session.
    """
    now = now or datetime.utcnow()
    cap = max_concurrent_syncs()

    with claim_mirror_for_sync(mirror_id) as mirror_acquired:
        if not mirror_acquired:
            return "locked"

        claim = _claim_slot(mirror_id, slug, now, cap)
        if claim is None or claim.outcome != "slot_taken":
            return _refused_claim_outcome(claim, slug)

        return _sync_claimed_run(mirror_id, slug, claim, now)
