"""sign-current — retrofit signatures onto a mirror's current live/ tree
(PRA-158 #2c).

Distinct from the sync orchestrator (``mirror_sync.service``) because:

  * It does NOT pull from upstream — works for ``imported_offline``
    mirrors which refuse on-demand sync per PRA-157.
  * It signs a copy of ``live/`` that shares its files, and publishes
    that copy in one step. The published tree is never written, and a
    failure at any point leaves it published.
  * It writes a ``run_kind='sign_only'`` row so sync history can
    distinguish retrofit runs from real syncs.

Use cases:
  * Pre-PRA-158 mirrors with unsigned live/ trees that need backfill.
  * ``imported_offline`` mirrors imported from elsewhere.
  * Operator-initiated re-sign after a key rotation cutover when
    waiting for the next scheduled sync isn't desired.

Locked for PRA-160: the importer signs imported content using this
same ``perform_sign_current_for_mirror`` primitive at import time.
"""

from __future__ import annotations

import contextlib
import logging
from datetime import datetime
from typing import NamedTuple, Optional

from ..db.models import MirrorRepo, MirrorSyncRun
from . import mirror_alerts, mirror_gpg, mirror_lock, mirror_sweep
from .mirror_failures import MirrorFailure, log_unexpected_error
from .mirror_manifest import build_manifest, manifest_sha256
from .mirror_paths import last_error_path, live_dir
from .mirror_publication import Publication, recover
from .mirror_signing import engine_for as signing_engine_for
from .mirror_signing.manifest import (
    cleanup_staged,
    promote_staged_manifest,
    stage_signed_manifest,
)
from .mirror_signing_key_service import MirrorSigningKeyService
from .mirror_sync.service import _finalize_failed
from .mirror_trace import tree_has_exposing_trace

logger = logging.getLogger(__name__)


class SignCurrentResult:
    """Outcome of a sign-current run.

    ``ok`` mirrors the orchestrator pattern. ``run_id`` is the new
    sign_only row's id (or None if the run row never landed).
    """

    __slots__ = ("ok", "error_text", "run_id")

    def __init__(
        self,
        *,
        ok: bool,
        run_id: Optional[int] = None,
        error_text: Optional[str] = None,
    ):
        self.ok = ok
        self.run_id = run_id
        self.error_text = error_text


def perform_sign_current_for_mirror(
    db, mirror, *, owed: Optional[list] = None  # noqa: ANN001
) -> SignCurrentResult:
    """Sign whatever is currently in ``live/`` and record a sign_only run.

    Caller must hold the per-mirror advisory lock (use
    ``mirror_lock.claim_mirror_for_sync`` — same lock as sync so the
    two paths can't race). The caller is also responsible for inserting
    the running ``mirror_sync_runs`` row and committing it before
    calling this function; finalization happens in-place on the row.

    Returns a ``SignCurrentResult``. A successful publication commits its
    own success; the caller commits the session after this returns. A recovery
    that an earlier sync is still owed is appended to ``owed`` for the caller to
    deliver. **Sign-current raises no alert events of its own in this slice**:
    it is operator-initiated and the failed run row is
    visible immediately in the UI; alert plumbing is deferred (see
    ``project_pra158_design_locks.md`` "deferred for slice #2"). When
    a future slice wires alerts, they should dispatch on a fresh
    session per the PRA-157 #2b-a transaction-decoupling rule.
    """
    now = datetime.utcnow()
    slug = mirror.slug
    live = live_dir(slug)

    # Look up the in-progress sign_only run row the caller inserted
    # - by convention it's the most recent running sign_only row for
    # this mirror.
    run = (
        db.query(MirrorSyncRun)
        .filter(
            MirrorSyncRun.mirror_repo_id == mirror.id,
            MirrorSyncRun.run_kind == "sign_only",
            MirrorSyncRun.status == "running",
        )
        .order_by(MirrorSyncRun.started_at.desc())
        .first()
    )
    if run is None:
        return SignCurrentResult(
            ok=False,
            error_text="sign_only run row not found — caller must insert before invoking",
        )

    def refuse(
        failure: MirrorFailure, err: str, detail: Optional[str] = None
    ) -> SignCurrentResult:
        _finalize_failed(db, mirror, run, now, failure, detail=detail)
        return SignCurrentResult(ok=False, run_id=run.id, error_text=err)

    # An interrupted publication is settled before live/ is judged. A sync's
    # success that is published only now may still be owed its recovery alert.
    try:
        if recover(live) and owed is not None:
            owed.append(mirror_alerts.build_sync_completed_event(mirror))
    except OSError as exc:
        err = f"earlier publication unsettled: {exc}"
        return refuse(MirrorFailure.PUBLISH, err, err)

    if not live.exists() or not any(live.iterdir()):
        return refuse(MirrorFailure.NOTHING_TO_SIGN, "live/ empty")

    # Signing publishes the tree afresh, so the trace policy applies. Nothing
    # in the served tree is touched.
    if tree_has_exposing_trace(live):
        refused = MirrorFailure.PUBLISHED_TRACE
        return refuse(refused, refused.value)

    key_service = MirrorSigningKeyService(db)
    key = key_service.ensure_active(mirror)

    secret = key_service.vault.read_secret(key.vault_path)
    if not secret or "private_armored" not in secret:
        err = (
            f"signing key {key.gpg_fingerprint} has no private_armored "
            f"in vault at {key.vault_path}"
        )
        return refuse(MirrorFailure.SIGNING, err, err)
    private_armored = secret["private_armored"]

    def failed(failure: MirrorFailure, err: str) -> SignCurrentResult:
        cleanup_staged(slug, run.id)
        return refuse(failure, err, err)

    try:
        with (
            Publication(live) as publication,
            mirror_gpg.ephemeral_gnupg_home() as home,
        ):
            signed = _sign_next_generation(
                mirror, run.id, key.gpg_fingerprint, private_armored, home, publication
            )
            if signed.error is not None:
                return failed(MirrorFailure.SIGNING, signed.error)

            manifest_path, sig_path = promote_staged_manifest(slug, run.id)
            publication.switch(run.id, withdraw=(manifest_path, sig_path))

            # Finalize ok. sign_only does NOT mutate mirror.last_sync_status
            # (that's reserved for full syncs). It only updates the run row.
            run.status = "ok"
            run.finished_at = now
            run.byte_count = signed.manifest.get("byte_count", 0)
            run.package_count = signed.manifest.get("package_count", 0)
            run.manifest_sha256 = signed.sha256
            run.manifest_path = str(manifest_path)
            run.manifest_signature_path = str(sig_path)
            run.signed_with_key_id = key.id
            run.error_text = None
            publication.commit(db, run)
    except OSError as exc:
        return failed(MirrorFailure.PUBLISH, f"publication failed: {exc}")

    try:
        last_error_path(slug).unlink(missing_ok=True)
    except OSError as exc:  # pragma: no cover - belt
        logger.warning("couldn't unlink .last-error for %s: %s", slug, exc)

    logger.info(
        "sign-current ok for slug=%s run_id=%s key=%s",
        slug,
        run.id,
        key.gpg_fingerprint,
    )
    return SignCurrentResult(ok=True, run_id=run.id)


class _SignedGeneration(NamedTuple):
    """A signed and staged manifest, or why signing was refused."""

    manifest: Optional[dict] = None
    sha256: Optional[str] = None
    error: Optional[str] = None


def _sign_next_generation(
    mirror,  # noqa: ANN001
    run_id: int,
    key_fingerprint: str,
    private_armored: str,
    home,  # noqa: ANN001
    publication: Publication,
) -> _SignedGeneration:
    """Clone live/ into the next generation, sign it and stage its signed
    manifest. Refusals are returned, so the caller records them while the
    publication and keyring are still open.
    """
    try:
        mirror_gpg.import_and_verify(home, private_armored, key_fingerprint)
    except mirror_gpg.MirrorGPGError as exc:
        return _SignedGeneration(error=f"key import: {exc}")

    publication.clone()
    sig_engine = signing_engine_for(mirror)
    native_result = sig_engine.sign_native(publication.staging, key_fingerprint, home)
    if not native_result.ok:
        return _SignedGeneration(
            error=native_result.error_text or "native signing failed"
        )

    try:
        manifest = build_manifest(
            slug=mirror.slug,
            run_id=run_id,
            package_family=mirror.package_family,
            root=publication.staging,
        )
    except OSError as exc:
        return _SignedGeneration(error=f"manifest build: {exc}")

    sha = manifest_sha256(manifest)

    # Stage manifest + signature as a pair, then promote them. Direct
    # snapshots/ writes risked leaving an unsigned manifest behind if
    # the signature write failed.
    try:
        stage_signed_manifest(
            slug=mirror.slug,
            run_id=run_id,
            manifest=manifest,
            key_fingerprint=key_fingerprint,
            gnupg_home=home,
        )
    except (mirror_gpg.MirrorGPGError, OSError) as exc:
        return _SignedGeneration(error=f"manifest sign/stage: {exc}")

    return _SignedGeneration(manifest=manifest, sha256=sha)


def claim_and_sign_current(mirror_id: int, slug: str) -> str:
    """Per-mirror lock + run-row insert + sign-current dispatch (PRA-158 #2c).

    Returns one of:
      * ``"locked"`` — another worker is syncing or signing this mirror.
      * ``"vanished"`` — mirror disappeared between enqueue and dispatch.
      * ``"ok"`` — sign_only run finalized as status=ok.
      * ``"failed"`` — sign_only run finalized as status=failed.
      * ``"unsettled"`` -- the outcome of this run, or of an earlier one,
        cannot be told yet, or the published tree could not be brought into line
        with it. A later claim settles it.
    """
    # Resolved at call time so a replaced session factory is honoured.
    from ..db.session import SessionLocal

    with mirror_lock.claim_mirror_for_sync(mirror_id) as acquired:
        if not acquired:
            return "locked"

        run_id: Optional[int] = None
        insert_db = SessionLocal()
        try:
            mirror = (
                insert_db.query(MirrorRepo)
                .filter(MirrorRepo.id == mirror_id, MirrorRepo.deleted_at.is_(None))
                .first()
            )
            if mirror is None:
                return "vanished"
            if not mirror_sweep.recover_orphaned_runs(
                insert_db, mirror_id, datetime.utcnow()
            ):
                insert_db.commit()
                logger.warning(
                    "sign-current: %s not claimed, the outcome of an earlier run "
                    "is still open",
                    slug,
                )
                return "unsettled"
            run = MirrorSyncRun(
                mirror_repo_id=mirror_id,
                started_at=datetime.utcnow(),
                status="running",
                run_kind="sign_only",
            )
            insert_db.add(run)
            insert_db.commit()
            run_id = run.id
        finally:
            insert_db.close()

        owed: list = []  # a sync's recovery that fell due while settling
        sign_db = SessionLocal()
        try:
            mirror = (
                sign_db.query(MirrorRepo).filter(MirrorRepo.id == mirror_id).first()
            )
            if mirror is None:
                return "vanished"
            # Captured now: the row cannot be relied on after a rollback.
            upstream = mirror.upstream_url
            completed = mirror_alerts.build_sync_completed_event(mirror)
            try:
                result = perform_sign_current_for_mirror(sign_db, mirror, owed=owed)
                sign_db.commit()
                outcome = "ok" if result.ok else "failed"
            except Exception as exc:  # pylint: disable=broad-except
                # The connection may be gone; the session is discarded anyway.
                with contextlib.suppress(Exception):
                    sign_db.rollback()
                log_unexpected_error(logger, "sign-current", slug, upstream, exc)
                settled = mirror_sweep.settle_crashed_run(mirror_id, run_id, slug)
                if settled.recovery_due:
                    # A sync's success that this settlement published, and that
                    # no later one will report again.
                    owed.append(completed)
                outcome = settled.outcome
        finally:
            sign_db.close()

        mirror_sweep.deliver_alerts(mirror_id, slug, owed, datetime.utcnow())
        return outcome
