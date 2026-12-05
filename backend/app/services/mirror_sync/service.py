"""Orchestrator that ties the per-mirror sync flow together
(PRA-157 #2a).

Called from the scheduler's ``_run_mirror_sync_due`` after the
claim path has acquired the per-mirror advisory lock and inserted
the ``mirror_sync_runs(status='running')`` row. The lock and run
row are this orchestrator's preconditions; it owns the sync flow
and the run-row finalization.

Flow per mirror::

    1. free-space gate (mirror_disk.check_free_space_gate)
       |   refuse -> finalize 'failed' + return
       +-- pass -> proceed
    2. engine.sync(mirror, work_dir)
       |   ok=False -> finalize 'failed' with error_text + return
       +-- ok=True  -> proceed
    3. sign work/ and stage the signed manifest
       |   fail -> finalize 'failed' + return
       +-- ok   -> proceed
    4. publish: build the next generation beside live/ and switch to it
       |   fail -> finalize 'failed' + return, previous generation published
       +-- ok   -> proceed
    5. finalize run row as 'ok' with manifest fields + update
       mirror_repos state (last_sync_finished_at, current_disk_bytes,
       last_sync_status='ok') and commit

All DB writes happen inside short Sessions provided by the caller. The
caller owns transaction boundaries, except that a successful publication
commits its own success, so that it can still be withdrawn if that fails.
"""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Tuple

from .. import (
    mirror_alerts,
    mirror_gpg,
    mirror_package_index,
    mirror_retention,
    mirror_upstream_verify,
)
from ..mirror_disk import check_free_space_gate
from ..mirror_failures import MirrorFailure, log_failure
from ..mirror_manifest import build_manifest, manifest_sha256
from ..mirror_paths import last_error_path, live_dir, mirror_repo_root, work_dir
from ..mirror_publication import Publication, recover
from ..mirror_signing import engine_for as signing_engine_for
from ..mirror_signing.manifest import (
    cleanup_staged,
    promote_staged_manifest,
    stage_signed_manifest,
)
from ..mirror_signing_key_service import MirrorSigningKeyService
from ..mirror_trace import tree_has_exposing_trace
from ..mirror_upstream_key_service import MirrorUpstreamKeyService
from ..mirror_url_credentials import url_is_sensitive
from . import engine_for

logger = logging.getLogger(__name__)


def perform_sync_for_mirror(
    db,
    mirror,  # noqa: ANN001
    run,  # noqa: ANN001
    *,
    prior_status: Optional[str] = None,
    now: Optional[datetime] = None,
    owed: "Optional[List[mirror_alerts.MirrorAlertEvent]]" = None,
) -> "Tuple[bool, List[mirror_alerts.MirrorAlertEvent]]":
    """Run the full sync flow for one mirror.

    ``mirror`` and ``run`` are loaded ORM rows; the caller is
    responsible for the per-mirror advisory lock + having inserted
    the ``running`` run row + flushing.

    ``prior_status`` is the mirror's ``last_sync_status`` BEFORE the
    claim path mutated it to 'running'. The caller (``mirror_sweep
    .claim_and_sync_one_mirror``) captures it inside
    ``_persist_claim_for_mirror`` and threads it through. Used only
    for the recovery-alert transition gate (failed→ok). When unset,
    no recovery alert is built.

    Returns ``(ok, events)`` where:
      * ``ok`` is True iff the run finalized as 'ok'.
      * ``events`` is the list of ``MirrorAlertEvent`` records the
        caller should fire on a fresh, non-sync session via
        ``mirror_alerts.dispatch_alert_events``.

    The orchestrator does NOT touch the alert path — that's the
    PRA-157 #2b-a fix for the alert/sync transaction-coupling P2.
    Caller commits sync state on this session, then opens a fresh
    session for alert dispatch.
    """
    now = now or datetime.utcnow()
    slug = mirror.slug

    events: "List[mirror_alerts.MirrorAlertEvent]" = []

    def fail(failure: MirrorFailure, detail: Optional[str] = None):
        _finalize_failed(db, mirror, run, now, failure, detail=detail)
        events.append(_failure_event(mirror, failure))
        return False, events

    # Refused before any tool runs. live/, run history and the stored
    # configuration stay as they are.
    if url_is_sensitive(mirror.upstream_url):
        return fail(MirrorFailure.CREDENTIAL_URL)

    mirror_repo_root(slug).mkdir(parents=True, exist_ok=True)
    work = work_dir(slug)
    live = live_dir(slug)

    # An interrupted publication is settled first, whatever becomes of this
    # sync.
    try:
        if recover(live):
            # An earlier success is published at last. It is owed whatever
            # happens next, so a caller that outlives a crash takes it apart.
            (events if owed is None else owed).append(
                mirror_alerts.build_sync_completed_event(mirror)
            )
    except OSError as exc:
        return fail(MirrorFailure.PUBLISH, f"earlier publication unsettled: {exc}")

    refused = _fetch_into_work(db, mirror, run, work)
    if refused is not None:
        return fail(*refused)

    # ---- (3) native sign + manifest sign in work/ --------------------------
    # Fence ordering: everything is signed in work/ + staged in
    # snapshots-staging/<run_id>/ BEFORE publication. On any failure between
    # here and the switch, cleanup_staged drops the per-run staging dir and the
    # published tree is untouched.
    try:
        sign_outcome = _sign_run_in_work(db, mirror, run, work)
    except Exception as exc:  # pylint: disable=broad-except
        cleanup_staged(slug, run.id)
        return fail(MirrorFailure.SIGNING, f"signing pipeline crashed: {exc}")

    if not sign_outcome.ok:
        cleanup_staged(slug, run.id)
        return fail(MirrorFailure.SIGNING, sign_outcome.error_text)

    # ---- (4) publish: next generation beside live/, then one switch ---------
    # live/ is never written. Success is committed while the new generation can
    # still be withdrawn, so a failure leaves the previous one published.
    try:
        with Publication(live) as publication:
            publication.build(work)
            manifest_path, sig_path = promote_staged_manifest(slug, run.id)
            publication.switch(
                run.id,
                withdraw=(manifest_path, sig_path),
                recovery=prior_status == "failed",
            )

            # ---- (5) finalize ok -------------------------------------------
            _record_success(run, now, sign_outcome, manifest_path, sig_path)
            _index_and_update_mirror(db, mirror, run, now)

            # Recovery alert: gated on the failed-to-ok transition. The
            # caller's prior_status capture happens before the claim path
            # mutates last_sync_status to 'running', so this still reflects
            # the *previous completed* status, not 'running'.
            if prior_status == "failed":
                events.append(mirror_alerts.build_sync_completed_event(mirror))

            # Post-success retention. Drops ok run rows outside the retention
            # window. Bytes in live/ and work/ are NOT touched. Runs in the same
            # session so finalization and retention commit atomically. The
            # dropped runs' manifest files are removed only after that commit:
            # until then they may still describe what stays published.
            #
            # Retention uses a fresh ``utcnow()``: its "within the last N
            # days" policy is best served by real-clock time rather than the
            # orchestrator's start-time ``now`` (which can be hours stale
            # after a long sync).
            #
            # No outer try/except: unlink errors are already swallowed
            # inside retention (orphaned files surface via logs); a DB /
            # session error here SHOULD bubble so the caller's belt-finalize
            # rolls back rather than pretending the sync was clean.
            retention = mirror_retention.apply_retention_for_mirror(
                db, mirror, defer_files=True
            )

            publication.commit(db, run)
    except OSError as exc:
        cleanup_staged(slug, run.id)
        return fail(MirrorFailure.PUBLISH, f"publication failed: {exc}")

    # The new generation is confirmed and the dropped rows are gone.
    mirror_retention.remove_dropped_files(slug, retention.deferred)

    return True, events


def _failure_event(
    mirror, failure: MirrorFailure  # noqa: ANN001
) -> "mirror_alerts.MirrorAlertEvent":
    if failure is MirrorFailure.UPSTREAM_SIGNATURE:
        return mirror_alerts.build_upstream_invalid_event(mirror, failure.value)
    if failure is MirrorFailure.DISK_SPACE:
        return mirror_alerts.build_disk_pressure_event(mirror, failure.value)
    return mirror_alerts.build_sync_failed_event(mirror, failure.value)


def _fetch_into_work(
    db, mirror, run, work: Path  # noqa: ANN001
) -> Optional[Tuple[MirrorFailure, Optional[str]]]:
    """Fetch upstream into ``work`` and check what arrived. Returns the failure
    category and detail that refuse the run, or ``None``.
    """
    engine = engine_for(mirror)

    # ---- (1) free-space gate ------------------------------------------------
    estimate = engine.estimate_sync_bytes(mirror)
    decision = check_free_space_gate(
        estimate_bytes=estimate,
        mirror_disk_budget=mirror.disk_budget_bytes,
        current_disk_bytes=mirror.current_disk_bytes or 0,
    )
    run.estimate_unavailable = decision.estimate_unavailable

    if not decision.allowed:
        return MirrorFailure.DISK_SPACE, decision.reason

    # ---- (2) engine subprocess ---------------------------------------------
    anchors = _upstream_trust_anchors(db, mirror)
    # Only the RPM engine takes trust keys, and only when there are any.
    engine_options = {"trust_anchors": anchors} if anchors else {}
    sync_result = engine.sync(mirror, work, **engine_options)
    if not sync_result.ok:
        return (
            sync_result.failure or MirrorFailure.UPSTREAM_SYNC,
            sync_result.error_text,
        )

    # debmirror keeps trace files from earlier runs. One that still names a
    # credential must not be published again; removing it is left to the
    # operator.
    if tree_has_exposing_trace(work):
        return MirrorFailure.STAGING_CREDENTIAL, None

    # ---- (2.5) pre-sign upstream-verify gate -------------------------------
    # Verifies upstream Release.gpg/InRelease/repomd.xml.asc against a
    # transient keyring built from mirror_upstream_keys. Only fires for
    # upstream_sync mirrors with verify_upstream_signature=true;
    # imported_offline mirrors and operators who haven't opted in skip cleanly.
    # Failure aborts the sync, fires the mirror_upstream_signature_invalid
    # alert, and leaves live/ untouched.
    if mirror.verify_upstream_signature and mirror.source_mode == "upstream_sync":
        verify = mirror_upstream_verify.verify_upstream_signatures(db, mirror, work)
        if not verify.ok:
            return MirrorFailure.UPSTREAM_SIGNATURE, verify.error_text
    return None


def _record_success(
    run,  # noqa: ANN001
    now: datetime,
    sign_outcome: "_SignOutcome",
    manifest_path: Path,
    sig_path: Path,
) -> None:
    """Put the signed, published result on the run row."""
    run.status = "ok"
    run.finished_at = now
    run.byte_count = sign_outcome.manifest_byte_count
    run.package_count = sign_outcome.manifest_package_count
    run.manifest_sha256 = sign_outcome.manifest_sha256
    run.manifest_path = str(manifest_path)
    run.manifest_signature_path = str(sig_path)
    run.signed_with_key_id = sign_outcome.signed_with_key_id
    run.error_text = None


def _index_and_update_mirror(db, mirror, run, now: datetime) -> None:  # noqa: ANN001
    """Index the run's packages and bring the mirror row up to date."""
    # Derived per-package index for the preflight availability resolver. Reads
    # the manifest file once, writes one row per parsed package entry into
    # mirror_sync_run_packages. Use the safe wrapper so an index failure never
    # breaks the parent sync transaction; the backfill helper retries on first
    # preflight.
    mirror_package_index.populate_from_run_safe(db, run)

    mirror.last_sync_finished_at = now
    mirror.last_sync_status = "ok"
    mirror.last_sync_error = None
    mirror.current_disk_bytes = run.byte_count

    # Clear any prior on-disk error breadcrumb so an operator looking at
    # .last-error in the volume sees a fresh state.
    try:
        last_error_path(mirror.slug).unlink(missing_ok=True)
    except OSError as exc:  # pragma: no cover - belt
        logger.warning("couldn't unlink .last-error for %s: %s", mirror.slug, exc)


def _upstream_trust_anchors(db, mirror) -> List[str]:  # noqa: ANN001
    """Keys the engine needs to fetch and check an RPM repository signature."""
    if not (
        mirror.package_family == "rpm"
        and mirror.verify_upstream_signature
        and mirror.source_mode == "upstream_sync"
    ):
        return []
    return [k.armored_public_key for k in MirrorUpstreamKeyService(db).list_keys()]


class _SignOutcome:
    """Output of ``_sign_run_in_work``.

    Carries the manifest stats so the caller (orchestrator step #6)
    can finalize the run row without re-walking the tree.
    """

    __slots__ = (
        "ok",
        "error_text",
        "manifest_byte_count",
        "manifest_package_count",
        "manifest_sha256",
        "signed_with_key_id",
    )

    def __init__(
        self,
        *,
        ok: bool,
        error_text: Optional[str] = None,
        manifest_byte_count: int = 0,
        manifest_package_count: int = 0,
        manifest_sha256_hex: Optional[str] = None,
        signed_with_key_id: Optional[int] = None,
    ):
        self.ok = ok
        self.error_text = error_text
        self.manifest_byte_count = manifest_byte_count
        self.manifest_package_count = manifest_package_count
        self.manifest_sha256 = manifest_sha256_hex
        self.signed_with_key_id = signed_with_key_id


def _sign_run_in_work(db, mirror, run, work: Path) -> _SignOutcome:  # noqa: ANN001
    """Native-sign work/ + build/sign manifest into snapshots-staging/.

    PRA-158 #2c fence step. Sequence:
      1. ``MirrorSigningKeyService.ensure_active`` — generates a key on
         first sync; idempotent under the per-mirror advisory lock.
      2. Open ephemeral GNUPGHOME, import private key from Vault, verify
         fingerprint matches the DB row (mirror_gpg's
         ``import_and_verify`` raises on mismatch).
      3. Native sign in work/ via the package-family signing engine.
      4. Build manifest from work/ (the already-signed tree).
      5. Sign manifest → snapshots-staging/<run_id>/manifest.json{,.sig}.

    On success, the caller publishes work/ and promotes the staged
    sidecar. On failure, the caller calls ``cleanup_staged`` and
    finalizes the run as failed; live/ is never touched.

    Vault read failures (no public_armored, missing private_armored,
    fingerprint mismatch) raise rather than being squashed into a
    SigningResult — they're a deeper integrity problem than a signing
    engine failure and the orchestrator's outer try/except handles them
    via the cleanup_staged + failed-finalize path.
    """
    slug = mirror.slug

    key_service = MirrorSigningKeyService(db)
    key = key_service.ensure_active(mirror)

    secret = key_service.vault.read_secret(key.vault_path)
    if not secret or "private_armored" not in secret:
        return _SignOutcome(
            ok=False,
            error_text=(
                f"signing key {key.gpg_fingerprint} has no private_armored "
                f"in vault at {key.vault_path}"
            ),
        )
    private_armored = secret["private_armored"]

    with mirror_gpg.ephemeral_gnupg_home() as home:
        try:
            mirror_gpg.import_and_verify(home, private_armored, key.gpg_fingerprint)
        except mirror_gpg.MirrorGPGError as exc:
            return _SignOutcome(ok=False, error_text=f"key import: {exc}")

        # Native signing — InRelease + Release.gpg for deb;
        # repomd.xml.asc + repomd.xml.key for rpm.
        sig_engine = signing_engine_for(mirror)
        native_result = sig_engine.sign_native(work, key.gpg_fingerprint, home)
        if not native_result.ok:
            return _SignOutcome(
                ok=False,
                error_text=native_result.error_text or "native signing failed",
            )

        # Build manifest from the now-signed work/ tree.
        try:
            manifest = build_manifest(
                slug=slug,
                run_id=run.id,
                package_family=mirror.package_family,
                root=work,
            )
        except OSError as exc:
            return _SignOutcome(ok=False, error_text=f"manifest build: {exc}")

        sha = manifest_sha256(manifest)

        # Sign + stage — the caller's promote step moves the sidecar
        # into snapshots/ after rsync succeeds.
        try:
            stage_signed_manifest(
                slug=slug,
                run_id=run.id,
                manifest=manifest,
                key_fingerprint=key.gpg_fingerprint,
                gnupg_home=home,
            )
        except (mirror_gpg.MirrorGPGError, OSError) as exc:
            return _SignOutcome(ok=False, error_text=f"manifest sign/stage: {exc}")

    return _SignOutcome(
        ok=True,
        manifest_byte_count=manifest.get("byte_count", 0),
        manifest_package_count=manifest.get("package_count", 0),
        manifest_sha256_hex=sha,
        signed_with_key_id=key.id,
    )


def _finalize_failed(
    db,
    mirror,  # noqa: ANN001
    run,  # noqa: ANN001
    now: datetime,
    failure: MirrorFailure,
    *,
    detail: Optional[str] = None,
) -> None:
    """Record a failed run. Only the category's fixed message is stored; the
    detail goes to the application log.
    """
    log_failure(logger, mirror.slug, failure, detail)
    error_text = failure.value
    run.status = "failed"
    run.finished_at = now
    run.error_text = error_text

    mirror.last_sync_finished_at = now
    mirror.last_sync_status = "failed"
    mirror.last_sync_error = error_text

    try:
        path = last_error_path(mirror.slug)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(error_text)
    except OSError as exc:  # pragma: no cover - belt
        logger.warning("couldn't write .last-error for %s: %s", mirror.slug, exc)
