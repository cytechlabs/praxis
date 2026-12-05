"""Manifest signing: stage in snapshots-staging/, promote into snapshots/
(PRA-158 #2b).

Two-step shape so the slice #2c orchestrator can sign the manifest in
``work/`` BEFORE publication, keep the signature in a staging area, and
only move it into the read-served ``snapshots/`` once the next
generation of ``live/`` has been built. On failure between sign and
publication, the orchestrator ``rmtree``s the staging dir and
``snapshots/`` is never touched.

A file already in ``snapshots/`` is never replaced: an imported mirror's
files are named after the runs of the system that exported them, which a
local run number can equal.

Locks (project_pra158_design_locks.md "Fence ordering"):

  * Manifest is built from ``work/`` (the already-signed tree), so
    its ``files`` list reflects the InRelease/Release.gpg/repomd.xml.asc
    files the native signing engine just wrote. ``manifest_sha256``
    naturally captures them.
  * Manifest signature does NOT feed back into ``manifest_sha256`` —
    it's a detached sidecar over the manifest JSON bytes.
  * Failure between sign and publication MUST clean staging and leave
    ``snapshots/`` untouched.
"""

from __future__ import annotations

import errno
import logging
import os
import shutil
from pathlib import Path
from typing import Tuple

from .. import mirror_gpg
from ..mirror_manifest import serialize_manifest
from ..mirror_paths import (
    snapshot_manifest_path,
    snapshot_manifest_signature_path,
    snapshots_dir,
    staged_manifest_dir,
    staged_manifest_path,
    staged_manifest_signature_path,
)

logger = logging.getLogger(__name__)


def stage_signed_manifest(
    *,
    slug: str,
    run_id: int,
    manifest: dict,
    key_fingerprint: str,
    gnupg_home: Path,
) -> Tuple[Path, Path]:
    """Serialize+sign the manifest, write both to ``snapshots-staging/<run_id>/``.

    Returns ``(staged_manifest_path, staged_signature_path)``. The
    caller (orchestrator) is responsible for promoting these into
    ``snapshots/`` after a successful rsync, or ``rmtree``-ing the
    parent dir on failure (see ``cleanup_staged`` below).

    Manifest serialization uses the existing canonical-bytes helper
    so the sig covers exactly what an operator will see in the
    on-disk JSON (with run_id / generated_at / mirror_slug).
    """
    body = serialize_manifest(manifest)
    sig = mirror_gpg.detached_sign(gnupg_home, key_fingerprint, body)

    staged_dir = staged_manifest_dir(slug, run_id)
    staged_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = staged_manifest_path(slug, run_id)
    sig_path = staged_manifest_signature_path(slug, run_id)
    for path, content in ((manifest_path, body), (sig_path, sig)):
        # A leftover may share its bytes with a published snapshot file.
        path.unlink(missing_ok=True)
        path.write_bytes(content)

    return manifest_path, sig_path


def promote_staged_manifest(slug: str, run_id: int) -> Tuple[Path, Path]:
    """Move staged manifest+signature into ``snapshots/`` (PRA-158 #2c).

    Returns ``(final_manifest_path, final_signature_path)``, both created by
    this call. Raises ``FileNotFoundError`` if the staged pair is incomplete and
    ``FileExistsError``, leaving ``snapshots/`` as it was, if either name is
    already taken. On any other failure only what this call created is removed,
    so ``snapshots/`` never gains half a pair.

    Cleans up the per-run staging dir on success, best effort: a stale dir
    under ``snapshots-staging/`` is benign.
    """
    staged_dir = staged_manifest_dir(slug, run_id)
    src_manifest = staged_manifest_path(slug, run_id)
    src_sig = staged_manifest_signature_path(slug, run_id)
    if not src_manifest.is_file() or not src_sig.is_file():
        raise FileNotFoundError(
            f"staged manifest or signature missing for slug={slug} run_id={run_id}"
        )

    snapshots_dir(slug).mkdir(parents=True, exist_ok=True)
    dst_manifest = snapshot_manifest_path(slug, run_id)
    dst_sig = snapshot_manifest_signature_path(slug, run_id)
    # Both names are checked first, so that a taken one changes nothing.
    for destination in (dst_manifest, dst_sig):
        if os.path.lexists(destination):
            raise FileExistsError(
                errno.EEXIST,
                "a snapshot file with this run number exists and is kept",
                str(destination),
            )

    created = []
    try:
        for source, destination in ((src_manifest, dst_manifest), (src_sig, dst_sig)):
            # Unlike a rename, a link never takes the place of an existing file.
            os.link(source, destination)
            created.append(destination)
    except OSError:
        for destination in created:
            try:
                destination.unlink()
            except OSError as unlink_err:  # pragma: no cover - belt
                logger.warning(
                    "couldn't unlink %s during promote rollback: %s",
                    destination,
                    unlink_err,
                )
        raise

    try:
        # Removes the staged names of the pair, and any other sidecar a
        # future slice may stage here (e.g. upstream-verification artifacts).
        if staged_dir.is_dir():
            shutil.rmtree(staged_dir, ignore_errors=True)
    except OSError as exc:  # pragma: no cover - belt
        logger.warning(
            "couldn't remove staged dir %s after promotion: %s",
            staged_dir,
            exc,
        )

    return dst_manifest, dst_sig


def cleanup_staged(slug: str, run_id: int) -> None:
    """Remove the per-run staging dir on a failure path (PRA-158 #2c).

    Idempotent: missing dir is a no-op. Failure to clean is logged
    but never re-raised — the orchestrator's run-finalization path
    must not be derailed by a cleanup hiccup.
    """
    staged_dir = staged_manifest_dir(slug, run_id)
    if not staged_dir.exists():
        return
    try:
        shutil.rmtree(staged_dir, ignore_errors=False)
    except OSError as exc:
        logger.warning(
            "couldn't clean staged dir %s after signing failure: %s",
            staged_dir,
            exc,
        )
