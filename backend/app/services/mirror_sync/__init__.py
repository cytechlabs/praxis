"""Mirror sync engines (PRA-157 #2a/#3).

A ``SyncEngine`` runs the upstream-fetch + work/-staging step for one
mirror. The orchestrator (``mirror_sync.service.perform_sync_for_mirror``)
calls it after pre-sync gates pass, then promotes ``work/`` →
``live/``, builds the manifest, and finalizes the run row.

  * ``DebSyncEngine`` (debmirror) — slice #2a.
  * ``RpmSyncEngine`` (dnf reposync + createrepo_c) — slice #3.

Both share ``_run_subprocess`` for the fetch-tool invocation pattern
(capture stdout/stderr, bound runaway processes via timeout, surface
missing-binary errors clearly, capture diagnostic tail on failure).
"""

from __future__ import annotations

import logging
import subprocess
from typing import Optional, Protocol

from ..mirror_sync_contracts import (
    ERROR_TAIL_BYTES,
    SyncResult,
    _run_subprocess,
    decode_string_list,
    refuse_credential_url,
)

logger = logging.getLogger(__name__)

__all__ = [
    "ERROR_TAIL_BYTES",
    "SyncEngine",
    "SyncResult",
    "_run_subprocess",
    "decode_string_list",
    "engine_for",
    "refuse_credential_url",
    "subprocess",
]


class SyncEngine(Protocol):
    """Protocol every package-family sync engine implements.

    Engines write into ``work/``; promotion to ``live/`` is the
    orchestrator's job. Engines do NOT touch ``mirror_sync_runs`` or
    ``mirror_repos`` rows — that's also the orchestrator's job. This
    keeps engines pure (subprocess + filesystem) and unit-testable
    without the DB.
    """

    def sync(self, mirror, work_dir) -> SyncResult:  # noqa: ANN001
        """Pull upstream content into ``work_dir`` (a Path). Returns
        a ``SyncResult`` with ``ok=True`` on subprocess success,
        ``ok=False`` and ``error_text`` populated on failure.
        """
        ...

    def estimate_sync_bytes(self, mirror) -> Optional[int]:  # noqa: ANN001
        """Best-effort size estimate for the upcoming sync, in bytes.
        Returns ``None`` if no estimate is available (first sync,
        upstream introspection failed, etc.). The orchestrator's
        free-space gate falls through to a per-mirror conservative
        path when this returns ``None``.
        """
        ...


def engine_for(mirror) -> SyncEngine:  # noqa: ANN001
    """Dispatch on ``mirror.package_family``."""
    if mirror.package_family == "deb":
        from .deb import DebSyncEngine

        return DebSyncEngine()
    if mirror.package_family == "rpm":
        from .rpm import RpmSyncEngine

        return RpmSyncEngine()
    raise NotImplementedError(
        f"no SyncEngine for package_family={mirror.package_family!r}"
    )
