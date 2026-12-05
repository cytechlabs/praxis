"""Result type and helpers shared by the mirror sync engines.

``mirror_sync`` dispatches to its engine modules, and those modules need these
definitions. They live here so that no engine module imports the package that
dispatches to it. This module imports no engine or engine package;
``mirror_sync`` re-exports what it defines.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import List, Optional, Sequence

from .mirror_failures import MirrorFailure
from .mirror_url_credentials import redact_urls_in_text, url_is_sensitive

# Tail characters of stdout/stderr captured into ``error_text`` on
# subprocess failure. Both apt and dnf mirror tools are verbose; the
# tail is the diagnostic that matters.
ERROR_TAIL_BYTES = 8 * 1024


@dataclass(frozen=True)
class SyncResult:
    ok: bool
    error_text: Optional[str] = None  # diagnostic detail when ok=False
    failure: Optional[MirrorFailure] = None  # category when ok=False


def refuse_credential_url(mirror) -> Optional[SyncResult]:  # noqa: ANN001
    """The refusal for a mirror whose stored URL carries credentials, or
    ``None``. Engines return it before building or running any command.
    """
    if not url_is_sensitive(mirror.upstream_url):
        return None
    failure = MirrorFailure.CREDENTIAL_URL
    return SyncResult(ok=False, error_text=failure.value, failure=failure)


def decode_string_list(raw: Optional[str], field_name: str) -> List[str]:
    """Decode a JSON-text column (``components`` / ``architectures``)
    into a ``list[str]``. Both deb and rpm mirrors store these the
    same way; this is the shared decoder.

    Raises ``ValueError`` if the column doesn't parse as a JSON array
    of strings; the caller turns that into a sync failure with
    ``error_text='argv build failed: ...'``.
    """
    if raw is None or raw == "":
        return []
    try:
        decoded = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{field_name} is not valid JSON: {exc}") from exc
    if not isinstance(decoded, list) or not all(
        isinstance(item, str) for item in decoded
    ):
        raise ValueError(f"{field_name} must be a JSON array of strings")
    return decoded


def _run_subprocess(
    argv: Sequence[str],
    *,
    timeout_seconds: int,
    missing_binary_msg: str,
    label: str,
    cwd: Optional[str] = None,
    env_overrides: Optional[dict] = None,
) -> SyncResult:
    """Run an external mirror tool and shape its outcome into a
    ``SyncResult``.

    ``label`` appears in error messages (e.g. ``"debmirror"`` /
    ``"dnf reposync"``) so an operator inspecting ``error_text`` can
    tell which step failed without correlating to the call site.

    ``cwd`` is the working directory to launch the subprocess in.
    Optional; when omitted, inherits the parent's cwd. Some tools
    write transient state into cwd regardless of explicit output
    options; isolating cwd to a mirror-owned scratch dir prevents
    pollution of ``/app`` and shared-state contention between
    concurrent syncs.

    ``env_overrides`` merges into a copy of ``os.environ`` and is
    passed as the subprocess env. Used by the rpm engine to point
    ``HOME`` at the mirror's dnf-state directory because ``dnf``
    creates ``.rpmdb/`` under ``$HOME`` (not cwd) on first run, and
    the praxis user's HOME is ``/app`` in production.

    Output is captured and its tail reported on rc != 0, with URL
    credentials redacted from the whole output before it is truncated.
    """
    import os

    env = None
    if env_overrides is not None:
        env = os.environ.copy()
        env.update(env_overrides)

    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
            cwd=cwd,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return SyncResult(
            ok=False,
            error_text=f"{label} exceeded {timeout_seconds}s timeout",
            failure=MirrorFailure.TIMEOUT,
        )
    except FileNotFoundError:
        return SyncResult(
            ok=False,
            error_text=missing_binary_msg,
            failure=MirrorFailure.TOOL_MISSING,
        )

    if proc.returncode != 0:
        output = (proc.stderr or proc.stdout or b"").decode("utf-8", errors="replace")
        tail = redact_urls_in_text(output)[-ERROR_TAIL_BYTES:]
        return SyncResult(
            ok=False,
            error_text=f"{label} exited with rc={proc.returncode}; tail: {tail}",
            failure=MirrorFailure.UPSTREAM_SYNC,
        )

    return SyncResult(ok=True)
