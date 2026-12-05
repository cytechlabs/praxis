"""Opening one file of a published mirror tree for download.

The file is opened first and every decision is made about the open file, so what
is streamed is what was authorized, whatever happens to its name afterwards.
Opening is done one component at a time without following links, which keeps it
inside the tree even while the tree is being republished.

A file the ``project/trace/`` policy concerns is released for its content, which
can be rewritten in place with its size and times put back. It is therefore
copied into an anonymous private file, the copy is inspected, and only the copy
is sent, whole or in ranges.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
import tempfile
from pathlib import Path
from typing import NamedTuple, Optional, Tuple

from .mirror_trace import Verdict, identity, stream_names_userinfo, trace_verdict

# A publication can replace the tree between resolving a name and opening it.
_ATTEMPTS = 3
_COPY_BYTES = 1024 * 1024
_MOVED = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)
_REFUSED = (errno.EACCES, errno.EPERM, errno.ENAMETOOLONG, errno.ENXIO)


class Download(NamedTuple):
    """An authorized open file. The holder closes ``handle``."""

    handle: int
    status: os.stat_result
    # SHA-256 of the content, when ``handle`` is a private inspected copy that
    # nothing else can change.
    digest: Optional[str] = None


def _version(status: os.stat_result) -> tuple:
    return status.st_size, status.st_mtime_ns, status.st_ctime_ns


def _inspected_copy(handle: int, status: os.stat_result) -> Optional[Download]:
    """A download of a private copy of the open file, if the copy passes the
    policy. ``None`` if it does not. Raises ``BlockingIOError`` if the file
    changed while it was copied.
    """
    digest = hashlib.sha256()
    with tempfile.TemporaryFile() as copy:
        offset = 0
        while chunk := os.pread(handle, _COPY_BYTES, offset):
            copy.write(chunk)
            digest.update(chunk)
            offset += len(chunk)
        if _version(os.fstat(handle)) != _version(status):
            raise BlockingIOError("file changed while it was copied")
        copy.seek(0)
        if stream_names_userinfo(copy):
            return None
        copy.flush()
        # Keep the modification time that validators are built from.
        os.utime(copy.fileno(), ns=(status.st_atime_ns, status.st_mtime_ns))
        kept = os.dup(copy.fileno())
    return Download(kept, os.fstat(kept), digest.hexdigest())


def _resolve(live_root: Path, requested: str) -> Optional[Tuple[Path, Path]]:
    """The resolved tree and the resolved target inside it, or ``None``."""
    try:
        root = live_root.resolve(strict=True)
        target = (root / requested).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        return None
    if target == root or not target.is_relative_to(root):
        return None
    return root, target


def _tree_identity(live_root: Path) -> Optional[tuple]:
    try:
        return identity(os.stat(live_root))
    except OSError:
        return None


def _open_beneath(root: Path, target: Path) -> int:
    """Open ``target``, a resolved path below ``root``, following no link."""
    directory_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    *parents, name = target.relative_to(root).parts
    directory = os.open(root, directory_flags)
    try:
        for parent in parents:
            inner = os.open(parent, directory_flags, dir_fd=directory)
            os.close(directory)
            directory = inner
        return os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
    finally:
        os.close(directory)


def _still_names(
    live_root: Path, requested: str, target: Path, status: os.stat_result
) -> bool:
    """Whether ``requested`` still leads to the open file."""
    found = _resolve(live_root, requested)
    if found is None or found[1] != target:
        return False
    try:
        return identity(os.lstat(target)) == identity(status)
    except OSError:
        return False


def open_download(live_root: Path, requested: str) -> Optional[Download]:
    """Open the file ``requested`` of the tree at ``live_root``, or an inspected
    copy of it, if it may be downloaded. ``None`` covers a missing file, anything
    that leads out of the tree, anything but a regular file and a file the trace
    policy keeps back.
    """
    requested = requested.lstrip("/")
    if not requested:
        return None
    for _ in range(_ATTEMPTS):
        tree = _tree_identity(live_root)
        found = _resolve(live_root, requested)
        if found is None:
            if _tree_identity(live_root) != tree:
                continue  # missing only while the tree was being replaced
            return None
        root, target = found
        try:
            handle = _open_beneath(root, target)
        except OSError as exc:
            if exc.errno in _MOVED:
                continue
            if exc.errno in _REFUSED:
                return None
            raise
        authorized = None
        try:
            status = os.fstat(handle)
            if not stat.S_ISREG(status.st_mode):
                return None
            verdict = trace_verdict(root, requested, target, status)
            if verdict is Verdict.WITHHELD:
                return None
            # The inspection must have been made while the name led here.
            if not _still_names(live_root, requested, target, status):
                continue
            if verdict is Verdict.RELEASED:
                authorized = Download(handle, status)
                return authorized
            try:
                return _inspected_copy(handle, status)
            except BlockingIOError:
                continue
        finally:
            if authorized is None:
                os.close(handle)
    return None
