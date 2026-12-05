"""Replacing a published mirror tree in one step.

A published tree is never changed in place. The next generation is built in a
directory beside it and takes its name only once it is complete: by a rename the
first time, afterwards by an atomic exchange of the two directories (Linux
``renameat2``). A request therefore finds the previous generation or the next
one, never a mixture. The next one stays published only if the run that built it
is then committed as successful. Where the file system cannot exchange
directories, publication fails.

Before the switch, the run and the identities of both directories are written to
a journal beside the tree. Whatever interrupts a publication, or leaves its
commit in doubt, the next holder of the publication lock settles it against what
the database says about that run, before anything is removed: the tree of a
successful run is published and the other discarded. While that cannot be told
or done, both are kept and nothing further is published. The journal also notes
whether the run's success is to be announced as a recovery, so that whoever
settles it learns that the announcement is now due.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import fcntl
import json
import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import Iterable, NamedTuple, Optional

logger = logging.getLogger(__name__)

# rsync over a multi-GB tree can take minutes; the cap bounds a runaway copy
# without breaking legitimate large mirrors.
RSYNC_TIMEOUT_SECONDS = 60 * 60
# Bytes of rsync output kept in the error on failure.
ERROR_TAIL_BYTES = 8 * 1024

_AT_FDCWD = -100
_RENAME_EXCHANGE = 2


class PublicationError(OSError):
    """The next generation was not published."""


class UnconfirmedCommit(RuntimeError):
    """The success of a run was not confirmed. Deliberately not an ``OSError``:
    the commit may have taken effect, so nothing may record a failure on the
    strength of this alone.
    """


def _exchange(first: Path, second: Path) -> None:
    """Swap the names of two existing entries atomically."""
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if rename is None:
        raise OSError(errno.ENOSYS, "renameat2 is not available")
    rename.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    if rename(
        _AT_FDCWD,
        os.fsencode(first),
        _AT_FDCWD,
        os.fsencode(second),
        _RENAME_EXCHANGE,
    ):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(second))


def _discard(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def _identity(path: Path) -> Optional[int]:
    """Which directory ``path`` names. The names compared are siblings, so on
    one file system, and a device number need not survive a restart.
    """
    try:
        return os.lstat(path).st_ino
    except FileNotFoundError:
        return None


class _Journal(NamedTuple):
    """A switch that has been started and not yet settled."""

    run: int
    next: int  # the directory built for the run
    previous: Optional[int]  # the one published before it, if any
    recovery: bool = False  # its success is a recovery still to be announced


def _write_journal(path: Path, journal: _Journal) -> None:
    """Record ``journal`` durably: it must outlast whatever follows it."""
    draft = path.with_name(f"{path.name}.tmp")
    with draft.open("w", encoding="ascii") as stream:
        json.dump(journal._asdict(), stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(draft, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _read_journal(path: Path) -> Optional[_Journal]:
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    try:
        journal = _Journal(**json.loads(data))
    except (ValueError, TypeError) as exc:
        raise PublicationError(f"{path} cannot be understood") from exc
    numbers = (journal.run, journal.next, journal.previous or 0)
    if not all(isinstance(number, int) for number in numbers) or not isinstance(
        journal.recovery, bool
    ):
        raise PublicationError(f"{path} cannot be understood")
    return journal


def _run_succeeded(run_id: int) -> Optional[bool]:
    """Whether the run is committed as successful, or ``None`` if that cannot be
    told: the database cannot be asked, the run is not there, or a transaction
    that may still commit holds it.
    """
    from ..db.models import MirrorSyncRun
    from ..db.session import SessionLocal

    try:
        db = SessionLocal()
        try:
            row = (
                db.query(MirrorSyncRun.status)
                .filter(MirrorSyncRun.id == run_id)
                .with_for_update(nowait=True)
                .one_or_none()
            )
        finally:
            db.close()  # releases the row
    except Exception:  # pylint: disable=broad-except
        return None
    return None if row is None else row[0] == "ok"


class Publication:
    """One replacement of the published tree at ``live``, used as a context
    manager. The block builds the next generation, switches to it and commits
    the run's success. One publication of a tree runs at a time, and entering
    settles whatever an earlier one left unsettled.

    Leaving without a confirmed success publishes the previous generation again.
    If the outcome of the commit is unknown, or that cannot be done, both
    generations are kept for the next publication to settle.

    ``tree`` is the published directory and ``staging`` the one beside it that
    holds whichever generation is not published. ``recovery_due`` says that
    entering published a successful run whose recovery was not yet announced.
    """

    def __init__(self, live: Path) -> None:
        self.tree = live.resolve()
        self.staging = self.tree.with_name(f".{self.tree.name}.next")
        self.journal = self.tree.with_name(f".{self.tree.name}.journal")
        self._lock = -1
        self._attempted: Optional[_Journal] = None  # the switch being made
        self._confirmed = False
        self._undecided = False
        self.recovery_due = False

    def __enter__(self) -> "Publication":
        self.tree.parent.mkdir(parents=True, exist_ok=True)
        lock = self.tree.with_name(f".{self.tree.name}.lock")
        self._lock = os.open(lock, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            try:
                fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise PublicationError(
                    "another publication of this tree is running"
                ) from exc
            self._settle()
        except BaseException:
            os.close(self._lock)
            raise
        return self

    def __exit__(self, *_exc_info) -> None:
        try:
            attempted = None if self._confirmed else self._attempted
            # What the directories say, not how far the code got: an interrupt
            # can follow the switch immediately.
            if attempted:
                try:
                    if _identity(self.tree) == attempted.next:
                        self._move(
                            publish_next=False,
                            replaced=attempted.previous is not None,
                        )
                except OSError as exc:
                    logger.error(
                        "could not publish the previous generation of %s again; "
                        "both are kept and the next publication retries: %s",
                        self.tree,
                        exc,
                    )
                    return
            if self._undecided:
                logger.error(
                    "the outcome of publishing %s is unknown; both generations "
                    "are kept for the next publication to settle",
                    self.tree,
                )
                return
            try:
                self._retire()
            except OSError as exc:
                logger.warning("could not tidy up after %s: %s", self.tree, exc)
        finally:
            os.close(self._lock)

    def _settle(self) -> None:
        """Settle what an interrupted or unconfirmed publication left. Raises,
        removing nothing, if which generation belongs published cannot be told.
        """
        journal = _read_journal(self.journal)
        if journal is None:
            _discard(self.staging)  # an interrupted build: nothing was switched
            return
        published, unpublished = _identity(self.tree), _identity(self.staging)
        if published == journal.next and unpublished in (journal.previous, None):
            switched = True
        elif published == journal.previous and unpublished in (journal.next, None):
            switched = False
        else:
            raise PublicationError(
                f"cannot tell which generation of {self.tree} is published; "
                "both are kept"
            )
        succeeded = _run_succeeded(journal.run)
        if succeeded is None:
            raise PublicationError(
                f"the outcome of run {journal.run} is unknown; both generations "
                "are kept"
            )
        if succeeded != switched:
            # The other generation belongs published, so it must still be there.
            needed = journal.next if succeeded else journal.previous
            if needed is not None and unpublished != needed:
                raise PublicationError(
                    f"the generation of {self.tree} to publish is missing"
                )
            self._move(publish_next=succeeded, replaced=journal.previous is not None)
        logger.warning(
            "settled an unfinished publication of %s: run %s %s",
            self.tree,
            journal.run,
            "succeeded" if succeeded else "did not succeed",
        )
        self._retire()
        # Only now: until here a later publication would settle this again.
        self.recovery_due = succeeded and journal.recovery

    def _move(self, *, publish_next: bool, replaced: bool) -> None:
        """Change which generation is published."""
        if replaced:
            _exchange(self.staging, self.tree)
        elif publish_next:  # a first publication has nothing to exchange with
            os.rename(self.staging, self.tree)
        elif os.path.lexists(self.tree):
            os.rename(self.tree, self.staging)

    def _retire(self) -> None:
        """Remove the unpublished generation, then the journal."""
        _discard(self.staging)
        self.journal.unlink(missing_ok=True)

    def build(self, source: Path) -> None:
        """Build the next generation as a copy of ``source``, sharing each file
        that is identical in the published one.
        """
        if not source.is_dir():
            raise PublicationError(f"work dir {source} missing post-sync")
        # Content decides what is shared: size and time alone could keep an old
        # file.
        self._copy(source, "--checksum")

    def clone(self) -> None:
        """Build the next generation as a copy of the published one, sharing
        every file. Files in it may be replaced but must never be written into.
        """
        self._copy(self.tree)

    def _copy(self, source: Path, *options: str) -> None:
        if shutil.which("rsync") is None:
            raise PublicationError(
                "rsync not found on PATH: the image must install the 'rsync' package"
            )
        argv = ["rsync", "-a", *options]
        if self.tree.is_dir():
            argv.append(f"--link-dest={self.tree}")
        # Trailing slashes: the contents of the source, not the directory.
        argv += [f"{source}/", f"{self.staging}/"]
        try:
            proc = subprocess.run(
                argv, capture_output=True, timeout=RSYNC_TIMEOUT_SECONDS, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise PublicationError(
                f"rsync exceeded {RSYNC_TIMEOUT_SECONDS}s timeout"
            ) from exc
        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout or b"")[-ERROR_TAIL_BYTES:]
            raise PublicationError(
                f"rsync exited rc={proc.returncode}; "
                f"tail: {tail.decode('utf-8', errors='replace')}"
            )

    def switch(
        self, run_id: int, *, withdraw: Iterable[Path] = (), recovery: bool = False
    ) -> None:
        """Publish the generation built for run ``run_id``. ``withdraw`` names
        files that describe it, which are removed if it cannot be published.
        ``recovery`` says that its success would end a run of failure.
        """
        try:
            if not self.staging.is_dir():
                raise FileNotFoundError("no generation was built")
            journal = _Journal(
                run_id, _identity(self.staging), _identity(self.tree), recovery
            )
            _write_journal(self.journal, journal)
            self._attempted = journal
            self._move(publish_next=True, replaced=journal.previous is not None)
        except OSError as exc:
            for path in withdraw:
                with contextlib.suppress(OSError):
                    path.unlink()
            raise PublicationError(f"could not switch generations: {exc}") from exc

    def confirm(self) -> None:
        """Keep the generation that was switched to."""
        self._confirmed = True

    def commit(self, db, run) -> None:  # noqa: ANN001
        """Commit the session that records ``run`` as successful and keep the
        generation. Returns only if the success is on record, including when the
        commit took effect although it reported an error. Otherwise raises
        ``UnconfirmedCommit``.
        """
        run_id = run.id
        self._undecided = True  # until the database has answered
        try:
            db.commit()
        except Exception as exc:  # pylint: disable=broad-except
            # Raised again unless the success turns out to be on record.
            with contextlib.suppress(Exception):
                db.rollback()
            succeeded = _run_succeeded(run_id)
            self._undecided = succeeded is None
            if not succeeded:
                raise UnconfirmedCommit(
                    f"commit of run {run_id} was not confirmed: {type(exc).__name__}"
                ) from exc
            logger.warning("run %s is recorded although its commit failed", run_id)
        self._undecided = False
        self.confirm()


def recover(live: Path) -> bool:
    """Settle whatever an earlier publication of ``live`` left unsettled. Raises
    ``OSError`` if that cannot be done yet; the journal then stays. Returns
    whether a recovery is now due to be announced.
    """
    with Publication(live) as publication:
        return publication.recovery_due
