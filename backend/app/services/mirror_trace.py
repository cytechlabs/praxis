"""The ``project/trace/`` policy of a mirror tree.

debmirror records the upstream it was given in files under ``project/trace/``,
which for older URLs included userinfo. Such a file, and any file that
something under that directory leads to, must not be signed, published, served
or exported.

What the directory leads to is established by a complete inspection, however
large: every entry is visited and every file reached is read in fixed-size
chunks. What the inspection finds is held in a private temporary database that
spills to disk, so memory does not grow with the tree. Only what cannot be
established at all fails closed: a directory outside the tree, an entry that
cannot be listed, or a tree that keeps changing.

A download looks the file's identity up in the latest inspection of its tree. A
file the policy concerns is sent only from a private copy that has itself been
inspected (``mirror_download``); no other file is read.

An inspection is kept per tree on the assumption that a published tree changes
only when Praxis publishes it, which replaces the tree's directory
(``mirror_publication``). A download looks at that directory and at
``project/trace/``: a fixed number of things, however large the tree.
Everything else the inspection went through is looked at again, once for all
waiting downloads, every ``REVALIDATE_SECONDS``, which bounds how long a change
made by other means can go unnoticed. An inspection nobody uses is discarded.

Nothing here writes into a mirror tree or to the application database.
"""

from __future__ import annotations

import contextlib
import enum
import errno
import os
import re
import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import BinaryIO, Dict, Iterator, Optional, Tuple

TRACE_PARTS = ("project", "trace")

# A settled inspection is trusted this long before what it went through is looked
# at again.
REVALIDATE_SECONDS = 30.0
# An inspection of something changed this recently is trusted only this long: a
# second change within the filesystem's timestamp granularity would otherwise go
# unnoticed.
SETTLE_NS = 2_000_000_000
# An inspection that could not be completed is repeated after this long even if
# nothing a download looks at has changed.
RETRY_SECONDS = 30.0
# An inspection no download has asked for this long is discarded.
IDLE_SECONDS = 600.0
_ATTEMPTS = 3

_CHUNK_BYTES = 64 * 1024
# Page cache of one inspection's database; anything beyond it goes to disk.
_CACHE_KIB = 512

_LINE_MARK = b"Upstream-Mirror:"
# The line debmirror writes carries the host without a scheme.
_LINE_RE = re.compile(rb"^Upstream-Mirror:[^\r\n]*@", re.MULTILINE)
_AUTHORITY = rb"://[^\s/?#'\"<>]*"
_URL_RE = re.compile(_AUTHORITY + rb"@")
_OPEN_URL_RE = re.compile(_AUTHORITY + rb"\Z")

Identity = Tuple[int, int]


def stream_names_userinfo(stream: BinaryIO) -> bool:
    """Whether the bytes of ``stream`` name an upstream with userinfo. Reads in
    fixed-size chunks and carries only a few bytes from one to the next.
    """
    line_carry = url_carry = b""
    while True:
        chunk = stream.read(_CHUNK_BYTES)
        if not chunk:
            return False
        lines = line_carry + chunk
        urls = url_carry + chunk
        if _LINE_RE.search(lines) or _URL_RE.search(urls):
            return True
        tail = lines[lines.rfind(b"\n") + 1 :]
        if tail.startswith(_LINE_MARK) and b"\r" not in tail:
            line_carry = _LINE_MARK
        elif _LINE_MARK.startswith(tail):
            line_carry = tail
        else:
            line_carry = b"-"
        url_carry = b"://" if _OPEN_URL_RE.search(urls) else urls[-2:]


def open_regular(path: Path) -> BinaryIO:
    """Open ``path`` for reading only if it is itself a regular file. Never
    follows a link and never blocks on a pipe.
    """
    handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        return os.fdopen(handle, "rb")
    except BaseException:
        os.close(handle)
        raise


def identity(status: os.stat_result) -> Identity:
    """What names one file, however it is reached."""
    return status.st_dev, status.st_ino


def _key(status: os.stat_result) -> str:
    return f"{status.st_dev}:{status.st_ino}"


def _file_signature(status: os.stat_result) -> str:
    return f"{_key(status)}:{status.st_size}:{status.st_mtime_ns}:{status.st_ctime_ns}"


def _directory_signature(status: os.stat_result) -> str:
    return f"{_key(status)}:{status.st_mtime_ns}:{status.st_ctime_ns}"


def resolve_entry(path: Path) -> Optional[Tuple[Path, os.stat_result]]:
    """What ``path`` leads to, or ``None`` if it leads nowhere. Raises
    ``OSError`` when that cannot be established.
    """
    try:
        target = path.resolve(strict=True)
        return target, target.stat()
    except (FileNotFoundError, NotADirectoryError, RuntimeError):
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None
        raise


class _Ledger:
    """The entries of one inspection, in a temporary database that sqlite
    deletes when it is closed. Callers serialise access.
    """

    _SCHEMA = (
        f"PRAGMA cache_size=-{_CACHE_KIB}",
        "PRAGMA journal_mode=OFF",
        "PRAGMA synchronous=OFF",
        "CREATE TABLE pending (id INTEGER PRIMARY KEY, path BLOB, is_link INTEGER)",
        "CREATE TABLE directories (key TEXT PRIMARY KEY, path BLOB, signature TEXT)",
        "CREATE TABLE links (path BLOB, key TEXT)",
        "CREATE TABLE reached (key TEXT PRIMARY KEY, signature TEXT, clean INTEGER)",
    )

    def __init__(self) -> None:
        # An empty name is a private database in a temporary file.
        self._db = sqlite3.connect("", check_same_thread=False, isolation_level=None)
        for statement in self._SCHEMA:
            self._db.execute(statement)

    def _one(self, query: str, *values) -> Optional[tuple]:
        return self._db.execute(query, values).fetchone()

    def begin(self) -> None:
        """Group the inserts of one walk; pages beyond the cache still spill."""
        self._db.execute("BEGIN")

    def commit(self) -> None:
        """End the walk's transaction."""
        self._db.execute("COMMIT")

    def push(self, path: Path, is_link: bool) -> None:
        """Queue an entry still to be visited."""
        self._db.execute(
            "INSERT INTO pending (path, is_link) VALUES (?, ?)",
            (os.fsencode(path), is_link),
        )

    def pop(self) -> Optional[Tuple[Path, bool]]:
        """The next entry to visit, if any."""
        row = self._one(
            "SELECT id, path, is_link FROM pending ORDER BY id DESC LIMIT 1"
        )
        if row is None:
            return None
        self._db.execute("DELETE FROM pending WHERE id = ?", (row[0],))
        return Path(os.fsdecode(row[1])), bool(row[2])

    def add_directory(self, directory: Path, status: os.stat_result) -> bool:
        """Remember a directory to list. False if it was already remembered."""
        added = self._db.execute(
            "INSERT OR IGNORE INTO directories VALUES (?, ?, ?)",
            (_key(status), os.fsencode(directory), _directory_signature(status)),
        )
        return added.rowcount == 1

    def add_link(self, path: Path, status: Optional[os.stat_result]) -> None:
        """Remember what a link led to."""
        self._db.execute(
            "INSERT INTO links VALUES (?, ?)",
            (os.fsencode(path), _key(status) if status else None),
        )

    def add_reached(self, status: os.stat_result, clean: bool) -> None:
        """Remember a file the trace directory leads to."""
        self._db.execute(
            "INSERT OR IGNORE INTO reached VALUES (?, ?, ?)",
            (_key(status), _file_signature(status), clean),
        )

    def reached(self, status: os.stat_result) -> Optional[Tuple[str, bool]]:
        """The signature and verdict recorded for the file ``status`` names."""
        row = self._one(
            "SELECT signature, clean FROM reached WHERE key = ?", _key(status)
        )
        return (row[0], bool(row[1])) if row else None

    def directories(self) -> Iterator[Tuple[Path, str]]:
        """Every directory listed, with its signature then."""
        for path, signature in self._db.execute(
            "SELECT path, signature FROM directories"
        ):
            yield Path(os.fsdecode(path)), signature

    def links(self) -> Iterator[Tuple[Path, Optional[str]]]:
        """Every link passed through, with what it led to then."""
        for path, key in self._db.execute("SELECT path, key FROM links"):
            yield Path(os.fsdecode(path)), key

    def close(self) -> None:
        """Discard the database."""
        self._db.close()


class _View:
    """The result of one inspection."""

    def __init__(
        self, *, complete: bool, passes: bool, ledger: Optional[_Ledger] = None
    ) -> None:
        self.complete = complete  # everything the directory leads to is known
        self.passes = passes  # and none of it fails the policy
        self.ledger = ledger
        self.settled = False  # nothing inspected had changed too recently
        self.fingerprint = 0  # summarises every signature inspected
        self.since = 0.0  # when that fingerprint was first seen
        self.watch: Tuple[str, str] = ("", "")  # see ``_watch``
        self.checked = 0.0  # when it was last inspected or checked

    def lifetime(self) -> float:
        """How long after ``checked`` the view is used without another look."""
        if not self.complete:
            # One that gave up because the tree would not hold still is not
            # remembered at all.
            return RETRY_SECONDS if self.settled else 0.0
        return REVALIDATE_SECONDS if self.settled else SETTLE_NS / 1e9

    def reached(self, status: os.stat_result) -> Optional[Tuple[str, bool]]:
        """What the inspection recorded about the file ``status`` names."""
        return self.ledger.reached(status) if self.ledger else None

    def close(self) -> None:
        """Release the inspection's database."""
        if self.ledger:
            self.ledger.close()


def _unknown() -> _View:
    return _View(complete=False, passes=False)


class _Inspection:
    """One walk of everything ``project/trace/`` of a resolved tree leads to.
    A directory is listed only after it is known to lie inside the tree.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self.ledger: Optional[_Ledger] = None
        self.complete = True
        self.passes = True
        self._newest = 0  # latest change time of anything inspected
        self._fingerprint = 0

    def _note(self, signature: str, changed_ns: int = 0) -> None:
        self._newest = max(self._newest, changed_ns)
        self._fingerprint = (self._fingerprint + hash(signature)) & (2**64 - 1)

    def run(self) -> _View:
        """Walk until everything is known, or something cannot be."""
        start = self.root.joinpath(*TRACE_PARTS)
        try:
            start.lstat()
        except (FileNotFoundError, NotADirectoryError):
            return _View(complete=True, passes=True)
        except OSError:
            return _unknown()
        try:
            self.ledger = _Ledger()
            self.ledger.begin()
            # Watched like a link, so that replacing a parent directory is noticed.
            self.ledger.push(start, True)
            while self.complete:
                entry = self.ledger.pop()
                if entry is None:
                    break
                self._visit(*entry)
            self.ledger.commit()
        except (OSError, sqlite3.Error):
            self._give_up()
        view = _View(complete=self.complete, passes=self.passes, ledger=self.ledger)
        view.fingerprint = self._fingerprint
        view.settled = not self.complete or time.time_ns() - self._newest >= SETTLE_NS
        return view

    def _give_up(self) -> None:
        self.complete = self.passes = False

    def _visit(self, entry: Path, is_link: bool) -> None:
        found = resolve_entry(entry)
        if is_link:
            self.ledger.add_link(entry, found[1] if found else None)
            self._note(f"{entry} {_key(found[1]) if found else None}")
        if found is None:
            self.passes = False
        elif stat.S_ISDIR(found[1].st_mode):
            self._enter(*found)
        else:
            self._record(*found)

    def _enter(self, directory: Path, status: os.stat_result) -> None:
        if not directory.is_relative_to(self.root):
            self._give_up()
            return
        if not self.ledger.add_directory(directory, status):
            return
        self._note(_directory_signature(status), status.st_ctime_ns)
        with os.scandir(directory) as children:
            for child in children:
                self.ledger.push(directory / child.name, child.is_symlink())

    def _record(self, target: Path, status: os.stat_result) -> None:
        if self.ledger.reached(status):
            return
        clean = self._is_clean(target, status)
        self.ledger.add_reached(status, clean)
        self.passes = self.passes and clean
        self._note(_file_signature(status), status.st_ctime_ns)

    def _is_clean(self, target: Path, status: os.stat_result) -> bool:
        """False unless the whole file could be read, unchanged, and names no
        upstream with userinfo. A file outside the tree is never opened.
        """
        if not target.is_relative_to(self.root) or not stat.S_ISREG(status.st_mode):
            return False
        try:
            with open_regular(target) as stream:
                if stream_names_userinfo(stream):
                    return False
                return _file_signature(os.fstat(stream.fileno())) == _file_signature(
                    status
                )
        except OSError:
            return False


def _still_current(view: _View) -> bool:
    """Whether the directories and links ``view`` went through are unchanged."""
    if view.ledger is None:
        return False
    try:
        for path, signature in view.ledger.directories():
            if _directory_signature(os.lstat(path)) != signature:
                return False
        for path, expected in view.ledger.links():
            found = resolve_entry(path)
            if (_key(found[1]) if found else None) != expected:
                return False
    except (OSError, sqlite3.Error):
        return False
    return True


def _inspect(root: Path) -> _View:
    """Inspect ``root``, again if it changed meanwhile. The caller closes the
    view.
    """
    for _ in range(_ATTEMPTS):
        tree = _glance(root)
        view = _Inspection(root).run()
        # A publication replaces the tree's directory, and whatever was seen
        # of the previous one while it was removed says nothing about this one.
        if _glance(root) == tree and (
            not view.complete or view.ledger is None or _still_current(view)
        ):
            return view
        view.close()
    return _unknown()


def _glance(path: Path) -> str:
    """The signature of the one directory at ``path``, and of the link to it."""
    try:
        entry = os.lstat(path)
        found = os.stat(path) if stat.S_ISLNK(entry.st_mode) else entry
    except OSError as exc:
        return f"errno {exc.errno}"
    return f"{_directory_signature(entry)} {_directory_signature(found)}"


def _watch(root: Path) -> Tuple[str, str]:
    """What every download looks at to tell whether a view of ``root`` still
    applies. It costs the same for any tree. A publication replaces the tree's
    directory, so it always shows here.
    """
    return _glance(root), _glance(root.joinpath(*TRACE_PARTS))


class _Slot:
    """The latest inspection of one tree, and the lock that guards it."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.view: Optional[_View] = None
        self.users = 0
        self.idle_since = 0.0


class _Registry:
    """The inspections this process holds, one per tree. One that no download
    has used for ``IDLE_SECONDS``, such as a retired mirror's, is discarded by a
    timer that runs only while something is held.
    """

    def __init__(self) -> None:
        self.slots: Dict[Path, _Slot] = {}
        self._guard = threading.Lock()
        self._timer: Optional[threading.Timer] = None

    @contextlib.contextmanager
    def lease(self, root: Path) -> Iterator[_Slot]:
        """The slot of ``root``, locked. It is not discarded while leased."""
        with self._guard:
            slot = self.slots.setdefault(root, _Slot())
            slot.users += 1
            self._schedule()
        try:
            with slot.lock:
                yield slot
        finally:
            with self._guard:
                slot.users -= 1
                slot.idle_since = time.monotonic()

    def _schedule(self) -> None:
        if self._timer is None and self.slots:
            self._timer = threading.Timer(IDLE_SECONDS / 2, self._expire)
            self._timer.daemon = True
            self._timer.start()

    def _expire(self) -> None:
        with self._guard:
            self._timer = None
            now = time.monotonic()
            for root, slot in list(self.slots.items()):
                if not slot.users and now - slot.idle_since >= IDLE_SECONDS:
                    if slot.view:
                        slot.view.close()
                    del self.slots[root]
            self._schedule()


_registry = _Registry()


def _current_view(slot: _Slot, root: Path) -> _View:
    """The view of ``root`` to decide a download with. The slot is leased."""
    watch = _watch(root)
    view = slot.view
    if view is not None and view.watch == watch:
        if time.monotonic() - view.checked < view.lifetime():
            return view
        if view.complete and view.settled and _still_current(view):
            view.checked = time.monotonic()
            return view
    latest = _inspect(root)
    latest.watch = watch
    latest.checked = latest.since = time.monotonic()
    if view is not None:
        if view.fingerprint == latest.fingerprint:
            # Unchanged across the settling time by this process's own clock,
            # even if the filesystem's stamps are ahead of it.
            latest.since = view.since
            if latest.checked - latest.since >= SETTLE_NS / 1e9:
                latest.settled = True
        view.close()
    slot.view = latest
    return latest


class Verdict(enum.Enum):
    """How one open file of a mirror tree may be downloaded."""

    WITHHELD = "withheld"
    # The policy is not known to concern the file.
    RELEASED = "released"
    # The policy concerns it: only a copy that has itself been inspected may be
    # sent.
    INSPECT_COPY = "inspect_copy"


def is_trace_path(relative: Path) -> bool:
    """True for a path, relative to a mirror tree, under ``project/trace/``."""
    return relative.parts[:2] == TRACE_PARTS


def trace_verdict(
    root: Path, requested: str, target: Path, status: os.stat_result
) -> Verdict:
    """The verdict on the open file with ``status``, asked for as ``requested``
    and found at ``target`` in the resolved mirror tree ``root``. Does not read
    that file.

    The policy concerns a file that is under ``project/trace/`` as named or as
    resolved, or that something there leads to. Every file is kept back while it
    cannot be established what the directory leads to.
    """
    under_trace = is_trace_path(
        Path(os.path.normpath(requested))
    ) or target.is_relative_to(root.joinpath(*TRACE_PARTS).resolve())
    with _registry.lease(root) as slot:
        view = _current_view(slot, root)
        if not view.complete:
            return Verdict.WITHHELD
        try:
            found = view.reached(status)
        except sqlite3.Error:
            return Verdict.WITHHELD
    if found is None:
        return Verdict.INSPECT_COPY if under_trace else Verdict.RELEASED
    signature, clean = found
    if not clean and signature == _file_signature(status):
        return Verdict.WITHHELD
    return Verdict.INSPECT_COPY


def tree_has_exposing_trace(root: Path) -> bool:
    """Whether anything under ``project/trace/`` of the mirror tree at ``root``
    fails the policy. Run before a tree is signed, published, installed or
    exported, and always inspects afresh.

    An entry fails if it names an upstream with userinfo, leads outside the
    tree, leads nowhere, is not a file or directory, or cannot be read.
    """
    view = _inspect(root.resolve())
    try:
        return not view.passes
    finally:
        view.close()
