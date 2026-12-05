"""Read-only listing for cleaning a mirror's trees by hand.

    python -m app.services.mirror_trace_audit <slug>

Scans ``live/`` and ``work/`` of one mirror and prints names only, never file
contents or link targets. A directory is entered only after it is known to lie
inside the tree being scanned. Files are read in fixed-size chunks. Nothing is
modified.

Exit status:

* 0 - both trees were scanned completely or are absent, no file names a user
  and the trace policy accepts each tree.
* 1 - the scans completed and there is something to handle or review.
* 2 - a scan was incomplete, or there was nothing to scan. The absence of a
  line then proves nothing.
"""

from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path
from typing import List, NamedTuple, Optional, TextIO, Tuple

from .mirror_paths import mirror_repo_root
from .mirror_trace import (
    TRACE_PARTS,
    identity,
    open_regular,
    resolve_entry,
    stream_names_userinfo,
    tree_has_exposing_trace,
)

TREES = ("live", "work")

ABSENT = "absent"
COMPLETE = "complete"
INCOMPLETE = "incomplete"


class TreeReport(NamedTuple):
    """What one tree holds. Names are relative to the tree."""

    state: str
    findings: List[Tuple[str, str]]
    matches: int
    refused: bool


class _Scan:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.unreadable: set = set()
        self.files: list = []  # (path, status, names a user)
        self.links: list = []  # (path, kind suffix)
        self.specials: list = []
        self.traced_files: set = set()
        self.traced_links: set = set()

    def _children(self, directory: Path) -> list:
        """The entries of ``directory``, which must lie inside the tree."""
        try:
            if not directory.resolve(strict=True).is_relative_to(self.root):
                raise OSError("left the tree")
            with os.scandir(directory) as entries:
                return sorted(directory / entry.name for entry in entries)
        except (OSError, RuntimeError):
            self.unreadable.add(directory)
            return []

    def everything(self) -> None:
        """Every entry physically inside the tree. No link is followed."""
        pending = [self.root]
        while pending:
            for path in self._children(pending.pop()):
                try:
                    status = path.lstat()
                    if stat.S_ISDIR(status.st_mode):
                        pending.append(path)
                    elif stat.S_ISLNK(status.st_mode):
                        self.links.append((path, self._leads(path)))
                    elif stat.S_ISREG(status.st_mode):
                        with open_regular(path) as stream:
                            found = stream_names_userinfo(stream)
                        self.files.append((path, status, found))
                    else:
                        self.specials.append(path)
                except OSError:
                    self.unreadable.add(path)

    def _leads(self, link: Path) -> str:
        found = resolve_entry(link)
        if found is None:
            return "-broken"
        return "" if found[0].is_relative_to(self.root) else "-outside"

    def from_trace(self) -> None:
        """What the trace directory leads to without leaving the tree."""
        pending = [self.root.joinpath(*TRACE_PARTS)]
        seen: set = set()
        while pending:
            entry = pending.pop()
            try:
                if entry.is_symlink():
                    self.traced_links.add(entry)
                found = resolve_entry(entry)
            except OSError:
                self.unreadable.add(entry)
                continue
            if found is None or not found[0].is_relative_to(self.root):
                continue
            target, status = found
            if identity(status) in seen:
                continue
            seen.add(identity(status))
            if stat.S_ISDIR(status.st_mode):
                pending.extend(self._children(target))
            else:
                self.traced_files.add(identity(status))

    def report(self) -> TreeReport:
        """The findings, once both scans have run."""
        findings = []
        matches = 0
        for path, status, found in self.files:
            traced = identity(status) in self.traced_files
            if found:
                matches += 1
                findings.append(("match-trace" if traced else "match-other", path))
        for path, suffix in self.links:
            prefix = "trace-" if path in self.traced_links else ""
            findings.append((f"{prefix}link{suffix}", path))
        findings.extend(("special", path) for path in self.specials)
        findings.extend(("unreadable", path) for path in self.unreadable)
        return TreeReport(
            INCOMPLETE if self.unreadable else COMPLETE,
            sorted((kind, self._name(path)) for kind, path in findings),
            matches,
            tree_has_exposing_trace(self.root),
        )

    def _name(self, path: Path) -> str:
        name = path.relative_to(self.root).as_posix()
        return name if name.isprintable() else repr(name)


def _unscanned(reason: str) -> TreeReport:
    return TreeReport(INCOMPLETE, [(reason, ".")], 0, True)


def scan_tree(tree: Path) -> TreeReport:
    """Scan one tree of a mirror without modifying it."""
    try:
        status = tree.lstat()
    except FileNotFoundError:
        return TreeReport(ABSENT, [], 0, False)
    except OSError:
        return _unscanned("unreadable")
    if not stat.S_ISDIR(status.st_mode):
        # A linked tree would put the whole scan somewhere else.
        return _unscanned("not-a-directory")
    scan = _Scan(tree.resolve())
    scan.everything()
    scan.from_trace()
    return scan.report()


def _summary(name: str, report: TreeReport) -> str:
    if report.state == ABSENT:
        return f"{name}: absent"
    if report.state == INCOMPLETE:
        return (
            f"{name}: SCAN INCOMPLETE; files found so far that name a user: "
            f"{report.matches}"
        )
    policy = "refused" if report.refused else "accepted"
    return (
        f"{name}: scan complete; files that name a user: {report.matches}; "
        f"trace policy: {policy}"
    )


def main(argv: Optional[List[str]] = None, out: Optional[TextIO] = None) -> int:
    """List one mirror's trees and return the exit status."""
    argv = sys.argv[1:] if argv is None else argv
    out = out or sys.stdout
    if len(argv) != 1 or not re.fullmatch(r"[a-z0-9_-]+", argv[0]):
        print("usage: python -m app.services.mirror_trace_audit <slug>", file=out)
        return 2
    reports = []
    for name in TREES:
        report = scan_tree(mirror_repo_root(argv[0]) / name)
        reports.append(report)
        for kind, relative in report.findings:
            print(f"{kind}\t{name}/{relative}", file=out)
        print(_summary(name, report), file=out)
    states = {report.state for report in reports}
    if INCOMPLETE in states or states == {ABSENT}:
        return 2
    return int(any(report.matches or report.refused for report in reports))


if __name__ == "__main__":
    sys.exit(main())
