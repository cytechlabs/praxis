"""Cost and change handling of the mirror trace policy, and the operator listing.

Every tree is synthetic. Large files are sparse. No test runs a mirror tool or
contacts a host. Memory measurements cover Python allocations; what an
inspection finds is held by sqlite with a fixed page cache.
"""

from __future__ import annotations

import io
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import tracemalloc
import types
from functools import partial
from pathlib import Path

import pytest

from app.services import mirror_paths, mirror_trace, mirror_trace_audit
from app.services.mirror_publication import Publication
from app.services.mirror_trace import tree_has_exposing_trace
from tests.helpers import mirror_trace_layouts as layouts
from tests.helpers.mirror_trace_layouts import (
    CLEAN,
    EXPOSING,
    MARK,
    link,
    withheld,
    write,
)

LARGE = 1024 * 1024 * 1024
REACHED = 32 * 1024 * 1024
BACKEND = Path(__file__).resolve().parents[2]


def _sparse(path: Path, size: int = LARGE) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as stream:
        stream.truncate(size)
    return path


@pytest.fixture
def root(tmp_path) -> Path:
    tree = tmp_path / "tree"
    tree.mkdir()
    return tree


@pytest.fixture
def settled(monkeypatch):
    """Reuse inspections of trees the test has only just written."""
    monkeypatch.setattr(mirror_trace, "SETTLE_NS", 0)


class _Clock:
    """Lets a test move the inspector's elapsed time forward."""

    def __init__(self, monkeypatch):
        self.ahead = 0.0
        monkeypatch.setattr(
            mirror_trace,
            "time",
            types.SimpleNamespace(
                time_ns=time.time_ns, monotonic=lambda: time.monotonic() + self.ahead
            ),
        )

    def advance(self, seconds: float) -> None:
        self.ahead += seconds


@pytest.fixture
def clock(monkeypatch) -> _Clock:
    return _Clock(monkeypatch)


class _Activity:
    """What inspections list and read, and what the listing opens."""

    def __init__(self, monkeypatch):
        self.listed: list = []
        self.read: list = []
        self.opened: list = []
        scandir, open_file = os.scandir, os.open
        inspect = mirror_trace.open_regular
        activity = self

        def counted_scandir(path):
            activity.listed.append(Path(path))
            return scandir(path)

        def counted_open(path, *args, **kwargs):
            activity.opened.append(Path(path))
            return open_file(path, *args, **kwargs)

        def counted_inspect(path):
            activity.read.append(Path(path))
            return inspect(path)

        monkeypatch.setattr(os, "scandir", counted_scandir)
        monkeypatch.setattr(os, "open", counted_open)
        monkeypatch.setattr(mirror_trace, "open_regular", counted_inspect)

    def clear(self):
        self.listed.clear()
        self.read.clear()
        self.opened.clear()


def _peak_bytes(action) -> int:
    tracemalloc.start()
    try:
        action()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


# ---------------------------------------------------------------------------
# Cost of a download
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "layout",
    [
        lambda tree: None,
        layouts.clean_with_links,
        layouts.linked_among_healthy_files,
    ],
    ids=["no-trace", "clean-trace", "linked-trace"],
)
def test_a_large_healthy_package_is_never_read(root, monkeypatch, layout):
    layout(root)
    package = _sparse(root / "pool/new/large.deb")
    activity = _Activity(monkeypatch)

    peak = _peak_bytes(
        lambda: [
            pytest.fail("withheld")
            for _ in range(3)
            if withheld(root, "pool/new/large.deb")
        ]
    )

    assert package not in activity.read
    assert peak < 4 * 1024 * 1024


@pytest.mark.parametrize("exposing", [False, True])
def test_a_large_file_the_trace_leads_to_is_read_whole_in_bounded_memory(
    root, exposing
):
    package = _sparse(root / "pool/large", REACHED)
    if exposing:
        with package.open("ab") as stream:
            stream.write(b"\n" + EXPOSING.encode())
    write(root / "pool/other", "healthy")
    link(root / "project/trace/large", "../../pool/large")
    verdicts = []

    peak = _peak_bytes(
        lambda: verdicts.extend(
            [
                tree_has_exposing_trace(root),
                withheld(root, "pool/large"),
                withheld(root, "project/trace/large"),
                withheld(root, "pool/other"),
            ]
        )
    )

    assert verdicts == [exposing, exposing, exposing, False]
    assert peak < 4 * 1024 * 1024


def _large_graph(root: Path, files: int, directories: int, links: int) -> None:
    """A harmless trace graph: files, nested directories and links."""
    for number in range(files):
        write(root / f"project/trace/files/{number}", CLEAN)
    for number in range(directories):
        write(root / f"project/trace/tree/{number % 20}/{number}/host", CLEAN)
    write(root / "pool/shared", "healthy")
    for number in range(links):
        link(root / f"project/trace/links/{number}", "../../../pool/shared")
    write(root / "pool/other", "healthy")


def test_a_large_harmless_trace_graph_disables_nothing(root, settled):
    _large_graph(root, files=3000, directories=300, links=200)

    assert not tree_has_exposing_trace(root)
    for requested in (
        "pool/other",
        "pool/shared",
        "project/trace/files/2999",
        "project/trace/tree/19/299/host",
        "project/trace/links/199",
    ):
        assert not withheld(root, requested), requested


@pytest.mark.parametrize(
    "last", ["project/trace/files/2999", "project/trace/tree/19/299/host"]
)
def test_everything_in_a_large_graph_is_inspected(root, settled, last):
    _large_graph(root, files=3000, directories=300, links=0)
    write(root / last, EXPOSING)

    assert tree_has_exposing_trace(root)
    assert withheld(root, last)
    assert not withheld(root, "pool/other")


def test_memory_does_not_grow_with_the_trace_graph(tmp_path):
    peaks = []
    for number, files in enumerate((500, 8000)):
        tree = tmp_path / f"graph{number}"
        _large_graph(tree, files=files, directories=0, links=0)
        peaks.append(_peak_bytes(partial(tree_has_exposing_trace, tree)))

    small, large = peaks
    assert large < small + 512 * 1024, peaks


def _count_calls(patch) -> dict:
    """Counts of the filesystem calls made, and of whole-graph checks."""
    counts: dict = {}

    def counted(owner, name):
        real = getattr(owner, name)

        def wrapper(*args, **kwargs):
            counts[name] = counts.get(name, 0) + 1
            return real(*args, **kwargs)

        patch.setattr(owner, name, wrapper)

    for name in ("lstat", "stat", "fstat", "scandir", "readlink", "open"):
        counted(os, name)
    counted(mirror_trace, "_still_current")
    counted(mirror_trace, "_inspect")
    return counts


@pytest.mark.parametrize("dimension", ["files", "directories", "links"])
def test_a_download_costs_the_same_however_large_the_graph(
    tmp_path, monkeypatch, settled, dimension
):
    costs = []
    for size in (20, 2000):
        tree = tmp_path / f"size{size:04}"
        graph = {"files": 0, "directories": 0, "links": 0, dimension: size}
        _large_graph(tree, **graph)
        assert not withheld(tree, "pool/other")
        with monkeypatch.context() as patch:
            counts = _count_calls(patch)
            for _ in range(20):
                assert not withheld(tree, "pool/other")
        costs.append(counts)

    few, lots = costs
    assert few == lots
    assert not {"scandir", "_still_current", "_inspect"} & set(lots), lots
    assert sum(lots.values()) < 20 * 100, lots


@pytest.mark.parametrize("dimension", ["directories", "links"])
def test_the_whole_graph_is_checked_once_per_interval(
    root, monkeypatch, settled, clock, dimension
):
    _large_graph(root, **{"files": 0, "directories": 0, "links": 0, dimension: 200})
    assert not withheld(root, "pool/other")
    with monkeypatch.context() as patch:
        counts = _count_calls(patch)
        for _ in range(3):
            clock.advance(mirror_trace.REVALIDATE_SECONDS + 1)
            for _ in range(10):
                assert not withheld(root, "pool/other")

    assert counts["_still_current"] == 3
    assert "_inspect" not in counts and "scandir" not in counts


def test_repeated_downloads_reuse_one_inspection(root, monkeypatch, settled):
    layouts.linked_among_healthy_files(root)
    activity = _Activity(monkeypatch)
    assert not withheld(root, "pool/old/package")
    assert activity.listed and activity.read
    activity.clear()

    for _ in range(50):
        assert not withheld(root, "pool/old/package")
        assert withheld(root, "pool/old/host")

    assert not activity.listed
    assert not activity.read


def test_a_just_changed_tree_is_inspected_again_once_it_could_have_settled(
    root, monkeypatch, clock
):
    layouts.linked_among_healthy_files(root)
    monkeypatch.setattr(mirror_trace, "SETTLE_NS", 10 * 1_000_000_000)
    activity = _Activity(monkeypatch)
    withheld(root, "pool/new/package")
    activity.clear()

    withheld(root, "pool/new/package")
    assert not activity.listed

    clock.advance(11)
    withheld(root, "pool/new/package")
    assert activity.listed


def test_stamps_ahead_of_the_clock_settle_by_elapsed_time(root, monkeypatch):
    layouts.linked_among_healthy_files(root)
    behind = types.SimpleNamespace(time_ns=lambda: 0, monotonic=time.monotonic)
    monkeypatch.setattr(mirror_trace, "time", behind)
    monkeypatch.setattr(mirror_trace, "SETTLE_NS", 200_000_000)
    activity = _Activity(monkeypatch)
    withheld(root, "pool/old/package")
    time.sleep(0.3)
    withheld(root, "pool/old/package")
    activity.clear()

    withheld(root, "pool/old/package")

    assert not activity.listed


def _together(count: int, action) -> list:
    results: list = []
    start = threading.Barrier(count)

    def run():
        start.wait()
        results.append(action())

    threads = [threading.Thread(target=run) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def test_concurrent_downloads_share_one_inspection(root, monkeypatch, settled):
    write(root / "project/trace/host", CLEAN)
    write(root / "pool/other", "healthy")
    reads = []
    inspect = mirror_trace.open_regular

    def slow(path):
        reads.append(path)
        time.sleep(0.2)
        return inspect(path)

    monkeypatch.setattr(mirror_trace, "open_regular", slow)

    assert _together(8, lambda: withheld(root, "pool/other")) == [False] * 8
    assert len(reads) <= 2


def test_waiting_downloads_share_one_check(root, monkeypatch, settled, clock):
    write(root / "project/trace/host", CLEAN)
    write(root / "pool/other", "healthy")
    assert not withheld(root, "pool/other")
    clock.advance(mirror_trace.REVALIDATE_SECONDS + 1)
    checks = []
    check = mirror_trace._still_current

    def slow(view):
        checks.append(view)
        time.sleep(0.2)
        return check(view)

    monkeypatch.setattr(mirror_trace, "_still_current", slow)

    assert _together(8, lambda: withheld(root, "pool/other")) == [False] * 8
    assert len(checks) == 1


def test_what_cannot_be_established_is_remembered_for_a_while(
    root, monkeypatch, settled
):
    layouts.leaves_the_tree_by_directory(root)
    write(root / "pool/other", "healthy")
    activity = _Activity(monkeypatch)
    assert withheld(root, "pool/other")
    activity.clear()

    assert withheld(root, "pool/other")
    assert not activity.listed

    monkeypatch.setattr(mirror_trace, "RETRY_SECONDS", 0)
    assert withheld(root, "pool/other")
    assert activity.listed


# ---------------------------------------------------------------------------
# Changes to a tree
# ---------------------------------------------------------------------------


def _base(root: Path) -> None:
    write(root / "pool/named", EXPOSING)
    write(root / "pool/clean", "healthy")
    write(root / "project/trace/host", CLEAN)


def _linked_store(root: Path) -> None:
    _base(root)
    (root / "store").mkdir()
    link(root / "project/trace/store", "../../store")


def _chain(root: Path) -> None:
    _base(root)
    link(root / "hop/next", "../pool/clean")
    link(root / "project/trace/chain", "../../hop/next")


def _retarget(root: Path) -> None:
    (root / "hop/next").unlink()
    link(root / "hop/next", "../pool/named")


def _dangling(root: Path) -> None:
    _base(root)
    (root / "held").mkdir()
    link(root / "project/trace/later", "../../held/directory")


def _linked_clean(root: Path) -> None:
    _base(root)
    link(root / "project/trace/clean", "../../pool/clean")


def _replace_tree(root: Path) -> None:
    root.rename(root.parent / "previous")
    root.mkdir()
    write(root / "pool/named", EXPOSING)
    link(root / "project/trace/new", "../../pool/named")


def _replace_project(root: Path) -> None:
    (root / "project").rename(root / "previous")
    link(root / "project/trace/new", "../../pool/named")


def _no_trace(root: Path) -> None:
    write(root / "pool/named", EXPOSING)


CHANGES = {
    "link-added": (
        _base,
        lambda r: link(r / "project/trace/new", "../../pool/named"),
        "pool/named",
    ),
    "second-name-added": (
        _base,
        lambda r: os.link(r / "pool/named", r / "project/trace/new"),
        "pool/named",
    ),
    "trace-created": (
        _no_trace,
        lambda r: link(r / "project/trace/new", "../../pool/named"),
        "pool/named",
    ),
    "second-name-in-linked-directory": (
        _linked_store,
        lambda r: os.link(r / "pool/named", r / "store/new"),
        "pool/named",
    ),
    "link-in-linked-directory": (
        _linked_store,
        lambda r: link(r / "store/new", "../pool/named"),
        "pool/named",
    ),
    "outside-hop-retargeted": (_chain, _retarget, "pool/named"),
    "dangling-target-appears": (
        _dangling,
        lambda r: link(r / "held/directory", "../pool"),
        "pool/named",
    ),
    "reached-file-rewritten": (
        _linked_clean,
        lambda r: (r / "pool/clean").write_text(EXPOSING),
        "pool/clean",
    ),
    "tree-replaced": (_base, _replace_tree, "pool/named"),
    "project-replaced": (_base, _replace_project, "pool/named"),
    "outward-directory-added": (
        _base,
        lambda r: link(r / "project/trace/away", r.parent),
        "pool/clean",
    ),
}


# Changes that show in what every download looks at, or in the requested file
# itself. The others lie deeper in what the trace directory leads to.
SEEN_AT_ONCE = {
    "link-added",
    "second-name-added",
    "trace-created",
    "reached-file-rewritten",
    "tree-replaced",
    "project-replaced",
    "outward-directory-added",
}


def _released_before(root: Path, name: str):
    setup, change, requested = CHANGES[name]
    setup(root)
    for _ in range(2):
        assert not withheld(root, requested)
    time.sleep(0.05)
    return change, requested


def _republish(root: Path, change) -> None:
    """Publish a generation of the tree that has ``change`` made to it."""
    with Publication(root) as publication:
        shutil.copytree(root, publication.staging, symlinks=True)
        change(publication.staging)
        publication.switch(0)
        publication.confirm()


@pytest.mark.parametrize("name", sorted(CHANGES))
def test_a_published_change_is_seen_by_the_next_download(root, settled, name):
    change, requested = _released_before(root, name)

    _republish(root, change)

    assert withheld(root, requested)


@pytest.mark.parametrize("name", sorted(SEEN_AT_ONCE))
def test_some_changes_are_seen_without_a_publication(root, settled, name):
    change, requested = _released_before(root, name)

    change(root)

    assert withheld(root, requested)


@pytest.mark.parametrize("name", sorted(set(CHANGES) - SEEN_AT_ONCE))
def test_other_changes_made_by_hand_are_seen_at_the_next_check(
    root, settled, clock, name
):
    """The stated assumption: only a publication changes what lies deeper."""
    change, requested = _released_before(root, name)

    change(root)
    assert not withheld(root, requested)

    clock.advance(mirror_trace.REVALIDATE_SECONDS + 1)
    assert withheld(root, requested)


@pytest.mark.parametrize(
    "layout,change,requested",
    [
        (
            layouts.linked_file,
            lambda r: (r / "pool/kept").write_text(CLEAN),
            "pool/kept",
        ),
        (
            layouts.leaves_the_tree_by_directory,
            lambda r: (r / "project/trace/away").unlink(),
            "project",
        ),
    ],
    ids=["file-cleaned", "outward-link-removed"],
)
def test_a_corrected_tree_is_released(root, settled, layout, change, requested):
    layout(root)
    if requested == "project":
        requested = "pool/other"
        write(root / requested, "healthy")
    assert withheld(root, requested)
    time.sleep(0.05)

    _republish(root, change)

    assert not withheld(root, requested)


def test_a_tree_that_keeps_changing_is_withheld_and_not_remembered(
    root, monkeypatch, settled
):
    _base(root)
    still_current = mirror_trace._still_current
    monkeypatch.setattr(mirror_trace, "_still_current", lambda view: False)
    assert withheld(root, "pool/clean")
    assert tree_has_exposing_trace(root)

    monkeypatch.setattr(mirror_trace, "_still_current", still_current)
    assert not withheld(root, "pool/clean")


def test_a_publication_shows_in_what_every_download_looks_at(
    root, monkeypatch, settled
):
    layouts.linked_among_healthy_files(root)
    assert not withheld(root, "pool/new/package")
    before = mirror_trace._watch(root)

    _republish(root, lambda tree: None)
    activity = _Activity(monkeypatch)

    assert mirror_trace._watch(root) != before
    assert not withheld(root, "pool/new/package")
    assert activity.listed


# ---------------------------------------------------------------------------
# How long an inspection is held
# ---------------------------------------------------------------------------


@pytest.fixture
def registry(monkeypatch):
    """A registry of its own that discards after a tenth of a second."""
    monkeypatch.setattr(mirror_trace, "IDLE_SECONDS", 0.1)
    own = mirror_trace._Registry()
    monkeypatch.setattr(mirror_trace, "_registry", own)
    return own


def _eventually(condition) -> bool:
    deadline = time.monotonic() + 5
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.02)
    return True


def test_an_inspection_nobody_asks_for_is_discarded(tmp_path, registry):
    views = []
    for name in ("retired", "removed"):
        tree = tmp_path / name
        layouts.linked_among_healthy_files(tree)
        assert not withheld(tree, "pool/new/package")
        views.append(registry.slots[tree.resolve()].view)
    shutil.rmtree(tmp_path / "removed")

    assert _eventually(lambda: not registry.slots)

    for view in views:
        with pytest.raises(sqlite3.ProgrammingError):
            view.ledger.reached(os.stat(tmp_path))
    assert _eventually(lambda: registry._timer is None)


def test_an_inspection_in_use_is_kept(root, registry):
    layouts.linked_among_healthy_files(root)
    assert not withheld(root, "pool/new/package")

    with registry.lease(root.resolve()) as slot:
        time.sleep(0.4)
        assert registry.slots[root.resolve()] is slot
        assert slot.view.ledger.reached(os.stat(root)) is None

    assert _eventually(lambda: not registry.slots)


@pytest.mark.parametrize(
    "text,expected",
    [
        (EXPOSING, True),
        ("first line\nUpstream-Mirror: u:p@host\n", True),
        ("Upstream-Mirror: " + "u" * 200 + "@host\n", True),
        ("see https://u@host/path here", True),
        ("see ftp://" + "u" * 200 + "@host", True),
        (CLEAN, False),
        ("not Upstream-Mirror: u@host\n", False),
        ("Upstream-Mirror: host\nu@host\n", False),
        ("Upstream-Mirror: host\r u@host", False),
        ("https://host/a@b https://host?c@d", False),
        ("https:\n//u@host", False),
    ],
)
@pytest.mark.parametrize("chunk", [1, 2, 3, 7, 16, 17, 64, 65536])
def test_inspection_is_the_same_for_any_chunk_size(monkeypatch, chunk, text, expected):
    monkeypatch.setattr(mirror_trace, "_CHUNK_BYTES", chunk)
    assert mirror_trace.stream_names_userinfo(io.BytesIO(text.encode())) is expected


# ---------------------------------------------------------------------------
# Operator listing
# ---------------------------------------------------------------------------


@pytest.fixture
def repo(tmp_path, monkeypatch) -> Path:
    monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(tmp_path / "mirrors"))
    directory = mirror_paths.mirror_repo_root("listed")
    directory.mkdir(parents=True)
    return directory


def _audit() -> tuple:
    out = io.StringIO()
    status = mirror_trace_audit.main(["listed"], out)
    assert MARK not in out.getvalue()
    return status, out.getvalue().splitlines()


def test_a_completed_listing_without_matches(repo):
    write(repo / "live/project/trace/host", CLEAN)

    status, lines = _audit()

    assert status == 0
    assert lines == [
        "live: scan complete; files that name a user: 0; trace policy: accepted",
        "work: absent",
    ]


def test_nothing_to_scan_is_not_a_clean_result(repo):
    assert _audit() == (2, ["live: absent", "work: absent"])


def test_both_trees_are_listed(repo):
    for name in ("live", "work"):
        layouts.linked_among_healthy_files(repo / name)

    status, lines = _audit()

    assert status == 1
    for name in ("live", "work"):
        assert f"match-trace\t{name}/pool/old/host" in lines
        assert f"match-other\t{name}/pool/new/note" in lines
        assert f"trace-link\t{name}/project/trace/old" in lines


@pytest.mark.parametrize("closed", ["directory", "file"])
@pytest.mark.parametrize("name", ["live", "work"])
def test_an_unreadable_entry_makes_the_listing_incomplete(
    repo, monkeypatch, name, closed
):
    for tree in ("live", "work"):
        write(repo / tree / "pool/closed/file", "healthy")
    refused = repo / name / "pool/closed"
    if closed == "file":
        refused = refused / "file"
    scandir, open_regular = os.scandir, mirror_trace_audit.open_regular

    def refusing(call):
        def wrapper(path):
            if Path(path) == refused:
                raise PermissionError("synthetic: no access")
            return call(path)

        return wrapper

    monkeypatch.setattr(os, "scandir", refusing(scandir))
    monkeypatch.setattr(mirror_trace_audit, "open_regular", refusing(open_regular))

    status, lines = _audit()

    assert status == 2
    assert f"unreadable\t{name}/{refused.relative_to(repo / name)}" in lines
    assert f"{name}: SCAN INCOMPLETE; files found so far that name a user: 0" in lines


def test_the_listing_never_leaves_the_tree_it_scans(repo, tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    write(outside / "named", EXPOSING)
    write(repo / "live/pool/named", EXPOSING)
    link(repo / "work/project/trace/away", outside)
    link(repo / "work/project/trace/sibling", "../../../live/pool")
    link(repo / "work/other", outside / "named")
    activity = _Activity(monkeypatch)

    report = mirror_trace_audit.scan_tree(repo / "work")

    for path in activity.listed + activity.opened:
        assert path.is_relative_to(repo / "work"), path
    assert report.state == mirror_trace_audit.COMPLETE
    assert report.matches == 0
    assert report.refused
    assert report.findings == [
        ("link-outside", "other"),
        ("trace-link-outside", "project/trace/away"),
        ("trace-link-outside", "project/trace/sibling"),
    ]


def test_a_linked_tree_is_not_scanned(repo, tmp_path):
    write(tmp_path / "elsewhere/named", EXPOSING)
    link(repo / "live", tmp_path / "elsewhere")

    status, lines = _audit()

    assert status == 2
    assert "not-a-directory\tlive/." in lines
    assert not any(line.startswith("match") for line in lines)


def test_the_listing_reads_large_files_in_bounded_memory(repo):
    _sparse(repo / "live/pool/large.deb", 64 * 1024 * 1024)
    link(repo / "live/project/trace/large", "../../pool/large.deb")
    results = []

    peak = _peak_bytes(lambda: results.append(_audit()))

    status, lines = results[0]
    assert status == 0
    assert "trace-link\tlive/project/trace/large" in lines
    assert peak < 4 * 1024 * 1024


def test_unprintable_names_are_escaped(repo):
    write(repo / "live/pool/two\nlines", EXPOSING)

    _status, lines = _audit()

    assert "match-other\tlive/'pool/two\\nlines'" in lines


@pytest.mark.parametrize("argv", [[], ["../listed"], ["listed", "more"]])
def test_the_listing_refuses_other_arguments(argv):
    assert mirror_trace_audit.main(argv, io.StringIO()) == 2


def test_the_listing_runs_as_a_module(repo):
    write(repo / "work/project/trace/host", EXPOSING)

    done = subprocess.run(
        [sys.executable, "-m", "app.services.mirror_trace_audit", "listed"],
        cwd=BACKEND,
        capture_output=True,
        text=True,
        check=False,
    )

    assert done.returncode == 1, done.stderr
    assert "match-trace\twork/project/trace/host" in done.stdout.splitlines()
    assert MARK not in done.stdout + done.stderr
