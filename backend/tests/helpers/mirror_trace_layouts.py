"""Synthetic ``project/trace/`` layouts for mirror tests."""

from __future__ import annotations

import os
from pathlib import Path

from app.services.mirror_download import open_download

MARK = "SyntheticTraceMarker4b2d"
EXPOSING = f"Upstream-Mirror: synthuser:{MARK}@repo.example.invalid\n"
CLEAN = "Upstream-Mirror: repo.example.invalid\n"


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def link(path: Path, target) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)


def withheld(root: Path, requested: str) -> bool:
    """Whether a download of ``requested`` from the tree is refused."""
    download = open_download(root, requested)
    if download is None:
        return True
    os.close(download.handle)
    return False


def nested_file(root: Path) -> None:
    write(root / "project/trace/a/b/host", EXPOSING)


def linked_file(root: Path) -> None:
    write(root / "pool/kept", EXPOSING)
    link(root / "project/trace/host", "../../pool/kept")


def linked_directory(root: Path) -> None:
    write(root / "pool/old/host", EXPOSING)
    link(root / "project/trace/old", "../../pool/old")


def chained_directory(root: Path) -> None:
    write(root / "store/host", EXPOSING)
    link(root / "pool/old/deeper", "../../store")
    link(root / "project/trace/old", "../../pool/old")


def second_name(root: Path) -> None:
    kept = write(root / "pool/kept", EXPOSING)
    (root / "project/trace").mkdir(parents=True)
    os.link(kept, root / "project/trace/host")


def aliased_target(root: Path) -> None:
    linked_file(root)
    link(root / "alias", "pool/kept")


def linked_trace_directory(root: Path) -> None:
    write(root / "elsewhere/host", EXPOSING)
    link(root / "project/trace", "../elsewhere")


def aliased_file(root: Path) -> None:
    write(root / "project/trace/a/host", EXPOSING)
    link(root / "alias", "project/trace/a/host")


def aliased_directory(root: Path) -> None:
    write(root / "project/trace/a/host", EXPOSING)
    link(root / "mirror-trace", "project/trace")


def leaves_the_tree(root: Path) -> None:
    outside = write(root.parent / f"{root.name}-outside", CLEAN)
    link(root / "project/trace/host", outside)


def leaves_the_tree_by_directory(root: Path) -> None:
    outside = root.parent / f"{root.name}-outside-directory"
    write(outside / "host", CLEAN)
    link(root / "project/trace/away", outside)


def dangling_link(root: Path) -> None:
    link(root / "project/trace/a/host", "missing")


def looping_link(root: Path) -> None:
    link(root / "project/trace/host", "host")


def special_file(root: Path) -> None:
    (root / "project/trace").mkdir(parents=True)
    os.mkfifo(root / "project/trace/pipe")


def clean_with_links(root: Path) -> None:
    write(root / "project/trace/a/b/host", CLEAN)
    link(root / "project/trace/latest", "a/b/host")
    link(root / "project/trace/a/back", "..")


# Layouts that must never be signed or published.
REFUSED_TREES = [
    nested_file,
    linked_file,
    linked_directory,
    chained_directory,
    second_name,
    aliased_target,
    linked_trace_directory,
    aliased_file,
    aliased_directory,
    leaves_the_tree,
    leaves_the_tree_by_directory,
    dangling_link,
    looping_link,
    special_file,
]

# A layout and a path, as requested, that must be withheld from it.
WITHHELD_PATHS = [
    (nested_file, "project/trace/a/b/host"),
    (linked_file, "project/trace/host"),
    (linked_file, "pool/kept"),
    (linked_directory, "project/trace/old/host"),
    (linked_directory, "pool/old/host"),
    (chained_directory, "project/trace/old/deeper/host"),
    (chained_directory, "pool/old/deeper/host"),
    (chained_directory, "store/host"),
    (second_name, "project/trace/host"),
    (second_name, "pool/kept"),
    (aliased_target, "alias"),
    (linked_trace_directory, "project/trace/host"),
    (linked_trace_directory, "elsewhere/host"),
    (aliased_file, "project/trace/a/host"),
    (aliased_file, "alias"),
    (aliased_directory, "mirror-trace/a/host"),
]


def linked_among_healthy_files(root: Path) -> None:
    """An exposing file reached through a linked directory, beside files that
    must stay available.
    """
    linked_directory(root)
    write(root / "pool/old/package", "healthy neighbour")
    write(root / "pool/new/package", "healthy elsewhere")
    # The same text with nothing under the trace directory leading to it.
    write(root / "pool/new/note", EXPOSING)


# Paths of ``linked_among_healthy_files`` that stay available.
RELEASED_PATHS = ["pool/old/package", "pool/new/package", "pool/new/note"]
