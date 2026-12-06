#!/usr/bin/env python3
"""Select the one paid capability wheel a platform image can install.

A paid release ships one wheel per architecture (or a single pure-Python
wheel). Each platform build leg downloads whatever the paid release offers and
must bundle exactly one wheel that its own interpreter and architecture can
install; anything else is a failure, never a silent fallback to a free image
under a paid release.

Compatibility is decided the way pip decides it, from ``packaging`` tags for
the target interpreter and platform, not from substrings of the file name.
The wheel's own metadata is read too: its ``WHEEL`` tags must agree with its
file name and ``METADATA`` must name the expected distribution and version, so
a renamed file cannot pass.

The release is pinned once, before either platform leg runs: one release tag
and the one distribution version it is expected to carry. Every wheel in the
source must be exactly that version, so a release that mixes versions across
architectures is refused rather than shipping two different paid builds in one
image index.

Usage:
  select-paid-wheel.py --source DIR --expected-version V [--quiet] \\
      (--dest DIR --arch amd64|arm64 | --check-all-arches) \\
      [--python 3.14] [--distribution praxis-ee]

--check-all-arches selects for every supported architecture and copies
nothing; it is the one-time preflight. --quiet withholds wheel names, versions
and paths from the messages (a public log is not the place for them) and
prints only a reason code.

Exit status:
  0  exactly one compatible wheel was copied to --dest; its name is on stdout
  1  none, several equally good, or an inconsistent wheel; nothing is copied
"""

from __future__ import annotations

import argparse
import shutil
import sys
import zipfile
from pathlib import Path
from typing import Dict, List, NoReturn, Tuple

try:
    from packaging import tags as packaging_tags
    from packaging.utils import (
        canonicalize_name,
        parse_wheel_filename,
    )
    from packaging.version import InvalidVersion, Version
except ImportError:  # pragma: no cover - the runner's pip carries a copy
    from pip._vendor.packaging import tags as packaging_tags  # type: ignore
    from pip._vendor.packaging.utils import (  # type: ignore
        canonicalize_name,
        parse_wheel_filename,
    )
    from pip._vendor.packaging.version import InvalidVersion, Version  # type: ignore

MACHINES = {"amd64": "x86_64", "arm64": "aarch64"}
# The runtime base is Debian bookworm (glibc 2.36). Older manylinux tags are
# installable on it too, down to the legacy aliases.
GLIBC_MINOR_MAX = 36
GLIBC_MINOR_MIN = 5
LEGACY = {17: "manylinux2014", 12: "manylinux2010", 5: "manylinux1"}


class Refusal(Exception):
    """A refused selection. The CLI boundary decides how much of it to print."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.message = message
        self.code = code


def _fail(message: str, code: str = "refused") -> NoReturn:
    raise Refusal(message, code)


def platform_tags(machine: str) -> List[str]:
    found: List[str] = []
    for minor in range(GLIBC_MINOR_MAX, GLIBC_MINOR_MIN - 1, -1):
        found.append(f"manylinux_2_{minor}_{machine}")
        if minor in LEGACY and (machine in ("x86_64", "i686") or minor == 17):
            found.append(f"{LEGACY[minor]}_{machine}")
    found.append(f"linux_{machine}")
    return found


def supported(python: Tuple[int, int], machine: str) -> Dict[object, int]:
    """Every tag the target can install, ranked best first."""
    interpreter = f"cp{python[0]}{python[1]}"
    platforms = platform_tags(machine)
    ranked: List[object] = []
    ranked += packaging_tags.cpython_tags(python, platforms=platforms)
    ranked += packaging_tags.compatible_tags(python, interpreter, platforms)
    return {tag: rank for rank, tag in reversed(list(enumerate(ranked)))}


def _read_metadata(path: Path) -> Tuple[str, str, List[str]]:
    """Name, version and WHEEL tags from the wheel itself."""
    try:
        with zipfile.ZipFile(path) as wheel:
            names = wheel.namelist()
            dist_info = sorted({n.split("/", 1)[0] for n in names if ".dist-info/" in n})
            if len(dist_info) != 1:
                _fail(f"{path.name} has {len(dist_info)} .dist-info directories", "metadata")
            base = dist_info[0]
            metadata = wheel.read(f"{base}/METADATA").decode("utf-8", "replace")
            wheel_file = wheel.read(f"{base}/WHEEL").decode("utf-8", "replace")
    except (zipfile.BadZipFile, KeyError) as error:
        _fail(f"{path.name} is not a readable wheel: {error}", "unreadable")

    def header(text: str, key: str) -> List[str]:
        prefix = f"{key}: "
        return [line[len(prefix) :].strip() for line in text.splitlines() if line.startswith(prefix)]

    name = (header(metadata, "Name") or [""])[0]
    version = (header(metadata, "Version") or [""])[0]
    return name, version, header(wheel_file, "Tag")


def _check_wheel(path: Path, distribution: str, expected: Version) -> frozenset:
    """Refuse a wheel whose name, metadata, version or tags disagree; return its tags."""
    try:
        name, version, _build, wheel_tags = parse_wheel_filename(path.name)
    except Exception as error:  # packaging raises several types
        _fail(f"{path.name} is not a valid wheel file name: {error}", "file-name")
    if canonicalize_name(name) != canonicalize_name(distribution):
        _fail(f"{path.name} is not a {distribution} wheel", "distribution")

    meta_name, meta_version, meta_tags = _read_metadata(path)
    if canonicalize_name(meta_name) != canonicalize_name(distribution):
        _fail(
            f"{path.name} metadata names {meta_name!r}, expected {distribution!r}",
            "metadata",
        )
    if meta_version != str(version):
        _fail(
            f"{path.name} metadata version {meta_version!r} disagrees with its file name",
            "metadata",
        )
    if version != expected:
        _fail(
            f"{path.name} is version {version}, the pinned release is {expected}",
            "version-drift",
        )
    declared = set(meta_tags)
    if declared != {str(tag) for tag in wheel_tags}:
        _fail(
            f"{path.name} WHEEL tags {sorted(declared)} disagree with its file name "
            f"tags {sorted(str(t) for t in wheel_tags)}",
            "metadata",
        )
    return wheel_tags


def select(
    source: Path,
    python: Tuple[int, int],
    arch: str,
    distribution: str,
    expected_version: str,
) -> Path:
    machine = MACHINES[arch]
    expected = Version(expected_version)
    ranking = supported(python, machine)
    candidates: List[Tuple[int, Path]] = []
    for path in sorted(source.glob("*.whl")):
        wheel_tags = _check_wheel(path, distribution, expected)

        ranks = [ranking[tag] for tag in wheel_tags if tag in ranking]
        if ranks:
            candidates.append((min(ranks), path))

    if not candidates:
        _fail(
            f"no wheel in {source} is installable on cp{python[0]}{python[1]} "
            f"linux/{arch}",
            "no-compatible-wheel",
        )
    best = min(rank for rank, _ in candidates)
    top = [path for rank, path in candidates if rank == best]
    if len(top) != 1:
        _fail(
            "several wheels are equally compatible: "
            + ", ".join(path.name for path in top),
            "ambiguous",
        )
    return top[0]


def main() -> None:
    """The CLI boundary: the only place a refusal is printed, and where --quiet
    withholds its detail (names, versions and paths) from the output."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--dest", type=Path)
    parser.add_argument("--arch", choices=sorted(MACHINES))
    parser.add_argument("--check-all-arches", action="store_true")
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--python", default="3.14")
    parser.add_argument("--distribution", default="praxis-ee")
    args = parser.parse_args()
    try:
        _run(args)
    except Refusal as refusal:
        shown = (
            f"refused ({refusal.code}); details withheld"
            if args.quiet
            else refusal.message
        )
        print(f"select-paid-wheel: {shown}", file=sys.stderr)
        raise SystemExit(1) from None


def _run(args: argparse.Namespace) -> None:
    try:
        Version(args.expected_version)
    except InvalidVersion:
        _fail("--expected-version is not a valid version", "usage")
    if args.check_all_arches == bool(args.arch):
        _fail("give exactly one of --arch and --check-all-arches", "usage")
    if args.arch and not args.dest:
        _fail("--dest is required with --arch", "usage")
    try:
        major, minor = (int(part) for part in args.python.split("."))
    except ValueError:
        _fail(f"--python {args.python!r} is not MAJOR.MINOR")
    if not args.source.is_dir():
        _fail(f"{args.source} is not a directory")

    if args.check_all_arches:
        for arch in sorted(MACHINES):
            select(
                args.source,
                (major, minor),
                arch,
                args.distribution,
                args.expected_version,
            )
        print("ok")
        return

    chosen = select(
        args.source, (major, minor), args.arch, args.distribution, args.expected_version
    )
    args.dest.mkdir(parents=True, exist_ok=True)
    stale = sorted(args.dest.glob("*.whl"))
    if stale:
        _fail(
            f"{args.dest} already holds wheels: {', '.join(p.name for p in stale)}",
            "destination",
        )
    shutil.copy2(chosen, args.dest / chosen.name)
    print("ok" if args.quiet else chosen.name)


if __name__ == "__main__":
    main()
