"""Scheme-aware evaluation of CVE record version statements.

A CVE record states affected versions as ranges with a ``versionType``. This
module decides whether one installed package version lies inside those ranges,
and says "unknown" whenever the comparison would need a guess:

* ``semver`` ranges are compared only as plain dotted numbers (``3.0.11``). The
  installed side is reduced to its upstream version (epoch and distribution
  revision removed); a pre-release, a letter suffix or any other form that does
  not reduce to a dotted number is unsupported.
* ``rpm`` and ``deb`` (``dpkg``) ranges are compared with the distribution's own
  ordering and only against a package of the same family.
* Every other ``versionType`` is unsupported: ``git``, ``maven``, ``python``,
  ``otherwise``, ``custom`` and a statement that states none define no ordering
  a host package can be placed in. This holds for an open range such as ``0`` to
  ``*`` too: whether a range is applicable is decided before its bounds are
  looked at.
* A statement the normalizer could not store whole (a value longer than kept, a
  list longer than kept, a non-text version) is unsupported, and an entry stored
  incomplete never produces a definitive result.
* An unsupported statement can never clear a package. If a comparable statement
  places the package in an affected range and only unsupported *affected*
  statements remain, the result stays ``in_range`` with a caveat. An
  unsupported statement that could clear the package (``unaffected`` or
  ``unknown``), or any unsupported statement when no affected range matched,
  makes the result ``unknown``.

Nothing here reads the database or the network.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Any, Dict, List, Optional, Tuple

from .package_version_compare import (
    InvalidPackageVersion,
    compare_versions,
    parse_deb_version,
    parse_rpm_version,
)

STATE_IN_RANGE = "in_range"
STATE_OUT_OF_RANGE = "out_of_range"
STATE_UNKNOWN = "unknown"

SCHEME_SEMVER = "semver"
_SCHEME_ALIASES = {
    "semver": SCHEME_SEMVER,
    "rpm": "rpm",
    "deb": "deb",
    "dpkg": "deb",
}

_DOTTED = re.compile(r"^\d+(\.\d+)*$")
# Repackaging markers a distribution appends to an upstream version without
# changing what upstream released.
_REPACK_SUFFIX = re.compile(r"(?:[+.~]?(?:dfsg|ds|repack)\d*|\+deb\d+u\d+)$", re.I)
_EPOCH = re.compile(r"^\d+:")

MAX_VERSION_STATEMENTS = 500
_STATUSES = ("affected", "unaffected", "unknown")


class RangeUnsupported(Exception):
    """A comparison that cannot be made credibly; the message says why."""


@dataclasses.dataclass(frozen=True)
class InstalledVersion:
    """The installed package version as recorded, and its native family."""

    version: str
    scheme: Optional[str]  # "deb", "rpm" or None when the family is unknown
    epoch: Optional[int] = None


@dataclasses.dataclass
class RangeOutcome:
    state: str
    reason: str
    comparison: Dict[str, Any]
    missing: List[str]
    caveats: List[str] = dataclasses.field(default_factory=list)


def normalize_scheme(version_type: Any) -> Optional[str]:
    """The comparison scheme a ``versionType`` names, or ``None`` when it names
    none a host package can be compared under (including an absent type)."""
    if not isinstance(version_type, str):
        return None
    return _SCHEME_ALIASES.get(version_type.strip().lower())


def _dotted(text: str, what: str) -> Tuple[int, ...]:
    if not _DOTTED.match(text):
        raise RangeUnsupported(f"{what} {text!r} is not a plain dotted version")
    return tuple(int(p) for p in text.split("."))


def upstream_version(installed: InstalledVersion) -> str:
    """The upstream part of the installed version: no epoch, no distribution
    revision. Raises ``RangeUnsupported`` when it cannot be established."""
    try:
        if installed.scheme == "deb":
            text = parse_deb_version(installed.version).upstream
        elif installed.scheme == "rpm":
            text = parse_rpm_version(installed.version).version
        else:
            raise RangeUnsupported("the host package version family is not known")
    except InvalidPackageVersion as exc:
        raise RangeUnsupported("the installed version does not parse") from exc
    return _REPACK_SUFFIX.sub("", text)


def _pad(left: Tuple[int, ...], right: Tuple[int, ...]):
    width = max(len(left), len(right))
    return (
        left + (0,) * (width - len(left)),
        right + (0,) * (width - len(right)),
    )


def check_applicable(scheme: Optional[str], installed: InstalledVersion) -> None:
    """Raise ``RangeUnsupported`` unless ``scheme`` can order this installed
    version at all. Needs no bound, so an open range is checked too."""
    if scheme is None:
        raise RangeUnsupported(
            "the version type defines no ordering a host package can be compared under"
        )
    if scheme == SCHEME_SEMVER:
        _dotted(upstream_version(installed), "installed upstream version")
        return
    if installed.scheme != scheme:
        raise RangeUnsupported(
            f"{scheme} versions do not apply to a {installed.scheme or 'unknown'} package"
        )
    if not installed.version:
        raise RangeUnsupported("the installed version is not recorded")


def compare(scheme: Optional[str], installed: InstalledVersion, bound: str) -> int:
    """Order the installed version against ``bound`` under ``scheme``:
    -1, 0 or 1. Raises ``RangeUnsupported``."""
    check_applicable(scheme, installed)
    if scheme == SCHEME_SEMVER:
        have = _dotted(upstream_version(installed), "installed upstream version")
        want = _dotted(bound, "version bound")
        have, want = _pad(have, want)
        return (have > want) - (have < want)
    observed = installed.version
    if scheme == "rpm":
        if _EPOCH.match(bound):
            if installed.epoch is None:
                raise RangeUnsupported("the installed epoch is not recorded")
            observed = f"{installed.epoch}:{observed}"
        elif installed.epoch not in (None, 0):
            raise RangeUnsupported("the bound states no epoch but the package has one")
    try:
        return compare_versions(scheme, observed, bound)
    except InvalidPackageVersion as exc:
        raise RangeUnsupported(f"a {scheme} version does not parse") from exc


@dataclasses.dataclass
class _Segment:
    low: Optional[str]
    high: Optional[str]
    high_inclusive: bool
    exact: Optional[str]
    status: str
    scheme: Optional[str]
    note: str

    def describe(self) -> Dict[str, Any]:
        return {
            "from": self.low,
            "to": self.high,
            "to_inclusive": self.high_inclusive if self.high else None,
            "exact": self.exact,
            "status": self.status,
            "scheme": self.scheme or "unsupported",
        }


def _segments(statement: Dict[str, Any]) -> List[_Segment]:
    """Split one version statement into the segments it implies."""
    if statement.get("malformed"):
        raise RangeUnsupported(str(statement["malformed"]))
    status = str(statement.get("status") or "unknown").lower()
    if status not in _STATUSES:
        raise RangeUnsupported(f"a version statement has the status {status!r}")
    scheme = normalize_scheme(statement.get("version_type"))
    start = statement.get("version")
    if not isinstance(start, str) or start in ("", "unspecified"):
        raise RangeUnsupported("a version statement names no version")
    upper_exclusive = statement.get("less_than")
    upper_inclusive = statement.get("less_than_or_equal")
    if upper_exclusive and upper_inclusive:
        raise RangeUnsupported("a version range states two upper bounds")
    if "unspecified" in (upper_exclusive, upper_inclusive):
        raise RangeUnsupported("a version range has an unspecified upper bound")
    upper = upper_exclusive or upper_inclusive
    inclusive = upper_exclusive is None and upper_inclusive is not None
    if upper == "*":
        upper = None
    low = None if start in ("0", "*") else start
    changes = statement.get("changes") or []
    if not upper_exclusive and not upper_inclusive and not changes:
        # A single named version.
        return [_Segment(None, None, True, start, status, scheme, "exact version")]
    if not changes:
        return [_Segment(low, upper, inclusive, None, status, scheme, "range")]
    # ``changes`` move the status at named versions inside the range, in order.
    points: List[Tuple[str, str]] = []
    for change in changes:
        at = change.get("at")
        if not isinstance(at, str) or at in ("", "unspecified"):
            raise RangeUnsupported("a status change names no version")
        change_status = str(change.get("status") or "unknown").lower()
        if change_status not in _STATUSES:
            raise RangeUnsupported(f"a status change has the status {change_status!r}")
        points.append((at, change_status))
    out: List[_Segment] = []
    current_low = low
    current_status = status
    for at, next_status in points:
        out.append(
            _Segment(current_low, at, False, None, current_status, scheme, "change")
        )
        current_low, current_status = at, next_status
    out.append(
        _Segment(current_low, upper, inclusive, None, current_status, scheme, "change")
    )
    return out


def _contains(segment: _Segment, installed: InstalledVersion) -> bool:
    check_applicable(segment.scheme, installed)
    if segment.exact is not None:
        return compare(segment.scheme, installed, segment.exact) == 0
    if segment.low is not None and compare(segment.scheme, installed, segment.low) < 0:
        return False
    if segment.high is not None:
        order = compare(segment.scheme, installed, segment.high)
        if order > 0 or (order == 0 and not segment.high_inclusive):
            return False
    return True


def evaluate_entry(entry: Dict[str, Any], installed: InstalledVersion) -> RangeOutcome:
    """Decide whether ``installed`` is inside the affected ranges of one
    ``affected`` entry of a CVE record."""
    default = str(entry.get("default_status") or "").lower() or None
    versions = list(entry.get("versions") or [])
    comparison: Dict[str, Any] = {
        "installed": installed.version,
        "installed_family": installed.scheme,
        "default_status": default,
        "statements": [],
    }
    incomplete = [str(item) for item in entry.get("incomplete") or []]
    if len(versions) > MAX_VERSION_STATEMENTS:
        incomplete.append(
            f"the entry has more than {MAX_VERSION_STATEMENTS} version statements"
        )
        versions = versions[:MAX_VERSION_STATEMENTS]
    restrictions = [
        name
        for name, key in (
            ("modules", "modules"),
            ("program files", "program_files"),
            ("program routines", "program_routines"),
        )
        if entry.get(key)
    ]

    matched_statuses: List[str] = []
    problems: List[str] = []
    clearing_problems = 0
    for statement in versions:
        try:
            segments = _segments(statement)
        except RangeUnsupported as exc:
            problems.append(str(exc))
            # A statement that carries status changes, or that was not stored
            # whole, can carve an unaffected range out of an affected one, so it
            # is never assumed to only add to what is affected.
            if (
                str(statement.get("status") or "").lower() != "affected"
                or statement.get("changes")
                or statement.get("malformed")
            ):
                clearing_problems += 1
            comparison["statements"].append(
                {"version": statement.get("version"), "result": f"unsupported: {exc}"}
            )
            continue
        for segment in segments:
            record = segment.describe()
            try:
                inside = _contains(segment, installed)
            except RangeUnsupported as exc:
                problems.append(str(exc))
                if segment.status != "affected":
                    clearing_problems += 1
                record["result"] = f"unsupported: {exc}"
            else:
                record["result"] = "inside" if inside else "outside"
                if inside:
                    matched_statuses.append(segment.status)
            comparison["statements"].append(record)

    outcome = _decide(sorted(set(matched_statuses)), default, restrictions, comparison)
    if incomplete:
        # Part of what the record states was not kept, so neither "affected" nor
        # "not affected" can be concluded from what was.
        notes = sorted(set(incomplete))
        comparison["incomplete"] = notes
        return RangeOutcome(
            STATE_UNKNOWN,
            "the stored record is incomplete: " + "; ".join(notes[:2]),
            comparison,
            sorted(set(outcome.missing) | set(notes)),
        )
    if problems:
        notes = sorted(set(problems))
        if outcome.state == STATE_IN_RANGE and not clearing_problems:
            outcome.caveats = [
                f"{len(problems)} version statement(s) could not be compared and "
                "were not considered: " + "; ".join(notes[:3])
            ]
        else:
            return RangeOutcome(
                STATE_UNKNOWN,
                "a version statement cannot be compared credibly",
                comparison,
                sorted(set(outcome.missing) | set(notes)),
            )
    return outcome


def _decide(
    statuses_list: List[str],
    default: Optional[str],
    restrictions: List[str],
    comparison: Dict[str, Any],
) -> RangeOutcome:
    statuses = set(statuses_list)
    limited = [
        f"affects only specific {r}; the host inventory does not record them"
        for r in restrictions
    ]
    if "affected" in statuses and "unaffected" in statuses:
        return RangeOutcome(
            STATE_UNKNOWN,
            "affected and unaffected ranges overlap",
            comparison,
            ["overlapping affected and unaffected ranges"],
        )
    if "affected" in statuses:
        if restrictions:
            return RangeOutcome(
                STATE_UNKNOWN,
                "inside an affected range that is limited to "
                + " and ".join(restrictions),
                comparison,
                limited,
            )
        return RangeOutcome(STATE_IN_RANGE, "inside an affected range", comparison, [])
    if "unaffected" in statuses:
        return RangeOutcome(
            STATE_OUT_OF_RANGE,
            "inside a range the record marks unaffected",
            comparison,
            [],
        )
    if "unknown" in statuses:
        return RangeOutcome(
            STATE_UNKNOWN,
            "the record marks this range with an unknown status",
            comparison,
            ["the record does not say whether this range is affected"],
        )
    if default == "unaffected":
        return RangeOutcome(
            STATE_OUT_OF_RANGE,
            "outside every listed range; the record's default status is unaffected",
            comparison,
            [],
        )
    if default == "affected":
        if restrictions:
            return RangeOutcome(
                STATE_UNKNOWN,
                "default status is affected but limited to "
                + " and ".join(restrictions),
                comparison,
                limited,
            )
        return RangeOutcome(
            STATE_IN_RANGE,
            "not listed as unaffected; the record's default status is affected",
            comparison,
            [],
        )
    return RangeOutcome(
        STATE_UNKNOWN,
        "outside every listed range and the record has no default status",
        comparison,
        ["the record does not say whether unlisted versions are affected"],
    )
