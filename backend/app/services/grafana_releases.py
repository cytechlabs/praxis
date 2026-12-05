"""Grafana release identifiers and what the vendor's CVE records say about them.

The vendor publishes its own CVE records. Their version statements are not all
equally precise, so one is read only as far as it is unambiguous: a release is
``affected``, ``clear`` or ``unknown``, and ``unknown`` is never turned into
either answer. Nothing here connects to a host or the database.

A release is the four numbers ``(major, minor, patch, security)``. A security
build of a release (``11.6.14+security-04``) sorts after the release itself and
before the next patch release.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

Release = Tuple[int, int, int, int]

AFFECTED = "affected"
CLEAR = "clear"
UNKNOWN = "unknown"

_VENDOR_VERSION = re.compile(
    r"^v?(?P<major>\d{1,4})\.(?P<minor>\d{1,4})(?:\.(?P<patch>\d{1,5}))?"
    r"(?:\+security-(?P<security>\d{2}))?$"
)
_SERIES_START = re.compile(r"^v?(?P<major>\d{1,4})\.(?P<minor>\d{1,4})\.x$")
_RANGE_TYPES = (None, "", "semver", "custom")


def package_release(
    cfg: Dict[str, Any], manager: Optional[str], version: Optional[str]
) -> Optional[Release]:
    """The release a package version string names, read with the package
    manager's grammar for the vendor's stable packages. None for a pre-release,
    a preview build or anything else the grammar does not describe."""
    pattern = (cfg.get("release") or {}).get(manager or "")
    if not pattern or not version:
        return None
    found = re.match(pattern, re.sub(r"^(\d+|\(none\)):", "", version))
    if not found:
        return None
    parts = found.group("upstream").split(".")
    if len(parts) != 3:
        return None
    return (
        int(parts[0]),
        int(parts[1]),
        int(parts[2]),
        int(found.group("security") or 0),
    )


def release_text(release: Release) -> str:
    """The vendor's own spelling of a release."""
    text = ".".join(str(n) for n in release[:3])
    return f"{text}+security-{release[3]:02d}" if release[3] else text


def series(release: Release) -> Tuple[int, int]:
    """The ``(major, minor)`` series a release belongs to."""
    return release[0], release[1]


def series_text(release: Release) -> str:
    """The series as ``major.minor``."""
    return f"{release[0]}.{release[1]}"


def vendor_version(text: Any, *, need_patch: bool = False) -> Optional[Release]:
    """A version as the vendor writes it in a CVE record, or None."""
    value = str(text or "").strip()
    if value == "0":
        return (0, 0, 0, 0)
    found = _VENDOR_VERSION.match(value)
    if not found or (need_patch and found.group("patch") is None):
        return None
    return (
        int(found.group("major")),
        int(found.group("minor")),
        int(found.group("patch") or 0),
        int(found.group("security") or 0),
    )


def _start(text: Any) -> Optional[Release]:
    found = _SERIES_START.match(str(text or "").strip())
    if found:
        return (int(found.group("major")), int(found.group("minor")), 0, 0)
    return vendor_version(text)


class _Statement:
    """One version statement of a record, as far as it can be read."""

    def __init__(self, raw: Dict[str, Any]) -> None:
        self.status = str(raw.get("status") or "").lower()
        kind = raw.get("version_type")
        self.start = _start(raw.get("version"))
        less_than = raw.get("less_than")
        at_most = raw.get("less_than_or_equal")
        self.end: Optional[Release] = None
        self.inclusive = False
        self.open_ended = False
        self.single = less_than is None and at_most is None
        self.readable = (
            str(kind).lower() if kind else kind
        ) in _RANGE_TYPES and self.start is not None
        if less_than is not None:
            if str(less_than).strip() == "*":
                self.open_ended = True
            else:
                self.end = vendor_version(less_than)
                self.readable = self.readable and self.end is not None
        elif at_most is not None:
            if str(at_most).strip() == "*":
                self.open_ended = True
            else:
                # "up to and including 12.1" does not say which patch releases.
                self.end = vendor_version(at_most, need_patch=True)
                self.inclusive = True
                self.readable = self.readable and self.end is not None
        self.changes: List[Tuple[Release, str]] = []
        self.unreadable_change = False
        for change in raw.get("changes") or []:
            at = vendor_version(change.get("at"), need_patch=True)
            if at is None:
                self.unreadable_change = True
            else:
                self.changes.append((at, str(change.get("status") or "").lower()))
        self.changes.sort()

    def contains(self, release: Release) -> bool:
        """Whether the statement's version range covers the release."""
        if self.start is None:
            return False
        if self.single:
            return release == self.start
        if release < self.start:
            return False
        if self.open_ended:
            return True
        if self.end is None:
            return False
        return release <= self.end if self.inclusive else release < self.end

    def status_at(self, release: Release) -> str:
        """The status after applying the changes at or below the release."""
        status = self.status
        for at, changed in self.changes:
            if at <= release:
                status = changed
        return status

    def doubt(self, release: Release) -> Optional[str]:
        """Why this statement cannot settle ``release``, or None."""
        if not self.readable or self.start is None:
            return "a version statement of the record cannot be read"
        if self.single:
            return self._single_version_doubt(release, self.start)
        return self._range_doubt(release, self.start)

    def _single_version_doubt(self, release: Release, start: Release) -> Optional[str]:
        """The doubt a statement naming exactly one release leaves."""
        if (
            self.status == AFFECTED
            and release > start
            and series(release) == series(start)
        ):
            return (
                f"the record names only {release_text(start)} and does "
                "not say which later release of that series is fixed"
            )
        return None

    def _range_doubt(self, release: Release, start: Release) -> Optional[str]:
        """The doubt a version range leaves."""
        here = series(release)
        last = series(self.end) if self.end is not None else None
        if (
            self.unreadable_change
            and release >= start
            and (last is None or here <= last)
        ):
            return "the record changes status at a point that cannot be read"
        if (
            start[3]
            and here == series(start)
            and (self.end is None or release < self.end)
        ):
            return (
                f"a range of the record starts at the security build "
                f"{release_text(start)}, so the releases around it are not "
                "settled"
            )
        return None

    def spans_past(self, release: Release) -> bool:
        """Whether the range begins before the release's series and ends after
        it."""
        if self.start is None or series(self.start) >= series(release):
            return False
        return self.end is None or series(self.end) > series(release)

    def fix_points(self) -> List[Release]:
        """The releases at which the statement says the problem is gone."""
        points = []
        if (
            self.readable
            and self.status == AFFECTED
            and self.end is not None
            and not self.inclusive
        ):
            points.append(self.end)
        points.extend(at for at, status in self.changes if status == "unaffected")
        return points


class RecordView:
    """The version statements of one record that concern one edition.

    A record may name the same product in several affected entries; they are
    read together, and their default status counts only when they agree."""

    def __init__(self, entries: Sequence[Dict[str, Any]]) -> None:
        self.statements = [
            _Statement(raw) for e in entries for raw in e.get("versions") or []
        ]
        defaults = {str(e.get("default_status") or "").lower() for e in entries}
        self.default = defaults.pop() if len(defaults) == 1 else ""

    def fix_points(self) -> List[Release]:
        """Every release any statement names as where the affected state ends."""
        return sorted({p for s in self.statements for p in s.fix_points()})

    def evaluate(self, release: Release) -> Tuple[str, str]:
        """``(state, reason)`` for a release."""
        doubts = [d for d in (s.doubt(release) for s in self.statements) if d]
        inside = [
            s for s in self.statements if s.contains(release) and not s.doubt(release)
        ]
        said = {s.status_at(release) for s in inside}
        if AFFECTED in said and "unaffected" in said:
            return UNKNOWN, "the record says both affected and unaffected"
        fixed = self._fix_reached(release)
        if AFFECTED in said:
            return _affected_verdict(release, inside, fixed)
        if doubts:
            return UNKNOWN, doubts[0]
        if "unaffected" in said:
            return CLEAR, "the record lists the release as unaffected"
        if said:
            return UNKNOWN, "the record gives the release no settled status"
        return self._unlisted_verdict(fixed)

    def _fix_reached(self, release: Release) -> Optional[Release]:
        """The highest fix point of the release's series, when the release is at
        or above it."""
        own = [p for p in self.fix_points() if series(p) == series(release)]
        if own and max(own) <= release:
            return max(own)
        return None

    def _unlisted_verdict(self, fixed: Optional[Release]) -> Tuple[str, str]:
        """``(state, reason)`` for a release no statement covers or doubts."""
        if self.default == "unaffected":
            return CLEAR, "outside every affected range of the record"
        if self.default == AFFECTED:
            return AFFECTED, "the record treats unlisted releases as affected"
        if fixed is not None:
            return CLEAR, (
                f"at or above {release_text(fixed)}, the release the record "
                "names as fixed in this series"
            )
        return UNKNOWN, "the record does not say about releases it does not list"


def _affected_verdict(
    release: Release, inside: Sequence[_Statement], fixed: Optional[Release]
) -> Tuple[str, str]:
    """``(state, reason)`` for a release that some of the ``inside`` statements
    place in an affected range. A fix of its own series contradicts them only
    when every one of those is a wider range."""
    holding = [s for s in inside if s.status_at(release) == AFFECTED]
    if fixed is not None and all(s.spans_past(release) for s in holding):
        return UNKNOWN, (
            f"the record names {release_text(fixed)} as a fixed release "
            "of this series, yet a wider range of it still includes this "
            "release"
        )
    return AFFECTED, "inside an affected range of the record"


def first_clear(views: Sequence[RecordView], above: Release) -> Optional[Release]:
    """The lowest release of the same series, above ``above``, that the vendor
    names as a fix and that every record affirmatively finds clear. A record that
    does not settle a release withholds it."""
    points = sorted({p for v in views for p in v.fix_points()})
    for point in points:
        if point <= above or series(point) != series(above):
            continue
        if all(v.evaluate(point)[0] == CLEAR for v in views):
            return point
    return None


def fixed_branches(view: RecordView) -> List[Dict[str, str]]:
    """Every series the record names a fixed release for."""
    return [
        {"branch": series_text(p), "fixed": release_text(p)} for p in view.fix_points()
    ]


def _product_entries(
    spec: Dict[str, Any], affected: Sequence[Dict[str, Any]]
) -> Tuple[List[Tuple[Dict[str, Any], List[str]]], List[Dict[str, Any]]]:
    """``(explicit, bare)`` of the vendor's own entries: those naming a product
    that identifies editions, each with those editions, and those naming only the
    shared product."""
    vendors = {str(v).lower() for v in spec.get("vendors") or []}
    products = {
        str(name).lower(): list(editions)
        for name, editions in (spec.get("products") or {}).items()
    }
    shared = str(spec.get("shared_product") or "").lower()
    explicit: List[Tuple[Dict[str, Any], List[str]]] = []
    bare: List[Dict[str, Any]] = []
    for entry in affected or []:
        if str(entry.get("vendor") or "").strip().lower() not in vendors:
            continue
        product = str(entry.get("product") or "").strip().lower()
        if product in products:
            explicit.append((entry, products[product]))
        elif product and product == shared:
            bare.append(entry)
    return explicit, bare


def edition_entries(
    cfg: Dict[str, Any], affected: Sequence[Dict[str, Any]], edition: str
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Set[str]]:
    """``(stated, unstated, named)`` for one edition of the server.

    ``stated`` are the entries that name the edition. ``unstated`` are entries
    that name only the product, for an edition whose inclusion such a name does
    not settle. ``named`` are the editions the record's entries name at all;
    it is empty for a record that concerns no server product (a plugin, an agent
    or another product of the vendor)."""
    spec = cfg.get("vendor_records") or {}
    base = str(spec.get("shared_product_edition") or "")
    explicit, bare = _product_entries(spec, affected)
    named = {e for _entry, editions in explicit for e in editions}
    if bare:
        named.add(base)
    stated = [entry for entry, editions in explicit if edition in editions]
    if edition == base:
        return stated + bare, [], named
    # A bare product name next to an entry for this edition means the other one.
    return stated, ([] if stated else bare), named
