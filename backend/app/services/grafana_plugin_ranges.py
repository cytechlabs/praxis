"""Whether a Grafana plugin declares support for a Grafana release.

A plugin descriptor states the releases it supports as ``grafanaDependency``, a
range written the way the JavaScript package ecosystem writes them. Only the
forms below are read; anything else is not established, which is never treated
as compatible:

* alternatives separated by ``||``;
* comparators ``>=``, ``<=``, ``>``, ``<``, ``=``, ``^`` and ``~``, separated by
  spaces or commas, on versions of one to three numbers;
* a ``-0`` suffix on a version of three numbers, naming the lowest pre-release,
  which sorts before the release itself: ``<=11.6.14-0`` and ``=11.6.14-0`` do
  not include ``11.6.14``, while ``>=11.6.14-0`` does;
* ``*`` for every release.

Every other pre-release form, and a suffix on a shorter version, is unreadable.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

# A version and its rank: a pre-release sorts below the release it precedes.
_Version = Tuple[int, int, int, int]
_PRERELEASE = 0
_RELEASE = 1

_COMPARATOR = re.compile(
    r"\s*(?P<op>>=|<=|>|<|=|\^|~)?\s*v?(?P<major>\d{1,5})"
    r"(?:\.(?P<minor>\d{1,5})(?:\.(?P<patch>\d{1,5})(?P<pre>-0)?)?)?"
    r"(?=$|[\s,<>=^~])[\s,]*"
)
_TARGET = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


def _at(parts: List[int], rank: int) -> _Version:
    padded = parts + [0] * (3 - len(parts))
    return (padded[0], padded[1], padded[2], rank)


def _above(parts: List[int]) -> _Version:
    """The first version past everything a partial version covers, pre-releases
    of it excluded."""
    return _at(parts[:-1] + [parts[-1] + 1], _PRERELEASE)


def _caret_ceiling(parts: List[int]) -> _Version:
    # The leftmost non-zero number must not change.
    for index, value in enumerate(parts):
        if value:
            return _above(parts[: index + 1])
    return _above(parts)


def _within(op: str, parts: List[int], prerelease: bool, target: _Version) -> bool:
    """Whether ``target`` satisfies one comparator."""
    full = len(parts) == 3
    bound = _at(parts, _PRERELEASE if prerelease else _RELEASE)
    if op == ">=":
        return target >= bound
    if op == "<":
        return target < bound
    if op == ">":
        return target > bound if full else target >= _above(parts)
    if op == "<=":
        return target <= bound if full else target < _above(parts)
    if op == "^":
        return bound <= target < _caret_ceiling(parts)
    if op == "~":
        return bound <= target < _above(parts[:2])
    return target == bound if full else bound <= target < _above(parts)


def _alternative(text: str, target: _Version) -> Optional[bool]:
    if text == "*":
        return True
    position = 0
    result = True
    while position < len(text):
        found = _COMPARATOR.match(text, position)
        if not found:
            return None
        parts = [
            int(found.group(k))
            for k in ("major", "minor", "patch")
            if found.group(k) is not None
        ]
        if not _within(
            found.group("op") or "=", parts, found.group("pre") is not None, target
        ):
            result = False
        position = found.end()
    return result if position else None


def satisfies(declared: object, release: Optional[str]) -> Optional[bool]:
    """True or False when the declared range settles ``release``, None when the
    range or the release cannot be read."""
    target = _TARGET.match(release or "")
    if not target or not isinstance(declared, str) or not declared.strip():
        return None
    version = _at([int(x) for x in target.groups()], _RELEASE)
    verdicts = [_alternative(part.strip(), version) for part in declared.split("||")]
    if any(v is True for v in verdicts):
        return True
    if any(v is None for v in verdicts):
        return None
    return False
