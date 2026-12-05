"""Host evidence from structured CVE records.

A published CVE record states which products and versions are affected. This
service joins those statements to a host's installed packages without ever
turning a keyword into a finding:

* **Candidates** come from product keywords (``CveRecordProduct``).
* **A host match** exists only for a credible installed-package identity: the
  record's ``packageName`` or the product of an application CPE must equal the
  installed package name, or the source package the inventory recorded. A match
  on the free-text product name alone, or on a package name that belongs to a
  language ecosystem rather than a distribution, stays ``unknown`` and says why.
* **Ranges** are compared by ``cve_version_ranges`` under the record's version
  scheme; an unsupported comparison is ``unknown``, never a guess.
* **Identity first.** A platform, architecture or operating system scope can only
  exclude a host once the installed package is credibly the record's product; a
  keyword-only candidate stays ``unknown`` whatever the scope says. A match
  through the source package is compared on the source version the inventory
  observed, and is ``unknown`` when none was recorded.
* **Qualifiers.** Platform, distribution and architecture qualifiers are checked
  against the host's recorded facts; one that cannot be checked keeps the match
  ``unknown``.
* **Distribution authority.** A vendor verdict takes precedence only when it was
  made for the exact build installed now (version, epoch and architecture), by an
  active advisory at its current revision, against its still-current target for
  the host's release. The upstream result is kept in the evidence as superseded;
  a stale verdict, including an earlier "package not installed", is kept as
  evidence and decides nothing.

Match rows describe evidence (``in_range``, ``out_of_range``, ``unknown``,
``superseded``); they are not verdicts and never change a vendor finding. They
are recomputed whenever a record changes or is rejected, a host's inventory
changes, or a distribution verdict is recomputed.
"""

from __future__ import annotations

import dataclasses
import logging
import re
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from ..db.models import (
    CveHostMatch,
    CveRecord,
    CveRecordProduct,
    HostFacts,
    Package,
    PatchAdvisory,
    PatchAdvisoryFixedPackage,
    PatchAdvisoryHostApplicability,
)
from .advisory_evidence import release_matches, scheme_for
from .advisory_feeds.common import clean_cve_ids
from .advisory_queue import enqueue_hosts, lock_host_assessment
from .cve_version_ranges import (
    STATE_IN_RANGE,
    STATE_OUT_OF_RANGE,
    STATE_UNKNOWN,
    InstalledVersion,
    evaluate_entry,
)
from .package_version_compare import scheme_for_package_family

logger = logging.getLogger(__name__)

STATE_SUPERSEDED = "superseded"
VALID_MATCH_STATES = (
    STATE_IN_RANGE,
    STATE_OUT_OF_RANGE,
    STATE_UNKNOWN,
    STATE_SUPERSEDED,
)
ENRICHMENT_REASON = "enrichment"
MAX_MATCHES_PER_HOST = 5000
MAX_ENTRY_EVIDENCE = 5
# Version statements kept per entry in a match's evidence.
MAX_STATEMENT_EVIDENCE = 25
_CHUNK = 2000

_KIND_RANK = {"package_name": 3, "cpe_product": 2, "product": 1}
_STATE_RANK = {STATE_IN_RANGE: 3, STATE_UNKNOWN: 2, STATE_OUT_OF_RANGE: 1}
# A package name from one of these collections identifies a language-ecosystem
# package, not an operating system package, so it cannot identify a distribution
# package of the same spelling.
_ECOSYSTEM_HOSTS = (
    "npmjs.com",
    "npmjs.org",
    "pypi.org",
    "pypi.python.org",
    "maven.org",
    "sonatype.com",
    "crates.io",
    "rubygems.org",
    "packagist.org",
    "nuget.org",
    "pkg.go.dev",
    "hex.pm",
    "cran.r-project.org",
    "metacpan.org",
    "cpan.org",
)
_VERDICT_STATES = ("applicable", "fixed", "not_applicable")
# The operating system CPE (vendor, product) of the distributions whose release
# a record can name. A distribution not listed here cannot be matched to an
# operating system scope, so a record scoped that way stays unknown for it.
_HOST_OS_CPE = {
    "ubuntu": ("canonical", "ubuntu_linux"),
    "debian": ("debian", "debian_linux"),
    "rhel": ("redhat", "enterprise_linux"),
    "centos": ("centos", "centos"),
}
_CPE_SPLIT = re.compile(r"(?<!\\):")


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def _chunks(values: List[Any], size: int = _CHUNK) -> Iterable[List[Any]]:
    for start in range(0, len(values), size):
        yield values[start : start + size]


# -- reassessment ---------------------------------------------------------------


def hosts_for_keys(db: Session, keys: Iterable[str]) -> Set[int]:
    """Hosts that hold a package a product keyword nominates, by installed name
    or recorded source package."""
    found: Set[int] = set()
    for chunk in _chunks(sorted(set(keys))):
        for column in (Package.name, Package.source_name):
            found.update(
                row[0] for row in db.query(Package.system_id).filter(column.in_(chunk))
            )
    return found


def enqueue_hosts_for_keys(db: Session, keys: Iterable[str]) -> int:
    """Queue the hosts a record change concerns. Does not commit: the caller
    commits it with the change, so the work is recorded if and only if it is."""
    return enqueue_hosts(db, hosts_for_keys(db, keys), ENRICHMENT_REASON)


# -- host evaluation ------------------------------------------------------------


@dataclasses.dataclass
class CveMatchResult:
    system_id: int
    rows_added: int = 0
    rows_updated: int = 0
    rows_removed: int = 0
    counts: Dict[str, int] = dataclasses.field(default_factory=dict)
    truncated: bool = False

    @property
    def changed(self) -> bool:
        return bool(self.rows_added or self.rows_updated or self.rows_removed)


def _host_scheme(distro_id: str, package: Package) -> Optional[str]:
    return scheme_for(distro_id or "", package.package_type) or (
        scheme_for_package_family(package.package_type)
    )


def _name_keys(text: Optional[str]) -> Set[str]:
    if not text:
        return set()
    lower = text.strip().lower()
    return {lower, lower.replace("_", "-")} if lower else set()


def _ecosystem(url: Optional[str]) -> Optional[str]:
    if not url:
        return None
    host = (urlparse(url).hostname or "").lower()
    for suffix in _ECOSYSTEM_HOSTS:
        if host == suffix or host.endswith("." + suffix):
            return host
    return None


def _os_cpes(entry: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """``(vendor, product, version)`` of every operating system CPE of an entry."""
    found: List[Tuple[str, str, str]] = []
    for cpe in entry.get("cpes") or []:
        text = cpe.strip().lower()
        parts = _CPE_SPLIT.split(text)
        if text.startswith("cpe:2.3:") and len(parts) > 5 and parts[2] == "o":
            found.append((parts[3], parts[4], parts[5]))
        elif text.startswith("cpe:/o") and len(parts) > 3:
            found.append((parts[2], parts[3], parts[4] if len(parts) > 4 else "*"))
    return found


def _os_scope(
    entry: Dict[str, Any], distro_id: str, release: str
) -> Tuple[Optional[bool], Optional[str]]:
    """Whether an entry scoped to operating systems covers this host: ``True``,
    ``False``, or ``None`` when the scope cannot be checked. An entry that names
    no operating system is not scoped."""
    scoped = _os_cpes(entry)
    if not scoped:
        return True, None
    host = _HOST_OS_CPE.get((distro_id or "").lower())
    if host is None or not release:
        return (
            None,
            "the record is scoped to an operating system the host cannot be matched to",
        )
    for vendor, product, version in scoped:
        if (vendor, product) != host:
            continue
        if version in ("*", "-", ""):
            return True, None
        wanted = release.lower()
        if version == wanted or (
            host[0] == "redhat" and version == wanted.split(".")[0]
        ):
            return True, None
    return False, "the record is scoped to other operating systems or releases"


# -- platform, distribution and architecture qualifiers ----------------------

_DISTRO_CANON = {
    "rhel": "rhel",
    "redhat": "rhel",
    "centos": "centos",
    "fedora": "fedora",
    "rocky": "rocky",
    "almalinux": "alma",
    "alma": "alma",
    "ubuntu": "ubuntu",
    "debian": "debian",
    "suse": "suse",
    "sles": "suse",
    "opensuse": "suse",
    "oracle": "oracle",
    "ol": "oracle",
    "amazon": "amazon",
    "amzn": "amazon",
    "alpine": "alpine",
}
# Distributions of one lineage: a qualifier for one says something about the
# others, but not enough to exclude them.
_FAMILIES = (
    {"rhel", "centos", "fedora", "rocky", "alma", "oracle", "amazon"},
    {"debian", "ubuntu"},
    {"suse"},
    {"alpine"},
)
# Releases compared by their major number; every other release is compared whole.
_MAJOR_RELEASE = {"rhel", "centos", "rocky", "alma", "oracle", "debian", "fedora"}
_ARCH_CANON = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "x64": "x86_64",
    "x86-64": "x86_64",
    "i386": "x86",
    "i486": "x86",
    "i586": "x86",
    "i686": "x86",
    "x86": "x86",
    "ia32": "x86",
    "aarch64": "arm64",
    "arm64": "arm64",
    "armv8": "arm64",
    "armhf": "arm",
    "armel": "arm",
    "armv7": "arm",
    "armv7l": "arm",
    "armv7hl": "arm",
    "arm": "arm",
    "ppc64le": "ppc64le",
    "ppc64el": "ppc64le",
    "s390x": "s390x",
    "riscv64": "riscv64",
}
_ARCH_BITS = {
    "x86_64": 64,
    "x86": 32,
    "arm64": 64,
    "arm": 32,
    "ppc64le": 64,
    "s390x": 64,
    "riscv64": 64,
}
_NON_LINUX = {
    "windows",
    "microsoft",
    "macos",
    "mac",
    "osx",
    "darwin",
    "ios",
    "ipados",
    "tvos",
    "watchos",
    "android",
    "freebsd",
    "openbsd",
    "netbsd",
    "solaris",
    "sunos",
    "aix",
    "hp-ux",
    "hpux",
    "vxworks",
    "qnx",
    "tru64",
    "irix",
    "chromeos",
}
_LINUX_WORDS = {"linux", "unix", "gnu"}
# Words that say nothing a Linux host could fail.
_NEUTRAL = {
    "linux",
    "unix",
    "gnu",
    "all",
    "any",
    "*",
    "n/a",
    "unspecified",
    "server",
    "enterprise",
    "os",
    "x",
}
_PHRASES = (
    (re.compile(r"red\s*hat(\s+enterprise)?(\s+linux)?"), "rhel"),
    (re.compile(r"suse\s+linux\s+enterprise(\s+server)?"), "suse"),
    (re.compile(r"amazon\s+linux"), "amazon"),
    (re.compile(r"oracle\s+linux"), "oracle"),
    (re.compile(r"(\d+)[\s-]?bit"), r"bits\1"),
    (re.compile(r"mac\s*os(\s*x)?"), "macos"),
)
_TOKEN = re.compile(r"[a-z0-9_.*-]+")
_VERSION_TOKEN = re.compile(r"^\d+(\.\d+)*$")


def _host_distro(distro_id: str) -> Optional[str]:
    return _DISTRO_CANON.get((distro_id or "").strip().lower())


def _host_arch(arch: Optional[str]) -> Optional[str]:
    return _ARCH_CANON.get((arch or "").strip().lower())


def _distro_agrees(want: str, have: Optional[str]) -> Optional[bool]:
    if have is None:
        return None
    if want == have:
        return True
    for family in _FAMILIES:
        if want in family and have in family:
            return None
    return False


def _release_agrees(distro: str, want: str, release: str) -> Optional[bool]:
    if not release or not _VERSION_TOKEN.match(release.split()[0]):
        return None
    if distro in _MAJOR_RELEASE:
        return want.split(".")[0] == release.split(".")[0] and (
            "." not in want or want == release
        )
    if distro == "ubuntu":
        return want == release
    return None


@dataclasses.dataclass
class _Qualifiers:
    """What the tokens of one platform statement ask of a host."""

    verdicts: List[Optional[bool]] = dataclasses.field(default_factory=list)
    distros: List[str] = dataclasses.field(default_factory=list)
    versions: List[str] = dataclasses.field(default_factory=list)


def _qualifiers(tokens: List[str], arch: Optional[str]) -> Optional[_Qualifiers]:
    """Sort a statement's tokens, judging the architecture ones against the
    host; ``None`` when a token cannot be interpreted."""
    host_arch = _host_arch(arch)
    found = _Qualifiers()
    for token in tokens:
        if token in _NEUTRAL:
            continue
        if token in _DISTRO_CANON:
            found.distros.append(_DISTRO_CANON[token])
        elif token in _ARCH_CANON:
            canon = _ARCH_CANON[token]
            found.verdicts.append(None if host_arch is None else host_arch == canon)
        elif token.startswith("bits") and token[4:] in ("32", "64"):
            bits = _ARCH_BITS.get(host_arch or "")
            found.verdicts.append(None if bits is None else bits == int(token[4:]))
        elif _VERSION_TOKEN.match(token):
            found.versions.append(token)
        else:
            return None
    return found


def _version_verdicts(
    distros: List[str], versions: List[str], host_distro: Optional[str], release: str
) -> List[Optional[bool]]:
    """Whether the stated releases cover the host. A release number means
    something only beside exactly one distribution."""
    if not versions:
        return []
    if len(distros) != 1:
        return [None]
    same = _distro_agrees(distros[0], host_distro)
    if same is not True:
        return [same]
    return [_release_agrees(distros[0], v, release) for v in versions]


def _non_linux_applies(tokens: List[str]) -> Optional[bool]:
    # One statement that names both a non-Linux system and a Linux one
    # ("Windows and Linux", "Windows/Linux") does not say which it limits.
    if any(token in _LINUX_WORDS or token in _DISTRO_CANON for token in tokens):
        return None
    return False


def _platform_applies(
    platform: str, distro_id: str, release: str, arch: Optional[str]
) -> Optional[bool]:
    """Whether one platform statement covers the host: ``True``, ``False``, or
    ``None`` when a qualifier in it cannot be checked."""
    text = platform.strip().lower().replace("gnu/linux", "linux")
    for pattern, replacement in _PHRASES:
        text = pattern.sub(replacement, text)
    tokens = _TOKEN.findall(text)
    if not tokens:
        return None
    if any(token in _NON_LINUX for token in tokens):
        return _non_linux_applies(tokens)
    found = _qualifiers(tokens, arch)
    if found is None:
        return None
    host_distro = _host_distro(distro_id)
    verdicts = found.verdicts
    verdicts.extend(_distro_agrees(want, host_distro) for want in found.distros)
    verdicts.extend(
        _version_verdicts(found.distros, found.versions, host_distro, release)
    )
    if False in verdicts:
        return False
    return None if None in verdicts else True


def _platform_scope(
    entry: Dict[str, Any], distro_id: str, release: str, arch: Optional[str]
) -> Tuple[Optional[bool], Optional[str]]:
    """Whether an entry's platform statements cover this host: ``True`` (or no
    statement), ``False`` when every statement excludes it, ``None`` otherwise."""
    platforms = entry.get("platforms") or []
    if not platforms:
        return True, None
    results = [_platform_applies(p, distro_id, release, arch) for p in platforms]
    if any(r is True for r in results):
        return True, None
    if all(r is False for r in results):
        return (
            False,
            "the record is limited to platforms, distributions or architectures other than this host's",
        )
    return (
        None,
        "a platform, distribution or architecture qualifier of the record cannot be "
        "checked against this host",
    )


def _verdicts(
    db: Session, system_id: int
) -> Dict[Tuple[str, str], List[Dict[str, Any]]]:
    """Vendor verdicts recorded for the host, by (CVE, package name), with what is
    needed to tell whether each still describes the installed build."""
    rows = (
        db.query(
            PatchAdvisoryHostApplicability, PatchAdvisory, PatchAdvisoryFixedPackage
        )
        .join(
            PatchAdvisory,
            PatchAdvisory.id == PatchAdvisoryHostApplicability.advisory_id,
        )
        .outerjoin(
            PatchAdvisoryFixedPackage,
            PatchAdvisoryFixedPackage.id
            == PatchAdvisoryHostApplicability.fixed_package_id,
        )
        .filter(
            PatchAdvisoryHostApplicability.system_id == system_id,
            PatchAdvisoryHostApplicability.state.in_(_VERDICT_STATES),
            PatchAdvisory.withdrawn_at.is_(None),
            PatchAdvisory.cve_ids.isnot(None),
        )
        .order_by(PatchAdvisory.id.asc())
        .all()
    )
    out: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row, advisory, target in rows:
        installed = (row.evidence or {}).get("installed") or {}
        item = {
            "advisory_id": advisory.id,
            "source_kind": advisory.source_kind,
            "source_advisory_id": advisory.source_advisory_id,
            "state": row.state,
            "installed_version": row.installed_version,
            "installed_epoch": installed.get("epoch"),
            "evaluated_source_name": installed.get("source_name"),
            "evaluated_source_version": installed.get("source_version"),
            "evaluated_distro": installed.get("distro_id"),
            "evaluated_release": installed.get("release"),
            "required_version": row.required_version,
            "package_arch": row.package_arch or "",
            "advisory_revision": advisory.source_revision,
            "row_revision": row.advisory_revision,
            "evaluated_at": _iso(row.evaluated_at),
            "target": (
                None
                if target is None
                else {
                    "advisory_id": target.advisory_id,
                    "distro_id": target.distro_id,
                    "release": target.distro_release,
                    "package_name": target.package_name,
                    "package_kind": target.package_kind,
                    "fixed_version": target.fixed_version,
                    "arch": target.arch or "",
                }
            ),
        }
        for cve in clean_cve_ids(advisory.cve_ids):
            out[(cve, row.package_name)].append(item)
    return out


def _build_reasons(
    verdict: Dict[str, Any], package: Package, distro_id: str, release: str
) -> List[str]:
    """Why the verdict was made about a different build or host."""
    reasons: List[str] = []
    if (verdict["row_revision"] or None) != (verdict["advisory_revision"] or None):
        reasons.append("the advisory was revised after the verdict was made")
    if (verdict["installed_version"] or None) != (package.installed_version or None):
        reasons.append(
            "the verdict was made for a different installed version"
            if verdict["installed_version"]
            else "the verdict was made when the package was not installed"
        )
    elif verdict["installed_epoch"] != package.epoch:
        reasons.append("the verdict was made for a different epoch")
    if verdict["package_arch"] != (package.architecture or ""):
        reasons.append("the verdict was made for a different architecture")
    if verdict["evaluated_distro"] not in (None, distro_id) or verdict[
        "evaluated_release"
    ] not in (None, release):
        reasons.append("the host's distribution or release changed since the verdict")
    return reasons


def _target_is_for_host(
    verdict: Dict[str, Any], package: Package, distro_id: str, release: str
) -> bool:
    target = verdict["target"]
    # A source target names the source package the vendor tracks.
    named = package.source_name if target["package_kind"] == "source" else package.name
    return not (
        target["advisory_id"] != verdict["advisory_id"]
        or target["distro_id"] != distro_id
        or not release_matches(distro_id, release, target["release"])
        or target["package_name"] != named
    )


def _source_build_changed(verdict: Dict[str, Any], package: Package) -> bool:
    return (verdict["evaluated_source_name"] or None) != (
        package.source_name or None
    ) or (verdict["evaluated_source_version"] or None) != (
        package.source_version or None
    )


def _target_reason(
    verdict: Dict[str, Any], package: Package, distro_id: str, release: str
) -> Optional[str]:
    """Why the advisory's current target no longer supports the verdict."""
    target = verdict["target"]
    if target is None:
        return "the advisory no longer carries the target the verdict used"
    if not _target_is_for_host(verdict, package, distro_id, release):
        return "the advisory's target is not for this host's release"
    if (target["fixed_version"] or None) != (verdict["required_version"] or None):
        return "the advisory's fixed version changed since the verdict"
    if target["arch"] and target["arch"] != (package.architecture or ""):
        return "the advisory's target is for a different architecture"
    # A source target is compared on the source version, which can change
    # (across the vendor's fix) while the binary identity stays the same.
    if target["package_kind"] == "source" and _source_build_changed(verdict, package):
        return "the verdict was made for a different source package version"
    return None


def _stale_reasons(
    verdict: Dict[str, Any], package: Package, distro_id: str, release: str
) -> List[str]:
    """Why a vendor verdict no longer describes this installed build, or ``[]``.

    A verdict decides only for the build it was made for, against the advisory's
    current statement for the host's release."""
    reasons = _build_reasons(verdict, package, distro_id, release)
    target = _target_reason(verdict, package, distro_id, release)
    if target is not None:
        reasons.append(target)
    return reasons


def _uncredible_result(
    entry: Dict[str, Any],
    identity: Dict[str, Any],
    ecosystem: Optional[str],
    installed: InstalledVersion,
) -> Dict[str, Any]:
    # Without a credible installed-package identity nothing about the record
    # can be said of this package: not a version range, and not a platform
    # or operating system exclusion either.
    outcome = evaluate_entry(entry, installed)
    return {
        "state": STATE_UNKNOWN,
        "reason": "no credible installed-package identity match: "
        + (
            "the record's package identity belongs to a language ecosystem"
            if ecosystem
            else "the product keyword matched but the record names no package identity"
        ),
        "identity": {**identity, "credible": False},
        "comparison": {**_trimmed(outcome.comparison), "would_be": outcome.state},
        "missing": [
            (
                f"the package identity belongs to {ecosystem}, not to a distribution package"
                if ecosystem
                else "only the product name matched; the record names no package or CPE identity"
            )
        ],
        "caveats": [],
        "scoped": False,
    }


def _host_scope(
    entry: Dict[str, Any], host_os: Tuple[str, str], arch: Optional[str]
) -> Tuple[Optional[bool], Optional[str], Optional[bool], Optional[str]]:
    """``(platform_ok, platform_note, os_applies, os_note)`` for the host."""
    distro_id, release = host_os
    platform_ok, platform_note = _platform_scope(entry, distro_id, release, arch)
    applies, os_note = _os_scope(entry, distro_id, release)
    if entry.get("incomplete"):
        # What was not stored might be the statement that covers this host, so
        # a platform or operating system list read from what was kept can
        # exclude nothing.
        why = (
            "the record's platform or operating system statements were not stored whole"
        )
        if platform_ok is False:
            platform_ok, platform_note = None, why
        if applies is False:
            applies, os_note = None, why
    return platform_ok, platform_note, applies, os_note


def _excluded_result(
    reason: Optional[str], identity: Dict[str, Any], comparison: Dict[str, Any]
) -> Dict[str, Any]:
    """An entry whose scope excludes this host."""
    return {
        "state": STATE_OUT_OF_RANGE,
        "reason": reason,
        "identity": {**identity, "credible": True},
        "comparison": comparison,
        "missing": [],
        "caveats": [],
        "scoped": False,
    }


def _evaluate_entry(
    entry: Dict[str, Any],
    kind: str,
    matched_on: str,
    matched_value: str,
    installed: InstalledVersion,
    host_os: Tuple[str, str],
    arch: Optional[str],
) -> Dict[str, Any]:
    identity = {
        "level": kind,
        "matched_on": matched_on,
        "matched_value": matched_value,
        "vendor": entry.get("vendor"),
        "product": entry.get("product"),
        "package_name": entry.get("package_name"),
        "collection_url": entry.get("collection_url"),
    }
    ecosystem = (
        _ecosystem(entry.get("collection_url")) if kind == "package_name" else None
    )
    if kind not in ("package_name", "cpe_product") or ecosystem:
        return _uncredible_result(entry, identity, ecosystem, installed)
    platform_ok, platform_note, applies, os_note = _host_scope(entry, host_os, arch)
    if platform_ok is False:
        return _excluded_result(
            platform_note, identity, {"platforms": entry.get("platforms")}
        )
    if applies is False:
        return _excluded_result(
            os_note, identity, {"operating_systems": entry.get("cpes")}
        )
    outcome = evaluate_entry(entry, installed)
    unchecked = [n for n in (platform_note, os_note) if n]
    state, reason, missing = outcome.state, outcome.reason, list(outcome.missing)
    if (platform_ok is None or applies is None) and state != STATE_UNKNOWN:
        state = STATE_UNKNOWN
        reason = unchecked[0]
    missing.extend(n for n in unchecked if n not in missing)
    return {
        "state": state,
        "reason": reason,
        "identity": {**identity, "credible": True},
        "comparison": _trimmed(outcome.comparison),
        "missing": missing,
        "caveats": list(outcome.caveats),
        # A statement scoped to this host's own operating system comes from the
        # distribution and outranks a generic upstream range in the same record.
        "scoped": bool(applies is True and _os_cpes(entry)),
    }


def _trimmed(comparison: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(comparison)
    statements = out.get("statements") or []
    if len(statements) > MAX_STATEMENT_EVIDENCE:
        out["statements"] = statements[:MAX_STATEMENT_EVIDENCE]
        out["statements_omitted"] = len(statements) - MAX_STATEMENT_EVIDENCE
    return out


def _combine(parts: List[Dict[str, Any]]) -> Dict[str, Any]:
    scoped = [
        p
        for p in parts
        if p.get("scoped") and p["state"] in (STATE_IN_RANGE, STATE_OUT_OF_RANGE)
    ]
    deciding = scoped or parts
    best = max(deciding, key=lambda p: _STATE_RANK[p["state"]])
    missing: List[str] = []
    caveats: List[str] = []
    for part in deciding:
        for item in part["missing"]:
            if item not in missing:
                missing.append(item)
        if part["state"] == best["state"]:
            for item in part.get("caveats") or []:
                if item not in caveats:
                    caveats.append(item)
    return {
        "state": best["state"],
        "reason": best["reason"],
        "entries": [
            {
                "state": p["state"],
                "reason": p["reason"],
                "identity": p["identity"],
                "comparison": p["comparison"],
                "scoped_to_host_os": bool(p.get("scoped")),
                "overridden_by_os_statement": p not in deciding,
            }
            for p in parts[:MAX_ENTRY_EVIDENCE]
        ],
        "missing": missing,
        "caveats": caveats,
    }


def _match_evidence(
    record: CveRecord,
    combined: Dict[str, Any],
    package: Package,
    verdicts: List[Dict[str, Any]],
    scheme: Optional[str],
    host_os: Tuple[str, str],
) -> Tuple[str, str, Dict[str, Any]]:
    state, reason = combined["state"], combined["reason"]
    caveats: List[str] = list(combined.get("caveats") or [])
    distribution: Optional[Dict[str, Any]] = None
    usable: List[Dict[str, Any]] = []
    stale: List[Dict[str, Any]] = []
    for verdict in verdicts:
        reasons = _stale_reasons(verdict, package, *host_os)
        if reasons:
            stale.append({**verdict, "stale_because": reasons})
        else:
            usable.append(verdict)
    if usable:
        distribution = {
            "verdicts": usable[:MAX_ENTRY_EVIDENCE],
            "authoritative": True,
            "upstream_state": state,
            "upstream_reason": combined["reason"],
        }
        if stale:
            distribution["stale_verdicts"] = stale[:MAX_ENTRY_EVIDENCE]
        state = STATE_SUPERSEDED
        reason = "a distribution verdict for this installed build takes precedence"
    else:
        if stale:
            distribution = {
                "authoritative": False,
                "stale_verdicts": stale[:MAX_ENTRY_EVIDENCE],
            }
            caveats.append(
                "a distribution verdict exists but was not made for this installed "
                "build or the advisory's current statement; it decides nothing"
            )
        if state == STATE_IN_RANGE and scheme in ("deb", "rpm"):
            caveats.append(
                "an upstream range does not account for fixes the distribution "
                "backported; no distribution verdict covers this build"
            )
    evidence = {
        "source": "cve_list_v5",
        "record": {
            "cve_id": record.cve_id,
            "revision": record.record_revision,
            "date_updated": _iso(record.date_updated),
            "observed_at": _iso(record.observed_at),
            "assigner": record.assigner,
            "origin": record.origin,
        },
        "entries": combined["entries"],
        "missing_evidence": combined["missing"],
        "caveats": caveats,
        "distribution": distribution,
        "installed": {
            "name": package.name,
            "version": package.installed_version,
            "arch": package.architecture,
            "source_name": package.source_name,
            "source_version": package.source_version,
            "epoch": package.epoch,
            "package_type": package.package_type,
            "family": scheme,
            "distro_id": host_os[0],
            "release": host_os[1],
        },
    }
    return state, reason, evidence


_HostKeys = Dict[str, List[Tuple[Package, str, str]]]
_Target = Tuple[int, str, str]


def _host_keys(packages: List[Package]) -> _HostKeys:
    """The product keywords the host's packages answer to, each with the package
    and which of its names produced it."""
    host_keys: _HostKeys = defaultdict(list)
    for package in packages:
        for key in _name_keys(package.name):
            host_keys[key].append((package, "name", package.name))
        if package.source_name and package.source_name != package.name:
            for key in _name_keys(package.source_name):
                host_keys[key].append((package, "source_name", package.source_name))
    return host_keys


def _nominations(
    db: Session, keys: Iterable[str]
) -> Dict[Tuple[int, int], Set[Tuple[str, str]]]:
    """``{(record id, affected index): {(key, key kind)}}`` for the keywords."""
    nominated: Dict[Tuple[int, int], Set[Tuple[str, str]]] = defaultdict(set)
    for chunk in _chunks(sorted(keys)):
        for record_id, key, kind, index in db.query(
            CveRecordProduct.record_id,
            CveRecordProduct.key,
            CveRecordProduct.key_kind,
            CveRecordProduct.affected_index,
        ).filter(CveRecordProduct.key.in_(chunk)):
            nominated[(record_id, index)].add((key, kind))
    return nominated


def _published_records(db: Session, record_ids: List[int]) -> Dict[int, CveRecord]:
    records: Dict[int, CveRecord] = {}
    for chunk in _chunks(record_ids):
        for record in db.query(CveRecord).filter(
            CveRecord.id.in_(chunk), CveRecord.state == "published"
        ):
            records[record.id] = record
    return records


def _best_matches(
    keyed: Set[Tuple[str, str]], host_keys: _HostKeys
) -> List[Tuple[Package, str, str, str]]:
    """``(package, key kind, matched on, value)``: the strongest identity by
    which each package was nominated for one affected entry."""
    best: Dict[int, Tuple[Tuple[int, int], Tuple[Package, str, str, str]]] = {}
    for key, kind in keyed:
        for package, matched_on, value in host_keys.get(key, []):
            # A name of the package itself outranks its source package's.
            rank = (_KIND_RANK[kind], 1 if matched_on == "name" else 0)
            current = best.get(package.id)
            if current is None or rank > current[0]:
                best[package.id] = (rank, (package, kind, matched_on, value))
    return [match for _rank, match in best.values()]


def _unrecorded_part(kind: str, matched_on: str, value: str) -> Dict[str, Any]:
    what = (
        "source package version" if matched_on == "source_name" else "installed version"
    )
    return {
        "state": STATE_UNKNOWN,
        "reason": f"the {what} is not recorded",
        "identity": {
            "level": kind,
            "matched_on": matched_on,
            "matched_value": value,
            "credible": False,
        },
        "comparison": {"compared_on": matched_on},
        "missing": [f"{what} not recorded; rescan the inventory"],
        "caveats": [],
    }


def _evaluate_match(
    entry: Dict[str, Any],
    match: Tuple[Package, str, str, str],
    host_os: Tuple[str, str],
) -> Dict[str, Any]:
    """What one affected entry says about one nominated package."""
    package, kind, matched_on, value = match
    # A source-package match is compared on the source version the inventory
    # observed, never on the binary package's own version.
    observed = (
        package.source_version
        if matched_on == "source_name"
        else package.installed_version
    )
    installed = InstalledVersion(
        version=observed or "",
        scheme=_host_scheme(host_os[0], package),
        epoch=package.epoch,
    )
    if not installed.version:
        return _unrecorded_part(kind, matched_on, value)
    part = _evaluate_entry(
        entry, kind, matched_on, value, installed, host_os, package.architecture
    )
    part["comparison"] = {
        **part["comparison"],
        "compared_on": matched_on,
        "compared_version": installed.version,
    }
    return part


def _evaluate_nominations(
    nominated: Dict[Tuple[int, int], Set[Tuple[str, str]]],
    records: Dict[int, CveRecord],
    host_keys: _HostKeys,
    host_os: Tuple[str, str],
) -> Tuple[Dict[_Target, List[Dict[str, Any]]], Dict[_Target, Package]]:
    """The evaluated parts and the package of each ``(record, name, arch)``."""
    per_target: Dict[_Target, List[Dict[str, Any]]] = defaultdict(list)
    targets: Dict[_Target, Package] = {}
    for (record_id, index), keyed in sorted(nominated.items()):
        record = records.get(record_id)
        affected = (record.affected or []) if record else []
        if record is None or index >= len(affected):
            continue
        for match in _best_matches(keyed, host_keys):
            package = match[0]
            target = (record_id, package.name, package.architecture or "")
            per_target[target].append(_evaluate_match(affected[index], match, host_os))
            targets[target] = package
    return per_target, targets


def _desired_matches(
    db: Session, system_id: int
) -> Tuple[Dict[Tuple[int, str, str], Dict[str, Any]], bool]:
    packages = db.query(Package).filter(Package.system_id == system_id).all()
    if not packages or db.query(CveRecord.id).first() is None:
        return {}, False
    facts = db.query(HostFacts).filter(HostFacts.system_id == system_id).one_or_none()
    distro_id = (facts.distro_id_facts if facts else None) or ""
    host_os = (distro_id, (facts.distro_release if facts else None) or "")

    host_keys = _host_keys(packages)
    nominated = _nominations(db, host_keys)
    if not nominated:
        return {}, False
    records = _published_records(db, sorted({rid for rid, _ in nominated}))

    verdict_map = _verdicts(db, system_id)
    per_target, targets = _evaluate_nominations(nominated, records, host_keys, host_os)

    desired: Dict[_Target, Dict[str, Any]] = {}
    truncated = False
    for target in sorted(per_target):
        if len(desired) >= MAX_MATCHES_PER_HOST:
            truncated = True
            break
        record = records[target[0]]
        package = targets[target]
        state, reason, evidence = _match_evidence(
            record,
            _combine(per_target[target]),
            package,
            verdict_map.get((record.cve_id, package.name), []),
            _host_scheme(distro_id, package),
            host_os,
        )
        desired[target] = {
            "installed_version": package.installed_version,
            "state": state,
            "reason": reason[:255],
            "evidence": evidence,
            "record_revision": record.record_revision,
        }
    return desired, truncated


def recompute_host_cve_matches(
    db: Session, system_id: int, *, now: Optional[datetime] = None
) -> CveMatchResult:
    """Replace one host's CVE matches with what the stored records say now.

    Reads only stored data. Rows whose content did not change are left alone, so
    their evaluation time keeps meaning "last changed"."""
    now = now or datetime.utcnow()
    # The host's computations are serialized, so a slower, older evaluation can
    # never commit over a newer one.
    lock_host_assessment(db, system_id)
    desired, truncated = _desired_matches(db, system_id)
    existing = {
        (m.record_id, m.package_name, m.package_arch or ""): m
        for m in db.query(CveHostMatch).filter(CveHostMatch.system_id == system_id)
    }
    result = CveMatchResult(
        system_id=system_id,
        counts={s: 0 for s in VALID_MATCH_STATES},
        truncated=truncated,
    )
    for key, row in existing.items():
        if key not in desired:
            db.delete(row)
            result.rows_removed += 1
    for key, want in desired.items():
        result.counts[want["state"]] += 1
        row = existing.get(key)
        if row is None:
            db.add(
                CveHostMatch(
                    system_id=system_id,
                    record_id=key[0],
                    package_name=key[1],
                    package_arch=key[2],
                    evaluated_at=now,
                    **want,
                )
            )
            result.rows_added += 1
            continue
        if (
            row.state != want["state"]
            or row.reason != want["reason"]
            or row.installed_version != want["installed_version"]
            or row.record_revision != want["record_revision"]
            or row.evidence != want["evidence"]
        ):
            for field, value in want.items():
                setattr(row, field, value)
            row.evaluated_at = now
            result.rows_updated += 1
    db.commit()
    return result


# -- reading --------------------------------------------------------------------


def record_to_dict(record: CveRecord, *, detail: bool = False) -> Dict[str, Any]:
    out = {
        "cve_id": record.cve_id,
        "state": record.state,
        "record_revision": record.record_revision,
        "assigner": record.assigner,
        "title": record.title,
        "date_published": _iso(record.date_published),
        "date_updated": _iso(record.date_updated),
        "date_rejected": _iso(record.date_rejected),
        "rejected_reason": record.rejected_reason,
        "replaced_by": list(record.replaced_by or []),
        "aliases": list(record.aliases or []),
        "origin": record.origin,
        "observed_at": _iso(record.observed_at),
    }
    if detail:
        out["description"] = record.description
        out["affected"] = record.affected or []
    return out


def list_host_matches(
    db: Session,
    system_id: int,
    *,
    state: Optional[str] = None,
    limit: int = 200,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    """The host's CVE matches with their record, ordered for review. A match
    evaluated against an older revision of its record, or whose record has since
    been rejected, is marked pending reassessment."""
    query = (
        db.query(CveHostMatch, CveRecord)
        .join(CveRecord, CveRecord.id == CveHostMatch.record_id)
        .filter(CveHostMatch.system_id == system_id)
    )
    if state is not None:
        query = query.filter(CveHostMatch.state == state)
    rows = (
        query.order_by(CveRecord.cve_id.asc(), CveHostMatch.package_name.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    out = []
    for match, record in rows:
        pending = None
        if record.state != "published":
            pending = "the record has been rejected"
        elif (match.record_revision or None) != (record.record_revision or None):
            pending = "the record was corrected after this evaluation"
        out.append(
            {
                "id": match.id,
                "system_id": match.system_id,
                "cve_id": record.cve_id,
                "package_name": match.package_name,
                "package_arch": match.package_arch or None,
                "installed_version": match.installed_version,
                "state": match.state,
                "reason": match.reason,
                "evidence": match.evidence,
                "record_revision": match.record_revision,
                "evaluated_at": match.evaluated_at,
                "pending_reassessment": pending,
                "record": record_to_dict(record),
            }
        )
    return out


def count_host_matches(db: Session, system_id: int) -> Dict[str, int]:
    from sqlalchemy import func

    counts = {s: 0 for s in VALID_MATCH_STATES}
    for state, count in (
        db.query(CveHostMatch.state, func.count(CveHostMatch.id))
        .filter(CveHostMatch.system_id == system_id)
        .group_by(CveHostMatch.state)
    ):
        counts[state] = count
    return counts


def record_counts(db: Session) -> Dict[str, int]:
    from sqlalchemy import func

    counts = {"published": 0, "rejected": 0}
    for state, count in db.query(CveRecord.state, func.count(CveRecord.id)).group_by(
        CveRecord.state
    ):
        counts[state] = count
    return counts
