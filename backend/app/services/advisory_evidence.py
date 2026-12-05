"""Host release, version and repository evidence shared by advisory readers.

Assessment, the CVE record evaluation and the findings view all judge a host
with these rules, so they cannot disagree. A leaf module: it depends only on the
models and the version comparator, never on a service that consumes it.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy.orm import Session

from ..db.models import (
    Package,
    PackageUpdate,
    PatchAdvisory,
    PatchAdvisoryFixedPackage,
    PatchAdvisoryHostApplicability,
    PatchAdvisoryHostAssessment,
    System,
)
from .package_version_compare import (
    SCHEME_DEB,
    SCHEME_RPM,
    InvalidPackageVersion,
    compare_versions,
)

# Applicability state vocabulary (mirrors the DB CHECK constraint).
APPLICABILITY_STATE_APPLICABLE = "applicable"
APPLICABILITY_STATE_FIXED = "fixed"
APPLICABILITY_STATE_NOT_APPLICABLE = "not_applicable"
APPLICABILITY_STATE_UNKNOWN = "unknown"

VALID_APPLICABILITY_STATES = {
    APPLICABILITY_STATE_APPLICABLE,
    APPLICABILITY_STATE_FIXED,
    APPLICABILITY_STATE_NOT_APPLICABLE,
    APPLICABILITY_STATE_UNKNOWN,
}

# Distro release alias map: native sources use either codenames
# (Ubuntu USN: ``jammy``/``noble``; Debian DSA: ``bookworm``) or
# version numbers (Ubuntu host facts: ``22.04``; Debian host facts:
# ``12``). The resolver matches a fixed-package target's release
# against a host's release if either string appears in the other's
# alias set. RHEL major-version matching is handled separately
# (``9.3`` host vs ``9`` source) because RHEL releases use a
# major.minor scheme.
RELEASE_ALIASES: Dict[Tuple[str, str], Set[str]] = {
    # Ubuntu codename <-> version
    ("ubuntu", "16.04"): {"16.04", "xenial"},
    ("ubuntu", "xenial"): {"16.04", "xenial"},
    ("ubuntu", "18.04"): {"18.04", "bionic"},
    ("ubuntu", "bionic"): {"18.04", "bionic"},
    ("ubuntu", "20.04"): {"20.04", "focal"},
    ("ubuntu", "focal"): {"20.04", "focal"},
    ("ubuntu", "22.04"): {"22.04", "jammy"},
    ("ubuntu", "jammy"): {"22.04", "jammy"},
    ("ubuntu", "24.04"): {"24.04", "noble"},
    ("ubuntu", "noble"): {"24.04", "noble"},
    ("ubuntu", "25.04"): {"25.04", "plucky"},
    ("ubuntu", "plucky"): {"25.04", "plucky"},
    ("ubuntu", "25.10"): {"25.10", "questing"},
    ("ubuntu", "questing"): {"25.10", "questing"},
    ("ubuntu", "26.04"): {"26.04", "resolute"},
    ("ubuntu", "resolute"): {"26.04", "resolute"},
    # Debian codename <-> version
    ("debian", "10"): {"10", "buster"},
    ("debian", "buster"): {"10", "buster"},
    ("debian", "11"): {"11", "bullseye"},
    ("debian", "bullseye"): {"11", "bullseye"},
    ("debian", "12"): {"12", "bookworm"},
    ("debian", "bookworm"): {"12", "bookworm"},
    ("debian", "13"): {"13", "trixie"},
    ("debian", "trixie"): {"13", "trixie"},
    ("debian", "14"): {"14", "forky"},
    ("debian", "forky"): {"14", "forky"},
}


def release_matches(distro_id: str, host_release: str, source_release: str) -> bool:
    """Decide whether a host release equates to a source release for
    advisory applicability.

    * Exact string equality always matches.
    * For ``ubuntu``/``debian`` the bidirectional codename<->version map
      makes ``jammy`` equivalent to ``22.04``, ``bookworm`` equivalent
      to ``12``, etc.
    * For ``rhel`` the leading major-version segment is compared
      (``9.3`` host equates to ``9`` source).
    * Unknown distro_ids fall back to exact equality.
    """
    if not host_release or not source_release:
        return False
    if host_release == source_release:
        return True
    aliases = RELEASE_ALIASES.get((distro_id, host_release))
    if aliases and source_release in aliases:
        return True
    aliases = RELEASE_ALIASES.get((distro_id, source_release))
    if aliases and host_release in aliases:
        return True
    if distro_id == "rhel":
        host_major = host_release.split(".", 1)[0]
        source_major = source_release.split(".", 1)[0]
        if host_major and host_major == source_major:
            return True
    return False


_VERSION_TOKEN_RE = re.compile(r"\d+")


def _parse_version_segments(version: str) -> Optional[Tuple[int, List[int]]]:
    """Return ``(epoch, [int_segments])`` or ``None`` if unparseable."""
    if not version or not isinstance(version, str):
        return None
    epoch_part, _, rest = version.partition(":")
    if rest:
        try:
            epoch = int(epoch_part)
        except ValueError:
            return None
        body = rest
    else:
        epoch = 0
        body = epoch_part
    tokens = _VERSION_TOKEN_RE.findall(body)
    if not tokens:
        return None
    try:
        segments = [int(t) for t in tokens]
    except ValueError:  # pragma: no cover - regex guarantees digits
        return None
    return epoch, segments


def compare_numeric_segments(a: str, b: str) -> Optional[int]:
    """Return -1/0/1 (a vs b), or None when either side is unparseable.

    Pads the shorter segment list with zeros so ``3.0.2`` and
    ``3.0.2.0`` compare equal.
    """
    parsed_a = _parse_version_segments(a)
    parsed_b = _parse_version_segments(b)
    if parsed_a is None or parsed_b is None:
        return None
    epoch_a, segs_a = parsed_a
    epoch_b, segs_b = parsed_b
    if epoch_a != epoch_b:
        return -1 if epoch_a < epoch_b else 1
    width = max(len(segs_a), len(segs_b))
    padded_a = segs_a + [0] * (width - len(segs_a))
    padded_b = segs_b + [0] * (width - len(segs_b))
    if padded_a < padded_b:
        return -1
    if padded_a > padded_b:
        return 1
    return 0


_DEB_DISTROS = {"ubuntu", "debian"}

_RPM_DISTROS = {
    "rhel",
    "centos",
    "rocky",
    "almalinux",
    "alma",
    "fedora",
    "ol",
    "oracle",
    "amzn",
}

# A repository observation older than this is treated as unknown rather than as
# evidence that a candidate is, or is not, available.
REPOSITORY_OBSERVATION_MAX_AGE = timedelta(hours=72)

REASON_NO_FIX = "no published fix"
REASON_VERSION_FAILED = "version compare failed"
REASON_INSTALLED_MISSING = "installed_version missing"
REASON_NOT_INSTALLED = "package not installed"

_EPOCH_PREFIX = re.compile(r"^\d+:")


def scheme_for(distro_id: str, package_type: Optional[str]) -> Optional[str]:
    if distro_id in _DEB_DISTROS:
        return SCHEME_DEB
    if distro_id in _RPM_DISTROS:
        return SCHEME_RPM
    return {"deb": SCHEME_DEB, "rpm": SCHEME_RPM}.get(package_type or "")


def compare_native(scheme: Optional[str], left: str, right: str) -> Optional[int]:
    """Order two versions under the distro's own grammar; ``None`` when either
    side does not parse. Without a known scheme the legacy numeric heuristic is
    used so unrecognized distributions keep their previous behavior."""
    if scheme is None:
        return compare_numeric_segments(left, right)
    try:
        return compare_versions(scheme, left, right)
    except InvalidPackageVersion:
        return None


def installed_revision(
    scheme: Optional[str],
    package: Package,
    target: PatchAdvisoryFixedPackage,
) -> Tuple[Optional[str], Optional[str]]:
    """The installed revision to compare with ``target`` or a reason it cannot
    be established.

    * Source targets compare the recorded source version; a package whose
      source mapping was never collected is unknown, not guessed.
    * RPM revisions include the epoch. A fix that states an epoch cannot be
      compared with an installed package whose epoch was never recorded.
    """
    if target.package_kind == "source":
        if package.source_name is None:
            return None, "source package mapping not recorded; rescan inventory"
        version = package.source_version or package.installed_version
    else:
        version = package.installed_version
    if not version:
        return None, REASON_INSTALLED_MISSING
    if scheme == SCHEME_RPM:
        fixed_has_epoch = bool(
            target.fixed_version and _EPOCH_PREFIX.match(target.fixed_version)
        )
        if fixed_has_epoch:
            if package.epoch is None:
                return None, "installed epoch not recorded; rescan inventory"
            return f"{package.epoch}:{version}", None
    return version, None


def _release_matches_alias(
    distro_id: str, host_release: str, source_release: str
) -> bool:
    aliases = RELEASE_ALIASES.get((distro_id, host_release))
    if aliases and source_release in aliases:
        return True
    aliases = RELEASE_ALIASES.get((distro_id, source_release))
    return bool(aliases and host_release in aliases)


def release_affirmative(distro_id: str, host_release: str, target_release: str) -> bool:
    """Whether a target's release is an affirmative match for the host.

    An exact or aliased release is. For RHEL the minor release must be the same
    stream: a fix published for ``9.4`` says nothing about a ``9.2`` host, and a
    host that reports only ``9`` cannot be matched to a minor stream. A target
    with no minor (an operator import for the major release) applies to every
    minor of that major.
    """
    if not host_release or not target_release:
        return False
    if host_release == target_release or _release_matches_alias(
        distro_id, host_release, target_release
    ):
        return True
    if distro_id == "rhel":
        host_major = host_release.partition(".")[0]
        target_major, _, target_minor = target_release.partition(".")
        return host_major == target_major and not target_minor
    return False


def host_release_matches(
    distro_id: str, host_release: str, target_release: str
) -> bool:
    """Whether a host on ``host_release`` is affirmatively matched by a catalog
    target for ``target_release``: the rule assessment itself applies."""
    return release_affirmative(distro_id, host_release, target_release)


def release_rank(distro_id: str, host_release: str, target_release: str) -> int:
    """Exact (or aliased) release first, then a major-only operator target."""
    if target_release == host_release or _release_matches_alias(
        distro_id, host_release, target_release
    ):
        return 0
    return 1


def catalog_coverage(db: Session) -> Set[Tuple[str, str]]:
    """Every ``(distro_id, release)`` that has an active target in the catalog."""
    return {
        (row[0], row[1])
        for row in db.query(
            PatchAdvisoryFixedPackage.distro_id,
            PatchAdvisoryFixedPackage.distro_release,
        )
        .join(PatchAdvisory, PatchAdvisory.id == PatchAdvisoryFixedPackage.advisory_id)
        .filter(PatchAdvisory.withdrawn_at.is_(None))
        .distinct()
    }


ELIGIBILITY_ELIGIBLE = "eligible"
ELIGIBILITY_AWAITING_VENDOR_FIX = "awaiting_vendor_fix"
ELIGIBILITY_REPOSITORY_BEHIND = "repository_behind"
ELIGIBILITY_REPOSITORY_UNKNOWN = "repository_unknown"
ELIGIBILITY_NOT_NEEDED = "not_needed"
ELIGIBILITY_NOT_APPLICABLE = "not_applicable"
ELIGIBILITY_UNKNOWN = "unknown"
ELIGIBILITY_PENDING_REASSESSMENT = "pending_reassessment"


def iso_utc(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


def repository_observation(
    system: System, now: datetime
) -> Tuple[str, Optional[str], Optional[datetime]]:
    """``(state, reason, observed_at)`` for the host's available-updates
    listing. Only a fresh, recent listing can say what the repositories
    offer; anything else is unknown, never an assumed absence."""
    state = system.update_listing_state
    observed = system.update_listing_observed_at
    if state is None or observed is None:
        return "unknown", "no repository observation recorded", observed
    if state != "fresh":
        return "unknown", f"latest repository listing was {state}", observed
    if now - observed > REPOSITORY_OBSERVATION_MAX_AGE:
        hours = int(REPOSITORY_OBSERVATION_MAX_AGE.total_seconds() // 3600)
        return "unknown", f"repository observation is older than {hours}h", observed
    return "observed", None, observed


def eligibility(
    row: PatchAdvisoryHostApplicability,
    scheme: Optional[str],
    repo: Dict[str, Any],
) -> str:
    if row.state == APPLICABILITY_STATE_FIXED:
        return ELIGIBILITY_NOT_NEEDED
    if row.state == APPLICABILITY_STATE_NOT_APPLICABLE:
        return ELIGIBILITY_NOT_APPLICABLE
    if row.state != APPLICABILITY_STATE_APPLICABLE:
        return ELIGIBILITY_UNKNOWN
    if row.required_version is None:
        return ELIGIBILITY_AWAITING_VENDOR_FIX
    if repo["state"] == "unknown":
        return ELIGIBILITY_REPOSITORY_UNKNOWN
    candidate = repo.get("candidate_version")
    if not candidate:
        return ELIGIBILITY_REPOSITORY_BEHIND
    left, right = candidate, row.required_version
    if scheme == SCHEME_RPM:
        epoch = repo.get("candidate_epoch")
        if _EPOCH_PREFIX.match(right):
            # The candidate's own epoch decides; it is never borrowed from the
            # installed package, so an unreported epoch cannot be compared.
            if epoch is None:
                return ELIGIBILITY_REPOSITORY_UNKNOWN
            left = f"{epoch}:{left}"
        elif _EPOCH_PREFIX.match(left):
            left = _EPOCH_PREFIX.sub("", left, count=1)
    result = compare_native(scheme, left, right)
    if result is None:
        return ELIGIBILITY_REPOSITORY_UNKNOWN
    return ELIGIBILITY_ELIGIBLE if result >= 0 else ELIGIBILITY_REPOSITORY_BEHIND


def candidate_evidence(
    repo_state: str,
    repo_reason: Optional[str],
    repo_observed: Optional[datetime],
    update: Optional[PackageUpdate],
) -> Dict[str, Any]:
    """The repository section for one installed package.

    A candidate row counts only when the listing that produced it was verified
    (``fresh``). A row left by a partial or cached scan, or by a scan that could
    not vouch for it, is unknown rather than evidence either way.
    """
    out: Dict[str, Any] = {
        "state": repo_state,
        "reason": repo_reason,
        "observed_at": iso_utc(repo_observed),
        "candidate_version": None,
        "candidate_epoch": None,
        "candidate_arch": None,
        "update_type": None,
        "source": None,
    }
    if repo_state != "observed":
        return out
    if update is None:
        out["state"] = "none"
        return out
    out["source"] = update.source
    out["observed_at"] = iso_utc(update.observed_at) or out["observed_at"]
    if update.listing_state != "fresh":
        out["state"] = "unknown"
        out["reason"] = (
            "the candidate came from a listing that was "
            f"{update.listing_state or 'not verified'}"
        )
        return out
    out.update(
        state="candidate",
        candidate_version=update.available_version,
        candidate_epoch=update.available_epoch,
        candidate_arch=update.available_arch,
        update_type=update.update_type,
    )
    return out


def vendor_observation_times(
    db: Session, advisory_ids: Set[int]
) -> Dict[int, Optional[datetime]]:
    """When the vendor data behind each advisory was last observed.

    A publisher advisory carries its own time: when a refresh that read its
    statement committed it. That is not the feed's source-wide freshness, so a
    partial incremental run that failed later still dates the statements it did
    commit, and a later batch for other documents leaves it alone. An operator
    import was observed when it was imported. An advisory no refresh has
    committed has no observation time.
    """
    if not advisory_ids:
        return {}
    out: Dict[int, Optional[datetime]] = {}
    for adv in db.query(
        PatchAdvisory.id,
        PatchAdvisory.origin,
        PatchAdvisory.vendor_observed_at,
        PatchAdvisory.updated_at,
    ).filter(PatchAdvisory.id.in_(advisory_ids)):
        out[adv.id] = adv.vendor_observed_at if adv.origin == "feed" else adv.updated_at
    return out


def assessed_system_ids(db: Session, host_ids: Set[int]) -> Set[int]:
    """The hosts among ``host_ids`` that count as assessed.

    Coverage is read from the catalog as it is now, so a release whose last
    target was withdrawn stops counting at once, without waiting for every host
    to be reassessed. Assessed means a completed assessment, made from a
    completed package inventory, that found the catalog covering the host's
    release, and that the catalog still covers. A host with only facts, one whose
    assessment was made while its release was uncovered (even if the recompute
    that would refresh it is still queued) and one never inventoried are not
    counted.
    """
    if not host_ids:
        return set()
    covered_pairs = catalog_coverage(db)
    return {
        row.system_id
        for row in db.query(
            PatchAdvisoryHostAssessment.system_id,
            PatchAdvisoryHostAssessment.distro_id,
            PatchAdvisoryHostAssessment.release,
        ).filter(
            PatchAdvisoryHostAssessment.system_id.in_(host_ids),
            PatchAdvisoryHostAssessment.covered.is_(True),
            PatchAdvisoryHostAssessment.inventory_at.isnot(None),
        )
        if row.distro_id
        and row.release
        and any(
            distro == row.distro_id
            and release_affirmative(row.distro_id, row.release, target_release)
            for distro, target_release in covered_pairs
        )
    }
