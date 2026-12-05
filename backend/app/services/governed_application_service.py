"""Evidence and records shared by product assessors of mapped applications.

An assessor adds what the generic mapping checks cannot know about one product:
which releases are official, what its vendor says is fixed and which read-only
host checks prove an update is safe and took effect. The parts that do not depend
on the product live here:

* the vocabulary of routes, fix states, prerequisite and topology states;
* the declared topology, installation coverage and free space facts;
* what the package manager reports as installed, and when the inventory may
  stand in for it;
* recovery archive and disk judgements over read-only host output;
* the governed installation record. dpkg keeps no source for an installed
  package, so the only positive evidence for an APT package is Praxis's own
  successful run of the exact approved revision, confirmed live, still standing
  at every later read and withdrawn durably once a scan sees the host leave it;
* the deployment lookup and the audited verification record.

``GovernedApplication`` binds the record keeping to one mapping. The product
supplies the single judgement that differs: what one of its runs can vouch for
(``run_claim``). Nothing here connects to a host.
"""

from __future__ import annotations

import json
import re
import shlex
from datetime import datetime, timedelta
from typing import (
    Any,
    Callable,
    Dict,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..db.models import (
    AuditEvent,
    HostFacts,
    Package,
    PackageAcquisitionRevocation,
    PackageHistory,
    PatchUpdateExecutionHost,
    PatchUpdateExecutionHostPackage,
    PatchUpdatePlanSelectedPackage,
    System,
)
from ..db.session import SessionLocal
from . import application_mapping_service as mappings
from . import update_origin_service as origins
from .audit_event_service import emit

# The installed origin of an APT package is recorded only through a governed
# exact install whose own execution record, plan snapshot and a fresh live
# observation all agree. It is a separate kind from the package manager's own
# history (``dnf_from_repo``) and is not read as generic origin history.
ACQUISITION_EVIDENCE = "governed_install"

# Fix states.
FIX_OFFERED = "fix_offered"
REPOSITORY_LAG = "repository_lag"
NO_BRANCH_FIX = "no_branch_fix"
NO_VENDOR_FINDING = "no_vendor_finding"
INSUFFICIENT = "insufficient_evidence"

# Routes.
ROUTE_PACKAGE = "package_update"
ROUTE_GUIDED = "guided_upgrade"
ROUTE_BLOCKED = "blocked"
ROUTE_NONE = "none"

# Topology states.
TOPOLOGY_SINGLE = "single_node_declared"
TOPOLOGY_MULTI = "multi_node_declared"
TOPOLOGY_CONFLICT = "conflicting_declarations"
TOPOLOGY_UNKNOWN = "unknown"

# Prerequisite statuses.
MET = "met"
UNMET = "unmet"
UNKNOWN = "unknown"
AT_DISPATCH = "checked_before_install"

# Blocker codes shared with the generic discovery vocabulary.
CODE_NOT_QUALIFIED = "not_qualified"
CODE_PROBE_FAILED = "probe_failed"

VERIFICATION_ACTION = "third_party_application.verification_recorded"
HOST_CHECK_ACTION = "third_party_application.host_check_recorded"

# Host check states.
HOST_CHECK_REQUIRED = "required"
HOST_CHECK_PASSED = "passed"
HOST_CHECK_FAILED = "failed"
HOST_CHECK_UNKNOWN = "unknown"

# A tar is written after the time in its name, never before it, and a backup of a
# large instance can take hours.
MAX_ARCHIVE_WRITE_SECONDS = 12 * 3600

_INSTALLATION_LABELS = {
    "container": "Container image installations are not observed",
    "helm": "Helm chart installations are not observed",
    "source": "Source installations are not observed",
    "binary_archive": "Binary archive installations are not observed",
}


_SAFE_PATH = re.compile(r"^/[A-Za-z0-9_./-]{1,200}$")


_LOCAL_URL = re.compile(r"^http://127\.0\.0\.1(:\d{1,5})?/[A-Za-z0-9_./-]{1,100}$")


# -- coverage, provenance and declarations ---------------------------------------


def coverage(doc: Dict[str, Any]) -> Dict[str, Any]:
    """What the package inventory can and cannot see. An installation type that
    leaves no package behind is unknown, not absent."""
    types = doc["installation_types"]
    return {
        "observed": list(types["supported"]),
        "unknown": [
            {
                "type": kind,
                "status": "unknown",
                "reason": _INSTALLATION_LABELS.get(
                    kind, f"{kind} installations are not observed"
                ),
            }
            for kind in types["unsupported"]
        ],
    }


def repo_matches(manager: str, repo: Optional[str], base: str) -> bool:
    if not repo:
        return False
    text = repo.rstrip("/").lower()
    base = base.rstrip("/").lower()
    if manager == "apt":
        return text == base or text.startswith(base + "/")
    return text == base


def sources(upd: Any) -> List[Tuple[str, Optional[str]]]:
    """Every ``(repository, channel)`` recorded as offering a candidate."""
    listed = [
        (s.get("repo"), s.get("channel"))
        for s in (upd.origin_sources or [])
        if s.get("repo")
    ]
    if listed:
        return listed
    return [(upd.origin_repo, upd.origin_channel)] if upd.origin_repo else []


def recorded_origin(
    pkg: Package, acquisition: Optional[Dict[str, Any]]
) -> Tuple[Optional[str], Optional[str], Optional[Dict[str, Any]]]:
    """``(repository, evidence, problem)`` for the installed package. The
    repository is set only when the package manager, or a governed installation
    that still holds, recorded it for exactly the installed identity; otherwise
    ``problem`` is the unknown verdict to report."""

    def unknown(reason: str) -> Tuple[None, None, Dict[str, Any]]:
        return (
            None,
            None,
            {
                "status": "unknown",
                "repository": None,
                "evidence": None,
                "reason": reason,
            },
        )

    repo = pkg.install_origin_repo
    identity = origins.package_identity(
        pkg.package_type, pkg.epoch, pkg.installed_version, pkg.architecture
    )
    evidence = pkg.install_origin_evidence
    if evidence == ACQUISITION_EVIDENCE:
        # Praxis's own record of a governed install, not the package manager's
        # history, so it counts only while the execution it was made from still
        # stands and the installed observation is fresh.
        if acquisition is None or acquisition.get("status") != "ok":
            why = (acquisition or {}).get("reason") or "it was not re-checked"
            return unknown(
                f"the record of the governed installation no longer holds: {why}"
            )
        if acquisition.get("repository") != repo:
            return unknown(
                "the record of the governed installation names a different "
                "repository than the execution it came from"
            )
    elif evidence != "dnf_from_repo":
        repo = None
    if not repo or identity is None or pkg.install_origin_identity != identity:
        return unknown(
            "neither the package manager nor a governed installation recorded "
            "where the installed revision came from"
        )
    return repo, evidence, None


def topology(system: Optional[System], cfg: Dict[str, Any]) -> Dict[str, Any]:
    """The operator's declaration of the installation's shape. Praxis sees
    packages, not roles, so a single-node installation is only ever declared;
    the host is then asked, before the install, whether it runs every role."""
    spec = cfg.get("topology") or {}
    names = {t.name for t in (system.tags if system is not None else [])}
    single = spec.get("single_node_tag") in names
    multi = spec.get("multi_node_tag") in names
    if single and multi:
        state, why = (
            TOPOLOGY_CONFLICT,
            "the host carries both the single-node and the multi-node declaration",
        )
    elif multi:
        state, why = (
            TOPOLOGY_MULTI,
            "the host is declared part of a multi-node installation",
        )
    elif single:
        state, why = TOPOLOGY_SINGLE, "the host is declared a single-node installation"
    else:
        state, why = (
            TOPOLOGY_UNKNOWN,
            "no declaration says whether this installation is single-node; "
            f"tag the host {spec.get('single_node_tag')!r} after confirming it",
        )
    return {"state": state, "detail": why}


def _filesystem_for(
    disks: Sequence[Dict[str, Any]], path: str
) -> Optional[Dict[str, Any]]:
    """The known filesystem with the longest mount point that holds ``path``."""
    best = None
    for disk in disks:
        mount = str(disk.get("mountpoint") or "")
        if (
            path == mount or path.startswith(mount.rstrip("/") + "/") or mount == "/"
        ) and (best is None or len(mount) > len(str(best.get("mountpoint")))):
            best = disk
    return best


def free_space(db: Session, system_id: int, cfg: Dict[str, Any]) -> Dict[str, Any]:
    spec = cfg.get("prerequisites") or {}
    need = int(spec.get("min_free_bytes") or 0)
    facts = db.query(HostFacts).filter(HostFacts.system_id == system_id).first()
    disks = facts.disks if facts is not None else None
    base = {"id": "free_space", "label": "Free disk space"}
    if not disks:
        return {
            **base,
            "status": UNKNOWN,
            "detail": "no disk facts have been collected",
        }
    worst: Optional[int] = None
    for path in spec.get("free_space_paths") or []:
        best = _filesystem_for(disks, path)
        if best is None:
            return {
                **base,
                "status": UNKNOWN,
                "detail": f"no filesystem is known for {path}",
            }
        free = int(best.get("free_bytes") or 0)
        worst = free if worst is None else min(worst, free)
    if worst is None:
        return {**base, "status": UNKNOWN, "detail": "no paths are configured"}
    gib = need / 1024**3
    if worst < need:
        return {
            **base,
            "status": UNMET,
            "detail": f"{worst} bytes free, below the {gib:.0f} GiB Praxis requires",
        }
    return {**base, "status": MET, "detail": f"{worst} bytes free"}


def snapshot(assessment: Dict[str, Any]) -> Dict[str, Any]:
    """The part of an assessment approval records, so dispatch can tell that the
    basis changed."""
    return {
        "route": assessment["route"],
        "topology": assessment["topology"]["state"],
        "fixed_version": assessment["versions"]["fixed"],
        "fix_state": assessment["vendor"]["state"],
    }


def changed_since(
    recorded: Optional[Dict[str, Any]], current: Dict[str, Any]
) -> List[Dict[str, str]]:
    """Blockers when what approval relied on no longer holds."""
    if not recorded:
        return []
    now = snapshot(current)
    out = []
    if recorded.get("topology") != now["topology"]:
        out.append(
            {
                "code": CODE_NOT_QUALIFIED,
                "message": "the declared topology changed since the update was approved",
            }
        )
    if current["route"] != ROUTE_PACKAGE:
        out.append(
            {
                "code": CODE_NOT_QUALIFIED,
                "message": "the update is no longer a package update for this installation",
            }
        )
    return out


# -- read-only host output ---------------------------------------------------


def safe_path(value: Any, what: str) -> str:
    text = str(value or "")
    if not _SAFE_PATH.match(text):
        raise ValueError(f"{what} is not a safe absolute path")
    return text


def sh(script: str) -> List[str]:
    return ["sh", "-c", script]


def local_url(value: Any) -> str:
    text = str(value or "")
    if not _LOCAL_URL.match(text):
        raise ValueError("the runtime identity URL must be a local http address")
    return text


def fail(code: str, message: str) -> Dict[str, str]:
    return {"code": code, "message": message}


def sections(text: str) -> Dict[str, List[str]]:
    found: Dict[str, List[str]] = {}
    current = None
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("PRAXIS_"):
            current = line
            found.setdefault(current, [])
        elif current and line:
            found[current].append(line)
    return found


def newest(values: Sequence[str]) -> Optional[float]:
    nums = []
    for v in values:
        try:
            nums.append(float(v))
        except ValueError:
            continue
    return max(nums) if nums else None


def archives(lines: Sequence[str]) -> List[Tuple[float, int, str]]:
    found = []
    for line in lines:
        parts = line.split(None, 2)
        if len(parts) != 3:
            continue
        try:
            found.append((float(parts[0]), int(parts[1]), parts[2]))
        except ValueError:
            continue
    return found


def recovery_problem(  # pylint: disable=too-many-arguments
    label: str,
    found: Sequence[Tuple[float, int, str]],
    pattern: "re.Pattern[str]",
    *,
    now: float,
    max_age: float,
    skew: float,
    compatible: Optional[Callable[["re.Match[str]"], bool]] = None,
    naming: str = "the expected naming",
) -> Optional[str]:
    """Why no archive proves recovery readiness, or None when one does. An
    archive counts only if it is a nonempty regular file with the expected
    naming, written when its name says (not in the future), recent enough and,
    where ``compatible`` is given, taken from what is installed now."""
    if not found:
        return (
            f"no nonempty regular {label} archive was found in the default location; "
            "create one and keep a copy off the host"
        )
    seen = set()
    for mtime, size, name in found:
        match = pattern.match(name)
        if size <= 0:
            seen.add("empty")
            continue
        if match is None:
            seen.add("name")
            continue
        stamp = int(match.group("ts"))
        if (
            mtime > now + skew
            or stamp > now + skew
            or not stamp - skew <= mtime <= stamp + MAX_ARCHIVE_WRITE_SECONDS
        ):
            seen.add("time")
            continue
        if compatible is not None and not compatible(match):
            seen.add("version")
            continue
        if now - mtime > max_age:
            seen.add("old")
            continue
        return None
    for key, text in (
        ("version", f"no {label} archive was taken from the installed version"),
        (
            "old",
            f"the newest compatible {label} archive is older than {int(max_age // 3600)} hours",
        ),
        ("time", f"the {label} archives carry implausible times"),
        ("empty", f"the {label} archives are empty"),
        ("name", f"the {label} archives are not in {naming}"),
    ):
        if key in seen:
            return text
    return f"no usable {label} archive was found"


def disk_blockers(cfg: Dict[str, Any], text: str) -> List[Dict[str, str]]:
    spec = cfg.get("prerequisites") or {}
    need = int(spec.get("min_free_bytes") or 0)
    sec = sections(text)
    blockers: List[Dict[str, str]] = []
    paths = spec.get("free_space_paths") or []
    if not paths:
        return [fail(CODE_PROBE_FAILED, "no disk paths are configured to check")]
    for path in paths:
        rows = sec.get(f"PRAXIS_DF {path}", [])
        avail = None
        if rows:
            fields = rows[-1].split()
            if len(fields) >= 6 and fields[3].isdigit():
                avail = int(fields[3]) * 1024
        if avail is None:
            blockers.append(
                fail(
                    CODE_PROBE_FAILED,
                    f"the host could not report free space for {path}; nothing was installed",
                )
            )
        elif avail < need:
            blockers.append(
                fail(
                    CODE_NOT_QUALIFIED,
                    f"{path} has {avail} bytes free, below the {need / 1024**3:.0f} GiB "
                    "Praxis requires before an update",
                )
            )
    return blockers


# -- the package manager's own answer ----------------------------------------


_PLAIN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")


_DPKG_STATES = (
    "installed",
    "config-files",
    "half-installed",
    "unpacked",
    "half-configured",
    "triggers-awaited",
    "triggers-pending",
    "not-installed",
)


_REVISION_LINE = re.compile(
    r"^(?P<state>" + "|".join(_DPKG_STATES) + r")\t(?P<version>\S+)\t(?P<arch>\S+)$"
)


_EPOCH = re.compile(r"^(?:(\d+)|\(none\)):")


def revision_argv(manager: str, name: str) -> List[str]:
    """What the package manager itself reports for ``name``: its state, the exact
    revision with its epoch and its architecture, one tab-separated line per
    installed instance. dpkg also reports a package that was removed but left its
    configuration (``config-files``) or is half installed, which is why the state
    is part of the answer. Prints nothing when the package is unknown or the
    query fails; the answer is judged in Python."""
    if not _PLAIN_NAME.match(name or ""):
        raise ValueError("not a package name")
    quoted = shlex.quote(name)
    if manager == "rpm":
        return sh(
            "rpm -q --qf "
            "'installed\\t%{EPOCH}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\n' "
            f"{quoted} 2>/dev/null; true"
        )
    return sh(
        "dpkg-query -W -f="
        "'${db:Status-Status}\\t${Version}\\t${Architecture}\\n' "
        f"{quoted} 2>/dev/null; true"
    )


def revision_key(version: Optional[str], epoch: Optional[int] = None) -> Optional[str]:
    """The exact revision as ``epoch:version``. An absent epoch and a zero epoch
    are the same revision; any other epoch is part of the identity and is never
    dropped. A version that carries its own epoch and is given a different one is
    not a usable identity."""
    text = (version or "").strip()
    if not text:
        return None
    found = _EPOCH.match(text)
    inline = None
    if found:
        inline = int(found.group(1)) if found.group(1) is not None else 0
        text = text[found.end() :]
    if not text:
        return None
    if inline is not None and epoch is not None and inline != epoch:
        return None
    return f"{inline if inline is not None else (epoch or 0)}:{text}"


def installed_revisions(text: str) -> List[Dict[str, str]]:
    """The package instances the package manager printed: state, exact revision
    (epoch included) and architecture."""
    found: List[Dict[str, str]] = []
    for line in (text or "").splitlines():
        match = _REVISION_LINE.match(line.rstrip("\r"))
        if not match:
            continue
        key = revision_key(match.group("version"))
        entry = {
            "state": match.group("state"),
            "revision": key or "",
            "arch": match.group("arch"),
        }
        if key and entry not in found:
            found.append(entry)
    return found


def _audit_age_problem(
    audited_at: datetime,
    *,
    deployed_at: Optional[datetime],
    limit: Any,
    now: datetime,
) -> Optional[str]:
    """Why an audit time is not current evidence, or None when it is."""
    if audited_at > now:
        return "the inventory audit time is in the future"
    if deployed_at is not None and audited_at <= deployed_at:
        return "the inventory was not audited after the latest deployment finished"
    if not isinstance(limit, (int, float)) or limit <= 0:
        return "the mapping sets no inventory age limit"
    if (now - audited_at).total_seconds() > limit * 3600:
        return f"the inventory was audited more than {limit} hours ago"
    return None


def audited_revision(  # pylint: disable=too-many-arguments
    cfg: Dict[str, Any],
    *,
    installed_version: Optional[str],
    audited_at: Optional[datetime],
    expected: Optional[str],
    installed_epoch: Optional[int] = None,
    expected_epoch: Optional[int] = None,
    deployed_at: Optional[datetime] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Whether the inventory is fresh, exact evidence of the expected package
    revision. Freshness is the time the host's packages were last observed
    (``Package.last_audited``), never the row's update time, which any unrelated
    write moves. The observation must be strictly later than the latest
    deployment, not in the future and no older than the mapping's limit, and the
    audited revision, epoch included, must be exactly the expected one."""
    now = now or datetime.utcnow()
    limit = (cfg.get("verification") or {}).get("inventory_max_age_hours")
    if audited_at is None or not expected:
        return {
            "status": "unknown",
            "detail": "the inventory has no audit of this package",
        }
    have = revision_key(installed_version, installed_epoch)
    want = revision_key(expected, expected_epoch)
    if have is None or want is None or have != want:
        return {
            "status": "unknown",
            "detail": f"the audited inventory lists {have or installed_version}, not "
            f"the expected {want or expected}",
        }
    problem = _audit_age_problem(
        audited_at, deployed_at=deployed_at, limit=limit, now=now
    )
    if problem is not None:
        return {"status": "unknown", "detail": problem}
    return {
        "status": "pass",
        "detail": f"the inventory audited at {audited_at.isoformat()}Z lists {want}",
    }


# -- governed runs -------------------------------------------------------------


def approved_identity(
    db: Session, host: PatchUpdateExecutionHost, package: Any
) -> Dict[str, Any]:
    """The epoch and architecture of the candidate that was approved for this
    deployment, from the plan's selected package. Unknown when the plan row is
    gone or several approved candidates name the same version with different
    identities."""
    unknown: Dict[str, Any] = {"epoch": None, "architecture": None}
    row = (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter(
            PatchUpdatePlanSelectedPackage.plan_host_id == host.plan_host_id,
            PatchUpdatePlanSelectedPackage.package_name == package.package_name,
        )
        .first()
    )
    if row is None:
        return unknown
    matches = [
        c
        for c in ((row.details or {}).get("candidates") or [])
        if c.get("offered_version") == package.requested_version_snapshot
    ]
    epochs = {c.get("offered_epoch") for c in matches}
    arches = {c.get("package_architecture") for c in matches}
    return {
        "epoch": next(iter(epochs)) if len(epochs) == 1 else None,
        "architecture": next(iter(arches)) if len(arches) == 1 else None,
    }


def latest_run(
    db: Session, system_id: int, name: str
) -> Optional[Tuple[PatchUpdateExecutionHostPackage, PatchUpdateExecutionHost]]:
    """The newest governed run of ``name`` on the host, whatever its outcome."""
    return (
        db.query(PatchUpdateExecutionHostPackage, PatchUpdateExecutionHost)
        .join(
            PatchUpdateExecutionHost,
            PatchUpdateExecutionHost.id
            == PatchUpdateExecutionHostPackage.execution_host_id,
        )
        .filter(
            PatchUpdateExecutionHost.system_id_snapshot == system_id,
            PatchUpdateExecutionHostPackage.package_name == name,
        )
        .order_by(PatchUpdateExecutionHostPackage.id.desc())
        .first()
    )


def approved_candidate(
    db: Session, host: PatchUpdateExecutionHost, package: Any
) -> Optional[Dict[str, Any]]:
    """The one candidate snapshot that was approved for the exact revision this
    run installed, or None when none or several differing ones were."""
    row = (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter(
            PatchUpdatePlanSelectedPackage.plan_host_id == host.plan_host_id,
            PatchUpdatePlanSelectedPackage.package_name == package.package_name,
        )
        .first()
    )
    if row is None:
        return None
    matches = [
        c
        for c in ((row.details or {}).get("candidates") or [])
        if c.get("offered_version") == package.requested_version_snapshot
    ]
    keys = {
        (c.get("offered_epoch"), c.get("package_architecture"), c.get("origin_repo"))
        for c in matches
    }
    return matches[0] if matches and len(keys) == 1 else None


def run_moment(
    package: PatchUpdateExecutionHostPackage, host: PatchUpdateExecutionHost
) -> Optional[datetime]:
    """When the governed run was complete. An inventory observation counts, to
    confirm the installation or to withdraw it, only if it is strictly later."""
    moments = [
        t for t in (host.completed_at, package.updated_at, package.created_at) if t
    ]
    return max(moments) if moments else None


def revocation(
    db: Session, package: PatchUpdateExecutionHostPackage
) -> Optional[PackageAcquisitionRevocation]:
    """The record that this governed run stopped vouching, if one was written."""
    return (
        db.query(PackageAcquisitionRevocation)
        .filter(PackageAcquisitionRevocation.execution_package_id == package.id)
        .first()
    )


def _installed_verdict(
    installed: Sequence[Dict[str, str]], want: str
) -> Tuple[str, str, Optional[str]]:
    """The verdict on the instances the package manager reports installed."""
    revisions = {e["revision"] for e in installed}
    if len(revisions) > 1:
        return (
            "unknown",
            "the package manager reports more than one installed revision: "
            + ", ".join(sorted(revisions)),
            None,
        )
    found = installed[0]["revision"]
    if found == want:
        return "pass", f"the package manager reports {want} installed", "live"
    return (
        "fail",
        f"the package manager reports {found} installed, not the expected {want}",
        None,
    )


def _audited_verdict(
    audited: Optional[Dict[str, Any]],
) -> Tuple[str, str, Optional[str]]:
    """The verdict when the package manager did not answer."""
    if audited and audited.get("status") == "pass":
        return (
            "pass",
            audited["detail"] + " (the live check was not answered)",
            "audited",
        )
    why = (audited or {}).get("detail") or "no inventory evidence"
    return (
        "unknown",
        "the package manager did not report the installed revision and " + why,
        None,
    )


def package_revision_check(
    text: str,
    *,
    expected_revision: Optional[str],
    expected_epoch: Optional[int] = None,
    expected_architecture: Optional[str] = None,
    audited: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str, Optional[str]]:
    """``(status, detail, source)``: whether the exact expected revision is
    installed. The package manager's live answer decides; when it did not answer,
    a fresh exact audited inventory may stand in."""
    live = installed_revisions(text)
    want = revision_key(expected_revision, expected_epoch)
    if not want:
        return (
            "unknown",
            "the package revision that should be installed is not known",
            None,
        )
    relevant = [
        e
        for e in live
        if not expected_architecture or e["arch"] == expected_architecture
    ]
    installed = [e for e in relevant if e["state"] == "installed"]
    if installed:
        return _installed_verdict(installed, want)
    if relevant:
        states = ", ".join(sorted({e["state"] for e in relevant}))
        return (
            "fail",
            f"the package manager reports the package as {states}, not installed",
            None,
        )
    if live:
        return (
            "fail",
            "the package manager reports the package only for architecture "
            + ", ".join(sorted({e["arch"] for e in live}))
            + f", not {expected_architecture}",
            None,
        )
    return _audited_verdict(audited)


def verification_state(checks: Sequence[Dict[str, str]]) -> str:
    """Failed when any check failed, pending while any could not be made."""
    statuses = {c["status"] for c in checks}
    if "fail" in statuses:
        return "failed"
    return "pending" if "unknown" in statuses else "verified"


# -- one product's records ----------------------------------------------------

RunClaim = Callable[
    [Dict[str, Any], Optional[str], str, Any, Dict[str, Any]],
    Union[str, Tuple[str, str]],
]


class _VouchingRun(NamedTuple):
    """A successful, unrevoked governed run and what it can vouch for."""

    package: PatchUpdateExecutionHostPackage
    host: PatchUpdateExecutionHost
    offered_epoch: Optional[int]
    repository: str
    identity: str


def _apt_editions(doc: Dict[str, Any]) -> Dict[str, str]:
    """Edition id by name of each APT server package the mapping lists."""
    return {
        entry["name"]: edition["id"]
        for edition in doc.get("editions") or []
        for entry in edition.get("packages") or []
        if entry.get("manager") == origins.MANAGER_APT
    }


def _listed_identities(
    inventory: Sequence[Dict[str, Any]],
) -> Dict[Tuple[str, str], Optional[str]]:
    """Package identity by ``(name, architecture)`` of an APT listing."""
    listed: Dict[Tuple[str, str], Optional[str]] = {}
    for entry in inventory:
        listed[(entry.get("name") or "", entry.get("architecture") or "")] = (
            origins.package_identity(
                "deb",
                entry.get("epoch"),
                entry.get("version"),
                entry.get("architecture"),
            )
        )
    return listed


def _departure(
    listed: Dict[Tuple[str, str], Optional[str]],
    key: Tuple[str, str],
    want: str,
    complete: bool,
) -> Optional[Tuple[str, Optional[str]]]:
    """``(reason, observed identity)`` when a listing shows the host has left the
    revision ``want``; None when it still holds it or proves nothing."""
    if key in listed:
        return None if listed[key] == want else ("different_revision", listed[key])
    return ("removed", None) if complete else None


def _check_lapse(
    checked_at: datetime,
    *,
    expires: datetime,
    deployment: Optional[Dict[str, Any]],
    max_age_hours: float,
    now: datetime,
) -> Optional[str]:
    """Why a recorded host check is no longer current, or None while it is."""
    if checked_at > now or now > expires:
        return (
            f"the last host check is older than {max_age_hours:g} hours or "
            "carries an implausible time"
        )
    if (
        deployment is not None
        and deployment["at"] is not None
        and checked_at <= deployment["at"]
    ):
        return "a deployment finished after the last host check"
    return None


def _lapsed_checks(
    checks: Sequence[Dict[str, str]], lapsed: str
) -> List[Dict[str, str]]:
    """The checks of a lapsed record: what passed is no longer evidence."""
    return [
        (
            {**c, "status": "unknown", "detail": f"{lapsed}; check again"}
            if c.get("status") == "pass"
            else c
        )
        for c in checks
    ]


def _checked_this(
    ctx: Dict[str, Any],
    installation: Package,
    target: Dict[str, Any],
    expected: Optional[str],
) -> bool:
    """Whether a recorded verification was made for exactly this installation row,
    package, architecture and revision."""
    return (
        ctx.get("package_id") == installation.id
        and ctx.get("package") == target["package"]
        and ctx.get("architecture") == target["architecture"]
        and revision_key(ctx.get("installed_version"), ctx.get("epoch")) == expected
    )


def _context(row: AuditEvent) -> Dict[str, Any]:
    try:
        ctx = json.loads(row.context_json or "{}")
    except ValueError:
        return {}
    return ctx if isinstance(ctx, dict) else {}


class GovernedApplication:
    """Governed installation, deployment and verification records of one mapped
    application.

    ``run_claim(cfg, edition_id, manager, package, snapshot)`` returns the
    ``(repository, identity)`` a successful run of the approved revision vouches
    for, or a string saying why it never could."""

    def __init__(
        self,
        mapping_id: str,
        product: str,
        run_claim: RunClaim,
        deployments: Optional[
            Callable[[Session, int], Optional[Dict[str, Any]]]
        ] = None,
    ) -> None:
        self.mapping_id = mapping_id
        self.product = product
        self.run_claim = run_claim
        # How verification finds the latest deployment; the assessor may supply
        # its own public lookup so that there is one place to replace it.
        self.deployments = deployments or self.latest_deployment

    def _doc(self) -> Optional[Dict[str, Any]]:
        return mappings.get_mapping(self.mapping_id)

    def _server_names(self) -> List[str]:
        doc = self._doc()
        if doc is None:
            return []
        return sorted({p["name"] for ed in doc["editions"] for p in ed["packages"]})

    def installation(self, db: Session, system_id: int) -> Optional[Package]:
        """The one installed server package of this application on the host, or
        None when there is none or several, in which case no record can be bound
        to an exact installation."""
        rows = (
            db.query(Package)
            .filter(
                Package.system_id == system_id,
                Package.name.in_(self._server_names()),
            )
            .limit(2)
            .all()
        )
        return rows[0] if len(rows) == 1 else None

    def _latest_event(
        self, db: Session, system_id: int, action: str
    ) -> Optional[Tuple[AuditEvent, Dict[str, Any]]]:
        """The newest event of ``action`` about this application on the host.
        Events of other applications never displace it."""
        row = (
            db.query(AuditEvent)
            .filter(
                AuditEvent.action == action,
                AuditEvent.target_system_id == system_id,
                AuditEvent.target_kind == "application",
                AuditEvent.target_id == self.mapping_id,
            )
            .order_by(AuditEvent.id.desc())
            .first()
        )
        return None if row is None else (row, _context(row))

    def record_host_check(  # pylint: disable=too-many-arguments
        self,
        db: Session,
        *,
        system: System,
        binding: Dict[str, Any],
        state: str,
        checks: Sequence[Dict[str, str]],
        actor: Dict[str, Any],
        source: str = "operator",
        started_at: Optional[datetime] = None,
        artifact: Optional[Dict[str, Any]] = None,
    ) -> None:
        emit(
            db,
            action=HOST_CHECK_ACTION,
            outcome="success" if state == HOST_CHECK_PASSED else "failure",
            actor_user_id=actor.get("user_id"),
            actor_username=actor.get("username"),
            actor_ip=actor.get("ip"),
            target_system_id=system.id,
            target_kind="application",
            target_id=self.mapping_id,
            context={
                "mapping_id": self.mapping_id,
                "binding": binding,
                "state": state,
                "checks": list(checks),
                "source": source,
                "started_at": (started_at or datetime.utcnow()).isoformat(),
                **({"artifact": artifact} if artifact else {}),
            },
        )

    def record_dispatch_refusal(  # pylint: disable=too-many-arguments
        self,
        *,
        system: System,
        binding: Dict[str, Any],
        state: str,
        checks: Sequence[Dict[str, str]],
        actor: Dict[str, Any],
        artifact: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Record what a host did not pass immediately before an install, in a
        transaction of its own: nothing was installed, and the dispatch that
        learned this may still be rolled back. A record that cannot be written
        raises, which stops the dispatch."""
        with SessionLocal() as own:
            self.record_host_check(
                own,
                system=system,
                binding=binding,
                state=state,
                checks=checks,
                actor=actor,
                source="dispatch",
                artifact=artifact,
            )

    def _failed_check_since(
        self, db: Session, system_id: int, moment: datetime
    ) -> Optional[Tuple[AuditEvent, Dict[str, Any]]]:
        """The newest host check of this application that did not pass and was
        recorded at or after ``moment``."""
        row = (
            db.query(AuditEvent)
            .filter(
                AuditEvent.action == HOST_CHECK_ACTION,
                AuditEvent.target_system_id == system_id,
                AuditEvent.target_kind == "application",
                AuditEvent.target_id == self.mapping_id,
                AuditEvent.outcome == "failure",
                AuditEvent.timestamp >= moment,
            )
            .order_by(AuditEvent.id.desc())
            .first()
        )
        return None if row is None else (row, _context(row))

    def _deciding_check(
        self, db: Session, system_id: int
    ) -> Optional[Tuple[AuditEvent, Dict[str, Any]]]:
        """The recorded host check that decides: the newest one, unless it passed
        and another failed at or after the time it began to look."""
        found = self._latest_event(db, system_id, HOST_CHECK_ACTION)
        if found is None:
            return None
        row, ctx = found
        if ctx.get("state") != HOST_CHECK_PASSED:
            return found
        try:
            began = datetime.fromisoformat(str(ctx.get("started_at")))
        except ValueError:
            began = row.timestamp
        return self._failed_check_since(db, system_id, began) or found

    def host_check(  # pylint: disable=too-many-arguments
        self,
        db: Session,
        system_id: int,
        binding: Dict[str, Any],
        *,
        max_age_hours: float,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """What the recorded host checks say about exactly ``binding``: the host,
        installation and pinned offer they were run for. The newest one decides.

        A pass counts only while it is current (within the age limit and after
        the latest deployment) and only when no check failed after it began to
        look. A check that did not pass stands until a fresh one passes; once it
        is no longer current, what it had found in order is no longer evidence.
        A check of anything else counts for nothing."""
        now = now or datetime.utcnow()

        def required(reason: str) -> Dict[str, Any]:
            return {
                "state": HOST_CHECK_REQUIRED,
                "reason": reason,
                "offered_version": binding.get("offered_version"),
                "checked_at": None,
                "expires_at": None,
                "checks": [],
                "artifact": None,
            }

        found = self._deciding_check(db, system_id)
        if found is None:
            return required("no host check is recorded for this installation")
        row, ctx = found
        if ctx.get("binding") != binding:
            return required(
                "the installation or the offered package changed since the last "
                "host check"
            )
        expires = row.timestamp + timedelta(hours=max_age_hours)
        lapsed = _check_lapse(
            row.timestamp,
            expires=expires,
            deployment=self.deployments(db, system_id),
            max_age_hours=max_age_hours,
            now=now,
        )
        state = ctx.get("state")
        if state not in (HOST_CHECK_PASSED, HOST_CHECK_FAILED):
            state = HOST_CHECK_UNKNOWN
        checks = ctx.get("checks") or []
        if lapsed is not None:
            if state == HOST_CHECK_PASSED:
                return required(lapsed)
            checks = _lapsed_checks(checks, lapsed)
        return {
            "state": state,
            "reason": lapsed,
            "offered_version": binding.get("offered_version"),
            "checked_at": row.timestamp.isoformat() + "Z",
            "expires_at": None if lapsed else expires.isoformat() + "Z",
            "checks": checks,
            "artifact": ctx.get("artifact"),
        }

    def latest_deployment(
        self, db: Session, system_id: int
    ) -> Optional[Dict[str, Any]]:
        """The most recent successful deployment of a server package to the
        host, from the execution records: the revision it requested with the
        approved epoch and architecture, and when it finished. Read only; the
        execution is recorded by the shared dispatch."""
        names = self._server_names()
        if not names:
            return None
        row = (
            db.query(PatchUpdateExecutionHostPackage, PatchUpdateExecutionHost)
            .join(
                PatchUpdateExecutionHost,
                PatchUpdateExecutionHost.id
                == PatchUpdateExecutionHostPackage.execution_host_id,
            )
            .filter(
                PatchUpdateExecutionHost.system_id_snapshot == system_id,
                PatchUpdateExecutionHostPackage.package_name.in_(names),
                # PACKAGE_OUTCOME_SUCCEEDED of the dispatcher.
                PatchUpdateExecutionHostPackage.outcome == "succeeded",
            )
            .order_by(PatchUpdateExecutionHostPackage.id.desc())
            .first()
        )
        if row is None:
            return None
        package, host = row
        moments = [
            t for t in (host.completed_at, package.updated_at, package.created_at) if t
        ]
        approved = approved_identity(db, host, package)
        return {
            "package": package.package_name,
            "target": package.requested_version_snapshot,
            "epoch": approved["epoch"],
            "architecture": approved["architecture"],
            "at": max(moments) if moments else None,
        }

    @staticmethod
    def _newest_successful_runs(
        db: Session, system_id: int, names: Sequence[str]
    ) -> List[Tuple[PatchUpdateExecutionHostPackage, PatchUpdateExecutionHost]]:
        """The newest governed run of each named package on the host, kept only
        where that newest run succeeded."""
        latest = [
            row_id
            for (row_id,) in db.query(func.max(PatchUpdateExecutionHostPackage.id))
            .join(
                PatchUpdateExecutionHost,
                PatchUpdateExecutionHost.id
                == PatchUpdateExecutionHostPackage.execution_host_id,
            )
            .filter(
                PatchUpdateExecutionHost.system_id_snapshot == system_id,
                PatchUpdateExecutionHostPackage.package_name.in_(names),
            )
            .group_by(PatchUpdateExecutionHostPackage.package_name)
            .all()
        ]
        if not latest:
            return []
        return (
            db.query(PatchUpdateExecutionHostPackage, PatchUpdateExecutionHost)
            .join(
                PatchUpdateExecutionHost,
                PatchUpdateExecutionHost.id
                == PatchUpdateExecutionHostPackage.execution_host_id,
            )
            .filter(
                PatchUpdateExecutionHostPackage.id.in_(latest),
                PatchUpdateExecutionHostPackage.outcome == "succeeded",
            )
            .all()
        )

    def _withdrawable_claim(
        self,
        db: Session,
        cfg: Dict[str, Any],
        editions: Dict[str, str],
        run: Tuple[PatchUpdateExecutionHostPackage, PatchUpdateExecutionHost],
        observed_at: datetime,
    ) -> Optional[Tuple[Optional[str], str]]:
        """``(architecture, identity)`` a run vouches for and an observation made
        at ``observed_at`` may withdraw, or None: the observation must follow the
        run, nothing may have been withdrawn yet and the run must be eligible."""
        package, host = run
        moment = run_moment(package, host)
        if moment is None or observed_at <= moment or revocation(db, package):
            return None
        snap = approved_candidate(db, host, package)
        if snap is None:
            return None
        claim = self.run_claim(
            cfg, editions[package.package_name], origins.MANAGER_APT, package, snap
        )
        if isinstance(claim, str):
            return None
        return snap.get("package_architecture"), claim[1]

    def revoke_changed_acquisitions(
        self,
        db: Session,
        system_id: int,
        inventory: Sequence[Dict[str, Any]],
        *,
        observed_at: datetime,
        complete: bool,
    ) -> List[PackageAcquisitionRevocation]:
        """Withdraw the authority of a governed installation the host has left.

        ``inventory`` is an APT package listing observed from ``observed_at`` (taken
        before the listing was read) and ``complete`` says it ran to its end: the
        producer exited zero, nothing was clipped and no diagnostic came with it.
        Only the mapping's configured APT server packages are considered, and only
        their newest governed run on the host, when it succeeded, was an eligible
        repository execution (the plan approved the exact revision on the strict
        repository path from the edition's one official repository) and completed
        before ``observed_at``. A listing that holds the package's architecture at
        any other revision writes one durable record against that run. A listing
        that lacks the package does so only when it is ``complete``: absence from a
        partial or incomplete listing proves nothing and withdraws nothing.

        The record is keyed by the run, not by the package row, so deleting and
        recreating the row does not clear it, and a later scan that finds the exact
        approved revision again does not either: only a newer successful governed
        installation, a different run, can restore it. Observations that cannot be
        shown to follow the run (taken at or before it completed) never withdraw
        anything, which keeps the rule symmetric with the one that lets an
        observation confirm it."""
        doc = self._doc()
        if doc is None:
            return []
        cfg = doc.get("assessor_config") or {}
        editions = _apt_editions(doc)
        if not editions:
            return []
        runs = self._newest_successful_runs(db, system_id, sorted(editions))
        if not runs:
            return []
        listed = _listed_identities(inventory)
        written: List[PackageAcquisitionRevocation] = []
        for package, host in runs:
            claim = self._withdrawable_claim(
                db, cfg, editions, (package, host), observed_at
            )
            if claim is None:
                continue
            architecture, want = claim
            departure = _departure(
                listed, (package.package_name, architecture or ""), want, complete
            )
            if departure is None:
                continue
            reason, observed_identity = departure
            row = PackageAcquisitionRevocation(
                system_id=system_id,
                package_name=package.package_name,
                architecture=architecture,
                execution_package_id=package.id,
                reason=reason,
                observed_identity=observed_identity,
                observed_at=observed_at,
            )
            db.add(row)
            written.append(row)
        if written:
            db.commit()
        return written

    def _vouching_run(
        self,
        db: Session,
        pkg: Package,
        *,
        cfg: Dict[str, Any],
        edition_id: Optional[str],
        manager: str,
    ) -> Union[str, _VouchingRun]:
        """The newest governed run of this package on its host, when it succeeded,
        has not been revoked and is eligible to vouch; otherwise why not."""
        run = latest_run(db, pkg.system_id, pkg.name)
        if run is None:
            return "no governed installation of this package is recorded for the host"
        package, host = run
        if package.outcome != "succeeded":
            return "the newest governed run for this package did not succeed"
        revoked = revocation(db, package)
        if revoked is not None:
            what = (
                "was no longer installed"
                if revoked.reason == "removed"
                else f"was installed as {revoked.observed_identity}"
            )
            return (
                f"after that run the package {what} at a later scan, so the run no "
                "longer vouches for what is installed; only a newer successful "
                "governed installation restores it"
            )
        snap = approved_candidate(db, host, package)
        if snap is None:
            return "the approved candidate of that run is not recorded exactly"
        claim = self.run_claim(cfg, edition_id, manager, package, snap)
        if isinstance(claim, str):
            return claim
        repo, want = claim
        return _VouchingRun(package, host, snap.get("offered_epoch"), repo, want)

    def acquisition_binding(  # pylint: disable=too-many-return-statements
        self,
        db: Session,
        pkg: Package,
        *,
        cfg: Dict[str, Any],
        edition_id: Optional[str],
        manager: str,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Whether the installed APT package is, on trustworthy evidence, the exact
        revision a governed installation put there from the edition's official
        repository.

        dpkg keeps no source and a repository listing cannot say how a package got
        onto the host, so the only evidence is Praxis's own run. All of this must
        hold: the newest governed run of this package on this host succeeded; the
        plan it ran under approved this exact revision on the strict repository
        path, offered by exactly one fully known repository that is the edition's
        official one (the shared dispatch re-checked that against the host
        immediately before installing, pinned to the exact version); the revision
        is one the product accepts as that release; the installed epoch, version and architecture
        are exactly the approved ones; the newest observation of the package's
        inventory is strictly after that run, not in the future and no older than
        the mapping's age limit (every scan refreshes that observation, so the
        limit is on the latest observation, not on the time since the run or the
        verification); and no scan has since seen the package at another revision or
        gone (``revoke_changed_acquisitions``), which no later scan undoes. Anything
        less is reported as not holding, never as official."""
        now = now or datetime.utcnow()

        def no(reason: str) -> Dict[str, Any]:
            return {"status": "invalid", "reason": reason}

        if manager != origins.MANAGER_APT:
            return no("only APT hosts use governed installation evidence")
        spec = (cfg.get("editions") or {}).get(edition_id or "") or {}
        if not (spec.get("repositories") or {}).get(manager):
            return no("the mapping names no official repository for this edition")
        run = self._vouching_run(
            db, pkg, cfg=cfg, edition_id=edition_id, manager=manager
        )
        if isinstance(run, str):
            return no(run)
        target = run.package.requested_version_snapshot
        have = origins.package_identity(
            pkg.package_type, pkg.epoch, pkg.installed_version, pkg.architecture
        )
        if run.identity != have:
            return no(
                f"the installed revision {have} is not the revision {run.identity} "
                "installed"
            )
        deployed_at = run_moment(run.package, run.host)
        if deployed_at is None:
            return no("the run has no recorded time")
        fresh = audited_revision(
            cfg,
            installed_version=pkg.installed_version,
            installed_epoch=pkg.epoch,
            audited_at=pkg.last_audited,
            expected=target,
            expected_epoch=run.offered_epoch,
            deployed_at=deployed_at,
            now=now,
        )
        if fresh["status"] != "pass":
            return no(fresh["detail"])
        later = (
            db.query(PackageHistory.id)
            .filter(
                PackageHistory.package_id == pkg.id,
                PackageHistory.performed_at > deployed_at,
            )
            .first()
        )
        if later is not None:
            return no(
                "a package operation was recorded for this package after that run"
            )
        return {
            "status": "ok",
            "repository": run.repository,
            "identity": have,
            "deployed_at": deployed_at,
            "edition": edition_id,
        }

    def record_acquisition(  # pylint: disable=too-many-arguments
        self,
        db: Session,
        pkg: Package,
        *,
        cfg: Dict[str, Any],
        edition_id: Optional[str],
        manager: str,
        verdict: Dict[str, Any],
        target: Dict[str, Any],
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Bind the installed origin of an APT package to the governed installation
        that put it there, at a verification that confirmed it.

        Recorded only when the operator-run verification passed on a live dpkg
        answer (not the inventory fallback) for the revision the inventory itself
        lists, and the governed run holds (``acquisition_binding``). The record is
        the package row's origin columns with their own evidence kind, so the scan
        that sees any other revision clears it, and the assessment checks the run
        again on every read. A verification that cannot establish it clears an
        earlier record of this kind and leaves everything else alone."""
        if manager != origins.MANAGER_APT:
            return {"state": "not_applicable", "reason": "only APT hosts need it"}
        binding = self.acquisition_binding(
            db, pkg, cfg=cfg, edition_id=edition_id, manager=manager, now=now
        )
        reason = None
        if target.get("package") not in (None, pkg.name):
            reason = "the checked package is not the one the inventory lists"
        elif binding["status"] != "ok":
            reason = binding["reason"]
        elif (
            verdict.get("state") != "verified"
            or verdict.get("revision_source") != "live"
        ):
            reason = "the verification did not confirm the revision on a live answer"
        elif revision_key(target["version"], target["epoch"]) != revision_key(
            pkg.installed_version, pkg.epoch
        ):
            reason = "the inventory does not list the deployed revision yet"
        if reason is not None:
            if pkg.install_origin_evidence == ACQUISITION_EVIDENCE:
                pkg.install_origin_repo = None
                pkg.install_origin_evidence = None
                pkg.install_origin_identity = None
                db.flush()
            return {"state": "not_recorded", "reason": reason}
        pkg.install_origin_repo = binding["repository"]
        pkg.install_origin_evidence = ACQUISITION_EVIDENCE
        pkg.install_origin_identity = binding["identity"]
        db.flush()
        return {"state": "recorded", "repository": binding["repository"]}

    def verification_target(  # pylint: disable=too-many-arguments
        self,
        db: Session,
        system_id: int,
        installed_version: str,
        inventory_audited_at: Optional[datetime] = None,
        *,
        installed_epoch: Optional[int] = None,
        architecture: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """The package and revision the host is now expected to run. Normally the
        installed ones in the inventory. After a successful deployment of a
        different revision (epoch included) or of another server package of the
        application, the inventory is stale unless it was audited
        strictly after that deployment finished and not in the future
        (``Package.last_audited``; the row's update time moves on unrelated writes);
        then the deployed target is what a check must confirm."""
        now = now or datetime.utcnow()
        dep = self.deployments(db, system_id)
        row = self.installation(db, system_id)
        name = row.name if row is not None else None
        if architecture is None and row is not None:
            architecture = row.architecture
        target = {
            "package": name,
            "version": installed_version,
            "epoch": installed_epoch,
            "architecture": architecture,
            "deployment": dep,
        }
        if dep is None or not dep["target"] or dep["at"] is None:
            return target
        if dep["package"] == name and revision_key(
            dep["target"], dep["epoch"]
        ) == revision_key(installed_version, installed_epoch):
            return target
        audited_after = (
            inventory_audited_at is not None and dep["at"] < inventory_audited_at <= now
        )
        if audited_after:
            return target
        return {
            "package": dep["package"],
            "version": dep["target"],
            "epoch": dep["epoch"],
            "architecture": dep["architecture"] or architecture,
            "deployment": dep,
        }

    def verification_status(  # pylint: disable=too-many-arguments
        self,
        db: Session,
        system_id: int,
        installed_version: Optional[str],
        inventory_audited_at: Optional[datetime] = None,
        *,
        installed_epoch: Optional[int] = None,
        architecture: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Verification state for the revision the host should now run. The package
        being installed is not evidence that the service runs it. Only the newest
        recorded check of this application on the host counts, and only when it was
        made for exactly this installation (inventory row, package, revision and
        architecture) after the latest successful deployment; otherwise the state
        is pending. A successful new deployment, a change of edition and a return
        to an earlier one all invalidate an earlier verified result."""
        if not installed_version:
            return {
                "state": "not_applicable",
                "reason": f"no {self.product} server package is installed",
            }

        def pending(reason: str) -> Dict[str, Any]:
            return {"state": "pending", "reason": reason}

        installation = self.installation(db, system_id)
        if installation is None:
            return pending(
                "the inventory does not list exactly one server package, so no "
                "check can be bound to this installation"
            )
        target = self.verification_target(
            db,
            system_id,
            installed_version,
            inventory_audited_at,
            installed_epoch=installed_epoch,
            architecture=architecture,
            now=now,
        )
        expected = revision_key(target["version"], target["epoch"])
        dep = target["deployment"]
        deployed = (
            expected != revision_key(installed_version, installed_epoch)
            or target["package"] != installation.name
        )
        found = self._latest_event(db, system_id, VERIFICATION_ACTION)
        if found is None:
            return pending(
                f"{target['version']} was deployed; the running version and health are "
                "not confirmed"
                if deployed
                else "the package is installed; the running version and health are not "
                "confirmed"
            )
        row, ctx = found
        if not _checked_this(ctx, installation, target, expected):
            return pending(
                f"{target['version']} was deployed after the last check; the "
                "running version and health of the new release are not confirmed"
                if deployed
                else "the installed package changed after the last check; "
                "the running version and health are not confirmed"
            )
        if dep is not None and dep["at"] is not None and row.timestamp < dep["at"]:
            return pending(
                "a deployment finished after the last check; the running "
                "version and health of the new release are not confirmed"
            )
        return {
            "state": ctx.get("state") or "pending",
            "checked_at": row.timestamp.isoformat() + "Z",
            "running_version": ctx.get("running_version"),
            "checks": ctx.get("checks") or [],
            "reason": None,
        }

    def record_verification(  # pylint: disable=too-many-arguments
        self,
        db: Session,
        *,
        system: System,
        installed_version: str,
        result: Dict[str, Any],
        actor: Dict[str, Any],
        epoch: Optional[int] = None,
        architecture: Optional[str] = None,
        package: Optional[str] = None,
    ) -> None:
        """Record a check against the installation the inventory lists now.
        ``package`` names the server package that was checked when it is not
        that one (deployed after the last inventory)."""
        installation = self.installation(db, system.id)
        emit(
            db,
            action=VERIFICATION_ACTION,
            outcome="success" if result["state"] == "verified" else "failure",
            actor_user_id=actor.get("user_id"),
            actor_username=actor.get("username"),
            actor_ip=actor.get("ip"),
            target_system_id=system.id,
            target_kind="application",
            target_id=self.mapping_id,
            context={
                "mapping_id": self.mapping_id,
                "package": package
                or (installation.name if installation is not None else None),
                "package_id": installation.id if installation is not None else None,
                "installed_version": installed_version,
                "epoch": epoch,
                "architecture": architecture
                or (installation.architecture if installation is not None else None),
                "state": result["state"],
                "running_version": result["running_version"],
                "checks": result["checks"],
                "revision_source": result.get("revision_source"),
                "acquisition": result.get("acquisition"),
            },
        )
