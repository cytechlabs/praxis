"""Assessment of the Grafana server installed from the vendor's package repositories.

This is the product-specific assessor the ``grafana`` application mapping names.
The generic discovery service asks it about a candidate and merges what it says
into the candidate view; nothing here connects to a host except the read-only
argv lists it builds for the dispatcher and the report route to run.

What it decides, from evidence Praxis already holds:

* **Which hosts are servers.** ``grafana`` (OSS) and ``grafana-enterprise`` are
  the two server editions and are judged separately. Alloy and the Grafana
  Agent are not the server, and plugins are not packages. Container, tarball and
  Helm installations are not observed, so coverage for them is unknown.
* **What is official.** A stable release identifier in the package manager's own
  grammar, offered only by the vendor's stable repository, with the host
  confirming exactly that offer. The installed package must be identified
  positively, in one of two ways: the installed files match the vendor's
  authenticated artifact for the exact edition, native revision and architecture
  (artifact identity), or Praxis holds the record of a governed installation.
  Neither a repository id nor where it points today identifies anything, and a
  match says what is installed, not how or from where it got there; acquisition
  history is reported apart. A revision recorded from another repository is
  never official. An installation identified neither way keeps its vendor result
  unconfirmed and is never planned, whatever origin change an administrator has
  accepted for the repository. For RPM the host must also resolve the exact
  installed and offered revisions to the vendor's download location. Pre-release,
  preview and beta channel releases are never offered as an update.
* **What the vendor says is fixed.** The vendor's own CVE records held by the
  structured CVE record intake, read per edition and per release series,
  security builds included. A fix is claimed only from a retrieved record, when
  the offered release is in the installed series, at or above the vendor's fix
  and proved outside every affected range that applies to the edition.
* **Which route an update takes.** A patch release, security build or packaging
  revision inside one release series of an installation declared single-instance,
  whose origin is established and whose recorded host check of that exact offer
  passed, is a pinned package update through the ordinary patch plan. Anything
  else that is not refused outright is a guided upgrade.
* **What must hold on the host.** Checked by read-only commands when an operator
  runs the host check, before planning, and again immediately before the install:
  the installed files are those of the authenticated official artifact, the
  package manager confirms the exact offer, the packaged service owns the
  local listener and reports the installed release as healthy, the running server
  is configured for and holds open the packaged SQLite database file and no
  other, every installed plugin declares support for the offered release, fresh
  database and configuration backups of the installed release exist and free
  space is sufficient. Anything that cannot be established leaves a guided
  upgrade. What the repeat before an install does not pass is recorded as a
  host check that stands until a fresh one passes.
* **Whether the update took effect.** The package manager holds the expected
  revision, the packaged binary runs as the service, started after the new code
  arrived, owns the local listener and itself reports the expected release with
  a healthy database. An installed package alone is never enough.

Outcomes are never inferred from absence: no vendor record, an unreadable range
or a command that could not run is ``insufficient_evidence`` or ``unconfirmed``,
not a clean result.
"""

from __future__ import annotations

import base64
import json
import posixpath
import re
import shlex
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..db.models import (
    CveRecord,
    Package,
    PackageUpdate,
    PatchUpdateExecutionHostPackage,
    System,
)
from . import application_mapping_service as mappings
from . import governed_application_service as governed
from . import grafana_plugin_ranges as plugins
from . import grafana_releases as releases
from . import update_origin_service as origins
from . import vendor_artifact_service as artifacts
from .governed_application_service import (  # noqa: F401; pylint: disable=unused-import
    ACQUISITION_EVIDENCE,
    AT_DISPATCH,
    CODE_NOT_QUALIFIED,
    CODE_PROBE_FAILED,
    FIX_OFFERED,
    INSUFFICIENT,
    MET,
    NO_BRANCH_FIX,
    NO_VENDOR_FINDING,
    REPOSITORY_LAG,
    ROUTE_BLOCKED,
    ROUTE_GUIDED,
    ROUTE_NONE,
    ROUTE_PACKAGE,
    TOPOLOGY_MULTI,
    TOPOLOGY_SINGLE,
    TOPOLOGY_UNKNOWN,
    UNKNOWN,
    UNMET,
    audited_revision,
    changed_since,
    coverage,
    snapshot,
)

MAPPING_ID = "grafana"
# The host check item and the evidence kind of an artifact comparison.
ARTIFACT_CHECK = "artifact_identity"
ARTIFACT_EVIDENCE = "official_artifact"

_SERVICE_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_REPO_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_HTTPS_BASE = re.compile(r"^https://[A-Za-z0-9.-]+/$")
_DATA_ARCHIVE = re.compile(
    r"^grafana_db_(?P<ts>\d+)_(?P<ver>\d+\.\d+\.\d+(?:\+security-\d{2})?)\.db$"
)
_CONFIG_ARCHIVE = re.compile(r"^grafana_config_(?P<ts>\d+)\.tar\.gz$")
_NEVRA = re.compile(r"^[A-Za-z0-9_.+-]+-\d+:[A-Za-z0-9_.^~+-]+\.[A-Za-z0-9_]+$")
_MAX_PLUGIN_FILE = 65536
_MAX_PLUGINS = 200
_MAX_HEALTH = 4096


def config(doc: Dict[str, Any]) -> Dict[str, Any]:
    """The mapping's assessor configuration."""
    return doc.get("assessor_config") or {}


def _edition(cfg: Dict[str, Any], edition_id: Optional[str]) -> Dict[str, Any]:
    return (cfg.get("editions") or {}).get(edition_id or "") or {}


def _label(cfg: Dict[str, Any], edition_id: Optional[str]) -> str:
    return str(_edition(cfg, edition_id).get("label") or "Grafana")


# -- release identity --------------------------------------------------------


def _channel_problem(
    cfg: Dict[str, Any],
    manager: str,
    bases: Sequence[str],
    repo: Optional[str],
    channel: Optional[str],
) -> Optional[str]:
    """Why one source of a candidate is not the vendor's stable repository."""
    if not any(governed.repo_matches(manager, repo, base) for base in bases):
        return f"{repo} is not the vendor's stable repository"
    stable = (cfg.get("channels") or {}).get(manager)
    if stable and channel not in stable:
        return (
            f"{repo} offers it from {channel or 'an unnamed channel'}, which is "
            "not the stable channel"
        )
    return None


def acquisition_history(
    pkg: Package, acquisition: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """How the installed package reached the host, as far as anything recorded
    it. Kept apart from what the installed files are."""
    repo, evidence, problem = governed.recorded_origin(pkg, acquisition)
    if problem is not None:
        return {
            "state": "not_recorded",
            "repository": None,
            "reason": problem["reason"],
        }
    if evidence == ACQUISITION_EVIDENCE:
        return {
            "state": "governed_installation",
            "repository": repo,
            "reason": "installed from the vendor's stable repository by a governed "
            "installation of this exact revision",
        }
    return {
        "state": "repository_id_recorded",
        "repository": repo,
        "reason": f"the package manager recorded only the repository id {repo}, "
        "not where that id pointed when the revision was installed",
    }


def installed_provenance(
    cfg: Dict[str, Any],
    pkg: Package,
    *,
    manager: str,
    edition_id: Optional[str],
    acquisition: Optional[Dict[str, Any]] = None,
    artifact: Optional[Tuple[str, str]] = None,
) -> Dict[str, Any]:
    """Whether the installed package is positively the vendor's release, judged
    apart from any offer. ``artifact`` is ``(status, detail)`` of comparing the
    installed files with the official artifact.

    A release identifier outside the stable grammar is never official, and
    neither is a revision recorded from another repository. Files that differ
    from the artifact leave the package unconfirmed whatever else is recorded.
    Otherwise it is official when the files match the artifact, or when Praxis
    holds the record of a governed installation of exactly this identity. The
    package manager's own history names only a repository id, which does not say
    where that id pointed when the package arrived, so on its own it is
    unknown."""
    bases = (_edition(cfg, edition_id).get("repositories") or {}).get(manager) or []
    if releases.package_release(cfg, manager, pkg.installed_version) is None:
        return {
            "status": "unofficial",
            "repository": pkg.install_origin_repo,
            "reason": f"{pkg.installed_version!r} is not a stable release "
            "identifier of the vendor's packages (a pre-release, a preview or "
            "another build)",
        }
    history = acquisition_history(pkg, acquisition)
    repo = history["repository"]
    if repo is not None and not any(
        governed.repo_matches(manager, repo, base) for base in bases
    ):
        return {
            "status": "unofficial",
            "repository": repo,
            "reason": f"the installed revision came from {repo}, which is not the "
            "vendor's stable repository",
        }
    status, detail = artifact or (
        "missing",
        "the installed files have not been compared with the official artifact; "
        "run the host check",
    )
    if status == "pass":
        return {
            "status": "official",
            "basis": "artifact_identity",
            "repository": repo,
            "evidence": ARTIFACT_EVIDENCE,
            "reason": "the installed files match the authenticated official artifact "
            "of this edition, revision and architecture; this shows what is "
            "installed, not how or from where it was installed",
        }
    if history["state"] == "governed_installation" and status != "fail":
        return {
            "status": "official",
            "basis": "governed_installation",
            "repository": repo,
            "evidence": ACQUISITION_EVIDENCE,
            "reason": history["reason"],
        }
    return {
        "status": "unknown",
        "repository": repo,
        "reason": detail,
    }


def _offered_provenance(
    cfg: Dict[str, Any],
    upd: Optional[PackageUpdate],
    *,
    manager: str,
    edition_id: Optional[str],
) -> Dict[str, Any]:
    if upd is None:
        return {"status": "none", "reason": "no update is offered"}

    def no(reason: str) -> Dict[str, Any]:
        return {"status": "unofficial", "reason": reason}

    bases = (_edition(cfg, edition_id).get("repositories") or {}).get(manager) or []
    if releases.package_release(cfg, manager, upd.available_version) is None:
        return no(
            f"{upd.available_version!r} is not a stable release identifier of the "
            "vendor's packages; pre-release, preview and beta builds are not "
            "qualified"
        )
    sources = governed.sources(upd)
    if not sources or upd.origin_sources_complete is False:
        return no("the repositories offering this version are not fully known")
    for repo, channel in sources:
        problem = _channel_problem(cfg, manager, bases, repo, channel)
        if problem:
            return no(problem)
    return {"status": "official", "reason": "offered by the vendor's stable repository"}


def _check_answer(check: Optional[Dict[str, Any]], ident: str) -> Tuple[str, str]:
    """``(status, detail)`` of one answer of the recorded host check, or
    ``missing`` when no check of this installation and offer holds one."""
    for item in (check or {}).get("checks") or []:
        if item.get("id") == ident:
            return str(item.get("status")), str(item.get("detail") or "")
    wanted = {
        "package_manager_offer": "the host has not confirmed the pinned offer",
        ARTIFACT_CHECK: "the installed files have not been compared with the "
        "official artifact",
    }.get(
        ident,
        "the host has not reported where the repository resolves this "
        "exact revision",
    )
    return "missing", f"{wanted}; run the host check"


def _located_identity(
    host_check: Optional[Dict[str, Any]],
    installed: Dict[str, Any],
    offered: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any], Optional[str]]:
    """``(installed, offered, located)`` after applying where the host reported
    the RPM repository resolves each revision. ``located`` is why the installed
    revision's location is not established."""
    located: Optional[str] = None
    if offered["status"] == "official":
        status, detail = _check_answer(host_check, "offered_location")
        if status != "pass":
            offered = {
                "status": "unofficial" if status == "fail" else "unconfirmed",
                "reason": detail,
            }
    if installed["status"] != "unofficial":
        status, detail = _check_answer(host_check, "installed_location")
        if status == "fail":
            installed = {**installed, "status": "unofficial", "reason": detail}
        elif status != "pass":
            located = detail
    return installed, offered, located


def _identity_reason(
    installed: Dict[str, Any],
    offered: Dict[str, Any],
    located: Optional[str],
    offer: str,
    offer_detail: str,
) -> str:
    """The first thing that keeps the release identity from being verified, or
    what it rests on."""
    if installed["status"] != "official":
        return f"installed package: {installed['reason']}"
    if offered["status"] != "official":
        return offered["reason"]
    if located is not None:
        return f"installed package: {located}"
    if offer != "pass":
        return offer_detail
    if installed.get("basis") == "artifact_identity":
        return (
            "the installed files match the official artifact and the offer comes "
            "from the vendor's stable repository"
        )
    return "installed from, and offered by, the vendor's stable repository"


def release_identity(
    cfg: Dict[str, Any],
    *,
    edition_id: Optional[str],
    manager: str,
    pkg: Package,
    upd: Optional[PackageUpdate],
    acquisition: Optional[Dict[str, Any]] = None,
    host_check: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Whether the installed package and the offered release are each positively
    the vendor's stable release of the installed edition, kept apart, with the
    acquisition history of the installed one beside them.

    The installed side rests on the artifact comparison of the recorded host
    check or on a governed installation. ``verified`` also needs that check, of
    exactly this installation and offer, to show the package manager confirming
    the pinned offer and, for RPM, the repository resolving both revisions to the
    vendor. Those answers count one by one: another requirement that fails says
    nothing about what the packages are. Where a repository points today never
    identifies the installed package."""
    installed = installed_provenance(
        cfg,
        pkg,
        manager=manager,
        edition_id=edition_id,
        acquisition=acquisition,
        artifact=(
            _check_answer(host_check, ARTIFACT_CHECK)
            if upd is not None
            else (
                "missing",
                "the installed files are compared with the official artifact by the "
                "host check of a pending update, and none is pending",
            )
        ),
    )
    offered = _offered_provenance(cfg, upd, manager=manager, edition_id=edition_id)
    offer, offer_detail = _check_answer(host_check, "package_manager_offer")
    located: Optional[str] = None
    if manager == origins.MANAGER_RPM:
        installed, offered, located = _located_identity(host_check, installed, offered)
    if offered["status"] == "official" and offer not in ("pass", "missing"):
        offered = {"status": "unconfirmed", "reason": offer_detail}
    verified = (
        installed["status"] == "official"
        and offered["status"] == "official"
        and located is None
        and offer == "pass"
    )
    return {
        "verified": verified,
        "edition": edition_id,
        "installed": installed,
        "offered": offered,
        "acquisition": acquisition_history(pkg, acquisition),
        "artifact": (host_check or {}).get("artifact"),
        "reason": _identity_reason(installed, offered, located, offer, offer_detail),
    }


# -- vendor-authored CVE records ---------------------------------------------


def _vendor_rows(db: Session, cfg: Dict[str, Any]) -> List[CveRecord]:
    assigners = [
        str(a).lower() for a in (cfg.get("vendor_records") or {}).get("assigners") or []
    ]
    if not assigners:
        return []
    return (
        db.query(CveRecord)
        .filter(
            CveRecord.state == "published",
            func.lower(CveRecord.assigner).in_(assigners),
        )
        .order_by(CveRecord.cve_id)
        .all()
    )


class _Applicable:
    """One record as it concerns the installed edition."""

    def __init__(self, row: CveRecord, view: releases.RecordView, stated: bool) -> None:
        self.row = row
        self.view = view
        # False when the record names the product without settling whether this
        # edition is meant.
        self.stated = stated


def _applicable_records(
    cfg: Dict[str, Any], rows: Sequence[CveRecord], edition_id: str
) -> Tuple[List[_Applicable], int, int]:
    """``(applicable, considered, other_edition)``: the records that concern the
    edition, how many concern the server at all and how many of those name only
    the other edition."""
    found: List[_Applicable] = []
    considered = 0
    elsewhere = 0
    for row in rows:
        stated, unstated, named = releases.edition_entries(
            cfg, row.affected or [], edition_id
        )
        if not named:
            continue
        considered += 1
        if stated:
            found.append(_Applicable(row, releases.RecordView(stated), True))
        elif unstated:
            found.append(_Applicable(row, releases.RecordView(unstated), False))
        else:
            elsewhere += 1
    return found, considered, elsewhere


def _finding(item: _Applicable, installed: releases.Release) -> Dict[str, Any]:
    fixed = releases.first_clear([item.view], installed)
    return {
        "cve_id": item.row.cve_id,
        "title": item.row.title,
        "affected_branch": releases.series_text(installed),
        "fixed_in": releases.release_text(fixed) if fixed else None,
        "fixed_branches": releases.fixed_branches(item.view),
        "published": (
            item.row.date_published.isoformat() + "Z"
            if item.row.date_published
            else None
        ),
    }


def vendor_findings(
    db: Session,
    cfg: Dict[str, Any],
    *,
    manager: str,
    edition_id: str,
    installed_version: str,
    offered_version: Optional[str],
    identity: Dict[str, Any],
) -> Dict[str, Any]:
    """The vendor evidence, with every result held unconfirmed unless the
    installed package is positively the vendor's stable release."""
    out = _vendor_findings(
        db,
        cfg,
        manager=manager,
        edition_id=edition_id,
        installed_version=installed_version,
        offered_version=offered_version,
        identity=identity,
    )
    if identity["installed"]["status"] != "official":
        out["claimed"] = False
        out["state"] = INSUFFICIENT
        out["reason"] = (
            "the installed package is not confirmed as the vendor's release "
            f"({identity['installed']['reason']}); " + out["reason"]
        )
    return out


def _judge_records(
    cfg: Dict[str, Any],
    records: Sequence[_Applicable],
    edition_id: str,
    installed: releases.Release,
    offered: Optional[releases.Release],
) -> Tuple[List[_Applicable], Dict[str, str], List[str]]:
    """``(findings, unresolved, offered_affected)``: the records that affect the
    installed release, why others could not be settled by CVE id and the CVE ids
    that affect the offered release."""
    findings: List[_Applicable] = []
    unresolved: Dict[str, str] = {}
    offered_affected: List[str] = []
    for item in records:
        have, why = item.view.evaluate(installed)
        off, off_why = item.view.evaluate(offered) if offered else (releases.CLEAR, "")
        if not item.stated:
            if have != releases.CLEAR or off != releases.CLEAR:
                unresolved[item.row.cve_id] = (
                    "the record names only the product and does not say whether "
                    f"{_label(cfg, edition_id)} is affected"
                )
            continue
        if have == releases.AFFECTED:
            findings.append(item)
        elif have == releases.UNKNOWN:
            unresolved[item.row.cve_id] = why
        if off == releases.AFFECTED:
            offered_affected.append(item.row.cve_id)
        elif off == releases.UNKNOWN:
            unresolved.setdefault(item.row.cve_id, off_why)
    return findings, unresolved, offered_affected


def _judge_without_findings(out: Dict[str, Any]) -> None:
    """The result when no record places the installed release in an affected
    range: clean only when nothing is unsettled or affects the offer."""
    if out["unresolved"]:
        out["reason"] = (
            f"{len(out['unresolved'])} vendor record(s) could not be settled for "
            "this release and edition: " + out["unresolved"][0]["reason"]
        )
    elif out["offered_affected"]:
        out["reason"] = (
            f"the offered release {out['offered_upstream']} is itself affected by "
            + ", ".join(out["offered_affected"][:5])
        )
    else:
        out["state"] = NO_VENDOR_FINDING
        out["reason"] = (
            "no imported vendor record places the installed release and edition "
            "in an affected range"
        )


def _vendor_findings(  # pylint: disable=too-many-locals
    db: Session,
    cfg: Dict[str, Any],
    *,
    manager: str,
    edition_id: str,
    installed_version: str,
    offered_version: Optional[str],
    identity: Dict[str, Any],
) -> Dict[str, Any]:
    installed = releases.package_release(cfg, manager, installed_version)
    offered = releases.package_release(cfg, manager, offered_version)
    out: Dict[str, Any] = {
        "installed_upstream": (releases.release_text(installed) if installed else None),
        "offered_upstream": releases.release_text(offered) if offered else None,
        "required_fixed_version": None,
        "state": INSUFFICIENT,
        "reason": "",
        "records_considered": 0,
        "findings": [],
        "unresolved": [],
        "offered_affected": [],
        "identity": identity,
        "claimed": False,
    }
    if installed is None:
        out["reason"] = "the installed version cannot be read as a stable release"
        return out
    records, considered, elsewhere = _applicable_records(
        cfg, _vendor_rows(db, cfg), edition_id
    )
    out["records_considered"] = considered
    if not considered:
        out["reason"] = (
            "no vendor-authored CVE records about the server have been imported, "
            "so the installed release cannot be judged"
        )
        return out
    findings, unresolved, offered_affected = _judge_records(
        cfg, records, edition_id, installed, offered
    )
    out["findings"] = [_finding(item, installed) for item in findings]
    out["unresolved"] = [
        {"cve_id": cve, "reason": reason} for cve, reason in sorted(unresolved.items())
    ]
    out["offered_affected"] = sorted(offered_affected)
    other = (
        f"; {elsewhere} record(s) name only another edition and are not applied"
        if elsewhere
        else ""
    )
    if findings:
        _judge_offer(
            out,
            records=[i.view for i in records],
            findings=findings,
            installed=installed,
            offered=offered,
            offered_version=offered_version,
        )
    else:
        _judge_without_findings(out)
    out["reason"] += other
    return out


def _judge_without_common_fix(
    out: Dict[str, Any],
    findings: Sequence[_Applicable],
    installed: releases.Release,
    offered_version: Optional[str],
) -> None:
    """The result when no release of the series is clear of every record."""
    unnamed = sorted(
        i.row.cve_id
        for i in findings
        if not any(
            p > installed and releases.series(p) == releases.series(installed)
            for p in i.view.fix_points()
        )
    )
    if unnamed:
        out["state"] = NO_BRANCH_FIX
        out["reason"] = "the vendor names no fixed release of this series for " + (
            ", ".join(unnamed[:5])
        )
        return
    out["reason"] = (
        "no release of this series is clear of every applicable record, so no "
        "common fixed version or fix claim is established; the fix each record "
        "names is listed with it"
        + (": " + out["unresolved"][0]["reason"] if out["unresolved"] else "")
    )
    if offered_version and out["offered_affected"]:
        out["state"] = REPOSITORY_LAG
        out["reason"] = (
            f"the offered release {out['offered_upstream']} is still affected by "
            + ", ".join(out["offered_affected"][:5])
        )


def _judge_affected_offer(
    out: Dict[str, Any],
    records: Sequence[releases.RecordView],
    installed: releases.Release,
    offered: releases.Release,
) -> None:
    """The result when the offered release is itself affected; the fix named is
    then one above the offer, and only inside the installed series."""
    later = releases.first_clear(records, offered)
    if later is not None and releases.series(later) != releases.series(installed):
        later = None
    out["required_fixed_version"] = releases.release_text(later) if later else None
    out["state"] = REPOSITORY_LAG
    out["reason"] = (
        f"the offered release {out['offered_upstream']} is still affected by "
        + ", ".join(out["offered_affected"][:5])
        + (f"; the vendor fix is {releases.release_text(later)}" if later else "")
    )


def _claim_fix(
    out: Dict[str, Any], findings: Sequence[_Applicable], fixed: Optional[str]
) -> None:
    """Claim the fix for an offer outside every affected range, unless the
    records or the release identity do not support a claim."""
    if out["unresolved"]:
        out["reason"] = (
            f"{len(out['unresolved'])} vendor record(s) could not be settled, so "
            "no fix is claimed: " + out["unresolved"][0]["reason"]
        )
    elif any(i.row.origin != "feed" for i in findings):
        out["reason"] = (
            "the offered release is outside every affected range, but a record "
            "involved was uploaded by hand; a fix is claimed only from records "
            "retrieved from the CVE List"
        )
    elif not out["identity"]["verified"]:
        out["reason"] = (
            "the offered release is outside every affected range, but the release "
            "identity is not verified: " + out["identity"]["reason"]
        )
    else:
        out["state"] = FIX_OFFERED
        out["claimed"] = True
        out["reason"] = (
            f"the offered release {out['offered_upstream']} is outside every "
            f"vendor affected range for this edition; the vendor fix is {fixed}"
        )


def _judge_offer(  # pylint: disable=too-many-arguments
    out: Dict[str, Any],
    *,
    records: Sequence[releases.RecordView],
    findings: Sequence[_Applicable],
    installed: releases.Release,
    offered: Optional[releases.Release],
    offered_version: Optional[str],
) -> None:
    """Whether the offered release fixes what the installed one is affected by,
    and the claim when that is proved."""
    required = releases.first_clear(records, installed)
    fixed = releases.release_text(required) if required else None
    out["required_fixed_version"] = fixed
    if required is None:
        _judge_without_common_fix(out, findings, installed, offered_version)
    elif not offered_version:
        out["state"] = REPOSITORY_LAG
        out["reason"] = (
            f"the vendor fixed this series in {fixed} but the repository offers "
            "no update"
        )
    elif offered is None:
        out["reason"] = (
            f"the offered version {offered_version} cannot be read as a stable "
            f"release; the vendor fix is {fixed}"
        )
    elif out["offered_affected"]:
        _judge_affected_offer(out, records, installed, offered)
    elif offered <= installed or offered < required:
        out["state"] = REPOSITORY_LAG
        out["reason"] = (
            f"the offered release {out['offered_upstream']} is below the vendor "
            f"fix {fixed}"
        )
    elif releases.series(offered) != releases.series(installed):
        out["reason"] = (
            f"the offered release {out['offered_upstream']} is in another series, "
            "so no fix is claimed for it; to be offered the fix of the installed "
            f"series ({fixed}) pin the repository to that series on the host"
        )
    else:
        _claim_fix(out, findings, fixed)


# -- assessment ----------------------------------------------------------------


def host_check_binding(
    pkg: Package, upd: PackageUpdate, *, manager: str, edition_id: str
) -> Dict[str, Any]:
    """Exactly what a host check vouches for: this installed package of this
    edition and architecture, and this pinned offer from these sources."""
    return {
        "package_id": pkg.id,
        "package": pkg.name,
        "edition": edition_id,
        "manager": manager,
        "architecture": pkg.architecture,
        "installed_version": pkg.installed_version,
        "installed_epoch": pkg.epoch,
        "installed_origin": pkg.install_origin_repo,
        "installed_origin_evidence": pkg.install_origin_evidence,
        "offered_version": upd.available_version,
        "offered_epoch": upd.available_epoch,
        "offered_architecture": upd.available_arch,
        "offered_sources": sorted(
            [repo or "", channel or ""] for repo, channel in governed.sources(upd)
        ),
        "offered_sources_complete": upd.origin_sources_complete,
    }


def current_host_check(
    db: Session,
    cfg: Dict[str, Any],
    pkg: Package,
    upd: Optional[PackageUpdate],
    *,
    manager: str,
    edition_id: str,
) -> Optional[Dict[str, Any]]:
    """The recorded host check that applies to this installation and offer, or
    why one is required. None when nothing is offered."""
    if upd is None:
        return None
    return _APPLICATION.host_check(
        db,
        pkg.system_id,
        host_check_binding(pkg, upd, manager=manager, edition_id=edition_id),
        max_age_hours=float((cfg.get("host_check") or {}).get("max_age_hours") or 24),
    )


def _host_requirements(
    cfg: Dict[str, Any], manager: str
) -> List[Tuple[str, str, Tuple[str, ...], str]]:
    """``(id, label, host check ids, what must hold)`` per host requirement."""
    backups = (cfg.get("prerequisites") or {}).get("backup_dir")
    hours = (cfg.get("prerequisites") or {}).get("backup_max_age_hours")
    wanted = [
        (
            ARTIFACT_CHECK,
            "Installed files are the official artifact",
            (ARTIFACT_CHECK,),
            "every file the vendor's authenticated artifact for this edition, "
            "revision and architecture ships is installed unchanged, and the "
            "program directory holds nothing else; declared configuration files "
            "are not judged",
        ),
        (
            "package_manager_offer",
            "The host confirms the pinned offer",
            ("package_manager_offer",),
            "the package manager reports the reviewed installed revision and offers "
            "exactly the pinned one from the reviewed repository",
        ),
        (
            "service_health",
            "Running and healthy before the update",
            ("service_health",),
            "the packaged service owns the local listener and reports the "
            "installed release with a healthy database",
        ),
        (
            "database",
            "Embedded database, no migration of an external one",
            ("database",),
            "the running server is configured for and holds open the packaged "
            "SQLite database file, one instance; another path, an external database "
            "or high availability needs a guided upgrade",
        ),
        (
            "plugin_compatibility",
            "Plugin compatibility",
            ("plugin_compatibility",),
            "every installed plugin declares support for the offered release; a "
            "plugin that does not, or declares nothing readable, needs a guided "
            "upgrade",
        ),
        (
            "recovery_readiness",
            "Backup and recovery",
            ("recovery_readiness",),
            f"a database copy of the installed release and a configuration archive "
            f"in {backups}, less than {hours} hours old",
        ),
    ]
    if manager == origins.MANAGER_RPM:
        wanted.append(
            (
                "repository_location",
                "Repository points at the vendor",
                ("installed_location", "offered_location"),
                "the configured repository resolves the exact installed and offered "
                "revisions to the vendor's stable download location",
            )
        )
    return wanted


def _requirement_result(
    found: Sequence[Optional[Dict[str, Any]]], requirement: str
) -> Tuple[str, str]:
    """``(status, detail)`` of one requirement from the answers of its host
    checks, None for a check that gave none."""
    if any(c is not None and c["status"] == "fail" for c in found):
        status = UNMET
    elif all(c is not None and c["status"] == "pass" for c in found):
        status = MET
    else:
        status = UNKNOWN
    problems = [c["detail"] for c in found if c is not None and c["status"] != "pass"]
    if problems:
        return status, "; ".join(problems)
    if status == UNKNOWN:
        return status, f"not checked for this offer: {requirement}"
    return status, requirement


def _host_prerequisites(
    cfg: Dict[str, Any], manager: str, check: Optional[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """The host requirements with what the current host check found for each."""
    wanted = _host_requirements(cfg, manager)
    answers = {c["id"]: c for c in (check or {}).get("checks") or []}
    items = []
    for ident, label, sources_, requirement in wanted:
        status, detail = _requirement_result(
            [answers.get(i) for i in sources_], requirement
        )
        items.append({"id": ident, "label": label, "status": status, "detail": detail})
    return items


def _prerequisites(
    db: Session,
    system: System,
    topo: Dict[str, Any],
    qualification: Optional[Dict[str, Any]],
    cfg: Dict[str, Any],
    manager: str,
    check: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    items = [
        {
            "id": "single_instance",
            "label": "Single-instance installation",
            "status": (
                MET
                if topo["state"] == TOPOLOGY_SINGLE
                else (UNKNOWN if topo["state"] == TOPOLOGY_UNKNOWN else UNMET)
            ),
            "detail": topo["detail"],
        }
    ]
    if qualification is not None:
        items.append(
            {
                "id": "upgrade_path",
                "label": "Patch update inside the installed series",
                "status": MET if qualification.get("qualified") else UNMET,
                "detail": (
                    "a patch release, security build or packaging revision of the "
                    "installed series"
                    if qualification.get("qualified")
                    else qualification.get("reason") or "not qualified"
                ),
            }
        )
    items.append(governed.free_space(db, system.id, cfg))
    return items + _host_prerequisites(cfg, manager, check)


def _installation_reasons(
    identity: Dict[str, Any],
    qualification: Optional[Dict[str, Any]],
    topo: Dict[str, Any],
) -> List[Dict[str, str]]:
    """The reasons for a guided upgrade that need no host check answer: the
    installed package's identity, the qualification and the topology."""
    reasons: List[Dict[str, str]] = []
    if identity["installed"]["status"] != "official":
        reasons.append(
            {
                "code": "installed_origin_unknown",
                "message": "the installed package is not identified as the vendor's "
                f"release ({identity['installed']['reason']}), so no package update "
                "is planned; accepting an origin change for the repository does not "
                "identify it",
            }
        )
    if qualification is not None and not qualification.get("qualified"):
        reasons.append(
            {
                "code": qualification.get("code") or "not_qualified",
                "message": qualification.get("reason") or "not qualified",
            }
        )
    if topo["state"] != TOPOLOGY_SINGLE:
        reasons.append({"code": f"topology_{topo['state']}", "message": topo["detail"]})
    return reasons


def _guided_reasons(
    identity: Dict[str, Any],
    qualification: Optional[Dict[str, Any]],
    topo: Dict[str, Any],
    check: Dict[str, Any],
) -> List[Dict[str, str]]:
    """Why an update that is not refused is still not a package update."""
    reasons = _installation_reasons(identity, qualification, topo)
    problems = [c for c in check["checks"] if c["status"] != "pass"]
    reasons.extend(
        {"code": f"host_check_{c['id']}", "message": c["detail"]} for c in problems
    )
    if check["state"] != governed.HOST_CHECK_PASSED and not problems and not reasons:
        reasons.append(
            {
                "code": "host_check_required",
                "message": "no package update is planned until the host check of "
                f"this exact offer passes: {check['reason'] or 'it did not pass'}",
            }
        )
    if not reasons and not identity["verified"]:
        reasons.append(
            {"code": "provenance_unconfirmed", "message": identity["reason"]}
        )
    return reasons


def guided_upgrade(
    doc: Dict[str, Any],
    reasons: Sequence[Dict[str, str]],
    target: Optional[str],
) -> Dict[str, Any]:
    """What the operator follows when the update is not a package update. The
    vendor lists no required intermediate releases, so none is invented."""
    release = f"{target}, the release the repository offers" if target else "a release"
    return {
        "reasons": list(reasons),
        "target": target,
        "next_required_stop": None,
        "stop_beyond_target": None,
        "required_stops": [],
        "ordered_path": [],
        "reference": doc["upgrade_constraints"].get("reference"),
        "steps": [
            "Confirm what is installed: where the package came from, why any file "
            "differs from the vendor's artifact, and which database the running "
            "server uses, including a [database] path setting and GF_DATABASE_PATH.",
            "Back up that database with the tooling of the database in use, and the "
            "configuration, and keep both off the host.",
            "Read the vendor upgrade guide for every minor and major release "
            "between the installed one and the target.",
            "Confirm every installed plugin supports the target release and update "
            "the ones that do not.",
            f"Upgrade to {release}, following the vendor guidance when more than "
            "one instance shares a database.",
            "Verify the running version and health of every instance, then scan the "
            "host again.",
        ],
    }


def _unofficial_blockers(identity: Dict[str, Any]) -> List[Dict[str, str]]:
    """Refusals for an installed or offered release that is not official."""
    blockers: List[Dict[str, str]] = []
    if identity["installed"]["status"] == "unofficial":
        blockers.append(
            governed.fail(
                CODE_NOT_QUALIFIED,
                "the installed package is not an official stable release: "
                + identity["installed"]["reason"],
            )
        )
    if identity["offered"]["status"] == "unofficial":
        blockers.append(
            governed.fail(
                CODE_NOT_QUALIFIED,
                "the offered version is not a stable release from the vendor's "
                "repository: " + identity["offered"]["reason"],
            )
        )
    return blockers


def _update_route(
    identity: Dict[str, Any],
    qualification: Optional[Dict[str, Any]],
    topo: Dict[str, Any],
    check: Optional[Dict[str, Any]],
    prerequisites: Sequence[Dict[str, Any]],
) -> Tuple[str, List[Dict[str, str]], List[Dict[str, str]]]:
    """``(route, blockers, guided reasons)`` for an update that is offered and is
    neither the same version nor a downgrade."""
    blockers = _unofficial_blockers(identity)
    if blockers:
        return ROUTE_BLOCKED, blockers, []
    reasons = _guided_reasons(identity, qualification, topo, check)
    if reasons:
        blockers = [
            governed.fail(
                CODE_NOT_QUALIFIED,
                f"guided upgrade required: {reason['message']}",
            )
            for reason in reasons
        ]
        return ROUTE_GUIDED, blockers, reasons
    blockers = [
        governed.fail(CODE_NOT_QUALIFIED, f"{p['label']}: {p['detail']}")
        for p in prerequisites
        if p["id"] == "free_space" and p["status"] == UNMET
    ]
    return (ROUTE_BLOCKED if blockers else ROUTE_PACKAGE), blockers, []


def assess(  # pylint: disable=too-many-arguments,too-many-locals
    db: Session,
    doc: Dict[str, Any],
    *,
    manager: str,
    pkg: Package,
    upd: Optional[PackageUpdate],
    system: Optional[System],
    qualification: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """The Grafana view of one installed server package and its candidate."""
    cfg = config(doc)
    if system is None:
        system = db.query(System).filter(System.id == pkg.system_id).first()
    found = mappings.find_mapping_for_package(manager, pkg.name)
    edition_id = found[1]["id"] if found is not None else ""
    acquisition = None
    if pkg.install_origin_evidence == ACQUISITION_EVIDENCE:
        acquisition = acquisition_binding(
            db, pkg, cfg=cfg, edition_id=edition_id, manager=manager
        )
    check = current_host_check(
        db, cfg, pkg, upd, manager=manager, edition_id=edition_id
    )
    identity = release_identity(
        cfg,
        edition_id=edition_id,
        manager=manager,
        pkg=pkg,
        upd=upd,
        acquisition=acquisition,
        host_check=check,
    )
    vendor = vendor_findings(
        db,
        cfg,
        manager=manager,
        edition_id=edition_id,
        installed_version=pkg.installed_version,
        offered_version=upd.available_version if upd is not None else None,
        identity=identity,
    )
    topo = governed.topology(system, cfg)
    prerequisites = _prerequisites(db, system, topo, qualification, cfg, manager, check)
    reasons: List[Dict[str, str]] = []
    blockers: List[Dict[str, str]] = []
    terminal = qualification is not None and qualification.get("code") in (
        "same_version",
        "downgrade",
    )
    if upd is None or terminal:
        route = ROUTE_NONE
    else:
        route, blockers, reasons = _update_route(
            identity, qualification, topo, check, prerequisites
        )
    return {
        "role": "server",
        "versions": {
            "installed": pkg.installed_version,
            "offered": upd.available_version if upd is not None else None,
            "fixed": vendor["required_fixed_version"],
        },
        "vendor": vendor,
        "topology": topo,
        "prerequisites": prerequisites,
        "host_check": check,
        "route": route,
        "guided_upgrade": (
            guided_upgrade(doc, reasons, vendor["offered_upstream"])
            if route == ROUTE_GUIDED
            else None
        ),
        "coverage": coverage(doc),
        "blockers": blockers,
        "fix_claim": (
            {
                "claimed": True,
                "basis": "vendor_cve_record",
                "fixed_version": vendor["required_fixed_version"],
                "cves": sorted({f["cve_id"] for f in vendor["findings"]}),
            }
            if vendor["claimed"]
            else None
        ),
    }


# -- read-only host commands ---------------------------------------------------


def _runtime(cfg: Dict[str, Any]) -> Dict[str, str]:
    """The mapping's runtime paths, validated and quoted for a shell script."""
    spec = cfg.get("runtime") or {}
    service = str(spec.get("service") or "")
    if not _SERVICE_NAME.match(service):
        raise ValueError("the service name is not a plain unit name")
    port = spec.get("port")
    if not isinstance(port, int) or not 0 < port < 65536:
        raise ValueError("the listener port is not a port number")
    out = {
        key: shlex.quote(governed.safe_path(spec.get(key), key))
        for key in ("version_file", "config_file", "plugins_dir", "database_file")
    }
    out["service"] = shlex.quote(service)
    out["port_hex"] = f"{port:04X}"
    out["health_url"] = shlex.quote(governed.local_url(spec.get("health_url")))
    return out


def _main_pid(rt: Dict[str, str]) -> str:
    return (
        f"pid=$(systemctl show -p MainPID --value {rt['service']} 2>/dev/null); "
        'case "$pid" in ""|*[!0-9]*) pid=0;; esac; '
    )


def _service_argv(cfg: Dict[str, Any]) -> List[str]:
    """The unit state, its main process and binary, and which process holds the
    listening sockets on the service port."""
    rt = _runtime(cfg)
    return governed.sh(
        _main_pid(rt)
        + f"echo PRAXIS_ACTIVE; systemctl is-active {rt['service']} 2>/dev/null; "
        'echo PRAXIS_PID; echo "$pid"; '
        'echo PRAXIS_EXE; [ "$pid" -gt 0 ] && readlink "/proc/$pid/exe" 2>/dev/null; '
        "echo PRAXIS_LISTEN; "
        f'for i in $(awk \'$4 == "0A" && $2 ~ /:{rt["port_hex"]}$/ {{print $10}}\' '
        "/proc/net/tcp /proc/net/tcp6 2>/dev/null); do "
        'if [ "$pid" -gt 0 ] && ls -l "/proc/$pid/fd" 2>/dev/null | '
        'grep -qF "socket:[$i]"; then echo "owned $i"; else echo "foreign $i"; fi; '
        "done; echo PRAXIS_SERVICE_END"
    )


def _config_argv(cfg: Dict[str, Any]) -> List[str]:
    """Where the running server keeps its data and which database it uses, from
    the configuration file, the process environment, the command line and the
    database files the process holds open. No connection string, password or
    other secret value is printed."""
    rt = _runtime(cfg)
    ini = (
        "/^[[:space:]]*[#;]/ {next} "
        '/^[[:space:]]*\\[/ {s = $0; sub(/^[[:space:]]*\\[/, "", s); '
        'sub(/\\].*$/, "", s); next} '
        '/=/ {k = $0; sub(/=.*/, "", k); gsub(/[[:space:]]/, "", k); '
        'v = $0; sub(/^[^=]*=/, "", v); '
        'gsub(/^[[:space:]"`]+|[[:space:]"`]+$/, "", v); if (v == "") next; '
        'if (s == "database" && k == "type") print "ini database.type " v; '
        'else if (s == "database" && k == "path") print "ini database.path " v; '
        'else if (s == "database" && k == "url") print "ini database.url set"; '
        'else if (s == "paths" && (k == "data" || k == "plugins")) '
        'print "ini paths." k " " v; '
        'else if (s == "unified_alerting" && (k == "ha_peers" || '
        'k == "ha_redis_address")) print "ini ha set"}'
    )
    env = (
        '{p = index($0, "="); if (!p) next; k = substr($0, 1, p - 1); '
        "v = substr($0, p + 1); "
        "if (k ~ /^GF_(DATABASE_(URL|TYPE|PATH)|PATHS_(DATA|PLUGINS))__/ || "
        'k == "GF_DATABASE_URL") print "env database.url set"; '
        'else if (k == "GF_DATABASE_TYPE") print "env database.type " v; '
        'else if (k == "GF_DATABASE_PATH") print "env database.path " v; '
        'else if (k == "GF_PATHS_DATA") print "env paths.data " v; '
        'else if (k == "GF_PATHS_PLUGINS") print "env paths.plugins " v; '
        'else if (k ~ /^GF_UNIFIED_ALERTING_HA_(PEERS|REDIS_ADDRESS)/ && v != "") '
        'print "env ha set"}'
    )
    cmd = (
        'config_next {print "cmd config " $0; config_next = 0; next} '
        "/^--?config$/ {config_next = 1; next} "
        '/^--?config=/ {sub(/^--?config=/, ""); print "cmd config " $0; next} '
        '/^cfg:default\\.paths\\.data=/ {sub(/^[^=]*=/, ""); '
        'print "cmd paths.data " $0; next} '
        '/^cfg:default\\.paths\\.plugins=/ {sub(/^[^=]*=/, ""); '
        'print "cmd paths.plugins " $0; next} '
        '/^cfg:(default\\.)?database\\./ {print "cmd database set"; next} '
        '/^cfg:paths\\.(data|plugins)=/ {print "cmd paths override"}'
    )
    conf = rt["config_file"]
    # Every SQLite file the server process holds open, and whether it is the very
    # file at the packaged path as the host sees it.
    opened = (
        'if [ "$pid" -gt 0 ] && ls "/proc/$pid/fd" >/dev/null 2>&1; then '
        'echo "read fds"; '
        f"want=$(stat -Lc %d:%i {rt['database_file']} 2>/dev/null); "
        'for f in "/proc/$pid/fd"/*; do [ -f "$f" ] || continue; '
        '[ "$(head -c 15 "$f" 2>/dev/null | tr -d "\\0")" = "SQLite format 3" ] '
        "|| continue; "
        'kind=other; [ -n "$want" ] && [ "$(stat -Lc %d:%i "$f" 2>/dev/null)" = '
        '"$want" ] && kind=same; '
        'printf "open %s %s\\n" "$kind" "$(printf %s "$(readlink "$f")" | '
        'tr "\\n" "?")"; done | sort -u; fi; '
    )
    return governed.sh(
        _main_pid(rt) + "echo PRAXIS_CONFIG; "
        f"if [ -f {conf} ] && out=$(awk {shlex.quote(ini)} {conf} 2>/dev/null); then "
        'echo "read ini"; printf "%s\\n" "$out"; fi; '
        'if [ "$pid" -gt 0 ] && env=$(tr "\\0" "\\n" 2>/dev/null < "/proc/$pid/environ"); '
        'then echo "read env"; '
        f'printf "%s\\n" "$env" | awk {shlex.quote(env)}; fi; '
        'if [ "$pid" -gt 0 ] && args=$(tr "\\0" "\\n" 2>/dev/null < "/proc/$pid/cmdline"); '
        'then echo "read cmd"; '
        f'printf "%s\\n" "$args" | awk {shlex.quote(cmd)}; fi; ' + opened + "true"
    )


def _plugins_argv(cfg: Dict[str, Any]) -> List[str]:
    """The descriptor of every plugin in the plugin directory, base64 encoded so
    that its content cannot be confused with this script's own markers."""
    rt = _runtime(cfg)
    return governed.sh(
        f"d={rt['plugins_dir']}; n=0; echo PRAXIS_PLUGINS; "
        'if [ -d "$d" ] && ls -A "$d" >/dev/null 2>&1; then '
        'for p in "$d"/* "$d"/.[!.]*; do [ -d "$p" ] || continue; '
        "n=$((n + 1)); name=$(printf '%s' \"${p##*/}\" | tr -c 'A-Za-z0-9_.-' '_'); "
        f'[ "$n" -gt {_MAX_PLUGINS} ] && {{ echo "toomany -"; break; }}; f=; '
        'for c in "$p/plugin.json" "$p/dist/plugin.json"; do '
        '[ -f "$c" ] && { f=$c; break; }; done; '
        f'if [ -z "$f" ] || [ "$(wc -c < "$f")" -gt {_MAX_PLUGIN_FILE} ]; then '
        'echo "unreadable $name"; else '
        'printf \'plugin %s %s\\n\' "$name" "$(base64 < "$f" | tr -d \'\\n\')"; fi; '
        "done; echo listed; "
        'elif [ ! -e "$d" ]; then echo listed; fi; true'
    )


def _backups_argv(cfg: Dict[str, Any]) -> List[str]:
    """Nonempty regular recovery files: database copies that carry the SQLite
    header and configuration archives that hold the configuration file."""
    spec = cfg.get("prerequisites") or {}
    where = shlex.quote(governed.safe_path(spec.get("backup_dir"), "backup_dir"))
    listing = "stat -c '%Y %s' \"$f\" | tr -d '\\n'; echo \" ${f##*/}\""
    return governed.sh(
        f"d={where}; echo PRAXIS_DATA; "
        'for f in "$d"/grafana_db_*.db; do '
        '[ -f "$f" ] && [ ! -L "$f" ] && [ -s "$f" ] || continue; '
        '[ "$(head -c 15 "$f" 2>/dev/null)" = "SQLite format 3" ] || continue; '
        f"{listing}; done; "
        "echo PRAXIS_CONFIG; "
        'for f in "$d"/grafana_config_*.tar.gz; do '
        '[ -f "$f" ] && [ ! -L "$f" ] && [ -s "$f" ] || continue; '
        "tar -tzf \"$f\" 2>/dev/null | grep -Eq '(^|/)grafana\\.ini$' || continue; "
        f"{listing}; done; "
        "echo PRAXIS_NOW; date +%s"
    )


def _health_argv(cfg: Dict[str, Any]) -> List[str]:
    rt = _runtime(cfg)
    return governed.sh(
        "echo PRAXIS_HEALTH; "
        f"curl -sS --max-time 15 -w '\\nPRAXIS_HTTP %{{http_code}}\\n' {rt['health_url']} "
        f"2>/dev/null | head -c {_MAX_HEALTH}; true"
    )


def _nevra(name: Any, epoch: Any, version: Any, arch: Any) -> str:
    """The exact RPM identity a location is asked for."""
    if not isinstance(epoch, int) or not name or not version or not arch:
        raise ValueError("the exact package identity is not recorded")
    text = f"{name}-{epoch}:{version}.{arch}"
    if not _NEVRA.match(text):
        raise ValueError("the package identity is not a plain NEVRA")
    return text


def _location_argv(cfg: Dict[str, Any], candidate: Dict[str, Any]) -> List[str]:
    """Where the configured repository resolves the exact installed and offered
    revisions: for each, how many package files it names, how many of them lie
    outside the vendor's stable download location and how the lookup exited. A
    repository id says nothing about where it points, and the names printed by a
    lookup that failed are not a whole answer."""
    base = str(cfg.get("rpm_location_base") or "")
    if not _HTTPS_BASE.match(base):
        raise ValueError("the repository location must be an https base address")
    repo = str(cfg.get("rpm_repository") or "")
    if not _REPO_ID.match(repo):
        raise ValueError("the repository id is not a plain identifier")
    name = candidate.get("name")
    if name not in {p["name"] for ed in _packaged_editions() for p in ed["packages"]}:
        raise ValueError("not a server package of the mapping")
    script = ""
    for label in ("installed", "offered"):
        nevra = _nevra(
            name,
            candidate.get(f"{label}_epoch"),
            candidate.get(f"{label}_version"),
            candidate.get("architecture"),
        )
        # Only lines that name a package file count: dnf can print progress on
        # standard output while it refreshes. The output is held before it is
        # counted so that the exit status is dnf's own, not the counter's.
        script += (
            f"found=$(dnf -q repoquery --repo {shlex.quote(repo)} --location "
            f"{shlex.quote(nevra)} 2>/dev/null); rc=$?; "
            "printf '%s\\n' \"$found\" | "
            f'awk -v base={shlex.quote(base)} -v what={label} -v rc="$rc" '
            "'/\\.rpm[[:space:]]*$/ {total++; if (index($1, base) != 1) other++} "
            'END {print "PRAXIS_LOCATIONS " what " " total + 0 " " other + 0 " " rc}\'; '
        )
    return governed.sh(script + "true")


class ArtifactCheck:
    """The comparison of one installed package with the vendor's artifact of the
    same name, native revision and architecture: the read-only command to ask the
    host and how its answer is judged. Preparing it fetches and authenticates the
    artifact; without that there is no command and no positive answer."""

    def __init__(
        self,
        cfg: Dict[str, Any],
        *,
        manager: str,
        name: str,
        version: Optional[str],
        epoch: Optional[int],
        architecture: Optional[str],
    ) -> None:
        self.cfg = cfg.get("artifact") or {}
        self.argv: Optional[List[str]] = None
        self.manifest: Optional[artifacts.Manifest] = None
        self.facts: Dict[str, Any] = {
            "package": name,
            "version": version,
            "epoch": epoch,
            "architecture": architecture,
        }
        self.problem = ""
        packaged = {p["name"] for ed in _packaged_editions() for p in ed["packages"]}
        rpm = manager == origins.MANAGER_RPM
        if (
            name not in packaged
            or not version
            or not architecture
            or (rpm and not isinstance(epoch, int))
        ):
            self.problem = "the exact installed package identity is not recorded"
            return
        # A Debian revision string carries its own epoch.
        identity = artifacts.Identity(
            manager, name, version, epoch if rpm else 0, architecture
        )
        try:
            self.manifest = artifacts.obtain(self.cfg, identity)
            self.argv = governed.sh(artifacts.listing_script(self.cfg, self.manifest))
        except artifacts.ArtifactError as exc:
            self.facts["error"] = exc.code
            self.problem = (
                f"no authenticated official artifact of {identity.text()} "
                f"({exc.code}): {exc.message}"
            )
        except ValueError as exc:
            self.problem = f"the artifact check is not configured: {exc}"

    def judge(self, answer: Optional[str]) -> Tuple[Dict[str, str], Dict[str, Any]]:
        """``(check, evidence)`` from what the host command printed, None when it
        did not run."""
        facts = dict(self.facts)
        status, detail = "unknown", self.problem
        if self.manifest is not None:
            facts.update(self.manifest.facts)
            if answer is None:
                detail = "the host did not list its installed files"
            else:
                found = artifacts.compare(self.cfg, self.manifest, answer)
                facts.update(
                    {k: v for k, v in found.items() if k not in ("state", "reason")}
                )
                if found["state"] == artifacts.MATCH:
                    status = "pass"
                    changed = len(found["configuration_differences"])
                    detail = (
                        f"{found['files_compared']} installed files match the "
                        "authenticated official artifact "
                        f"{self.manifest.identity.text()}"
                        + (
                            f"; {changed} declared configuration file(s) differ"
                            if changed
                            else ""
                        )
                    )
                else:
                    status = (
                        "fail" if found["state"] == artifacts.MISMATCH else "unknown"
                    )
                    detail = found["reason"]
        facts["state"] = status
        return {"id": ARTIFACT_CHECK, "status": status, "detail": detail[:1000]}, facts


def _packaged_editions() -> List[Dict[str, Any]]:
    doc = mappings.get_mapping(MAPPING_ID)
    return doc["editions"] if doc else []


def pre_install_argvs(
    cfg: Dict[str, Any],
    *,
    manager: Optional[str] = None,
    candidate: Optional[Dict[str, Any]] = None,
) -> List[List[str]]:
    """Read-only commands of the host check, run on request and again immediately
    before the install. Each exits zero so that a negative answer is judged here
    instead of surfacing as a failure. For RPM ``candidate`` must name the exact
    installed and offered identity; without it there is no valid check."""
    spec = cfg.get("prerequisites") or {}
    paths = [
        governed.safe_path(p, "free_space_paths")
        for p in spec.get("free_space_paths") or []
    ]
    disk = governed.sh(
        "".join(
            f"echo 'PRAXIS_DF {path}'; df -Pk {shlex.quote(path)} 2>/dev/null | "
            "tail -n 1; "
            for path in paths
        )
        + "true"
    )
    argvs = [
        _service_argv(cfg),
        _config_argv(cfg),
        _plugins_argv(cfg),
        _backups_argv(cfg),
        disk,
        _health_argv(cfg),
    ]
    if manager == origins.MANAGER_RPM:
        argvs.append(_location_argv(cfg, candidate or {}))
    return argvs


# -- judging host answers -----------------------------------------------------


def service_state(text: str) -> Optional[Dict[str, Any]]:
    """The unit, process and listener answer, or None when it is incomplete."""
    sec = governed.sections(text)
    if "PRAXIS_SERVICE_END" not in sec or not sec.get("PRAXIS_ACTIVE"):
        return None
    pid = (sec.get("PRAXIS_PID") or ["0"])[0]
    listen = [line.split()[0] for line in sec.get("PRAXIS_LISTEN", [])]
    return {
        "active": sec["PRAXIS_ACTIVE"][0],
        "pid": int(pid) if pid.isdigit() else 0,
        "executable": (sec.get("PRAXIS_EXE") or [None])[0],
        "owned": listen.count("owned"),
        "foreign": listen.count("foreign"),
    }


def health_answer(text: str) -> Dict[str, Any]:
    """``{"code", "database", "version"}`` from the health endpoint. ``code`` is
    None when nothing was reported and ``000`` when nothing answered."""
    body: List[str] = []
    code = None
    started = False
    for line in (text or "").splitlines():
        if line.strip() == "PRAXIS_HEALTH":
            started = True
        elif line.startswith("PRAXIS_HTTP"):
            code = line.split()[-1]
            break
        elif started:
            body.append(line)
    out: Dict[str, Any] = {"code": code, "database": None, "version": None}
    if code and code != "000":
        try:
            parsed = json.loads("\n".join(body))
        except ValueError:
            return out
        if isinstance(parsed, dict):
            for key in ("database", "version"):
                if isinstance(parsed.get(key), str):
                    out[key] = parsed[key][:64]
    return out


def _service_problems(cfg: Dict[str, Any], state: Dict[str, Any]) -> List[str]:
    spec = cfg.get("runtime") or {}
    problems = []
    if state["active"] != "active" or not state["pid"]:
        problems.append(f"the {spec.get('service')} service is {state['active']}")
        return problems
    if state["executable"] != spec.get("executable"):
        problems.append(
            f"the service runs {state['executable'] or 'an unreadable binary'}, not "
            "the packaged server binary"
        )
    if state["foreign"]:
        problems.append("another process listens on the service port")
    elif not state["owned"]:
        problems.append("the service process does not listen on the service port")
    return problems


def _pre_service(cfg: Dict[str, Any], text: str) -> List[Dict[str, str]]:
    state = service_state(text)
    if state is None:
        return [
            governed.fail(
                CODE_PROBE_FAILED,
                "the host could not report the service state; nothing was installed",
            )
        ]
    return [
        governed.fail(
            CODE_NOT_QUALIFIED, f"not running as packaged before the update: {p}"
        )
        for p in _service_problems(cfg, state)
    ]


def _configuration_facts(
    text: str,
) -> Tuple[set, Dict[str, str], List[Tuple[str, str]]]:
    """``(sources read, facts, open databases)``. Facts come from lines of the
    form ``source setting value``; an open database is ``(kind, path)``, the kind
    ``same`` only for the very file at the packaged path."""
    read: set = set()
    facts: Dict[str, str] = {}
    opened: List[Tuple[str, str]] = []
    for line in governed.sections(text).get("PRAXIS_CONFIG", []):
        parts = line.split(None, 2)
        if parts[0] == "read" and len(parts) == 2:
            read.add(parts[1])
        elif parts[0] == "open" and len(parts) == 3:
            opened.append((parts[1], parts[2]))
        elif len(parts) == 3:
            facts[f"{parts[0]} {parts[1]}"] = parts[2]
    return read, facts, opened


def _database_file_blockers(
    spec: Dict[str, Any], facts: Dict[str, str], opened: Sequence[Tuple[str, str]]
) -> List[Dict[str, str]]:
    """The database the backups cover is the packaged file, so the running server
    must both be configured for it and hold it, and no other, open."""
    packaged = str(spec.get("database_file"))
    data = facts.get("env paths.data") or facts.get("ini paths.data")
    data = data or facts.get("cmd paths.data") or ""
    raw = facts.get("env database.path") or facts.get("ini database.path")
    configured = posixpath.normpath(
        posixpath.join(data, raw or posixpath.basename(packaged))
    )
    out = []
    if configured != packaged:
        out.append(
            governed.fail(
                CODE_NOT_QUALIFIED,
                f"guided upgrade required: the configured database file is "
                f"{configured[:200]}, not the packaged {packaged} that the backups "
                "are taken from",
            )
        )
    if not opened:
        out.append(
            governed.fail(
                CODE_PROBE_FAILED,
                "the running server could not be seen holding a database file open, "
                "so the database in use is not established; use a guided upgrade",
            )
        )
    elif any(kind != "same" or path != packaged for kind, path in opened):
        held = ", ".join(sorted(path[:200] for _kind, path in opened)[:3])
        out.append(
            governed.fail(
                CODE_NOT_QUALIFIED,
                f"guided upgrade required: the running server holds {held} open, "
                f"which is not solely the packaged database file {packaged}",
            )
        )
    return out


def _database_setting_problems(
    spec: Dict[str, Any], facts: Dict[str, str], kind: str
) -> List[str]:
    """How the running server's configuration file and database settings depart
    from the packaged embedded database."""
    problems = []
    if facts.get("cmd config") != spec.get("config_file"):
        problems.append("the server was not started with the packaged configuration")
    if kind != "sqlite3":
        problems.append(
            "the server does not use the embedded SQLite database, so its backup "
            "and migration cannot be established here"
        )
    if any(
        key in facts for key in ("ini database.url", "env database.url", "cmd database")
    ):
        problems.append("the database is set by a connection string or an override")
    return problems


def _directory_problems(spec: Dict[str, Any], facts: Dict[str, str]) -> List[str]:
    """How the running server's directories depart from the packaged ones."""
    problems = []
    for what, default in (
        ("data", spec.get("data_dir")),
        ("plugins", spec.get("plugins_dir")),
    ):
        effective = (
            facts.get(f"env paths.{what}")
            or facts.get(f"ini paths.{what}")
            or facts.get(f"cmd paths.{what}")
        )
        if (effective or "").rstrip("/") != default:
            problems.append(f"the {what} directory is not the packaged {default}")
    if "cmd paths" in facts:
        problems.append("the command line overrides the packaged directories")
    return problems


def _configuration_blockers(cfg: Dict[str, Any], text: str) -> List[Dict[str, str]]:
    read, facts, opened = _configuration_facts(text)
    if not {"ini", "env", "cmd", "fds"} <= read:
        return [
            governed.fail(
                CODE_PROBE_FAILED,
                "the running server's configuration, environment, command line and "
                "open files could not all be read, so the database is not "
                "established; use a guided upgrade",
            )
        ]
    spec = cfg.get("runtime") or {}
    kind = facts.get("env database.type") or facts.get("ini database.type") or "sqlite3"
    problems = _database_setting_problems(spec, facts, kind)
    database = _database_file_blockers(spec, facts, opened) if kind == "sqlite3" else []
    problems += _directory_problems(spec, facts)
    if "ini ha" in facts or "env ha" in facts:
        problems.append("alerting is configured for several instances")
    return [
        governed.fail(CODE_NOT_QUALIFIED, f"guided upgrade required: {p}")
        for p in problems
    ] + database


def installed_plugins(
    text: str,
) -> Optional[List[Tuple[str, Optional[Dict[str, Any]]]]]:
    """``(directory, descriptor)`` per installed plugin, the descriptor None when
    it cannot be read. None when the listing did not complete."""
    lines = governed.sections(text).get("PRAXIS_PLUGINS")
    if lines is None or "listed" not in lines:
        return None
    found: List[Tuple[str, Optional[Dict[str, Any]]]] = []
    for line in lines:
        parts = line.split()
        if parts[0] == "listed":
            continue
        if parts[0] == "toomany":
            return None
        descriptor = None
        if parts[0] == "plugin" and len(parts) == 3:
            try:
                parsed = json.loads(base64.b64decode(parts[2], validate=True))
            except ValueError:
                parsed = None
            descriptor = parsed if isinstance(parsed, dict) else None
        found.append((parts[1] if len(parts) > 1 else "?", descriptor))
    return found


def _plugin_blockers(text: str, target: Optional[str]) -> List[Dict[str, str]]:
    listed = installed_plugins(text)
    if listed is None:
        return [
            governed.fail(
                CODE_PROBE_FAILED,
                "the installed plugins could not be listed, so compatibility is not "
                "established; use a guided upgrade",
            )
        ]
    incompatible, unstated = [], []
    for name, descriptor in listed:
        declared = ((descriptor or {}).get("dependencies") or {}) if descriptor else {}
        wanted = (
            declared.get("grafanaDependency") if isinstance(declared, dict) else None
        )
        verdict = plugins.satisfies(wanted, target)
        if verdict is None:
            unstated.append(name)
        elif not verdict:
            incompatible.append(f"{name} (needs {wanted})")
    out = []
    if incompatible:
        out.append(
            governed.fail(
                CODE_NOT_QUALIFIED,
                f"guided upgrade required: plugins that do not support {target}: "
                + ", ".join(incompatible[:10]),
            )
        )
    if unstated:
        out.append(
            governed.fail(
                CODE_NOT_QUALIFIED,
                f"guided upgrade required: support for {target} is not established "
                "for the plugins " + ", ".join(unstated[:10]),
            )
        )
    return out


def _backup_blockers(
    cfg: Dict[str, Any], text: str, installed: Optional[str]
) -> List[Dict[str, str]]:
    spec = cfg.get("prerequisites") or {}
    sec = governed.sections(text)
    now = governed.newest(sec.get("PRAXIS_NOW", []))
    if now is None or installed is None:
        return [
            governed.fail(
                CODE_PROBE_FAILED,
                "the backups could not be compared with the installed release",
            )
        ]
    max_age = float(spec.get("backup_max_age_hours") or 24) * 3600
    skew = float(spec.get("backup_max_clock_skew_seconds") or 300)
    out = []
    for label, key, pattern, compatible in (
        (
            "database backup",
            "PRAXIS_DATA",
            _DATA_ARCHIVE,
            lambda found: found.group("ver") == installed,
        ),
        ("configuration backup", "PRAXIS_CONFIG", _CONFIG_ARCHIVE, None),
    ):
        problem = governed.recovery_problem(
            label,
            governed.archives(sec.get(key, [])),
            pattern,
            now=now,
            max_age=max_age,
            skew=skew,
            compatible=compatible,
        )
        if problem:
            out.append(
                governed.fail(
                    CODE_NOT_QUALIFIED,
                    f"recovery is not ready: {problem} (in {spec.get('backup_dir')})",
                )
            )
    return out


def _health_blockers(text: str, installed: Optional[str]) -> List[Dict[str, str]]:
    answer = health_answer(text)
    if answer["code"] in (None, "000"):
        return [
            governed.fail(
                CODE_PROBE_FAILED,
                "the local health endpoint did not answer; nothing was installed",
            )
        ]
    if answer["code"] != "200" or answer["database"] != "ok":
        return [
            governed.fail(
                CODE_NOT_QUALIFIED,
                "the server is not healthy before the update (health answered "
                f"{answer['code']}, database {answer['database'] or 'not reported'})",
            )
        ]
    if answer["version"] != installed:
        return [
            governed.fail(
                CODE_NOT_QUALIFIED,
                f"the running server reports {answer['version'] or 'no version'}, "
                f"not the installed release {installed}",
            )
        ]
    return []


def _location_blockers(text: str, label: str) -> List[Dict[str, str]]:
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) == 5 and parts[:2] == ["PRAXIS_LOCATIONS", label]:
            total, other, status = parts[2:]
            if total.isdigit() and other.isdigit() and int(total) > 0:
                # An address elsewhere counts however the lookup ended; the
                # vendor's address alone counts only from a lookup that succeeded.
                if int(other) > 0:
                    return [
                        governed.fail(
                            CODE_NOT_QUALIFIED,
                            f"the configured repository resolves the {label} "
                            "revision outside the vendor's stable download location",
                        )
                    ]
                if status == "0":
                    return []
    return [
        governed.fail(
            CODE_PROBE_FAILED,
            f"the host could not report where the repository resolves the {label} "
            "revision",
        )
    ]


_PASSED = {
    "service_health": "the packaged service owned the listener and reported the "
    "installed release healthy",
    "database": "the running server was configured for and held open the packaged "
    "SQLite database file",
    "plugin_compatibility": "every installed plugin declared support for the "
    "offered release",
    "recovery_readiness": "fresh database and configuration backups of the "
    "installed release were found",
    "free_space": "enough free space was reported",
    "installed_location": "the repository resolved the installed revision to the "
    "vendor's download location",
    "offered_location": "the repository resolved the offered revision to the "
    "vendor's download location",
}


def _checked(
    cfg: Dict[str, Any],
    outputs: Sequence[str],
    *,
    installed_version: Optional[str],
    manager: Optional[str],
    name: Optional[str],
    offered_version: Optional[str],
) -> Tuple[Optional[Dict[str, str]], List[Tuple[str, List[Dict[str, str]]]]]:
    """``(problem, checks)``: the blockers of every host requirement by its id, or
    the one problem that keeps all of them from being judged."""
    needed = 7 if manager == origins.MANAGER_RPM else 6
    mapped = mappings.find_mapping_for_package(manager, name) if name else None
    installed = releases.package_release(cfg, manager, installed_version)
    offered = releases.package_release(cfg, manager, offered_version)
    if len(outputs) < needed or mapped is None:
        return (
            governed.fail(CODE_PROBE_FAILED, "the prerequisite checks did not run"),
            [],
        )
    if installed is None or offered is None:
        return (
            governed.fail(
                CODE_NOT_QUALIFIED,
                "the installed and offered versions are not both stable releases",
            ),
            [],
        )
    running = releases.release_text(installed)
    checks = [
        (
            "service_health",
            _pre_service(cfg, outputs[0]) + _health_blockers(outputs[5], running),
        ),
        ("database", _configuration_blockers(cfg, outputs[1])),
        (
            "plugin_compatibility",
            _plugin_blockers(outputs[2], releases.release_text(offered)),
        ),
        ("recovery_readiness", _backup_blockers(cfg, outputs[3], running)),
        ("free_space", governed.disk_blockers(cfg, outputs[4])),
    ]
    if manager == origins.MANAGER_RPM:
        checks += [
            (f"{label}_location", _location_blockers(outputs[6], label))
            for label in ("installed", "offered")
        ]
    return None, checks


def evaluate_pre_install(  # pylint: disable=too-many-arguments
    cfg: Dict[str, Any],
    outputs: Sequence[str],
    *,
    installed_version: Optional[str] = None,
    manager: Optional[str] = None,
    name: Optional[str] = None,
    offered_version: Optional[str] = None,
) -> List[Dict[str, str]]:
    """Blockers from the pre-install commands; empty only when the host confirms
    every prerequisite. Anything missing or ambiguous refuses."""
    problem, checks = _checked(
        cfg,
        outputs,
        installed_version=installed_version,
        manager=manager,
        name=name,
        offered_version=offered_version,
    )
    if problem is not None:
        return [problem]
    return [blocker for _ident, blockers in checks for blocker in blockers]


def host_checks(  # pylint: disable=too-many-arguments
    cfg: Dict[str, Any],
    outputs: Sequence[str],
    *,
    installed_version: Optional[str] = None,
    manager: Optional[str] = None,
    name: Optional[str] = None,
    offered_version: Optional[str] = None,
) -> List[Dict[str, str]]:
    """The same answers as a result per requirement: ``pass``, ``fail``, or
    ``unknown`` when the host did not establish it."""
    problem, checks = _checked(
        cfg,
        outputs,
        installed_version=installed_version,
        manager=manager,
        name=name,
        offered_version=offered_version,
    )
    if problem is not None:
        return [
            {"id": "prerequisites", "status": "unknown", "detail": problem["message"]}
        ]
    out = []
    for ident, blockers in checks:
        if not blockers:
            status, detail = "pass", _PASSED[ident]
        else:
            status = (
                "unknown"
                if all(b["code"] == CODE_PROBE_FAILED for b in blockers)
                else "fail"
            )
            detail = "; ".join(b["message"] for b in blockers)[:1000]
        out.append({"id": ident, "status": status, "detail": detail})
    return out


# -- verification --------------------------------------------------------------


def verification_argvs(
    cfg: Dict[str, Any], *, manager: Optional[str] = None, name: Optional[str] = None
) -> List[List[str]]:
    """Read-only commands for the post-update check: the service and listener,
    the installed code's version file with the time it arrived and the time the
    service process started, the health endpoint and, when the package is named,
    what the package manager reports for it."""
    rt = _runtime(cfg)
    version_file = rt["version_file"]
    files = governed.sh(
        # The inode change time is when the file reached this host; the
        # modification time is the vendor build date.
        f"cat {version_file} 2>/dev/null; echo; echo PRAXIS_CTIME; "
        f"stat -c %Z {version_file} 2>/dev/null; echo PRAXIS_STARTED; "
        f"t=$(TZ=UTC systemctl show -p ExecMainStartTimestamp --value {rt['service']} "
        '2>/dev/null); [ -n "$t" ] && date -u -d "$t" +%s 2>/dev/null; true'
    )
    argvs = [_service_argv(cfg), files, _health_argv(cfg)]
    if name:
        argvs.append(governed.revision_argv(manager or origins.MANAGER_APT, name))
    return argvs


def _installed_code_check(code: str, expected: Optional[str]) -> Tuple[str, str]:
    if not code or expected is None:
        return (
            "unknown",
            "the installed version file could not be compared with the expected "
            "release",
        )
    if code != expected:
        return "fail", f"the installed code is {code[:64]}, not {expected}"
    return "pass", f"the installed code is {expected}"


def _is_running(state: Dict[str, Any]) -> bool:
    return state["active"] == "active" and bool(state["pid"])


def _service_running_check(
    spec: Dict[str, Any], state: Dict[str, Any]
) -> Tuple[str, str]:
    if not _is_running(state):
        return (
            "fail",
            f"the package is installed but the {spec.get('service')} service is "
            f"{state['active']}",
        )
    if state["executable"] is None:
        return "unknown", "the running binary could not be read"
    if state["executable"] != spec.get("executable"):
        return (
            "fail",
            f"the service runs {state['executable']}, not the packaged binary",
        )
    return "pass", "the packaged server runs as the service"


def _listener_check(state: Dict[str, Any]) -> Tuple[str, str]:
    if state["foreign"]:
        return "fail", "another process listens on the service port"
    if _is_running(state) and state["owned"]:
        return "pass", "the service process owns the local listener"
    return "fail", "the service does not listen on its port"


def _restart_check(
    state: Optional[Dict[str, Any]],
    arrived: Optional[int],
    started: Optional[int],
) -> Tuple[str, str]:
    """Whether the service process started after the installed code arrived."""
    if state is None or not state["pid"] or arrived is None or started is None:
        return (
            "unknown",
            "the service start time could not be compared with the installation",
        )
    if started < arrived:
        return (
            "fail",
            "the service started before the installed code arrived on the host",
        )
    return "pass", "the service restarted after the update"


def _running_version_check(
    reported: Optional[str], expected: Optional[str]
) -> Tuple[str, str]:
    if reported is None or expected is None:
        return "unknown", "the running server did not report its version"
    if reported != expected:
        return "fail", f"the running server reports {reported}, not {expected}"
    return "pass", f"the running server reports {reported}"


def _health_check(answer: Dict[str, Any]) -> Tuple[str, str]:
    if answer["code"] in (None, "000"):
        return "unknown", "the health endpoint did not answer"
    if answer["code"] == "200" and answer["database"] == "ok":
        return "pass", "the server answered healthy with its database"
    return (
        "fail",
        f"health answered {answer['code']}, database "
        f"{answer['database'] or 'not reported'}",
    )


def evaluate_verification(  # pylint: disable=too-many-arguments,too-many-locals
    cfg: Dict[str, Any],
    installed_version_upstream: Optional[str],
    outputs: Sequence[str],
    *,
    expected_revision: Optional[str] = None,
    expected_epoch: Optional[int] = None,
    expected_architecture: Optional[str] = None,
    audited: Optional[Dict[str, Any]] = None,
    manager: Optional[str] = None,
) -> Dict[str, Any]:
    """Whether the running service is the expected package revision and healthy.

    Verified requires the exact package revision, the installed code carrying the
    release that revision names, the packaged binary running as the service,
    started after that code arrived and owning the local listener, and the server
    itself reporting that release with a healthy database. A check that cannot be
    made is ``unknown`` and leaves the result pending; one that is made and fails
    is ``fail``. ``installed_version_upstream`` is not used: the upstream version
    does not tell a security build from the release it patches."""
    del installed_version_upstream
    checks: List[Dict[str, str]] = []

    def add(ident: str, status: str, detail: str) -> None:
        checks.append({"id": ident, "status": status, "detail": detail})

    outputs = list(outputs) + [""] * (4 - len(outputs))
    release = releases.package_release(cfg, manager, expected_revision)
    expected = releases.release_text(release) if release else None
    sec = governed.sections(outputs[1])
    code = (outputs[1] or "").split("PRAXIS_CTIME", 1)[0].strip()
    arrived = governed.newest(sec.get("PRAXIS_CTIME", []))
    started = governed.newest(sec.get("PRAXIS_STARTED", []))
    add("installed_code_version", *_installed_code_check(code, expected))

    status, detail, revision_source = governed.package_revision_check(
        outputs[3],
        expected_revision=expected_revision,
        expected_epoch=expected_epoch,
        expected_architecture=expected_architecture,
        audited=audited,
    )
    add("package_revision", status, detail)

    state = service_state(outputs[0])
    spec = cfg.get("runtime") or {}
    if state is None:
        for ident in ("service_running", "listener"):
            add(ident, "unknown", "the host did not report the service state")
    else:
        add("service_running", *_service_running_check(spec, state))
        add("listener", *_listener_check(state))

    add("restarted_after_install", *_restart_check(state, arrived, started))

    answer = health_answer(outputs[2])
    reported = answer["version"]
    add("running_version", *_running_version_check(reported, expected))
    add("health", *_health_check(answer))
    return {
        "state": governed.verification_state(checks),
        "running_version": reported,
        "checks": checks,
        "revision_source": revision_source,
    }


# -- records -------------------------------------------------------------------


def _run_claim(  # pylint: disable=too-many-return-statements
    cfg: Dict[str, Any],
    edition_id: Optional[str],
    manager: str,
    package: PatchUpdateExecutionHostPackage,
    snap: Dict[str, Any],
) -> Any:
    """What a governed run could vouch for, or why it never could: the
    ``(repository, identity)`` of the exact stable revision the plan approved on
    the strict repository path from the vendor's stable repository alone."""
    bases = (_edition(cfg, edition_id).get("repositories") or {}).get(manager) or []
    if not bases:
        return "the mapping names no official repository for this edition"
    if snap.get("policy") != "repository" or snap.get("package_manager") != manager:
        return "that run did not use the strict repository path"
    instances = {
        (x.get("repo"), x.get("channel")) for x in snap.get("origin_sources") or []
    }
    repo = snap.get("origin_repo")
    if (
        snap.get("origin_sources_complete") is not True
        or len(instances) != 1
        or repo not in {r for r, _c in instances}
    ):
        return "the approved revision was not offered by exactly one known source"
    problem = _channel_problem(cfg, manager, bases, repo, next(iter(instances))[1])
    if problem:
        return problem
    target = package.requested_version_snapshot
    if releases.package_release(cfg, manager, target) is None:
        return f"{target!r} is not a stable release identifier"
    want = origins.package_identity(
        "deb", snap.get("offered_epoch"), target, snap.get("package_architecture")
    )
    if want is None:
        return "the approved revision has no exact identity"
    return repo, want


_APPLICATION = governed.GovernedApplication(MAPPING_ID, "Grafana", _run_claim)
latest_deployment = _APPLICATION.latest_deployment
revoke_changed_acquisitions = _APPLICATION.revoke_changed_acquisitions
acquisition_binding = _APPLICATION.acquisition_binding
record_acquisition = _APPLICATION.record_acquisition
verification_target = _APPLICATION.verification_target
verification_status = _APPLICATION.verification_status
record_verification = _APPLICATION.record_verification
record_host_check = _APPLICATION.record_host_check
record_dispatch_refusal = _APPLICATION.record_dispatch_refusal
