"""Reusable application mappings for third-party package updates.

A mapping is a JSON document, reviewed like code, that describes one product:
its editions and package identities, the repositories that publish it, how the
upstream version is read out of a package version, the upgrade constraints that
make a candidate safe to apply by package update, and where fix claims come
from. Application rules live only here and in the fixtures; the common services
and the interface read the generic structures this module returns.

A mapping never grants trust. ``trusted_origins`` are suggestions an operator
may adopt; only an administrator-created trusted origin lets a candidate be
selected.

Four capabilities are declared and reported separately because a product can
support some without the others:

* ``detection``: recognise the product and its installed version in the
  inventory.
* ``guided_upgrade``: describe the path the operator must follow when a
  candidate cannot be applied in one step.
* ``package_update``: qualify a repository candidate for a patch plan.
* ``verification``: confirm the update from evidence after it ran.
"""

from __future__ import annotations

import json
import logging
import re
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import package_version_compare as native
from .origin_normalize import OriginTrustError, validate_origin

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
CAPABILITIES = ("detection", "guided_upgrade", "package_update", "verification")
CAPABILITY_STATUSES = ("supported", "partial", "unsupported")
MANAGERS = ("apt", "rpm")
VERSION_SCHEMES = ("dotted-numeric",)
FIX_SOURCE_KINDS = ("shared_intake", "vendor_reference")
EVIDENCE_KINDS = ("package_inventory", "host_file", "host_command")
DOWNGRADE_RULES = ("forbidden",)
MAJOR_UPGRADE_RULES = ("guided_only", "allow")
CROSS_SERIES_RULES = ("guided_only", "allow")
INSTALLATION_TYPES = (
    "package",
    "container",
    "source",
    "helm",
    "binary_archive",
)

_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_SERIES_RE = re.compile(r"^\d+\.\d+$")
_VERSION_RE = re.compile(r"^\d+(?:\.\d+){0,3}$")
_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$")

_TOP_KEYS = {
    "schema_version",
    "id",
    "product",
    "vendor",
    "editions",
    "installation_types",
    "trusted_origins",
    "version",
    "fix_sources",
    "upgrade_constraints",
    "running_version_evidence",
    "capabilities",
    "non_server_components",
    "assessor",
    "assessor_config",
}


class MappingError(ValueError):
    """A mapping file that does not satisfy the schema."""

    def __init__(self, errors: Sequence[str]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


# -- validation --------------------------------------------------------------


def _unknown(label: str, value: Dict[str, Any], allowed: Iterable[str], errors) -> None:
    for key in value:
        if key not in allowed:
            errors.append(f"{label}: unknown key {key!r}")


def _text(label: str, value: Any, errors: List[str], limit: int = 500) -> bool:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        errors.append(f"{label}: must be a non-empty string of at most {limit} chars")
        return False
    return True


def _https(label: str, value: Any, errors: List[str]) -> None:
    if _text(label, value, errors, 500) and not value.startswith("https://"):
        errors.append(f"{label}: must be an https URL")


def _ver(label: str, value: Any, errors: List[str]) -> None:
    if not isinstance(value, str) or not _VERSION_RE.match(value):
        errors.append(f"{label}: must be a dotted numeric version")


def _list_of_dicts(label: str, value: Any, errors: List[str]) -> List[Dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        errors.append(f"{label}: must be a list of objects")
        return []
    return value


def _check_editions(doc: Dict[str, Any], errors: List[str]) -> None:
    editions = _list_of_dicts("editions", doc.get("editions"), errors)
    if not editions:
        errors.append("editions: at least one edition is required")
    seen_ids = set()
    seen_pkgs = set()
    for i, ed in enumerate(editions):
        label = f"editions[{i}]"
        _unknown(label, ed, {"id", "name", "packages"}, errors)
        if not isinstance(ed.get("id"), str) or not _ID_RE.match(ed.get("id", "")):
            errors.append(f"{label}.id: must match {_ID_RE.pattern}")
        elif ed["id"] in seen_ids:
            errors.append(f"{label}.id: duplicate edition id {ed['id']!r}")
        else:
            seen_ids.add(ed["id"])
        _text(f"{label}.name", ed.get("name"), errors, 120)
        packages = _list_of_dicts(f"{label}.packages", ed.get("packages"), errors)
        if not packages:
            errors.append(f"{label}.packages: at least one package is required")
        for j, pkg in enumerate(packages):
            plabel = f"{label}.packages[{j}]"
            _unknown(plabel, pkg, {"manager", "name"}, errors)
            if pkg.get("manager") not in MANAGERS:
                errors.append(f"{plabel}.manager: must be one of {list(MANAGERS)}")
            name = pkg.get("name")
            if not isinstance(name, str) or not _PACKAGE_NAME_RE.match(name):
                errors.append(f"{plabel}.name: not a valid package name")
                continue
            key = (pkg.get("manager"), name)
            if key in seen_pkgs:
                errors.append(f"{plabel}: package {name!r} is mapped twice")
            seen_pkgs.add(key)


def _check_components(doc: Dict[str, Any], errors: List[str]) -> None:
    """Packages of the vendor that are not the product itself.

    A component such as a build agent is released and patched separately from the
    server it serves. Listing it here keeps a host that carries only the component
    from being reported as an installation of the product, and says why.
    """
    if "non_server_components" not in doc:
        return
    editions = {
        (pkg.get("manager"), pkg.get("name"))
        for ed in doc.get("editions") or []
        if isinstance(ed, dict)
        for pkg in ed.get("packages") or []
        if isinstance(pkg, dict)
    }
    seen = set()
    for i, item in enumerate(
        _list_of_dicts("non_server_components", doc["non_server_components"], errors)
    ):
        label = f"non_server_components[{i}]"
        _unknown(label, item, {"manager", "name", "role", "reason"}, errors)
        if item.get("manager") not in MANAGERS:
            errors.append(f"{label}.manager: must be one of {list(MANAGERS)}")
        name = item.get("name")
        if not isinstance(name, str) or not _PACKAGE_NAME_RE.match(name):
            errors.append(f"{label}.name: not a valid package name")
        else:
            key = (item.get("manager"), name)
            if key in editions:
                errors.append(f"{label}: {name!r} is already a product package")
            elif key in seen:
                errors.append(f"{label}: package {name!r} is listed twice")
            seen.add(key)
        _text(f"{label}.role", item.get("role"), errors, 120)
        _text(f"{label}.reason", item.get("reason"), errors, 500)


def _check_assessor(doc: Dict[str, Any], errors: List[str]) -> None:
    """The optional product-specific assessor and its configuration. The
    configuration is plain data; the assessor that reads it validates its own
    keys, and a mapping without an assessor carries none."""
    assessor = doc.get("assessor")
    if assessor is not None and (
        not isinstance(assessor, str) or not _ID_RE.match(assessor)
    ):
        errors.append(f"assessor: must match {_ID_RE.pattern}")
    config = doc.get("assessor_config")
    if config is not None and not isinstance(config, dict):
        errors.append("assessor_config: must be an object")
    if config is not None and assessor is None:
        errors.append("assessor_config: needs an assessor")


def _check_origins(doc: Dict[str, Any], errors: List[str]) -> None:
    for i, item in enumerate(
        _list_of_dicts("trusted_origins", doc.get("trusted_origins"), errors)
    ):
        label = f"trusted_origins[{i}]"
        _unknown(label, item, {"manager", "origin", "note"}, errors)
        if item.get("manager") not in MANAGERS:
            errors.append(f"{label}.manager: must be one of {list(MANAGERS)}")
            continue
        try:
            canonical = validate_origin(item["manager"], item.get("origin") or "")
        except OriginTrustError as exc:
            errors.append(f"{label}.origin: {exc}")
            continue
        if canonical != item["origin"]:
            errors.append(f"{label}.origin: write it in its normal form {canonical!r}")
        if "note" in item:
            _text(f"{label}.note", item["note"], errors)


def _check_version(doc: Dict[str, Any], errors: List[str]) -> None:
    version = doc.get("version")
    if not isinstance(version, dict):
        errors.append("version: must be an object")
        return
    _unknown(
        "version", version, {"scheme", "upstream_pattern", "supported_range"}, errors
    )
    if version.get("scheme") not in VERSION_SCHEMES:
        errors.append(f"version.scheme: must be one of {list(VERSION_SCHEMES)}")
    pattern = version.get("upstream_pattern")
    if not isinstance(pattern, str) or len(pattern) > 200:
        errors.append("version.upstream_pattern: must be a regular expression string")
    else:
        try:
            compiled = re.compile(pattern)
            if "upstream" not in compiled.groupindex:
                errors.append("version.upstream_pattern: needs a group named upstream")
        except re.error as exc:
            errors.append(f"version.upstream_pattern: {exc}")
    rng = version.get("supported_range")
    if not isinstance(rng, dict):
        errors.append("version.supported_range: must be an object")
        return
    _unknown("version.supported_range", rng, {"min", "max_exclusive"}, errors)
    _ver("version.supported_range.min", rng.get("min"), errors)
    _ver("version.supported_range.max_exclusive", rng.get("max_exclusive"), errors)
    if (
        isinstance(rng.get("min"), str)
        and isinstance(rng.get("max_exclusive"), str)
        and _VERSION_RE.match(rng["min"])
        and _VERSION_RE.match(rng["max_exclusive"])
        and parse_numeric(rng["min"]) >= parse_numeric(rng["max_exclusive"])
    ):
        errors.append("version.supported_range: min must be below max_exclusive")


def _check_fix_sources(doc: Dict[str, Any], errors: List[str]) -> None:
    sources = _list_of_dicts("fix_sources", doc.get("fix_sources"), errors)
    for i, src in enumerate(sources):
        label = f"fix_sources[{i}]"
        kind = src.get("kind")
        if kind == "shared_intake":
            _unknown(label, src, {"kind", "name", "description"}, errors)
            _text(f"{label}.name", src.get("name"), errors, 200)
            _text(f"{label}.description", src.get("description"), errors, 1000)
        elif kind == "vendor_reference":
            _unknown(
                label,
                src,
                {
                    "kind",
                    "name",
                    "url",
                    "publisher",
                    "license",
                    "redistribution",
                    "cadence",
                    "ingested",
                },
                errors,
            )
            _text(f"{label}.name", src.get("name"), errors, 200)
            _https(f"{label}.url", src.get("url"), errors)
            for field in ("publisher", "license", "redistribution", "cadence"):
                _text(f"{label}.{field}", src.get(field), errors, 500)
            if src.get("ingested") is not False:
                # A source Praxis would fetch needs its own review of terms and
                # outbound handling, not a mapping entry.
                errors.append(f"{label}.ingested: must be false; the core ingests none")
        else:
            errors.append(f"{label}.kind: must be one of {list(FIX_SOURCE_KINDS)}")


def _check_required_stops(stops: List[Dict[str, Any]], errors: List[str]) -> None:
    """Each stop is a release series, in ascending order."""
    last: Optional[Tuple[int, ...]] = None
    for i, stop in enumerate(stops):
        label = f"upgrade_constraints.required_stops[{i}]"
        _unknown(label, stop, {"series", "patch", "conditional"}, errors)
        if "patch" in stop and (
            not isinstance(stop["patch"], int)
            or isinstance(stop["patch"], bool)
            or stop["patch"] < 0
        ):
            errors.append(f"{label}.patch: must be a non-negative integer")
        series = stop.get("series")
        if not isinstance(series, str) or not _SERIES_RE.match(series):
            errors.append(f"{label}.series: must look like 17.5")
            continue
        parsed = parse_numeric(series)
        if last is not None and parsed <= last:
            errors.append(f"{label}.series: stops must be in ascending order")
        last = parsed
        if "conditional" in stop and not isinstance(stop["conditional"], bool):
            errors.append(f"{label}.conditional: must be true or false")


def _check_constraints(doc: Dict[str, Any], errors: List[str]) -> None:
    cons = doc.get("upgrade_constraints")
    if not isinstance(cons, dict):
        errors.append("upgrade_constraints: must be an object")
        return
    _unknown(
        "upgrade_constraints",
        cons,
        {"downgrade", "major_upgrade", "cross_series", "required_stops", "reference"},
        errors,
    )
    if cons.get("downgrade") not in DOWNGRADE_RULES:
        errors.append(
            f"upgrade_constraints.downgrade: must be one of {list(DOWNGRADE_RULES)}"
        )
    if cons.get("major_upgrade") not in MAJOR_UPGRADE_RULES:
        errors.append(
            f"upgrade_constraints.major_upgrade: must be one of {list(MAJOR_UPGRADE_RULES)}"
        )
    if cons.get("cross_series") not in CROSS_SERIES_RULES:
        errors.append(
            f"upgrade_constraints.cross_series: must be one of {list(CROSS_SERIES_RULES)}"
        )
    stops = _list_of_dicts(
        "upgrade_constraints.required_stops", cons.get("required_stops"), errors
    )
    _check_required_stops(stops, errors)
    if "reference" in cons:
        _https("upgrade_constraints.reference", cons["reference"], errors)


def _check_evidence(doc: Dict[str, Any], errors: List[str]) -> None:
    items = _list_of_dicts(
        "running_version_evidence", doc.get("running_version_evidence"), errors
    )
    seen = set()
    for i, item in enumerate(items):
        label = f"running_version_evidence[{i}]"
        _unknown(label, item, {"id", "kind", "collected", "description"}, errors)
        if not isinstance(item.get("id"), str) or not _ID_RE.match(item.get("id", "")):
            errors.append(f"{label}.id: must match {_ID_RE.pattern}")
        elif item["id"] in seen:
            errors.append(f"{label}.id: duplicate id")
        else:
            seen.add(item["id"])
        if item.get("kind") not in EVIDENCE_KINDS:
            errors.append(f"{label}.kind: must be one of {list(EVIDENCE_KINDS)}")
        if not isinstance(item.get("collected"), bool):
            errors.append(f"{label}.collected: must be true or false")
        elif item["collected"] and item.get("kind") not in (
            "package_inventory",
            "host_command",
        ):
            errors.append(
                f"{label}.collected: only the package inventory and a command "
                "run by the mapping's assessor are collected by the core"
            )
        elif item["collected"] and item.get("kind") == "host_command":
            if doc.get("assessor") is None:
                errors.append(
                    f"{label}.collected: a collected host command needs an assessor"
                )
        _text(f"{label}.description", item.get("description"), errors, 500)


def _check_capability_entry(label: str, entry: Any, errors: List[str]) -> None:
    """One declared capability: a known status, with a reason unless supported."""
    if not isinstance(entry, dict):
        errors.append(f"{label}: must be declared")
        return
    _unknown(label, entry, {"status", "reason"}, errors)
    status = entry.get("status")
    if status not in CAPABILITY_STATUSES:
        errors.append(f"{label}.status: must be one of {list(CAPABILITY_STATUSES)}")
        return
    if status != "supported":
        _text(f"{label}.reason", entry.get("reason"), errors, 500)


def _check_upgrade_capabilities(
    doc: Dict[str, Any], statuses: Dict[str, Any], errors: List[str]
) -> None:
    """What detection, guided upgrades and package updates require of the rest
    of the mapping."""
    if statuses.get("detection") == "unsupported" and any(
        s != "unsupported" for c, s in statuses.items() if c != "detection"
    ):
        errors.append("capabilities: nothing can be supported without detection")
    cons = doc.get("upgrade_constraints")
    if (
        statuses.get("guided_upgrade") == "supported"
        and isinstance(cons, dict)
        and not cons.get("required_stops")
        and cons.get("major_upgrade") != "guided_only"
    ):
        errors.append(
            "capabilities.guided_upgrade: supported needs required_stops or "
            "major_upgrade guided_only"
        )
    if statuses.get("package_update") in ("supported", "partial") and not doc.get(
        "trusted_origins"
    ):
        errors.append(
            "capabilities.package_update: needs at least one suggested trusted origin"
        )


def _check_verification_capability(
    doc: Dict[str, Any], statuses: Dict[str, Any], errors: List[str]
) -> None:
    evidence = doc.get("running_version_evidence")
    if statuses.get("verification") == "supported" and not any(
        isinstance(e, dict) and e.get("collected") is True
        for e in (evidence if isinstance(evidence, list) else [])
    ):
        errors.append("capabilities.verification: supported needs collected evidence")


def _check_capabilities(doc: Dict[str, Any], errors: List[str]) -> None:
    caps = doc.get("capabilities")
    if not isinstance(caps, dict):
        errors.append("capabilities: must be an object")
        return
    for key in caps:
        if key not in CAPABILITIES:
            errors.append(f"capabilities: unknown capability {key!r}")
    for cap in CAPABILITIES:
        _check_capability_entry(f"capabilities.{cap}", caps.get(cap), errors)
    statuses = {
        cap: (caps.get(cap) or {}).get("status")
        for cap in CAPABILITIES
        if isinstance(caps.get(cap), dict)
    }
    _check_upgrade_capabilities(doc, statuses, errors)
    _check_verification_capability(doc, statuses, errors)


def validate_mapping(doc: Any) -> List[str]:
    """Every schema error in ``doc``; an empty list means it is valid."""
    errors: List[str] = []
    if not isinstance(doc, dict):
        return ["mapping: must be a JSON object"]
    _unknown("mapping", doc, _TOP_KEYS, errors)
    if doc.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version: must be {SCHEMA_VERSION}")
    if not isinstance(doc.get("id"), str) or not _ID_RE.match(doc.get("id", "")):
        errors.append(f"id: must match {_ID_RE.pattern}")
    _text("product", doc.get("product"), errors, 120)
    _text("vendor", doc.get("vendor"), errors, 120)
    _check_editions(doc, errors)
    types = doc.get("installation_types")
    if not isinstance(types, dict):
        errors.append("installation_types: must be an object")
    else:
        _unknown("installation_types", types, {"supported", "unsupported"}, errors)
        for key in ("supported", "unsupported"):
            values = types.get(key)
            if not isinstance(values, list) or any(
                v not in INSTALLATION_TYPES for v in values
            ):
                errors.append(
                    f"installation_types.{key}: must list values from {list(INSTALLATION_TYPES)}"
                )
        if not types.get("supported"):
            errors.append("installation_types.supported: at least one type is required")
        if set(types.get("supported") or []) & set(types.get("unsupported") or []):
            errors.append(
                "installation_types: a type cannot be both supported and unsupported"
            )
    _check_components(doc, errors)
    _check_assessor(doc, errors)
    _check_origins(doc, errors)
    _check_version(doc, errors)
    _check_fix_sources(doc, errors)
    _check_constraints(doc, errors)
    _check_evidence(doc, errors)
    _check_capabilities(doc, errors)
    return errors


# -- loading -----------------------------------------------------------------


def parse_mapping_text(text: str) -> Dict[str, Any]:
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise MappingError([f"not valid JSON: {exc}"]) from exc
    errors = validate_mapping(doc)
    if errors:
        raise MappingError(errors)
    return doc


def load_mapping_file(path: Path) -> Dict[str, Any]:
    return parse_mapping_text(Path(path).read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _shipped() -> Tuple[Dict[str, Any], ...]:
    docs: List[Dict[str, Any]] = []
    root = resources.files("app.application_mappings")
    for entry in sorted(root.iterdir(), key=lambda e: e.name):
        if not entry.name.endswith(".json"):
            continue
        try:
            doc = parse_mapping_text(entry.read_text(encoding="utf-8"))
        except MappingError as exc:
            # A broken file must not take the others down, and a shipped one is
            # covered by the test suite.
            logger.error("application mapping %s is invalid: %s", entry.name, exc)
            continue
        if any(d["id"] == doc["id"] for d in docs):
            logger.error("application mapping %s repeats id %s", entry.name, doc["id"])
            continue
        docs.append(doc)
    return tuple(docs)


def list_mappings() -> List[Dict[str, Any]]:
    return list(_shipped())


def get_mapping(mapping_id: str) -> Optional[Dict[str, Any]]:
    for doc in _shipped():
        if doc["id"] == mapping_id:
            return doc
    return None


def mapping_summary(doc: Dict[str, Any]) -> Dict[str, Any]:
    """The generic, interface-facing view of a mapping."""
    return {
        "id": doc["id"],
        "product": doc["product"],
        "vendor": doc["vendor"],
        "editions": [
            {
                "id": ed["id"],
                "name": ed["name"],
                "packages": [dict(p) for p in ed["packages"]],
            }
            for ed in doc["editions"]
        ],
        "installation_types": dict(doc["installation_types"]),
        "non_server_components": [
            dict(c) for c in doc.get("non_server_components", [])
        ],
        "assessed": doc.get("assessor") is not None,
        "trusted_origins": [dict(o) for o in doc["trusted_origins"]],
        "version": {
            "scheme": doc["version"]["scheme"],
            "supported_range": dict(doc["version"]["supported_range"]),
        },
        "fix_sources": [dict(s) for s in doc["fix_sources"]],
        "upgrade_constraints": {
            "downgrade": doc["upgrade_constraints"]["downgrade"],
            "major_upgrade": doc["upgrade_constraints"]["major_upgrade"],
            "cross_series": doc["upgrade_constraints"]["cross_series"],
            "required_stops": [
                dict(s) for s in doc["upgrade_constraints"]["required_stops"]
            ],
            "reference": doc["upgrade_constraints"].get("reference"),
        },
        "running_version_evidence": [dict(e) for e in doc["running_version_evidence"]],
        "capabilities": {
            cap: {
                "status": doc["capabilities"][cap]["status"],
                "reason": doc["capabilities"][cap].get("reason"),
            }
            for cap in CAPABILITIES
        },
    }


# -- evaluation --------------------------------------------------------------


def parse_numeric(value: str) -> Tuple[int, ...]:
    return tuple(int(part) for part in value.split("."))


def _padded(value: Tuple[int, ...], size: int = 4) -> Tuple[int, ...]:
    return value + (0,) * (size - len(value))


def upstream_version(doc: Dict[str, Any], package_version: str) -> Optional[str]:
    """The upstream version a package version carries, or None when the
    mapping's pattern does not recognise it."""
    # A Debian epoch ("1:") precedes the upstream version and is not part of it.
    text = re.sub(r"^\d+:", "", package_version or "")
    match = re.match(doc["version"]["upstream_pattern"], text)
    if not match:
        return None
    upstream = match.group("upstream")
    return upstream if _VERSION_RE.match(upstream or "") else None


def find_mapping_for_package(
    manager: Optional[str], name: str
) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """``(mapping, edition)`` that lists this package for the package manager."""
    for doc in _shipped():
        for edition in doc["editions"]:
            for pkg in edition["packages"]:
                if pkg["name"] == name and pkg["manager"] == manager:
                    return doc, edition
    return None


def find_component_for_package(
    manager: Optional[str], name: str
) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """``(mapping, component)`` when the package is a listed non-server
    component of a product. Such a package is never an installation of it."""
    for doc in _shipped():
        for component in doc.get("non_server_components", []):
            if component["name"] == name and component["manager"] == manager:
                return doc, component
    return None


def in_supported_range(doc: Dict[str, Any], upstream: str) -> bool:
    rng = doc["version"]["supported_range"]
    value = _padded(parse_numeric(upstream))
    return (
        _padded(parse_numeric(rng["min"]))
        <= value
        < _padded(parse_numeric(rng["max_exclusive"]))
    )


_SCHEME_FOR_MANAGER = {"apt": native.SCHEME_DEB, "rpm": native.SCHEME_RPM}


def _stop_label(stop: Dict[str, Any]) -> str:
    patch = stop.get("patch")
    return f"{stop['series']}.{patch}" if patch is not None else stop["series"]


def _native_evr(manager: str, version: str, epoch: Optional[int]) -> Optional[str]:
    """The version as the native comparison reads it. A Debian epoch is part of
    the version string; an RPM epoch must be known, never assumed."""
    if manager == "rpm":
        return None if epoch is None else f"{epoch}:{version}"
    return version


def _refusal(
    code: str, reason: str, required_stop: Optional[str] = None
) -> Dict[str, Any]:
    """The fields a refused qualification sets."""
    refusal: Dict[str, Any] = {"code": code, "reason": reason}
    if required_stop is not None:
        refusal["required_stop"] = required_stop
    return refusal


def _native_gate(
    scheme: str,
    manager: str,
    installed_version: str,
    candidate_version: str,
    *,
    installed_epoch: Optional[int],
    candidate_epoch: Optional[int],
) -> Tuple[Optional[Dict[str, Any]], bool]:
    """``(refusal, epoch_changed)`` under the package manager's own ordering of
    the installed and offered revisions."""
    left = _native_evr(manager, installed_version, installed_epoch)
    right = _native_evr(manager, candidate_version, candidate_epoch)
    if left is None or right is None:
        return (
            _refusal(
                "epoch_unknown",
                "the epoch of the installed or offered package is not recorded; scan the host again",
            ),
            False,
        )
    try:
        native_order = native.compare_versions(scheme, right, left)
        if scheme == native.SCHEME_DEB:
            epoch_changed = (
                native.parse_deb_version(left).epoch
                != native.parse_deb_version(right).epoch
            )
        else:
            epoch_changed = installed_epoch != candidate_epoch
    except native.InvalidPackageVersion:
        return (
            _refusal(
                "version_unreadable",
                "the installed or offered package version is not valid for the package manager",
            ),
            False,
        )
    if native_order < 0:
        refusal = _refusal(
            "downgrade", "the offered revision is older than the installed one"
        )
    elif native_order == 0:
        refusal = _refusal("same_version", "the offered revision is the installed one")
    else:
        refusal = None
    return refusal, epoch_changed


def _upstream_gate(
    doc: Dict[str, Any], installed: str, candidate: str, *, epoch_changed: bool
) -> Optional[Dict[str, Any]]:
    """The refusal under the mapping's reading of the two upstream versions, or
    None when the candidate passes."""
    if not in_supported_range(doc, installed) or not in_supported_range(doc, candidate):
        return _refusal(
            "outside_supported_range",
            "the installed or offered version is outside the range this mapping covers",
        )
    ins, cand = _padded(parse_numeric(installed)), _padded(parse_numeric(candidate))
    if cand < ins:
        return _refusal(
            "downgrade",
            "the offered upstream version is older than the installed one",
        )
    if epoch_changed:
        return _refusal(
            "epoch_change",
            "the offered revision changes the package epoch, which is not applied as a package update",
        )
    # A packaging revision of the same upstream release, or a patch update that
    # stays inside its series.
    if cand == ins or ins[:2] == cand[:2]:
        return None
    return _series_gate(doc["upgrade_constraints"], ins, cand)


def _series_gate(
    cons: Dict[str, Any], ins: Tuple[int, ...], cand: Tuple[int, ...]
) -> Optional[Dict[str, Any]]:
    """The refusal for leaving the installed release series, or None when the
    mapping allows it as a package update."""
    ins_series, cand_series = ins[:2], cand[:2]
    stops = [(parse_numeric(stop["series"]), stop) for stop in cons["required_stops"]]
    for series, stop in stops:
        if (
            series == ins_series
            and stop.get("patch") is not None
            and ins[2] < stop["patch"]
        ):
            return _refusal(
                "stop_patch_required",
                f"the installed release is below the required upgrade stop "
                f"{_stop_label(stop)}; upgrade to it first",
                _stop_label(stop),
            )
    for series, stop in stops:
        if ins_series < series < cand_series:
            return _refusal(
                "skips_required_stop",
                f"the offered version skips the required upgrade stop "
                f"{_stop_label(stop)}; upgrade to it first",
                _stop_label(stop),
            )
    if cons["cross_series"] == "guided_only":
        return _refusal(
            "cross_series_guided",
            "moving to another release series is a guided upgrade: its "
            "migrations must finish before any further step and Praxis cannot "
            "observe them",
        )
    if cand[0] > ins[0] and cons["major_upgrade"] == "guided_only":
        return _refusal(
            "major_upgrade",
            "a major version upgrade is a guided upgrade and is not applied as a package update",
        )
    return None


def qualify_update(
    doc: Dict[str, Any],
    manager: str,
    installed_version: str,
    candidate_version: str,
    *,
    installed_epoch: Optional[int] = None,
    candidate_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Whether a candidate may be applied as a package update.

    Two separate questions are answered, in this order. First the *native*
    package ordering of the installed and offered revisions under the package
    manager's own grammar, including epochs and packaging revisions: a
    downgrade, an identical revision and an unreadable or unknown epoch are
    refused here. Then the *upstream* gates of the mapping, which read only the
    upstream version: the supported range, required upgrade stops with their
    minimum patch levels, whether leaving a release series is guided only, and
    major upgrades. A packaging revision or patch update inside one series
    passes the second step; anything that leaves the series where the mapping
    says guided only does not.

    Every refusal has a stable ``code``. A refusal that needs a different path
    names the stop to reach first in ``required_stop``.
    """
    installed = upstream_version(doc, installed_version)
    candidate = upstream_version(doc, candidate_version)
    result: Dict[str, Any] = {
        "qualified": False,
        "code": "",
        "reason": "",
        "installed_upstream": installed,
        "candidate_upstream": candidate,
        "required_stop": None,
    }
    scheme = _SCHEME_FOR_MANAGER.get(manager)
    if scheme is None or installed is None or candidate is None:
        result.update(
            _refusal(
                "version_unreadable",
                "the mapping cannot read the upstream version of the installed or offered package",
            )
        )
        return result
    refusal, epoch_changed = _native_gate(
        scheme,
        manager,
        installed_version,
        candidate_version,
        installed_epoch=installed_epoch,
        candidate_epoch=candidate_epoch,
    )
    if refusal is None:
        refusal = _upstream_gate(doc, installed, candidate, epoch_changed=epoch_changed)
    result.update(refusal if refusal is not None else {"qualified": True})
    return result


def detect_installations(
    doc: Dict[str, Any], manager: str, packages: Iterable[Tuple[str, str]]
) -> List[Dict[str, Any]]:
    """Editions of the product present in an ``(name, version)`` inventory."""
    found = []
    installed = dict(packages)
    for edition in doc["editions"]:
        for pkg in edition["packages"]:
            if pkg["manager"] != manager or pkg["name"] not in installed:
                continue
            version = installed[pkg["name"]]
            upstream = upstream_version(doc, version)
            found.append(
                {
                    "mapping_id": doc["id"],
                    "product": doc["product"],
                    "edition_id": edition["id"],
                    "edition": edition["name"],
                    "package": pkg["name"],
                    "installed_version": version,
                    "installed_upstream": upstream,
                    "in_supported_range": (
                        in_supported_range(doc, upstream) if upstream else False
                    ),
                    "installation_type": "package",
                }
            )
    return found
