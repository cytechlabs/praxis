"""Canonical USN OVAL adapter.

Source: ``https://security-metadata.canonical.com/oval/com.ubuntu.<release>.usn.oval.xml.bz2``
(one bzip2 file per Ubuntu release). Each ``patch`` definition is one USN. Its
criteria reference ``dpkginfo_test`` elements whose object names a variable
listing the *binary* packages built from the fixed source package, and whose
state carries ``evr less than <fixed version>``.

Mapping into the advisory model:

* One advisory per USN (``USN-6663-3``); the same USN published for several
  releases is merged into one advisory with a target set per release.
* Targets are binary packages taken from the vendor's own source-to-binary
  variable, with the fixed epoch:version-revision.
* Definitions whose tests do not resolve to a package list (for example kernel
  livepatch notices that compare a running kernel) produce no target and are
  counted as skipped rather than guessed at.

The XML is parsed incrementally at the parser level: DOCTYPE and entity
declarations are refused wherever they appear, nothing external is resolved, and
the amount the parser retains is bounded. Releases are parsed one at a time and
only the compact result of each is kept.
"""

from __future__ import annotations

import re
import xml.parsers.expat as expat
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from ..advisory_evidence import RELEASE_ALIASES
from ..package_version_compare import (
    SCHEME_DEB,
    InvalidPackageVersion,
    compare_versions,
    is_valid_version,
)
from ..patch_advisory_service import (
    ADVISORY_CLASS_SECURITY,
    DISTRO_FAMILY_DEBIAN,
    SOURCE_KIND_UBUNTU_USN,
    CanonicalAdvisoryPayload,
    PatchAdvisoryError,
    _validate_payload,
    normalize_severity,
)
from .common import (
    MAX_OVAL_AGGREGATE_DECODED_BYTES,
    MAX_OVAL_DECODED_BYTES,
    MAX_OVAL_TRANSFER_BYTES,
    MAX_SUMMARY_CHARS,
    FeedBatch,
    FeedParseError,
    FeedPlan,
    bounded_text,
    clean_cve_ids,
    parse_utc,
)
from .fetcher import Fetcher

DEFAULT_BASE_URL = "https://security-metadata.canonical.com/oval"
DEFAULT_RELEASES = ("jammy", "noble")
_RELEASE_RE = re.compile(r"^[a-z]{3,20}$")
_URL_RE = re.compile(r"^https?://[^\s]+$")
_USN_RE = re.compile(r"^USN-\d+-\d+$")


def default_scope() -> Dict[str, Any]:
    return {"releases": list(DEFAULT_RELEASES), "options": {}}


class _Definition:
    __slots__ = (
        "usn",
        "title",
        "description",
        "severity",
        "issued",
        "cves",
        "test_refs",
        "platform",
    )

    def __init__(self) -> None:
        self.usn: Optional[str] = None
        self.title = ""
        self.description: Optional[str] = None
        self.severity = ""
        self.issued: Optional[str] = None
        self.cves: List[str] = []
        self.test_refs: List[str] = []
        self.platform: Optional[str] = None


# Bounds on what one release file may make the parser hold.
MAX_DEFINITIONS = 100_000
MAX_OBJECTS = 400_000
MAX_VARIABLE_VALUES = 4_000_000
MAX_TEXT_CHARS = 1 << 20  # any single element's text
_PARSE_CHUNK = 1 << 20
_PLATFORM_VERSION = re.compile(r"\bUbuntu\s+(\d{2}\.\d{2})\b")


def release_version(release: str) -> Optional[str]:
    """The ``YY.MM`` version for an Ubuntu codename, from the same alias table
    host releases are matched with."""
    for alias in RELEASE_ALIASES.get(("ubuntu", release), ()):
        if re.fullmatch(r"\d{2}\.\d{2}", alias):
            return alias
    return None


def _refuse_declaration(*_args: Any) -> None:
    raise FeedParseError("OVAL document declares a DOCTYPE or entity, which is refused")


class _OvalParser:
    """Event parser for a USN OVAL file, built on the expat parser directly.

    DOCTYPE and entity declarations are rejected by the parser itself, wherever
    they appear, external entities and parameter entities are never resolved,
    expat's own amplification protection is enabled when available, and the
    number of retained definitions, objects and values and the size of any one
    element's text are bounded, so a hostile file cannot make the parse
    allocate without limit.
    """

    def __init__(self, expected_version: Optional[str]) -> None:
        self.expected_version = expected_version
        self.definitions: List[_Definition] = []
        self.platform_mismatch = 0
        self.tests: Dict[str, Dict[str, str]] = {}
        self.objects: Dict[str, str] = {}
        self.states: Dict[str, str] = {}
        self.variables: Dict[str, List[str]] = {}
        self.timestamp: Optional[str] = None
        self.saw_definitions = False
        self._values = 0
        self._stack: List[str] = []
        self._text: List[str] = []
        self._text_len = 0
        self._definition: Optional[_Definition] = None
        self._patch = False
        self._test_id: Optional[str] = None
        self._test: Dict[str, str] = {}
        self._object_id: Optional[str] = None
        self._state_id: Optional[str] = None
        self._state_op: Optional[str] = None
        self._variable_id: Optional[str] = None

    # -- expat handlers --------------------------------------------------
    def start(self, raw_name: str, attrs: Dict[str, str]) -> None:
        name = raw_name.rsplit(":", 1)[-1]
        self._stack.append(name)
        self._text = []
        self._text_len = 0
        if name == "definition":
            self._start_definition(attrs)
        elif self._definition is not None:
            self._start_in_definition(name, attrs)
        else:
            self._start_in_catalog(name, attrs)

    def _start_definition(self, attrs: Dict[str, str]) -> None:
        self.saw_definitions = True
        self._patch = attrs.get("class") == "patch"
        self._definition = _Definition() if self._patch else None
        if self._patch and len(self.definitions) >= MAX_DEFINITIONS:
            raise FeedParseError("OVAL document exceeds the definition limit")

    def _start_in_catalog(self, name: str, attrs: Dict[str, str]) -> None:
        """Elements of the test, object, state and variable sections."""
        if name == "dpkginfo_test":
            self._test_id = attrs.get("id")
            self._test = {}
        elif self._test_id is not None and name in ("object", "state"):
            self._test[name] = attrs.get(f"{name}_ref", "")
        elif name == "dpkginfo_object":
            self._object_id = attrs.get("id")
        elif self._object_id is not None and name == "name" and attrs.get("var_ref"):
            self._bounded_set(self.objects, self._object_id or "", attrs["var_ref"])
        elif name == "dpkginfo_state":
            self._state_id = attrs.get("id")
            self._state_op = None
        elif self._state_id is not None and name == "evr":
            self._state_op = attrs.get("operation")
        elif name == "constant_variable":
            self._variable_id = attrs.get("id")
            self.variables[self._variable_id or ""] = []

    def _start_in_definition(self, name: str, attrs: Dict[str, str]) -> None:
        d = self._definition
        if name == "reference":
            source = (attrs.get("source") or "").upper()
            ref = (attrs.get("ref_id") or "").strip()
            if source == "USN" and d.usn is None:
                d.usn = ref
            elif source == "CVE" and ref:
                d.cves.append(ref)
        elif name == "issued":
            d.issued = attrs.get("date")
        elif name == "criterion" and attrs.get("test_ref"):
            d.test_refs.append(attrs["test_ref"])

    @staticmethod
    def _bounded_set(mapping: Dict[str, Any], key: str, value: Any) -> None:
        if len(mapping) >= MAX_OBJECTS:
            raise FeedParseError("OVAL document exceeds the object limit")
        mapping[key] = value

    def chars(self, data: str) -> None:
        self._text_len += len(data)
        if self._text_len > MAX_TEXT_CHARS:
            raise FeedParseError("OVAL element text exceeds the size limit")
        self._text.append(data)

    def end(self, raw_name: str) -> None:
        name = raw_name.rsplit(":", 1)[-1]
        text = "".join(self._text).strip()
        self._text = []
        self._text_len = 0
        if self._stack:
            self._stack.pop()
        if name == "timestamp" and self.timestamp is None and text:
            self.timestamp = text
        elif name == "definition":
            self._finish_definition()
        elif self._definition is not None:
            self._end_in_definition(name, text)
        else:
            self._end_in_catalog(name, text)

    def _end_in_catalog(self, name: str, text: str) -> None:
        if name == "dpkginfo_test":
            self._finish_test()
        elif name == "dpkginfo_object":
            self._object_id = None
        elif name == "evr" and self._state_id is not None:
            if self._state_op == "less than" and text:
                self._bounded_set(self.states, self._state_id, text)
        elif name == "dpkginfo_state":
            self._state_id = None
        elif name == "value" and self._variable_id is not None and text:
            self._add_value(text)
        elif name == "constant_variable":
            self._variable_id = None

    def _finish_test(self) -> None:
        obj, state = self._test.get("object"), self._test.get("state")
        if self._test_id and obj and state:
            self._bounded_set(
                self.tests, self._test_id, {"object": obj, "state": state}
            )
        self._test_id = None

    def _add_value(self, text: str) -> None:
        self._values += 1
        if self._values > MAX_VARIABLE_VALUES:
            raise FeedParseError("OVAL document exceeds the value limit")
        self.variables[self._variable_id].append(text)

    def _end_in_definition(self, name: str, text: str) -> None:
        d = self._definition
        if name == "title" and not d.title:
            d.title = text[:512]
        elif name == "platform" and not d.platform:
            d.platform = text
        elif name == "description" and d.description is None and text:
            d.description = text[:MAX_SUMMARY_CHARS]
        elif name == "severity":
            d.severity = text
        elif name == "cve" and text:
            d.cves.append(text)

    def _finish_definition(self) -> None:
        d = self._definition
        self._definition = None
        if not self._patch or d is None or not d.usn or not _USN_RE.match(d.usn):
            return
        if self.expected_version is not None:
            match = _PLATFORM_VERSION.search(d.platform or "")
            if not match or match.group(1) != self.expected_version:
                self.platform_mismatch += 1
                return
        self.definitions.append(d)


def parse_oval(
    data: bytes, release: Optional[str] = None
) -> Tuple[List[_Definition], Dict[str, Dict[str, Any]], Optional[str], int]:
    """Parse an OVAL document for ``release``.

    Returns ``(definitions, tests, generator_timestamp, platform_mismatches)``.
    ``tests`` maps each test id to ``{"binaries": [...], "fixed": "<evr>"}`` when
    it resolves to a package list and a ``less than`` state. With ``release``
    given, a definition whose platform names a different Ubuntu release is
    refused: the file must describe the release that was asked for.
    """
    expected = None
    if release is not None:
        expected = release_version(release)
        if expected is None:
            raise FeedParseError(f"{release} is not a recognized Ubuntu release")
    handler = _OvalParser(expected)
    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.StartDoctypeDeclHandler = _refuse_declaration
    parser.EntityDeclHandler = _refuse_declaration
    parser.ExternalEntityRefHandler = _refuse_declaration
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        parser.SetBillionLaughsAttackProtectionMaximumAmplification(100.0)
    except AttributeError:  # older expat bindings; DOCTYPE is refused anyway
        pass
    parser.StartElementHandler = handler.start
    parser.EndElementHandler = handler.end
    parser.CharacterDataHandler = handler.chars
    view = memoryview(data)
    try:
        for start in range(0, len(view), _PARSE_CHUNK):
            parser.Parse(view[start : start + _PARSE_CHUNK].tobytes(), False)
        parser.Parse(b"", True)
    except expat.ExpatError as exc:
        raise FeedParseError("OVAL document is not well-formed XML") from exc
    if not handler.saw_definitions:
        raise FeedParseError("OVAL document contains no definitions")
    if release is not None and not handler.definitions and handler.platform_mismatch:
        raise FeedParseError(
            f"OVAL file does not describe Ubuntu {expected}; the requested release "
            "and the file disagree"
        )

    resolved: Dict[str, Dict[str, Any]] = {}
    for test_id, parts in handler.tests.items():
        var_ref = handler.objects.get(parts["object"])
        fixed = handler.states.get(parts["state"])
        binaries = handler.variables.get(var_ref or "")
        if var_ref and fixed and binaries:
            resolved[test_id] = {"binaries": binaries, "fixed": fixed}
    return handler.definitions, resolved, handler.timestamp, handler.platform_mismatch


def _definition_targets(
    definition: _Definition, tests: Dict[str, Dict[str, Any]], release: str
) -> List[Dict[str, Any]]:
    best: Dict[str, str] = {}
    for ref in definition.test_refs:
        test = tests.get(ref)
        if test is None:
            continue
        fixed = test["fixed"]
        if not is_valid_version(SCHEME_DEB, fixed):
            continue
        for binary in test["binaries"]:
            current = best.get(binary)
            try:
                newer = (
                    current is None or compare_versions(SCHEME_DEB, fixed, current) > 0
                )
            except InvalidPackageVersion:
                newer = False
            if newer:
                best[binary] = fixed
    return [
        {
            "distro_id": "ubuntu",
            "distro_release": release,
            "package_name": binary,
            "package_kind": "binary",
            "arch": "",
            "fixed_version": fixed,
            "vendor_state": "fixed",
            "backport": None,
            "evidence": {"publisher": "ubuntu-usn-oval", "definition": definition.usn},
        }
        for binary, fixed in sorted(best.items())
    ]


def _merge_definition(
    merged: Dict[str, Dict[str, Any]],
    release: str,
    definition: _Definition,
    targets: List[Dict[str, Any]],
) -> None:
    """Fold one release's reading of a notice into the notice's single slot."""
    slot = merged.setdefault(
        definition.usn,
        {"definition": definition, "targets": [], "releases": {}},
    )
    slot["targets"].extend(targets)
    slot["releases"][release] = {
        "platform": definition.platform,
        "issued": definition.issued,
        "packages": {t["package_name"]: t["fixed_version"] for t in targets},
    }
    # Prefer the first non-empty severity/description seen.
    if not slot["definition"].description and definition.description:
        slot["definition"].description = definition.description
    for cve in definition.cves:
        if cve not in slot["definition"].cves:
            slot["definition"].cves.append(cve)


def _revision(timestamps: Dict[str, Optional[str]]) -> Optional[str]:
    parts = [f"{r}={timestamps[r]}" for r in sorted(timestamps) if timestamps[r]]
    return ";".join(parts)[:128] or None


def _notice_payload(
    usn: str, slot: Dict[str, Any], revision: Optional[str]
) -> CanonicalAdvisoryPayload:
    d: _Definition = slot["definition"]
    severity = "unknown" if d.severity.lower() in ("none", "") else d.severity
    cves = clean_cve_ids(d.cves)
    issued = parse_utc(d.issued)
    return CanonicalAdvisoryPayload(
        source_kind=SOURCE_KIND_UBUNTU_USN,
        source_advisory_id=usn,
        advisory_class=ADVISORY_CLASS_SECURITY,
        severity=normalize_severity(severity),
        title=(d.title or usn)[:512],
        summary=bounded_text(d.description),
        distro_family=DISTRO_FAMILY_DEBIAN,
        published_at=issued,
        source_updated_at=issued,
        cve_ids=cves or None,
        external_refs=[f"https://ubuntu.com/security/notices/{usn}"],
        raw={"id": usn, "title": d.title, "releases": slot["releases"]},
        fixed_packages=slot["targets"],
        origin="feed",
        source_revision=revision,
    )


def merge_releases(
    per_release: Dict[str, Tuple[List[_Definition], Dict[str, Dict[str, Any]]]],
    timestamps: Dict[str, Optional[str]],
) -> Tuple[List[CanonicalAdvisoryPayload], int, Dict[str, int]]:
    merged: Dict[str, Dict[str, Any]] = {}
    skipped = 0
    counts: Dict[str, int] = {r: 0 for r in per_release}
    for release in sorted(per_release):
        definitions, tests = per_release[release]
        for definition in definitions:
            targets = _definition_targets(definition, tests, release)
            if not targets:
                skipped += 1
                continue
            counts[release] += len(targets)
            _merge_definition(merged, release, definition, targets)

    revision = _revision(timestamps)
    advisories: List[CanonicalAdvisoryPayload] = []
    for usn in sorted(merged):
        payload = _notice_payload(usn, merged[usn], revision)
        try:
            _validate_payload(payload)
        except PatchAdvisoryError:
            skipped += 1
            continue
        advisories.append(payload)
    return advisories, skipped, counts


def _release_url(base: str, release: str) -> str:
    return f"{base.rstrip('/')}/com.ubuntu.{release}.usn.oval.xml.bz2"


def _configured_releases(scope: Dict[str, Any]) -> List[str]:
    releases = [str(r) for r in (scope.get("releases") or DEFAULT_RELEASES)]
    for release in releases:
        if not _RELEASE_RE.match(release):
            raise FeedParseError("configured Ubuntu release name is not valid")
        if release_version(release) is None:
            raise FeedParseError(f"{release} is not a recognized Ubuntu release")
    return releases


def _configured_base(scope: Dict[str, Any]) -> str:
    base = str((scope.get("options") or {}).get("base_url") or DEFAULT_BASE_URL)
    if not _URL_RE.match(base):
        raise FeedParseError("configured Ubuntu OVAL URL is not valid")
    return base


class _ReleaseLoader:
    """Fetches and parses release files one at a time, keeping only their
    compact results. Each decoded body is local to one ``load`` call, so it is
    released before the next release is fetched and peak memory is one file,
    never the sum of all of them."""

    def __init__(
        self, fetcher: Fetcher, base: str, validators: Dict[str, Dict[str, str]]
    ) -> None:
        self._fetcher = fetcher
        self._base = base
        self._validators = validators
        self.validators: Dict[str, Dict[str, str]] = {}
        self.parsed: Dict[str, Tuple[List[_Definition], Dict[str, Dict[str, Any]]]] = {}
        self.timestamps: Dict[str, Optional[str]] = {}
        self.mismatches: Dict[str, int] = {}
        self.transferred = 0
        self._decoded_total = 0

    def load(self, release: str, conditional: bool) -> bool:
        """Read one release. ``False`` when the publisher reports it unchanged."""
        url = _release_url(self._base, release)
        result = self._fetcher.get(
            url,
            max_transfer_bytes=MAX_OVAL_TRANSFER_BYTES,
            max_decoded_bytes=MAX_OVAL_DECODED_BYTES,
            decode="bz2",
            validators=self._validators.get(url) if conditional else None,
        )
        if result.not_modified:
            self.validators[url] = self._validators.get(url, {})
            return False
        self.validators[url] = result.validators()
        self.transferred += result.transferred_bytes
        self._decoded_total += result.decoded_bytes
        if self._decoded_total > MAX_OVAL_AGGREGATE_DECODED_BYTES:
            raise FeedParseError("OVAL releases together exceed the size limit")
        definitions, tests, stamp, skipped = parse_oval(result.body or b"", release)
        self.parsed[release] = (definitions, tests)
        self.timestamps[release] = stamp
        self.mismatches[release] = skipped
        return True


def build_plan(
    fetcher: Fetcher,
    scope: Dict[str, Any],
    validators: Dict[str, Dict[str, str]],
) -> FeedPlan:
    releases = _configured_releases(scope)
    loader = _ReleaseLoader(fetcher, _configured_base(scope), validators)
    unchanged_releases = [r for r in releases if not loader.load(r, conditional=True)]
    if len(unchanged_releases) == len(releases):
        return FeedPlan(unchanged=True, validators=loader.validators)

    # At least one release changed: rebuild the whole catalog so the merged
    # advisories and the withdrawal comparison stay consistent. Releases the
    # publisher reported unchanged are fetched again without validators.
    for release in unchanged_releases:
        loader.load(release, conditional=False)

    timestamps = loader.timestamps
    advisories, skipped, counts = merge_releases(
        {r: loader.parsed[r] for r in releases}, {r: timestamps[r] for r in releases}
    )
    stamps = [parse_utc(t) for t in timestamps.values() if t]
    newest: Optional[datetime] = max(stamps) if stamps else None
    return FeedPlan(
        complete=True,
        batches=iter([FeedBatch(advisories=advisories, skipped=skipped)]),
        source_timestamp=newest,
        revision=_revision(timestamps),
        validators=loader.validators,
        # Kernel notices are modelled by the publisher as running-kernel checks
        # rather than package versions, so they have no package target and are
        # counted here instead of being guessed at.
        coverage={
            "releases": counts,
            "unmapped_definitions": skipped,
            "platform_mismatch": sum(loader.mismatches.values()),
        },
        bytes_fetched=loader.transferred,
    )
