"""PRA-459 - publisher format adapters, against real publisher samples.

The fixtures under ``tests/fixtures/advisory_feeds`` are excerpts of the real
Debian Security Tracker JSON, Canonical's noble USN OVAL (bzip2 XML) and Red
Hat CSAF 2.0 advisories, trimmed but not reshaped. Each adapter is checked for
the mapping decisions the resolver depends on: source versus binary targets,
vendor state (fixed, affected, not affected), architecture, release, epoch
and backport identification.
"""

from __future__ import annotations

import bz2
import copy
import json
from datetime import datetime
from pathlib import Path

import pytest

from app.services.advisory_feeds import debian_tracker, redhat_csaf, ubuntu_oval
from app.services.advisory_feeds.common import FeedParseError

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "advisory_feeds"


def _debian(scope=None):
    text = (FIX / "debian_tracker_sample.json").read_text()
    return debian_tracker.collect_advisories(
        text,
        scope
        or {
            "releases": ["bookworm", "trixie"],
            "options": {"resolved_since_year": 2023},
        },
    )


def _by_id(advisories):
    return {a.source_advisory_id: a for a in advisories}


# -- Debian Security Tracker ------------------------------------------------


def test_debian_resolved_entry_maps_to_source_targets_without_inventing_a_backport():
    advisories, skipped, per_release = _debian()
    adv = _by_id(advisories)["CVE-2024-0727"]
    targets = {t["distro_release"]: t for t in adv.fixed_packages}
    assert set(targets) == {"bookworm", "trixie"}
    bookworm = targets["bookworm"]
    assert bookworm["package_kind"] == "source"
    assert bookworm["package_name"] == "openssl"
    assert bookworm["fixed_version"] == "3.0.13-1~deb12u1"
    assert bookworm["vendor_state"] == "fixed"
    # The tracker does not say whether a release fix is a backport, so none is
    # claimed; the unstable fix is kept as evidence the operator can compare.
    assert bookworm["backport"] is None
    assert targets["trixie"]["backport"] is None
    assert bookworm["evidence"]["unstable_fixed_version"] == "3.1.5-1"
    assert "repositories" not in bookworm["evidence"]
    assert adv.cve_ids == ["CVE-2024-0727"]
    assert adv.origin == "feed"
    assert per_release["bookworm"] >= 2


def test_debian_open_entry_is_vendor_confirmed_affected_without_a_fix():
    advisories, _skipped, _ = _debian()
    adv = _by_id(advisories)["CVE-2025-14905"]
    by_release = {t["distro_release"]: t for t in adv.fixed_packages}
    assert by_release["bookworm"]["vendor_state"] == "affected"
    assert by_release["bookworm"]["fixed_version"] is None
    assert by_release["bookworm"]["package_name"] == "389-ds-base"
    # The same CVE is already fixed in trixie, so the two states coexist.
    assert by_release["trixie"]["vendor_state"] == "fixed"
    assert by_release["trixie"]["fixed_version"] == "3.1.2+dfsg1-1+deb13u1"


def test_debian_undetermined_unimportant_and_not_affected_produce_no_target():
    ids = set(_by_id(_debian()[0]))
    assert "CVE-2025-11147" not in ids  # undetermined
    assert "CVE-2025-43960" not in ids  # open but unimportant
    assert "CVE-2025-0411" not in ids  # fixed version "0": never affected


def test_debian_old_resolved_entries_are_bounded_by_the_year_floor():
    ids = set(_by_id(_debian()[0]))
    assert "CVE-2019-10224" not in ids
    older, _, _ = _debian(
        {"releases": ["bookworm"], "options": {"resolved_since_year": 2018}}
    )
    assert "CVE-2019-10224" in _by_id(older)


def test_debian_release_scope_limits_targets():
    advisories, _, per_release = _debian({"releases": ["bookworm"], "options": {}})
    assert per_release == {"bookworm": per_release["bookworm"]}
    for adv in advisories:
        assert {t["distro_release"] for t in adv.fixed_packages} == {"bookworm"}


def test_debian_source_package_name_not_binary_name_is_the_target():
    adv = _by_id(_debian()[0])["CVE-2024-2961"]
    names = {t["package_name"] for t in adv.fixed_packages}
    assert names == {"glibc"}  # binaries such as libc6 are joined via inventory


@pytest.mark.parametrize(
    "document",
    ["", "[]", '{"openssl": ', '{"openssl": []}', "{}", '{"a": {"CVE-1": 1}} trailing'],
)
def test_debian_malformed_document_is_rejected(document):
    with pytest.raises(FeedParseError):
        debian_tracker.collect_advisories(
            document, {"releases": ["bookworm"], "options": {}}
        )


def test_debian_member_iteration_does_not_need_the_whole_tree():
    text = (
        '{"a": {"CVE-2024-1": {"releases": {}}}, "b": {"CVE-2024-2": {"releases": {}}}}'
    )
    assert [k for k, _ in debian_tracker.iter_source_packages(text)] == ["a", "b"]


# -- Ubuntu USN OVAL --------------------------------------------------------


@pytest.fixture(scope="module")
def oval():
    data = bz2.decompress((FIX / "ubuntu_noble_usn_sample.oval.xml.bz2").read_bytes())
    definitions, tests, stamp, _mismatch = ubuntu_oval.parse_oval(data, "noble")
    advisories, skipped, counts = ubuntu_oval.merge_releases(
        {"noble": (definitions, tests)}, {"noble": stamp}
    )
    return definitions, advisories, skipped, counts, stamp


def test_oval_generator_timestamp_is_the_revision(oval):
    *_rest, stamp = oval
    assert stamp == "2026-11-30T13:17:59"


def test_oval_maps_source_package_to_the_vendors_binary_list(oval):
    _defs, advisories, *_ = oval
    adv = _by_id(advisories)["USN-6663-3"]
    targets = {t["package_name"]: t for t in adv.fixed_packages}
    # The publisher's own source-to-binary variable names both binaries.
    assert set(targets) == {"libssl3t64", "openssl"}
    for target in targets.values():
        assert target["package_kind"] == "binary"
        assert target["distro_id"] == "ubuntu"
        assert target["distro_release"] == "noble"
        assert target["fixed_version"] == "3.0.13-0ubuntu3.1"
        assert target["vendor_state"] == "fixed"
    assert adv.external_refs == ["https://ubuntu.com/security/notices/USN-6663-3"]
    assert adv.published_at == datetime(2024, 5, 23, 9, 27, 17)


def test_oval_collects_cves_and_severity(oval):
    _defs, advisories, *_ = oval
    adv = _by_id(advisories)["USN-6673-3"]
    assert adv.cve_ids == ["CVE-2024-26130"]
    assert adv.severity == "medium"
    assert {t["package_name"] for t in adv.fixed_packages} == {"python3-cryptography"}


def test_oval_severity_none_is_unknown_not_negligible(oval):
    _defs, advisories, *_ = oval
    assert _by_id(advisories)["USN-6663-3"].severity == "unknown"


def test_oval_multiple_criteria_each_become_targets(oval):
    _defs, advisories, *_ = oval
    adv = _by_id(advisories)["USN-6746-2"]
    versions = {t["package_name"]: t["fixed_version"] for t in adv.fixed_packages}
    assert versions["google-guest-agent"] == "20240213.00-0ubuntu3.1"
    assert versions["google-osconfig-agent"] == "20240320.00-0ubuntu1~24.04.1"


def test_oval_kernel_and_livepatch_notices_are_not_guessed_at(oval):
    _defs, advisories, skipped, counts, _ = oval
    ids = set(_by_id(advisories))
    assert "USN-6816-1" not in ids  # running-kernel checks, no package target
    assert not any(i.startswith("LSN-") for i in ids)  # livepatch notices
    assert skipped >= 1  # the kernel notice is counted as unmapped, not dropped
    assert counts["noble"] >= 5


def test_oval_merges_one_usn_across_releases():
    data = bz2.decompress((FIX / "ubuntu_noble_usn_sample.oval.xml.bz2").read_bytes())
    definitions, tests, stamp, _mismatch = ubuntu_oval.parse_oval(data, "noble")
    # Present the same file as a second release: one advisory, two release sets.
    advisories, _s, counts = ubuntu_oval.merge_releases(
        {"noble": (definitions, tests), "jammy": (definitions, tests)},
        {"noble": stamp, "jammy": stamp},
    )
    adv = _by_id(advisories)["USN-6663-3"]
    assert {t["distro_release"] for t in adv.fixed_packages} == {"noble", "jammy"}
    assert set(adv.raw["releases"]) == {"noble", "jammy"}
    assert adv.source_revision.startswith("jammy=") and "noble=" in adv.source_revision


def test_oval_doctype_is_refused_wherever_it_appears():
    bomb = (
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]>'
        b"<oval_definitions><definitions/></oval_definitions>"
    )
    with pytest.raises(FeedParseError, match="DOCTYPE or entity"):
        ubuntu_oval.parse_oval(bomb)
    # Not just the prologue: a hostile declaration after 64 KiB of padding is
    # refused by the parser itself, not by a prefix scan.
    padded = (
        b'<?xml version="1.0"?>' + b"<!-- " + b"x" * 70000 + b" -->"
        b'<!DOCTYPE x [<!ENTITY a "aaaa">]><oval_definitions><definitions/>'
        b"</oval_definitions>"
    )
    with pytest.raises(FeedParseError, match="DOCTYPE or entity"):
        ubuntu_oval.parse_oval(padded)


def test_oval_entity_expansion_cannot_amplify():
    laughs = (
        b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "' + b"a" * 200 + b'">'
        b'<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>'
        b"<oval_definitions><definitions>&b;</definitions></oval_definitions>"
    )
    with pytest.raises(FeedParseError):
        ubuntu_oval.parse_oval(laughs)


def test_oval_parser_bounds_what_it_retains(monkeypatch):
    monkeypatch.setattr(ubuntu_oval, "MAX_DEFINITIONS", 1)
    two = (
        b"<oval_definitions><definitions>"
        b'<definition id="a" class="patch"><metadata><reference source="USN" ref_id="USN-1-1"/>'
        b"<affected><platform>Ubuntu 24.04 LTS</platform></affected></metadata></definition>"
        b'<definition id="b" class="patch"><metadata><reference source="USN" ref_id="USN-2-1"/>'
        b"</metadata></definition></definitions></oval_definitions>"
    )
    with pytest.raises(FeedParseError, match="definition limit"):
        ubuntu_oval.parse_oval(two)
    monkeypatch.setattr(ubuntu_oval, "MAX_TEXT_CHARS", 100)
    big = (
        b'<oval_definitions><definitions><definition id="a" class="patch"><metadata>'
        b"<description>" + b"x" * 5000 + b"</description></metadata></definition>"
        b"</definitions></oval_definitions>"
    )
    with pytest.raises(FeedParseError, match="text exceeds"):
        ubuntu_oval.parse_oval(big)


def test_oval_file_must_describe_the_requested_release():
    data = bz2.decompress((FIX / "ubuntu_noble_usn_sample.oval.xml.bz2").read_bytes())
    # The file is the noble catalog; asking for jammy must not import it as jammy.
    with pytest.raises(FeedParseError, match="does not describe Ubuntu 22.04"):
        ubuntu_oval.parse_oval(data, "jammy")
    with pytest.raises(FeedParseError, match="not a recognized Ubuntu release"):
        ubuntu_oval.parse_oval(data, "nosuchrelease")


def test_oval_definitions_for_another_release_are_skipped_and_counted():
    data = bz2.decompress((FIX / "ubuntu_noble_usn_sample.oval.xml.bz2").read_bytes())
    mixed = data.replace(
        b"<platform>Ubuntu 24.04 LTS</platform>",
        b"<platform>Ubuntu 22.04 LTS</platform>",
        1,
    )
    definitions, _tests, _stamp, mismatch = ubuntu_oval.parse_oval(mixed, "noble")
    assert mismatch == 1
    assert len(definitions) < len(ubuntu_oval.parse_oval(data, "noble")[0])


@pytest.mark.parametrize(
    "data", [b"", b"<oval_definitions>", b"not xml", b"<a><definitions/></a>"]
)
def test_oval_malformed_or_empty_is_rejected(data):
    with pytest.raises(FeedParseError):
        ubuntu_oval.parse_oval(data)


# -- Red Hat CSAF -----------------------------------------------------------


def _csaf(name):
    return json.loads((FIX / name).read_text())


def test_csaf_rhel_advisory_maps_binary_rpms_with_epoch_and_arch():
    payload = redhat_csaf.normalize_csaf(
        _csaf("rhsa-2024_2290.csaf.json"), redhat_csaf.default_scope()
    )
    assert payload.source_advisory_id == "RHSA-2024:2290"
    assert payload.advisory_class == "security"
    assert payload.severity == "medium"
    assert payload.cve_ids == ["CVE-2023-4874", "CVE-2023-4875"]
    assert payload.source_revision == "3"
    assert payload.published_at == datetime(2024, 4, 30, 9, 54, 20)
    targets = {(t["package_name"], t["arch"]): t for t in payload.fixed_packages}
    mutt = targets[("mutt", "x86_64")]
    assert mutt["distro_id"] == "rhel"
    assert mutt["distro_release"] == "9.4"  # stream AppStream-9.4.0.GA
    assert mutt["fixed_version"] == "5:2.2.6-2.el9"  # epoch 5 preserved
    assert mutt["vendor_state"] == "fixed"
    assert {a for (_n, a) in targets} == {"aarch64", "ppc64le", "s390x", "x86_64"}
    # Source RPMs are not installable packages.
    assert not any(a == "src" for (_n, a) in targets)


def test_csaf_epoch_zero_is_explicit_and_older_stream_release_is_kept():
    payload = redhat_csaf.normalize_csaf(
        _csaf("rhsa-2023_7877.csaf.json"), redhat_csaf.default_scope()
    )
    assert payload.source_advisory_id == "RHSA-2023:7877"
    targets = {(t["package_name"], t["arch"]): t for t in payload.fixed_packages}
    assert targets[("openssl", "x86_64")]["fixed_version"] == "1:1.1.1k-12.el8_9"
    assert targets[("openssl", "x86_64")]["distro_release"] == "8.9"
    # Multilib architectures are their own targets, never folded into x86_64.
    assert "i686" in {arch for (_name, arch) in targets}
    assert all(
        t["fixed_version"].split(":")[0].isdigit() for t in payload.fixed_packages
    )


def test_csaf_non_rhel_products_are_not_stored():
    assert (
        redhat_csaf.normalize_csaf(
            _csaf("rhsa-2023_0540_non_rhel.csaf.json"), redhat_csaf.default_scope()
        )
        is None
    )


def test_csaf_release_scope_excludes_unsupported_majors():
    scope = {"releases": ["9"], "options": {}}
    assert (
        redhat_csaf.normalize_csaf(_csaf("rhsa-2023_7877.csaf.json"), scope) is None
    )  # EL8 advisory
    assert (
        redhat_csaf.normalize_csaf(_csaf("rhsa-2024_2290.csaf.json"), scope) is not None
    )


def test_csaf_known_affected_without_fix_is_vendor_affected():
    doc = _csaf("rhsa-2024_2290.csaf.json")
    pending = []
    for vuln in doc["vulnerabilities"]:
        status = vuln["product_status"]
        pending += [p for p in status["fixed"] if p.endswith("x86_64")]
        status["known_affected"] = status.pop("fixed")
    payload = redhat_csaf.normalize_csaf(doc, redhat_csaf.default_scope())
    assert pending
    states = {t["vendor_state"] for t in payload.fixed_packages}
    assert states == {"affected"}
    assert all(t["fixed_version"] is None for t in payload.fixed_packages)


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda d: d["document"]["tracking"].update(id="NOT-AN-ID"), "tracking id"),
        (lambda d: d["document"].update(csaf_version="1.2"), "CSAF version"),
    ],
)
def test_csaf_invalid_documents_are_rejected(mutate, message):
    doc = copy.deepcopy(_csaf("rhsa-2024_2290.csaf.json"))
    mutate(doc)
    with pytest.raises(FeedParseError, match=message):
        redhat_csaf.normalize_csaf(doc, redhat_csaf.default_scope())


def test_csaf_not_a_document_is_rejected():
    with pytest.raises(FeedParseError):
        redhat_csaf.normalize_csaf({"vulnerabilities": []}, redhat_csaf.default_scope())


def test_csaf_draft_status_is_not_imported():
    doc = copy.deepcopy(_csaf("rhsa-2024_2290.csaf.json"))
    doc["document"]["tracking"]["status"] = "draft"
    assert redhat_csaf.normalize_csaf(doc, redhat_csaf.default_scope()) is None


def test_index_parsing_ignores_malformed_rows_and_orders_by_time_then_path():
    data = (
        '"2024/rhsa-2024_2290.json","2026-07-24T05:11:29+00:00"\n'
        '"2023/rhsa-2023_7877.json","2026-07-24T05:11:29+00:00"\n'
        "garbage line\n"
        '"2024/not-an-advisory.txt","2026-07-24T05:11:29+00:00"\n'
        '"2025/rhba-2025_0001.json","not a date"\n'
    ).encode()
    rows = redhat_csaf.parse_index(data)
    assert [p for p, _ in rows] == [
        "2024/rhsa-2024_2290.json",
        "2023/rhsa-2023_7877.json",
    ]
    selected = redhat_csaf._selected(rows, None, {"rhsa"}, None)
    assert [p for p, _ in selected] == [
        "2023/rhsa-2023_7877.json",
        "2024/rhsa-2024_2290.json",
    ]


def test_index_selection_resumes_strictly_after_the_cursor_position():
    t = datetime(2026, 1, 1, 0, 0, 0)
    rows = [(f"2026/rhsa-2026_{n:04d}.json", t) for n in (1, 2, 3)]
    after = (t, "2026/rhsa-2026_0002.json")
    assert [p for p, _ in redhat_csaf._selected(rows, None, {"rhsa"}, after)] == [
        "2026/rhsa-2026_0003.json"
    ]


def test_index_selection_filters_year_and_type():
    t = datetime(2026, 1, 1)
    rows = [
        ("2023/rhsa-2023_0001.json", t),
        ("2026/rhsa-2026_0001.json", t),
        ("2026/rhba-2026_0001.json", t),
    ]
    assert [p for p, _ in redhat_csaf._selected(rows, 2025, {"rhsa"}, None)] == [
        "2026/rhsa-2026_0001.json"
    ]


def test_advisory_id_from_index_path():
    assert (
        redhat_csaf.advisory_id_from_path("2024/rhsa-2024_2290.json")
        == "RHSA-2024:2290"
    )
    assert redhat_csaf.advisory_id_from_path("../etc/passwd") is None


# -- Debian: older tracked CVEs, and no inferred backport -----------------------


def test_debian_open_cve_older_than_the_cutoff_receives_its_later_fix():
    text = (FIX / "debian_tracker_sample.json").read_text()
    scope = {"releases": ["bookworm"], "options": {"resolved_since_year": 2023}}
    fresh, _skipped, _ = debian_tracker.collect_advisories(text, scope)
    assert "CVE-2019-10224" not in _by_id(fresh)  # resolved long ago: not imported
    tracked, _skipped, _ = debian_tracker.collect_advisories(
        text, scope, tracked_open={"CVE-2019-10224"}
    )
    adv = _by_id(tracked)["CVE-2019-10224"]
    target = adv.fixed_packages[0]
    # The fix arrives for a CVE older than the cutoff because it is followed.
    assert target["vendor_state"] == "fixed"
    assert target["fixed_version"] == "1.4.1.5-1"


def test_debian_only_open_cves_are_followed_not_every_old_one(db):
    from app.db.models import PatchAdvisory, PatchAdvisoryFixedPackage
    from app.services.advisory_feeds import sync as feed_sync

    for cve, state in (("CVE-2010-1", "affected"), ("CVE-2010-2", "fixed")):
        adv = PatchAdvisory(
            source_kind="debian_security",
            source_advisory_id=cve,
            advisory_class="security",
            severity="low",
            title=cve,
            distro_family="debian",
            digest="d",
            origin="feed",
        )
        db.add(adv)
        db.flush()
        db.add(
            PatchAdvisoryFixedPackage(
                advisory_id=adv.id,
                distro_id="debian",
                distro_release="bookworm",
                package_name="x",
                package_kind="source",
                vendor_state=state,
                fixed_version="1" if state == "fixed" else None,
            )
        )
    db.flush()
    assert feed_sync.tracked_open_ids(db, "debian_security") == {"CVE-2010-1"}


# -- Red Hat: modular targets ------------------------------------------------


def test_csaf_modular_rpm_is_recorded_with_its_module_stream():
    doc = copy.deepcopy(_csaf("rhsa-2024_2290.csaf.json"))

    def tag(branches):
        for branch in branches:
            product = branch.get("product")
            if (
                product
                and product["product_id"].startswith("mutt-5:")
                and "x86_64" in product["product_id"]
            ):
                helper = product["product_identification_helper"]
                helper["purl"] += "&rpmmod=mutt:3:8100020240101:abcdef12"
            tag(branch.get("branches", []))

    tag(doc["product_tree"]["branches"])
    payload = redhat_csaf.normalize_csaf(doc, redhat_csaf.default_scope())
    modular = [
        t
        for t in payload.fixed_packages
        if t["package_name"] == "mutt" and t["arch"] == "x86_64"
    ]
    assert [t["module"] for t in modular] == ["mutt:3"]
    plain = [
        t
        for t in payload.fixed_packages
        if t["package_name"] == "mutt" and t["arch"] == "aarch64"
    ]
    assert [t["module"] for t in plain] == [""]
