"""PRA-463 - Grafana release identifiers, vendor CVE ranges and plugin ranges."""

from __future__ import annotations

import json

import pytest

from app.services import application_mapping_service as mappings
from app.services import grafana_plugin_ranges as plugins
from app.services import grafana_releases as releases
from tests.helpers.grafana import CFG, DOC, FIXTURES, STOCK_RANGE


def v(text):
    found = releases.vendor_version(text)
    assert found is not None, text
    return found


def view(cve, edition="oss"):
    path = FIXTURES / "official" / f"{cve}.json"
    affected = json.loads(path.read_text())["containers"]["cna"]["affected"]
    entries = [
        {
            "vendor": a.get("vendor"),
            "product": a.get("product"),
            "default_status": a.get("defaultStatus"),
            "versions": [
                {
                    "version": s.get("version"),
                    "status": s.get("status"),
                    "less_than": s.get("lessThan"),
                    "less_than_or_equal": s.get("lessThanOrEqual"),
                    "version_type": s.get("versionType"),
                    "changes": s.get("changes"),
                }
                for s in a.get("versions", [])
            ],
        }
        for a in affected
    ]
    return releases.edition_entries(CFG, entries, edition)


def judge(cve, version, edition="oss"):
    stated, unstated, _named = view(cve, edition)
    entries = stated or unstated
    assert entries, (cve, edition)
    return releases.RecordView(entries).evaluate(v(version))[0]


@pytest.mark.parametrize(
    "manager,version,expected",
    [
        ("apt", "11.6.14", (11, 6, 14, 0)),
        ("apt", "11.6.14-04", (11, 6, 14, 4)),
        ("apt", "1:11.6.14-04", (11, 6, 14, 4)),
        ("rpm", "11.6.14-1", (11, 6, 14, 0)),
        ("rpm", "11.6.14^security_04-1", (11, 6, 14, 4)),
        # Pre-releases, previews, odd spellings and the other manager's grammar.
        ("apt", "11.7.0~beta1", None),
        ("apt", "11.0.0-preview", None),
        ("apt", "11.6.14+security-04", None),
        ("apt", "11.6.14-4", None),
        ("rpm", "11.0.0_preview-1", None),
        ("rpm", "9.3.0~beta1-1", None),
        ("rpm", "v10.0.4-1", None),
        ("rpm", "11.6.14", None),
        ("zypper", "11.6.14", None),
        ("apt", "", None),
    ],
)
def test_package_versions_name_a_release_only_in_the_stable_grammar(
    manager, version, expected
):
    assert releases.package_release(CFG, manager, version) == expected


def test_a_security_build_sorts_between_its_release_and_the_next_patch():
    assert v("11.6.14") < v("11.6.14+security-01") < v("11.6.14+security-04")
    assert v("11.6.14+security-04") < v("11.6.15")
    assert releases.release_text(v("v11.6.14+security-04")) == "11.6.14+security-04"
    assert releases.vendor_version("11.6.14+security.1") is None
    assert releases.vendor_version("11.6.14-pre") is None


@pytest.mark.parametrize(
    "manager,older,newer",
    [
        ("apt", "11.6.14", "11.6.14-04"),
        ("apt", "11.6.14-04", "11.6.15"),
        ("rpm", "11.6.14-1", "11.6.14^security_04-1"),
        ("rpm", "11.6.14^security_04-1", "11.6.15-1"),
    ],
)
def test_the_package_managers_order_security_builds_the_same_way(manager, older, newer):
    epoch = 0 if manager == "rpm" else None
    ok = mappings.qualify_update(
        DOC, manager, older, newer, installed_epoch=epoch, candidate_epoch=epoch
    )
    assert ok["qualified"] is True, ok
    back = mappings.qualify_update(
        DOC, manager, newer, older, installed_epoch=epoch, candidate_epoch=epoch
    )
    assert back["code"] == "downgrade"


@pytest.mark.parametrize(
    "candidate,code",
    [
        ("11.6.15", None),
        ("11.7.0", "cross_series_guided"),
        ("12.0.0", "cross_series_guided"),
        ("11.7.0~beta1", "version_unreadable"),
        ("11.6.15~beta1", "version_unreadable"),
    ],
)
def test_only_a_stable_release_of_the_installed_series_is_a_package_update(
    candidate, code
):
    got = mappings.qualify_update(DOC, "apt", "11.6.14", candidate)
    assert got["qualified"] is (code is None), got
    if code is not None:
        assert got["code"] == code, got


# -- the vendor's published records ------------------------------------------------


def test_an_enterprise_only_record_never_concerns_the_other_edition():
    stated, unstated, named = view("CVE-2025-41115", "oss")
    assert (stated, unstated, named) == ([], [], {"enterprise"})
    assert judge("CVE-2025-41115", "12.1.0", "enterprise") == releases.AFFECTED
    assert judge("CVE-2025-41115", "12.2.1", "enterprise") == releases.CLEAR
    assert judge("CVE-2025-41115", "11.6.14", "enterprise") == releases.CLEAR


def test_an_oss_only_record_never_concerns_enterprise_and_reads_security_builds():
    assert view("CVE-2026-33380", "enterprise")[:2] == ([], [])
    for version, state in (
        ("11.6.13", releases.AFFECTED),
        ("11.6.14", releases.AFFECTED),
        ("11.6.14+security-03", releases.AFFECTED),
        ("11.6.14+security-04", releases.CLEAR),
        ("11.6.15", releases.CLEAR),
    ):
        assert judge("CVE-2026-33380", version) == state, version
    stated, _u, _n = view("CVE-2026-33380")
    record = releases.RecordView(stated)
    fix = releases.first_clear([record], v("11.6.14"))
    assert releases.release_text(fix) == "11.6.14+security-04"


def test_without_a_default_status_only_a_named_fix_of_the_series_clears():
    for edition in ("oss", "enterprise"):
        assert judge("CVE-2025-3454", "11.6.0", edition) == releases.AFFECTED
        assert judge("CVE-2025-3454", "11.6.0+security-01", edition) == releases.CLEAR
        assert judge("CVE-2025-3454", "11.6.14", edition) == releases.CLEAR
        # A series the record says nothing about is not assumed fixed.
        assert judge("CVE-2025-3454", "12.0.0", edition) == releases.UNKNOWN


def test_a_record_naming_both_editions_applies_to_both():
    for edition in ("oss", "enterprise"):
        assert judge("CVE-2024-9476", "11.3.0", edition) == releases.AFFECTED
        assert judge("CVE-2024-9476", "11.3.0+security-01", edition) == releases.CLEAR


def test_a_change_point_that_cannot_be_placed_leaves_the_series_unsettled():
    assert judge("CVE-2024-9264", "11.0.5") == releases.UNKNOWN
    assert judge("CVE-2024-9264", "11.2.2") == releases.UNKNOWN
    assert judge("CVE-2024-9264", "11.6.14") == releases.CLEAR
    assert judge("CVE-2024-9264", "10.4.0") == releases.CLEAR


def test_ranges_starting_at_a_security_build_do_not_settle_that_series():
    for version in ("11.6.0", "11.6.1", "11.6.1+security-01"):
        assert judge("CVE-2025-4123", version) == releases.UNKNOWN, version
    assert judge("CVE-2025-4123", "11.6.2") == releases.CLEAR


def test_overlapping_ranges_never_turn_a_named_fix_into_clear_or_affected():
    for edition in ("oss", "enterprise"):
        assert judge("CVE-2026-21720", "11.6.8", edition) == releases.AFFECTED
        # At or past the series fix, yet still inside the wider ranges.
        assert judge("CVE-2026-21720", "11.6.14", edition) == releases.UNKNOWN
        assert judge("CVE-2026-21720", "12.3.1", edition) == releases.CLEAR


def test_the_product_named_without_an_edition_settles_only_the_open_source_one():
    stated, unstated, _named = view("CVE-2026-27876", "oss")
    assert stated and not unstated
    stated, unstated, _named = view("CVE-2026-27876", "enterprise")
    assert unstated and not stated


def test_a_single_named_version_says_nothing_about_later_patches():
    record = releases.RecordView(
        [
            {
                "default_status": "unaffected",
                "versions": [{"version": "10.4.0", "status": "affected"}],
            }
        ]
    )
    assert record.evaluate(v("10.4.0"))[0] == releases.AFFECTED
    assert record.evaluate(v("10.4.1"))[0] == releases.UNKNOWN
    assert record.evaluate(v("10.5.0"))[0] == releases.CLEAR


@pytest.mark.parametrize(
    "statement",
    [
        {"version": "11.6.0", "status": "affected", "less_than": "soon"},
        {"version": "abc", "status": "affected", "less_than": "11.6.15"},
        {"version": "11.6.0", "status": "affected", "less_than_or_equal": "11.6"},
        {
            "version": "11.6.0",
            "status": "affected",
            "less_than": "11.6.15",
            "version_type": "git",
        },
    ],
)
def test_a_statement_that_cannot_be_read_is_unknown(statement):
    record = releases.RecordView(
        [{"default_status": "unaffected", "versions": [statement]}]
    )
    assert record.evaluate(v("11.6.14"))[0] == releases.UNKNOWN


def test_a_common_fix_needs_every_record_to_find_it_clear():
    fixed, _u, _n = view("CVE-2026-33380")
    overlapping, _u, _n = view("CVE-2026-21720")
    one, other = releases.RecordView(fixed), releases.RecordView(overlapping)
    assert releases.release_text(releases.first_clear([one], v("11.6.14"))) == (
        "11.6.14+security-04"
    )
    assert other.evaluate(v("11.6.14+security-04"))[0] == releases.UNKNOWN
    assert releases.first_clear([one, other], v("11.6.14")) is None
    silent = releases.RecordView(
        [
            {
                "default_status": None,
                "versions": [
                    {"version": "12.0.0", "status": "affected", "less_than": "12.0.2"}
                ],
            }
        ]
    )
    assert silent.evaluate(v("11.6.14+security-04"))[0] == releases.UNKNOWN
    assert releases.first_clear([one, silent], v("11.6.14")) is None


# -- plugin declarations -----------------------------------------------------------


@pytest.mark.parametrize(
    "declared,release,expected",
    [
        (STOCK_RANGE, "11.6.14+security-04", True),
        (STOCK_RANGE, "11.6.10", False),
        (STOCK_RANGE, "12.1.0", False),
        (STOCK_RANGE, "12.2.5", True),
        (">=10.4.0", "11.6.14", True),
        (">= 10.4.0, < 11", "11.0.0", False),
        ("<12", "11.6.14", True),
        ("<=11.6", "11.6.14", True),
        (">11.6", "11.6.14", False),
        ("^11.2.0", "11.6.14", True),
        ("^11.2.0", "12.0.0", False),
        ("~11.6.0", "11.7.0", False),
        ("11.x", "11.6.14", None),
        ("*", "11.6.14", True),
        ("11.6.14", "11.6.14", True),
        (">=11.0.0-beta1", "11.6.14", None),
        # "-0" names the lowest pre-release, which sorts below the release.
        ("<=11.6.14-0", "11.6.14", False),
        ("=11.6.14-0", "11.6.14", False),
        ("11.6.14-0", "11.6.14", False),
        ("<11.6.14-0", "11.6.14", False),
        ("<=11.6.14-0", "11.6.13", True),
        (">=11.6.14-0", "11.6.14", True),
        (">11.6.14-0", "11.6.14", True),
        ("^11.6.14-0", "11.6.14", True),
        ("~11.6.14-0", "11.6.14", True),
        (">=11.6.14-0", "11.6.13", False),
        ("<=11.6.14-0 || >=12", "11.6.14", False),
        # Any other pre-release form is unreadable.
        (">=11.6-0", "11.6.14", None),
        ("<12-0", "11.6.14", None),
        ("<=11.6.14-1", "11.6.14", None),
        ("<=11.6.14-00", "11.6.14", None),
        ("latest", "11.6.14", None),
        (">=12 || nonsense", "11.6.14", None),
        (">=11 || nonsense", "11.6.14", True),
        ("", "11.6.14", None),
        (None, "11.6.14", None),
        (">=11", "not-a-version", None),
    ],
)
def test_plugin_ranges_are_read_or_left_unestablished(declared, release, expected):
    assert plugins.satisfies(declared, release) is expected
