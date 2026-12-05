"""PRA-192 - scheme-aware evaluation of CVE record version statements.

Every case states what the record says and what the installed package is, and
checks both the decision and the evidence it leaves behind. Anything the
comparison would have to guess stays ``unknown``.
"""

from __future__ import annotations

import pytest

from app.services.cve_version_ranges import (
    STATE_IN_RANGE,
    STATE_OUT_OF_RANGE,
    STATE_UNKNOWN,
    InstalledVersion,
    evaluate_entry,
)

DEB = "deb"
RPM = "rpm"


def entry(*versions, default="unaffected", **extra):
    return {"default_status": default, "versions": list(versions), **extra}


def stmt(version, status="affected", *, lt=None, lte=None, kind=None, changes=()):
    return {
        "version": version,
        "status": status,
        "less_than": lt,
        "less_than_or_equal": lte,
        "version_type": kind,
        "changes": list(changes),
    }


def deb(version):
    return InstalledVersion(version=version, scheme=DEB)


def rpm(version, epoch=0):
    return InstalledVersion(version=version, scheme=RPM, epoch=epoch)


def state(e, installed):
    return evaluate_entry(e, installed).state


# -- semver --------------------------------------------------------------------


@pytest.mark.parametrize(
    "installed,expected",
    [
        ("3.0.0-1", STATE_IN_RANGE),  # lower bound is inclusive
        ("3.0.11-1~deb12u2", STATE_IN_RANGE),  # distribution revision removed
        ("1:3.0.12-2", STATE_IN_RANGE),  # epoch removed
        ("3.0.13-1", STATE_OUT_OF_RANGE),  # upper bound is exclusive
        ("3.0.13+dfsg1-1", STATE_OUT_OF_RANGE),  # repack marker removed
        ("2.9.9-1", STATE_OUT_OF_RANGE),  # below every range
    ],
)
def test_semver_range_on_a_debian_package(installed, expected):
    e = entry(stmt("3.0.0", lt="3.0.13", kind="semver"))
    assert state(e, deb(installed)) == expected


def test_semver_numeric_not_lexical_and_zero_padded():
    e = entry(stmt("3.0", lt="3.0.9", kind="semver"))
    assert state(e, deb("3.0.10-1")) == STATE_OUT_OF_RANGE  # 10 > 9
    assert state(e, deb("3.0.0-1")) == STATE_IN_RANGE  # 3.0 == 3.0.0


def test_less_than_or_equal_includes_the_bound():
    e = entry(stmt("1.0.0", lte="1.2.0", kind="semver"))
    assert state(e, deb("1.2.0-1")) == STATE_IN_RANGE
    assert state(e, deb("1.2.1-1")) == STATE_OUT_OF_RANGE


@pytest.mark.parametrize(
    "installed", ["3.0.11~rc1-1", "3.0.11a-1", "3.0.11+really3.0.8-1"]
)
def test_an_installed_upstream_that_is_not_a_plain_number_is_unknown(installed):
    outcome = evaluate_entry(
        entry(stmt("3.0.0", lt="3.0.13", kind="semver")), deb(installed)
    )
    assert outcome.state == STATE_UNKNOWN
    assert any("plain dotted" in m for m in outcome.missing)


def test_a_prerelease_bound_is_unsupported_not_guessed():
    e = entry(stmt("3.0.0-alpha1", lt="3.0.13", kind="semver"))
    assert state(e, deb("3.0.11-1")) == STATE_UNKNOWN


# -- custom and untyped ranges ------------------------------------------------


@pytest.mark.parametrize("kind", [None, "", "custom", "CUSTOM", " "])
def test_untyped_and_custom_orderings_define_nothing_to_compare_under(kind):
    # The shape of the published xz record: exact versions, no version type.
    e = entry(stmt("5.6.0", kind=kind), stmt("5.6.1", kind=kind))
    for installed in (deb("5.6.1-1"), deb("5.4.5-1.0"), rpm("5.6.1-1.el9")):
        outcome = evaluate_entry(e, installed)
        assert outcome.state == STATE_UNKNOWN
        assert any("defines no ordering" in m for m in outcome.missing)
    ranged = entry(stmt("2.34", lt="2.39", kind=kind))
    assert state(ranged, deb("2.36-9")) == STATE_UNKNOWN


@pytest.mark.parametrize("kind", ["git", "maven", "python", "otherwise", "mystery"])
@pytest.mark.parametrize("default", ["unaffected", "unknown", None])
def test_an_open_range_of_an_unsupported_type_is_never_a_verdict(kind, default):
    # "0 up to everything": nothing to compare, yet a version type that cannot
    # order this package must still be unknown, not "inside".
    e = entry(stmt("0", lt="*", kind=kind), default=default)
    for installed in (deb("1.2.3-1"), rpm("1.2.3-1.el9")):
        assert state(e, installed) == STATE_UNKNOWN


@pytest.mark.parametrize(
    "scheme,installed",
    [("rpm", deb("1.2.3-1")), ("deb", rpm("1.2.3-1.el9")), ("deb", rpm("1.2-3"))],
)
def test_an_open_range_of_another_package_family_is_never_a_verdict(scheme, installed):
    e = entry(stmt("0", lt="*", kind=scheme))
    outcome = evaluate_entry(e, installed)
    assert outcome.state == STATE_UNKNOWN
    assert any("do not apply" in m for m in outcome.missing)


def test_an_open_semver_range_needs_a_host_version_that_reduces_to_numbers():
    e = entry(stmt("0", lt="*", kind="semver"))
    assert state(e, deb("1.2.3-1")) == STATE_IN_RANGE
    assert state(e, deb("1.2.3~rc1-1")) == STATE_UNKNOWN
    assert state(e, InstalledVersion(version="1.2.3", scheme=None)) == STATE_UNKNOWN


def test_an_open_native_range_of_the_same_family_still_matches():
    e = entry(stmt("0", lt="*", kind="rpm"))
    assert state(e, rpm("1.2.3-1.el9")) == STATE_IN_RANGE
    e = entry(stmt("0", lt="*", kind="deb"))
    assert state(e, deb("1.2.3-1")) == STATE_IN_RANGE


@pytest.mark.parametrize(
    "bad",
    [
        {"status": "maybe"},
        {"less_than": "3.0.13", "less_than_or_equal": "3.0.12"},
        {"malformed": "a version is longer than 128 characters"},
        {"malformed": "a version is not text"},
    ],
)
def test_a_statement_that_cannot_be_read_whole_never_clears_a_package(bad):
    statement = stmt("3.0.0", lt="3.0.13", kind="semver")
    statement.update(bad)
    outcome = evaluate_entry(entry(statement, default="unaffected"), deb("3.0.5-1"))
    assert outcome.state == STATE_UNKNOWN


def test_a_status_change_with_an_unreadable_status_is_unsupported():
    e = entry(
        stmt(
            "1.0.0",
            lt="2.0.0",
            kind="semver",
            changes=[{"at": "1.5.0", "status": "bogus"}],
        )
    )
    assert state(e, deb("1.2.0-1")) == STATE_UNKNOWN


def test_an_entry_stored_incomplete_never_gives_a_definitive_result():
    e = entry(
        stmt("3.0.0", lt="3.0.13", kind="semver"),
        incomplete=["the entry lists more than 500 version statements"],
    )
    for installed in (deb("3.0.5-1"), deb("3.0.20-1")):
        outcome = evaluate_entry(e, installed)
        assert outcome.state == STATE_UNKNOWN
        assert outcome.comparison["incomplete"]
        assert any("more than 500" in m for m in outcome.missing)


def test_more_statements_than_the_evaluator_bound_are_unknown_not_cut_off():
    from app.services.cve_version_ranges import MAX_VERSION_STATEMENTS

    many = [
        stmt(f"1.{n}", lt=f"1.{n + 1}", kind="semver")
        for n in range(MAX_VERSION_STATEMENTS + 1)
    ]
    assert state(entry(*many, default="unaffected"), deb("9.9-1")) == STATE_UNKNOWN


@pytest.mark.parametrize("key", ["modules", "program_files", "program_routines"])
def test_a_restriction_to_modules_files_or_routines_is_not_a_blanket_verdict(key):
    e = entry(stmt("3.0.0", lt="3.0.13", kind="semver"), **{key: ["unix_socket"]})
    outcome = evaluate_entry(e, deb("3.0.5-1"))
    assert outcome.state == STATE_UNKNOWN
    assert outcome.missing


def test_a_default_affected_entry_limited_to_routines_is_unknown():
    e = entry(default="affected", program_routines=["do_thing"])
    assert state(e, deb("3.0.5-1")) == STATE_UNKNOWN


def test_custom_ranges_with_letters_are_unsupported():
    e = entry(stmt("1.1.1", lt="1.1.1x", kind="custom"))
    outcome = evaluate_entry(e, deb("1.1.1w-0+deb11u1"))
    assert outcome.state == STATE_UNKNOWN


def test_an_unsupported_statement_never_clears_a_package():
    # A comparable affected range wins and flags what it could not compare.
    mixed = entry(
        stmt("3.0.0", lt="3.0.13", kind="semver"),
        stmt("1.1.1", lt="1.1.1x", kind="custom"),
    )
    hit = evaluate_entry(mixed, deb("3.0.11-1"))
    assert hit.state == STATE_IN_RANGE
    assert any("could not be compared" in c for c in hit.caveats)
    # With nothing comparable placing the package, it is unknown, not cleared.
    miss = evaluate_entry(mixed, deb("3.0.14-1"))
    assert miss.state == STATE_UNKNOWN
    assert miss.missing


@pytest.mark.parametrize("kind", ["git", "maven", "python", "otherwise"])
def test_other_version_types_are_unsupported(kind):
    e = entry(stmt("1.0", lt="2.0", kind=kind))
    assert state(e, deb("1.5-1")) == STATE_UNKNOWN


@pytest.mark.parametrize("text", ["all", "n/a", "< 2.32.0", "unspecified"])
def test_free_text_versions_are_unsupported(text):
    assert state(entry(stmt(text)), deb("2.31.0-1")) == STATE_UNKNOWN


# -- native version types ------------------------------------------------------


def test_rpm_ranges_use_rpm_ordering_and_the_epoch():
    fixed_from = entry(
        stmt("0:2.28-225.el8_8.6", "unaffected", lt="*", kind="rpm"), default="affected"
    )
    assert state(fixed_from, rpm("2.28-225.el8_8.3")) == STATE_IN_RANGE
    assert state(fixed_from, rpm("2.28-225.el8_8.6")) == STATE_OUT_OF_RANGE
    assert state(fixed_from, rpm("2.28-225.el8_8.10")) == STATE_OUT_OF_RANGE  # 10 > 6


def test_rpm_bound_with_an_epoch_needs_the_installed_epoch():
    e = entry(stmt("1:1.0-1", "unaffected", lt="*", kind="rpm"), default="affected")
    unknown_epoch = InstalledVersion(version="1.0-1", scheme=RPM, epoch=None)
    outcome = evaluate_entry(e, unknown_epoch)
    assert outcome.state == STATE_UNKNOWN and any("epoch" in m for m in outcome.missing)


def test_rpm_ranges_do_not_apply_to_a_deb_package_and_the_reverse():
    e = entry(stmt("1.0-1", lt="2.0-1", kind="rpm"))
    assert state(e, deb("1.5-1")) == STATE_UNKNOWN
    d = entry(stmt("1.0-1", lt="2.0-1", kind="deb"))
    assert state(d, rpm("1.5-1")) == STATE_UNKNOWN


def test_deb_ranges_use_dpkg_ordering():
    e = entry(stmt("0", lt="2.36-9+deb12u4", kind="deb"))
    assert state(e, deb("2.36-9+deb12u3")) == STATE_IN_RANGE
    assert state(e, deb("2.36-9+deb12u4")) == STATE_OUT_OF_RANGE
    assert state(e, deb("2.36-9+deb12u10")) == STATE_OUT_OF_RANGE
    assert state(e, deb("1:1.0-1")) == STATE_OUT_OF_RANGE  # a higher epoch wins


def test_an_unknown_host_family_cannot_be_compared_as_semver():
    e = entry(stmt("3.0.0", lt="3.0.13", kind="semver"))
    assert state(e, InstalledVersion(version="3.0.11", scheme=None)) == STATE_UNKNOWN


# -- status, defaults, exclusions ---------------------------------------------


def test_default_status_decides_what_no_range_covers():
    e = entry(stmt("3.0.0", lt="3.0.13", kind="semver"))
    assert (
        state({**e, "default_status": "unaffected"}, deb("4.0.0-1"))
        == STATE_OUT_OF_RANGE
    )
    assert state({**e, "default_status": "affected"}, deb("4.0.0-1")) == STATE_IN_RANGE
    for default in ("unknown", None):
        outcome = evaluate_entry({**e, "default_status": default}, deb("4.0.0-1"))
        assert outcome.state == STATE_UNKNOWN and outcome.missing


def test_an_unaffected_range_clears_and_overlap_with_an_affected_one_is_unknown():
    clear = entry(
        stmt("3.0.5", "unaffected", lt="3.1.0", kind="semver"), default="affected"
    )
    assert state(clear, deb("3.0.9-1")) == STATE_OUT_OF_RANGE
    overlap = entry(
        stmt("3.0.0", lt="3.0.13", kind="semver"),
        stmt("3.0.5", "unaffected", lt="3.0.13", kind="semver"),
    )
    outcome = evaluate_entry(overlap, deb("3.0.9-1"))
    assert outcome.state == STATE_UNKNOWN and "overlap" in outcome.reason


def test_status_changes_inside_a_range_are_followed():
    e = entry(
        stmt(
            "5.10.0",
            lt="6.0.0",
            kind="semver",
            changes=[{"at": "5.10.100", "status": "unaffected"}],
        )
    )
    assert state(e, deb("5.10.50-1")) == STATE_IN_RANGE
    assert state(e, deb("5.10.100-1")) == STATE_OUT_OF_RANGE
    assert state(e, deb("5.15.0-1")) == STATE_OUT_OF_RANGE
    assert state(e, deb("6.1.0-1")) == STATE_OUT_OF_RANGE  # default


def test_a_record_that_lists_no_versions_follows_its_default_status():
    assert state(entry(default="affected"), deb("1.0-1")) == STATE_IN_RANGE
    assert state(entry(default="unaffected"), deb("1.0-1")) == STATE_OUT_OF_RANGE


def test_a_range_limited_to_modules_cannot_be_confirmed_from_inventory():
    e = entry(stmt("2.4.0", lt="2.4.60", kind="semver"), modules=["mod_proxy"])
    outcome = evaluate_entry(e, deb("2.4.57-1"))
    assert outcome.state == STATE_UNKNOWN
    assert any("modules" in m for m in outcome.missing)
    # A package outside the range is still outside, whatever the module.
    assert state(e, deb("2.4.60-1")) == STATE_OUT_OF_RANGE


def test_the_comparison_evidence_lists_each_statement_and_its_result():
    outcome = evaluate_entry(
        entry(stmt("3.0.0", lt="3.0.13", kind="semver")), deb("3.0.11-1~deb12u2")
    )
    assert outcome.comparison["installed"] == "3.0.11-1~deb12u2"
    assert outcome.comparison["statements"][0] == {
        "from": "3.0.0",
        "to": "3.0.13",
        "to_inclusive": False,
        "exact": None,
        "status": "affected",
        "scheme": "semver",
        "result": "inside",
    }
