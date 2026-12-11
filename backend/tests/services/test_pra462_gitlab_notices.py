"""PRA-462 - official vendor release notices alongside the vendor CVE records.

The fixtures under ``fixtures/third_party/gitlab/official`` are excerpts of the
vendor's own 17.4.2 patch release notice and its CVE List V5 records:
CVE-2024-9164 affects GitLab EE only and CVE-2024-8970 affects GitLab CE/EE.
The other cases use the synthetic builders in the pilot module.
"""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from app.db.models import AuditEvent, VendorReleaseNotice
from app.services import gitlab_update_service as gitlab
from app.services import vendor_release_notice_service as notices
from app.services.advisory_feeds import cve_list
from tests.services.test_pra462_gitlab_pilot import (  # noqa: F401; pylint: disable=unused-import
    FIXTURES,
    OFFICIAL,
    cred,
    findings,
    group,
    import_notices,
    import_records,
    make_host,
    notice_feed,
)

OFFICIAL_DIR = FIXTURES / "official"
POST = "patch-release-gitlab-17-4-2-released"


def feed(name=POST):
    return (OFFICIAL_DIR / f"{name}.xml").read_bytes()


def import_official(db, *cves, notice=POST):
    now = datetime.utcnow()
    for cve in cves:
        document = json.loads((OFFICIAL_DIR / f"{cve}.json").read_text())
        cve_list.upsert_record(
            db, cve_list.normalize_cve_record(document), now=now, origin="import"
        )
    db.flush()
    if notice:
        import_notices(db, feed(notice))


def entry(content, *, title="GitLab Patch Release: 17.5.4", uid="1", href=None):
    link = href or f"https://docs.gitlab.com/releases/patches/p-{uid}/"
    from xml.sax.saxutils import escape  # pylint: disable=import-outside-toplevel

    return (
        f"<entry><id>{link}</id><title>{title}</title>"
        f'<link href="{link}" rel="alternate"/>'
        f"<published>2026-01-15T00:00:00Z</published>"
        f'<content type="html">{escape(content)}</content></entry>'
    )


def atom(*entries):
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>t</title>'
        + "".join(entries)
        + "</feed>"
    ).encode()


def fix_section(text, cve="CVE-2099-20001"):
    return (
        "<h2>Security fixes</h2><h3>Synthetic</h3><p>"
        f"{text} This is a high severity issue (CVSS:3.1/AV:N, 7.5). It is "
        f"assigned {cve} .</p>"
    )


def one_fix(text, cve="CVE-2099-20001"):
    parsed = notices.parse_feed(atom(entry(fix_section(text, cve))))
    assert parsed.errors == []
    return parsed.notices[0].fixes[0]


# -- reading the official notice ------------------------------------------------


def test_the_official_notice_distinguishes_the_ee_only_and_the_ce_ee_fix():
    parsed = notices.parse_feed(feed())
    assert parsed.errors == []
    (notice,) = parsed.notices
    assert notice.versions == ["17.4.2", "17.3.5", "17.2.9"]
    assert notice.editions == ["ce", "ee"]
    assert notice.url.startswith("https://docs.gitlab.com/releases/")
    by_cve = {f["cve_id"]: f for f in notice.fixes}
    ee_only, both = by_cve["CVE-2024-9164"], by_cve["CVE-2024-8970"]
    assert ee_only["editions"] == ["ee"] and both["editions"] == ["ce", "ee"]
    assert ee_only["severity"] == "critical" and ee_only["cvss"] == "9.6"
    assert both["severity"] == "high"
    for fix in (ee_only, both):
        assert fix["ambiguous"] is False and fix["ranges_complete"] is True
    assert both["ranges"] == [
        {"from": "11.6", "before": "17.2.9"},
        {"from": "17.3", "before": "17.3.5"},
        {"from": "17.4", "before": "17.4.2"},
    ]
    assert ee_only["ranges"][0] == {"from": "12.5", "before": "17.2.9"}


def test_the_range_helper_is_half_open_on_each_range():
    both = notices.parse_feed(feed()).notices[0].fixes[1]["ranges"]
    assert notices.in_ranges(both, "17.4.1")
    assert not notices.in_ranges(both, "17.4.2")
    assert notices.in_ranges(both, "17.3.4") and not notices.in_ranges(both, "17.3.5")
    # The gap between ranges of one series is not affected.
    assert not notices.in_ranges(both, "17.5.0")
    assert notices.in_ranges(both, "11.6.0") and not notices.in_ranges(both, "11.5.9")


@pytest.mark.parametrize(
    "prose,editions",
    [
        (
            "An issue in GitLab CE/EE affecting all versions starting from 17.1 prior to 17.1.5",
            ["ce", "ee"],
        ),
        (
            "An issue in GitLab EE/CE affecting all versions starting from 17.1 prior to 17.1.5",
            ["ce", "ee"],
        ),
        (
            "An issue in GitLab CE and EE affecting all versions from 17.1 before 17.1.5",
            ["ce", "ee"],
        ),
        (
            "An issue in GitLab EE affecting all versions starting from 17.1 prior 17.1.5",
            ["ee"],
        ),
        (
            "An issue in GitLab CE affecting all versions starting from 17.1 prior to 17.1.5",
            ["ce"],
        ),
    ],
)
def test_the_wording_variants_of_the_vendors_sentence_are_read(prose, editions):
    fix = one_fix(prose + ".")
    assert fix["editions"] == editions
    assert fix["ranges"] == [{"from": "17.1", "before": "17.1.5"}]
    assert fix["ambiguous"] is False


@pytest.mark.parametrize(
    "prose",
    [
        # No edition stated.
        "An issue in GitLab affecting all versions starting from 17.1 prior to 17.1.5.",
        "An issue was discovered affecting all versions starting from 17.1 prior to 17.1.5.",
        # Both editions named separately.
        "An issue in GitLab CE and a related one in GitLab EE affecting all versions starting from 17.1 prior to 17.1.5.",
        # A range written some other way.
        "An issue in GitLab EE affecting versions through 17.1.4.",
        "An issue in GitLab EE affecting all versions starting from 17.1 prior to 17.1.5 and 17.2.0 only.",
        "An issue in GitLab EE affecting versions 17.1.0 and 17.1.2.",
        # No statement of what is affected at all.
        "An issue in GitLab EE was fixed.",
    ],
)
def test_prose_the_grammar_does_not_fully_account_for_is_flagged_not_guessed(prose):
    fix = one_fix(prose)
    assert fix["ambiguous"] is True or fix["editions"] is None
    assert not (fix["ranges_complete"] and fix["editions"] and not fix["ambiguous"])


def test_a_section_naming_several_cves_is_ambiguous_for_each():
    text = (
        "An issue in GitLab EE affecting all versions starting from 17.1 prior to "
        "17.1.5. This is a high severity issue (CVSS:3.1/AV:N, 7.5). It is assigned "
        "CVE-2099-20001 and CVE-2099-20002 ."
    )
    parsed = notices.parse_feed(
        atom(entry(f"<h2>Security fixes</h2><h3>x</h3><p>{text}</p>"))
    )
    assert [f["cve_id"] for f in parsed.notices[0].fixes] == [
        "CVE-2099-20001",
        "CVE-2099-20002",
    ]
    assert all(f["ambiguous"] for f in parsed.notices[0].fixes)


def test_only_the_security_fixes_section_is_read():
    content = (
        "<h2>Recommended</h2><h3>Not a fix</h3><p>Mentions CVE-2099-20009 in GitLab EE "
        "affecting all versions starting from 17.1 prior to 17.1.5.</p>"
        + fix_section(
            "An issue in GitLab EE affecting all versions starting from 17.1 prior to 17.1.5."
        )
    )
    parsed = notices.parse_feed(atom(entry(content)))
    assert [f["cve_id"] for f in parsed.notices[0].fixes] == ["CVE-2099-20001"]


def test_a_title_and_an_announcement_that_differ_keep_only_the_versions_both_name():
    content = "<p>On May 1, we released versions 17.5.4, 17.4.9 for GitLab Community Edition (CE).</p>"
    parsed = notices.parse_feed(
        atom(entry(content, title="Patch Release: 17.5.4, 17.3.1"))
    )
    assert parsed.notices[0].versions == ["17.5.4"]
    assert parsed.notices[0].editions == ["ce"]
    only_text = notices.parse_feed(atom(entry(content, title="Patch Release")))
    assert only_text.notices[0].versions == ["17.5.4", "17.4.9"]


def test_an_announcement_that_names_no_edition_announces_for_none():
    content = "<p>On May 1, we released versions 17.5.4 for everyone.</p>"
    parsed = notices.parse_feed(atom(entry(content, title="Patch Release: 17.5.4")))
    assert parsed.notices[0].editions == []


# -- hostile or malformed input ---------------------------------------------------


def test_a_dtd_or_entity_declaration_is_refused():
    bomb = (
        b'<?xml version="1.0"?><!DOCTYPE feed [<!ENTITY a "aaaa">]>'
        b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>&a;</id></entry></feed>'
    )
    with pytest.raises(notices.NoticeError):
        notices.parse_feed(bomb)


@pytest.mark.parametrize("data", [b"", b"not xml", b"<feed><entry></feed>", atom()])
def test_a_document_that_is_not_a_notice_feed_is_refused(data):
    with pytest.raises(notices.NoticeError):
        notices.parse_feed(data)


def test_the_feed_and_entry_bounds_hold(monkeypatch):
    monkeypatch.setattr(notices, "MAX_FEED_BYTES", 100)
    with pytest.raises(notices.NoticeError):
        notices.parse_feed(feed())
    monkeypatch.undo()
    monkeypatch.setattr(notices, "MAX_ENTRIES", 1)
    two = atom(
        entry("<p>we released versions 17.5.4 for GitLab CE.</p>", uid="a"),
        entry("<p>we released versions 17.5.5 for GitLab CE.</p>", uid="b"),
    )
    with pytest.raises(notices.NoticeError):
        notices.parse_feed(two)


@pytest.mark.parametrize(
    "href",
    [
        "http://docs.gitlab.com/releases/patches/p/",
        "https://evil.example.com/releases/patches/p/",
        "https://docs.gitlab.com.evil.example/releases/patches/p/",
        "https://user:pw@docs.gitlab.com/releases/patches/p/",
        "https://docs.gitlab.com:8443/releases/patches/p/",
        "https://docs.gitlab.com/other/p/",
    ],
)
def test_a_notice_that_does_not_link_to_the_vendors_own_pages_is_skipped(href):
    good = entry(
        "<p>we released versions 17.5.5 for GitLab CE.</p>", title="P: 17.5.5", uid="ok"
    )
    bad = entry(
        "<p>we released versions 17.5.4 for GitLab CE.</p>",
        title="P: 17.5.4",
        href=href,
    )
    parsed = notices.parse_feed(atom(bad, good))
    assert [n.versions for n in parsed.notices] == [["17.5.5"]]
    assert len(parsed.errors) == 1


def test_an_entry_that_names_no_version_or_repeats_an_id_is_skipped():
    blank = entry("<p>Nothing here.</p>", title="Hello", uid="a")
    good = entry(
        "<p>we released versions 17.5.5 for GitLab CE.</p>", title="P: 17.5.5", uid="b"
    )
    parsed = notices.parse_feed(atom(blank, good, good))
    assert len(parsed.notices) == 1 and len(parsed.errors) == 2


def test_script_and_markup_in_a_notice_never_reach_the_stored_text():
    content = (
        "<script>alert(1)</script><p>we released versions 17.5.5 for GitLab CE.</p>"
        + fix_section(
            "An issue in GitLab CE <b>affecting</b> all versions starting from 17.5 prior to 17.5.5."
        )
    )
    parsed = notices.parse_feed(atom(entry(content, title="P: 17.5.5")))
    stored = json.dumps(parsed.notices[0].fixes)
    assert "<" not in stored and "alert" not in stored


# -- storage and authority ---------------------------------------------------------


def stored(db):
    return db.query(VendorReleaseNotice).one()


def severity_of(notice, cve="CVE-2024-9164"):
    return {f["cve_id"]: f["severity"] for f in notice.fixes}[cve]


def test_importing_the_same_retrieved_notice_again_is_a_no_op_and_a_correction_replaces_it(
    db,
):
    first = notices.import_feed(db, feed(), origin="fetch", actor={"user_id": None})
    assert first["imported"] == 1 and first["unchanged"] == 0
    again = notices.import_feed(db, feed(), origin="fetch", actor={})
    assert again["unchanged"] == 1 and again["imported"] == 0
    assert db.query(VendorReleaseNotice).count() == 1
    corrected = feed().replace(b"critical severity", b"high severity")
    assert corrected != feed()
    refreshed = notices.import_feed(db, corrected, origin="fetch", actor={})
    assert refreshed["refreshed"] == 1
    assert severity_of(stored(db)) == "high"


def test_an_older_revision_does_not_replace_a_newer_one(db):
    newer = feed().replace(
        b"<updated>2024-10-09T00:00:00Z</updated>",
        b"<updated>2024-12-01T00:00:00Z</updated>",
    )
    older = feed().replace(b"critical severity", b"low severity")
    notices.import_feed(db, newer, origin="fetch", actor={})
    result = notices.import_feed(db, older, origin="fetch", actor={})
    assert result["stale"] == 1
    assert severity_of(stored(db)) == "critical"


def test_an_unsigned_import_is_stored_but_never_counts_as_the_publishers_notice(db):
    result = notices.import_feed(db, feed(), origin="import", actor={})
    assert result["imported"] == 1
    held = notices.summary(db)
    assert held["count"] == 0 and held["unverified_imports"] == 1
    assert notices.released_in(db, "17.4.2", "ce") is None
    assert notices.fixes_by_cve(db) == {}


def test_an_unsigned_import_cannot_replace_or_refresh_a_retrieved_notice(db):
    notices.import_feed(db, feed(), origin="fetch", actor={}, now=datetime(2026, 1, 1))
    forged = feed().replace(b"critical severity", b"low severity")
    newer = forged.replace(
        b"<updated>2024-10-09T00:00:00Z</updated>",
        b"<updated>2026-06-01T00:00:00Z</updated>",
    )
    for document in (forged, newer, feed()):
        result = notices.import_feed(
            db, document, origin="import", actor={}, now=datetime(2026, 12, 1)
        )
        assert result["protected"] == 1
    row_ = stored(db)
    assert row_.origin == "fetch" and severity_of(row_) == "critical"
    assert row_.observed_at == datetime(2026, 1, 1)


def test_a_retrieved_notice_takes_over_an_unsigned_import_whatever_their_dates(db):
    forged = feed().replace(b"critical severity", b"low severity")
    newer = forged.replace(
        b"<updated>2024-10-09T00:00:00Z</updated>",
        b"<updated>2026-06-01T00:00:00Z</updated>",
    )
    notices.import_feed(db, newer, origin="import", actor={})
    assert notices.summary(db)["count"] == 0
    result = notices.import_feed(db, feed(), origin="fetch", actor={})
    assert result["refreshed"] == 1
    assert stored(db).origin == "fetch" and severity_of(stored(db)) == "critical"
    assert notices.summary(db)["count"] == 1


@pytest.mark.parametrize(
    "old,new,why",
    [
        (
            b"<published>2024-10-09T00:00:00Z</published>",
            b"",
            "no valid publication date",
        ),
        (
            b"<published>2024-10-09T00:00:00Z</published>",
            b"<published>yesterday</published>",
            "no valid publication date",
        ),
        (
            b"<updated>2024-10-09T00:00:00Z</updated>",
            b"<updated>soon</updated>",
            "invalid revision date",
        ),
        (
            b"<updated>2024-10-09T00:00:00Z</updated>",
            b"<updated>2999-01-01T00:00:00Z</updated>",
            "dated in the future",
        ),
    ],
)
def test_a_notice_with_a_missing_invalid_or_future_date_is_never_stored(
    db, old, new, why
):
    document = feed().replace(old, new)
    assert document != feed()
    parsed = notices.parse_feed(document)
    assert parsed.notices == [] and why in parsed.errors[0]["error"]
    for origin in ("import", "fetch"):
        result = notices.import_feed(db, document, origin=origin, actor={})
        assert result["errors"] and result["imported"] == 0
        assert db.query(VendorReleaseNotice).count() == 0


def test_a_dated_correction_cannot_be_displaced_by_one_with_a_bad_date(db):
    notices.import_feed(db, feed(), origin="fetch", actor={})
    digest = stored(db).digest
    broken = (
        feed()
        .replace(b"critical severity", b"low severity")
        .replace(b"<updated>2024-10-09T00:00:00Z</updated>", b"<updated>soon</updated>")
    )
    result = notices.import_feed(db, broken, origin="fetch", actor={})
    assert result["errors"] and result["refreshed"] == 0
    assert stored(db).digest == digest


def test_an_import_is_audited_with_its_counts_and_no_content(db):
    notices.import_feed(
        db,
        feed(),
        origin="import",
        actor={"user_id": None, "username": "ops", "ip": "10.0.0.1"},
    )
    event = db.query(AuditEvent).filter_by(action=notices.AUDIT_IMPORTED).one()
    context = json.loads(event.context_json)
    assert context["imported"] == 1 and context["origin"] == "import"
    assert context["skipped"] == 0 and context["protected"] == 0
    assert event.actor_username == "ops" and event.actor_ip == "10.0.0.1"
    assert "CVE-2024" not in event.context_json


def test_the_summary_says_how_current_the_notices_are(db):
    assert notices.summary(db)["count"] == 0
    notices.import_feed(db, feed(), origin="fetch", actor={}, now=datetime(2026, 12, 1))
    got = notices.summary(db)
    assert got["count"] == 1 and got["unverified_imports"] == 0
    assert got["newest_published"] == "2024-10-09T00:00:00Z"
    assert got["last_observed"] == "2026-12-01T00:00:00Z"


def test_the_official_fetch_asks_only_the_fixed_address():
    asked = []

    class Fake:
        @staticmethod
        def get(url, **kw):
            asked.append((url, kw))

            class Result:
                body = b"<feed/>"

            return Result()

    assert notices.fetch_official_feed(Fake()) == b"<feed/>"
    assert asked[0][0] == notices.OFFICIAL_FEED_URL
    assert asked[0][1]["max_transfer_bytes"] == notices.MAX_FEED_BYTES


# -- the assessment -------------------------------------------------------------------


def test_a_ce_host_is_corroborated_by_the_ce_ee_fix_and_not_by_the_ee_only_one(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970")
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.2-ce.0")
    assert got["state"] == gitlab.FIX_OFFERED and got["claimed"] is True
    assert [f["cve_id"] for f in got["findings"]] == ["CVE-2024-8970"]
    assert got["required_fixed_version"] == "17.4.2"
    review = got["notices"]
    assert review["corroborated"] == ["CVE-2024-8970"] and review["problems"] == []
    assert review["released"]["url"].endswith(f"{POST}/")


def test_an_unsettled_assessment_has_the_same_review_shape_as_a_compared_one(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970")
    compared = findings(db, installed="17.4.1-ce.0", offered="17.4.2-ce.0")
    unsettled = findings(db, installed="not a version")
    assert unsettled["state"] == gitlab.INSUFFICIENT
    assert set(unsettled["notices"]) == set(compared["notices"])
    assert unsettled["notices"]["held"] == compared["notices"]["held"]
    assert unsettled["notices"]["held"]["count"] > 0
    assert unsettled["notices"]["problems"] == []
    assert unsettled["notices"]["corroborated"] == []


def test_an_ee_host_needs_both_fixes_corroborated(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970")
    got = findings(db, installed="17.4.1-ee.0", offered="17.4.2-ee.0", edition="ee")
    assert got["state"] == gitlab.FIX_OFFERED
    assert got["notices"]["corroborated"] == ["CVE-2024-8970", "CVE-2024-9164"]
    assert {f["cve_id"] for f in got["findings"]} == {"CVE-2024-8970", "CVE-2024-9164"}


def test_a_release_outside_the_ranges_is_still_unproved_when_no_notice_announces_it(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970")
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.3-ce.0")
    assert got["claimed"] is False and got["state"] == gitlab.INSUFFICIENT
    assert "no retrieved release notice announces 17.4.3" in got["reason"]


def test_records_alone_do_not_prove_a_fix(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970", notice=None)
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.2-ce.0")
    assert got["claimed"] is False and got["state"] == gitlab.INSUFFICIENT
    assert "no official GitLab release notice has been retrieved" in got["reason"]
    assert got["notices"]["held"]["count"] == 0


def test_a_notice_for_the_other_edition_does_not_announce_the_release(db):
    import_records(db, "CVE-2099-10001", notices=False)
    import_notices(
        db, notice_feed("CVE-2099-10001", editions="Enterprise Edition (EE)")
    )
    got = findings(db)
    assert got["claimed"] is False
    assert (
        "no retrieved release notice announces 17.5.4 for this edition" in got["reason"]
    )
    ee = findings(db, installed="17.5.1-ee.0", offered="17.5.4-ee.0", edition="ee")
    assert ee["state"] == gitlab.FIX_OFFERED


def test_a_fix_the_notice_never_names_is_not_corroborated(db):
    import_records(db, "CVE-2099-10001", notices=False)
    import_records(db, "CVE-2099-10003")  # a different record's notice only
    got = findings(db)
    assert got["claimed"] is False
    assert "no retrieved release notice names CVE-2099-10001" in got["reason"]


def test_a_notice_that_puts_the_offered_release_in_a_range_is_a_disagreement(db):
    import_records(db, "CVE-2099-10001", notices=False)
    section = fix_section(
        "An issue in GitLab CE/EE affecting all versions starting from 17.5 prior to 17.5.5.",
        "CVE-2099-10001",
    )
    import_notices(db, notice_feed(sections=[section.split("</h2>", 1)[1]]))
    got = findings(db)
    assert got["claimed"] is False and got["state"] == gitlab.INSUFFICIENT
    assert "fixed version is withheld" in got["reason"]
    assert got["required_fixed_version"] is None
    assert got["notices"]["disputed"] == ["CVE-2099-10001"]


def test_a_notice_that_names_other_editions_than_the_record_is_a_disagreement(db):
    import_records(db, "CVE-2099-10001", notices=False)
    section = fix_section(
        "An issue in GitLab EE affecting all versions starting from 17.5 prior to 17.5.3.",
        "CVE-2099-10001",
    )
    import_notices(db, notice_feed(sections=[section.split("</h2>", 1)[1]]))
    got = findings(db)
    assert got["claimed"] is False
    assert "fixed version is withheld" in got["reason"]
    assert got["required_fixed_version"] is None
    assert got["notices"]["disputed"] == ["CVE-2099-10001"]


@pytest.mark.parametrize(
    "scope",
    [
        "GitLab affecting all versions starting from 17.5 prior to 17.5.3",
        "GitLab CE/EE affecting versions through 17.5.2",
        "GitLab CE/EE affecting all versions starting from 17.5 prior to 17.5.3 and 17.6.0 only",
    ],
)
def test_a_notice_that_states_the_record_ambiguously_neither_confirms_nor_refutes(
    db, scope
):
    import_records(db, "CVE-2099-10001", notices=False)
    section = fix_section(f"An issue in {scope}.", "CVE-2099-10001")
    import_notices(db, notice_feed(sections=[section.split("</h2>", 1)[1]]))
    got = findings(db)
    assert got["claimed"] is False and got["state"] == gitlab.INSUFFICIENT
    assert "ambiguously" in got["reason"]


def test_a_cve_only_the_notice_names_blocks_the_claim_for_the_editions_it_may_affect(
    db,
):
    import_official(
        db,
        "CVE-2024-9164",
        "CVE-2024-8970",
        notice="patch-release-gitlab-17-4-2-released-more",
    )
    ce = findings(db, installed="17.4.1-ce.0", offered="17.4.2-ce.0")
    # CVE-2024-6530 names no edition and has no record; CVE-2024-8977 is EE only.
    assert ce["claimed"] is False
    assert [p["cve_id"] for p in ce["notices"]["problems"]] == ["CVE-2024-6530"]
    ee = findings(db, installed="17.4.1-ee.0", offered="17.4.2-ee.0", edition="ee")
    assert ee["claimed"] is False
    assert [p["cve_id"] for p in ee["notices"]["problems"]] == [
        "CVE-2024-6530",
        "CVE-2024-8977",
    ]


def test_a_release_the_notice_ranges_do_not_cover_is_not_blocked_by_its_other_cves(db):
    import_official(
        db,
        "CVE-2024-9164",
        "CVE-2024-8970",
        notice="patch-release-gitlab-17-4-2-released-more",
    )
    # 17.5 is above every range in the notice.
    got = findings(db, installed="17.5.1-ce.0", offered="17.5.4-ce.0")
    assert got["state"] == gitlab.NO_VENDOR_FINDING
    assert got["notices"]["problems"] == []


def test_no_finding_is_withdrawn_when_a_notice_names_a_cve_no_record_covers(db):
    import_records(db, "CVE-2099-10003")  # a 17.6 record: nothing for 17.5
    section = fix_section(
        "An issue in GitLab CE/EE affecting all versions starting from 17.5 prior to 17.5.9.",
        "CVE-2099-29999",
    )
    import_notices(
        db, notice_feed(sections=[section.split("</h2>", 1)[1]], slug="extra")
    )
    got = findings(db)
    assert got["state"] == gitlab.INSUFFICIENT and got["claimed"] is False
    assert "do not agree" in got["reason"] and "CVE-2099-29999" in got["reason"]


def test_the_same_cve_stated_differently_by_two_notices_is_ambiguous(db):
    import_records(db, "CVE-2099-10001")
    section = fix_section(
        "An issue in GitLab CE/EE affecting all versions starting from 17.5 prior to 17.5.2.",
        "CVE-2099-10001",
    )
    import_notices(
        db, notice_feed(sections=[section.split("</h2>", 1)[1]], slug="second")
    )
    got = findings(db)
    assert got["claimed"] is False
    assert "ambiguously" in got["reason"]


def test_a_notice_does_not_rescue_an_unconfirmed_installed_package(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970")
    unknown = {**OFFICIAL, "installed": {"status": "unknown", "reason": "no origin"}}
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.2-ce.0", identity=unknown)
    assert got["claimed"] is False and got["state"] == gitlab.INSUFFICIENT


def test_a_notice_cannot_make_a_claim_for_a_downgrade_or_a_lagging_release(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970")
    # Offered below the vendor fix: repository lag, whatever the notices say.
    lag = findings(db, installed="17.4.0-ce.0", offered="17.4.1-ce.0")
    assert lag["state"] == gitlab.REPOSITORY_LAG and lag["claimed"] is False


# -- authority, boundaries and unreadable statements in the assessment -------------


def import_record_only(db, *cves):
    import_official(db, *cves, notice=None)


def test_an_unsigned_import_never_corroborates_a_fix(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970", notice=None)
    import_notices(db, feed(), origin="import")
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.2-ce.0")
    assert got["claimed"] is False and got["state"] == gitlab.INSUFFICIENT
    assert "no official GitLab release notice has been retrieved" in got["reason"]
    assert got["notices"]["held"] == {
        "count": 0,
        "unverified_imports": 1,
        "newest_published": None,
        "last_observed": None,
    }
    # The same document retrieved from the vendor corroborates.
    import_notices(db, feed(), origin="fetch")
    assert findings(db, installed="17.4.1-ce.0", offered="17.4.2-ce.0")["claimed"]


def test_an_unsigned_import_cannot_put_a_retrieved_notice_in_dispute(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970")
    forged = feed().replace(b"prior to 17.4.2", b"prior to 17.4.9")
    assert forged != feed()
    import_notices(db, forged, origin="import")
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.2-ce.0")
    assert got["claimed"] is True and got["required_fixed_version"] == "17.4.2"


def moved_fix_notice():
    """The 17.4.2 notice with its fix for the 17.4 series moved to 17.4.3 and a
    17.4.4 release announced, as a later correction by the vendor might read."""
    document = feed()
    for old, new in (
        (b"prior to 17.4.2", b"prior to 17.4.3"),
        (
            b"versions 17.4.2, 17.3.5, 17.2.9",
            b"versions 17.4.4, 17.4.3, 17.3.5, 17.2.9",
        ),
        (
            b"Release: 17.4.2, 17.3.5, 17.2.9",
            b"Release: 17.4.4, 17.4.3, 17.3.5, 17.2.9",
        ),
    ):
        assert old in document
        document = document.replace(old, new)
    return document


def test_a_fixed_branch_the_notice_places_elsewhere_is_disputed_and_withheld(db):
    # The record fixes 17.4 in 17.4.2; the notice says 17.4.3. Both put 17.4.1
    # inside a range and 17.4.4 outside, so agreement at those two releases alone
    # would corroborate a claim; the boundary itself disagrees.
    import_official(db, "CVE-2024-9164", "CVE-2024-8970", notice=None)
    import_notices(db, moved_fix_notice())
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.4-ce.0")
    assert got["claimed"] is False and got["state"] == gitlab.INSUFFICIENT
    assert got["required_fixed_version"] is None
    assert got["notices"]["disputed"] == ["CVE-2024-8970"]
    only = got["findings"][0]
    assert only["fixed_in"] is None and only["fixed_branches"] == []
    assert "fixed version is withheld" in got["reason"]


def test_without_the_dispute_the_same_hosts_fixed_version_is_shown(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970")
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.4-ce.0")
    assert got["required_fixed_version"] == "17.4.2"
    assert got["findings"][0]["fixed_in"] == "17.4.2"


def test_a_lagging_repository_does_not_show_a_fixed_version_the_notice_disputes(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970", notice=None)
    import_notices(db, moved_fix_notice())
    got = findings(db, installed="17.4.0-ce.0", offered="17.4.1-ce.0")
    assert got["state"] == gitlab.INSUFFICIENT and got["required_fixed_version"] is None


def test_a_disagreement_on_another_branch_boundary_is_found_too(db):
    import_official(db, "CVE-2024-9164", "CVE-2024-8970", notice=None)
    # The 17.3 series fix moves from 17.3.5 to 17.3.6; the host is on 17.4.
    document = feed().replace(b"prior to 17.3.5", b"prior to 17.3.6")
    assert document != feed()
    import_notices(db, document)
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.2-ce.0")
    assert got["claimed"] is False
    assert got["notices"]["disputed"] == ["CVE-2024-8970"]


def test_a_notice_only_cve_whose_ranges_cannot_be_read_withholds_corroboration(db):
    # CVE-2024-2874 is stated "17.0 up to 17.0.1": no grammar settles whether the
    # end is included, and no record has been imported for it.
    import_records(db, "CVE-2099-10010")
    ok = findings(db, installed="17.0.0-ce.0", offered="17.0.1-ce.0")
    assert ok["claimed"] is True
    import_notices(db, feed("patch-release-gitlab-17-0-1-released"))
    got = findings(db, installed="17.0.0-ce.0", offered="17.0.1-ce.0")
    assert got["claimed"] is False and got["state"] == gitlab.INSUFFICIENT
    assert [p["cve_id"] for p in got["notices"]["problems"]] == ["CVE-2024-2874"]
    assert "cannot be read as ranges" in got["reason"]
    assert got["notices"]["corroborated"] == ["CVE-2099-10010"]


def test_an_unreadable_notice_only_statement_for_another_series_does_not_block(db):
    import_records(db, "CVE-2099-10001")
    import_notices(db, feed("patch-release-gitlab-17-0-1-released"))
    got = findings(db)  # 17.5.1 to 17.5.4
    assert got["claimed"] is True and got["notices"]["problems"] == []


def test_an_unreadable_notice_only_statement_does_not_block_the_other_edition(db):
    import_records(db, "CVE-2099-10010")
    document = feed("patch-release-gitlab-17-0-1-released").replace(
        b"GitLab CE/EE affecting", b"GitLab EE affecting"
    )
    assert document != feed("patch-release-gitlab-17-0-1-released")
    import_notices(db, document)
    got = findings(db, installed="17.0.0-ce.0", offered="17.0.1-ce.0")
    assert got["claimed"] is True


# -- concurrent loads ----------------------------------------------------------------


def _race(test_engine, documents, origins, rounds):
    """Load the given documents at once, each in its own committed session."""
    import threading  # pylint: disable=import-outside-toplevel

    from sqlalchemy.orm import sessionmaker  # pylint: disable=import-outside-toplevel

    factory = sessionmaker(bind=test_engine, autoflush=False)
    errors = []

    def load(document, origin, barrier):
        session = factory()
        try:
            barrier.wait(timeout=20)
            notices.import_feed(session, document, origin=origin, actor={})
            session.commit()
        except Exception as exc:  # pylint: disable=broad-except
            session.rollback()
            errors.append(repr(exc))
        finally:
            session.close()

    for _ in range(rounds):
        barrier = threading.Barrier(len(documents))
        threads = [
            threading.Thread(target=load, args=(d, o, barrier))
            for d, o in zip(documents, origins)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        yield errors


@pytest.fixture
def clean_notices(test_engine):
    from sqlalchemy.orm import sessionmaker  # pylint: disable=import-outside-toplevel

    factory = sessionmaker(bind=test_engine, autoflush=False)

    def wipe():
        session = factory()
        try:
            session.query(VendorReleaseNotice).filter(
                VendorReleaseNotice.notice_id.like("%17-4-2-released%")
            ).delete(synchronize_session=False)
            session.query(AuditEvent).filter_by(action=notices.AUDIT_IMPORTED).delete(
                synchronize_session=False
            )
            session.commit()
        finally:
            session.close()

    wipe()
    yield factory
    wipe()


def test_racing_first_loads_of_one_notice_store_it_once_without_an_error(
    test_engine, clean_notices
):
    documents = [feed(), feed(), feed(), feed()]
    for errors in _race(test_engine, documents, ["fetch"] * 4, rounds=1):
        assert errors == []
    session = clean_notices()
    try:
        rows = (
            session.query(VendorReleaseNotice)
            .filter(VendorReleaseNotice.notice_id.like("%17-4-2-released%"))
            .all()
        )
        assert len(rows) == 1 and rows[0].origin == "fetch"
    finally:
        session.close()


def test_racing_revisions_leave_the_newest_whatever_the_order(
    test_engine, clean_notices
):
    old = feed().replace(b"critical severity", b"low severity")
    new = feed().replace(
        b"<updated>2024-10-09T00:00:00Z</updated>",
        b"<updated>2024-12-01T00:00:00Z</updated>",
    )
    for _ in range(6):
        for errors in _race(test_engine, [old, new, old, new], ["fetch"] * 4, rounds=1):
            assert errors == []
        session = clean_notices()
        try:
            row_ = (
                session.query(VendorReleaseNotice)
                .filter(VendorReleaseNotice.notice_id.like("%17-4-2-released%"))
                .one()
            )
            assert row_.effective_at == datetime(2024, 12, 1)
            assert severity_of(row_) == "critical"
            session.delete(row_)
            session.commit()
        finally:
            session.close()


def test_a_racing_unsigned_import_never_displaces_a_retrieved_notice(
    test_engine, clean_notices
):
    forged = (
        feed()
        .replace(b"critical severity", b"low severity")
        .replace(
            b"<updated>2024-10-09T00:00:00Z</updated>",
            b"<updated>2026-06-01T00:00:00Z</updated>",
        )
    )
    for _ in range(6):
        for errors in _race(
            test_engine,
            [forged, feed(), forged, feed()],
            ["import", "fetch", "import", "fetch"],
            rounds=1,
        ):
            assert errors == []
        session = clean_notices()
        try:
            row_ = (
                session.query(VendorReleaseNotice)
                .filter(VendorReleaseNotice.notice_id.like("%17-4-2-released%"))
                .one()
            )
            assert row_.origin == "fetch" and severity_of(row_) == "critical"
            session.delete(row_)
            session.commit()
        finally:
            session.close()


# -- an unreadable notice for a known CVE on other branches --------------------------


def import_real_2874_notice(db):
    import_notices(db, feed("patch-release-gitlab-17-0-1-released"))


def test_the_real_cve_2024_2874_record_does_not_suppress_the_17_4_2_fix(db):
    # The 17.0.1 notice states CVE-2024-2874 in a form the grammar cannot settle.
    # The vendor's own record places only 16.x and 17.0 in range, so with the
    # record imported it concerns neither 17.4.1 nor 17.4.2.
    import_official(db, "CVE-2024-9164", "CVE-2024-8970", "CVE-2024-2874")
    import_real_2874_notice(db)
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.2-ce.0")
    assert got["claimed"] is True and got["state"] == gitlab.FIX_OFFERED
    assert got["required_fixed_version"] == "17.4.2"
    assert got["notices"]["problems"] == []
    assert got["notices"]["corroborated"] == ["CVE-2024-8970"]


def test_the_real_cve_2024_2874_record_still_holds_back_the_17_0_1_fix(db):
    import_official(db, "CVE-2024-2874", notice=None)
    import_real_2874_notice(db)
    got = findings(db, installed="17.0.0-ce.0", offered="17.0.1-ce.0")
    assert got["claimed"] is False and got["state"] == gitlab.INSUFFICIENT
    assert [p["cve_id"] for p in got["notices"]["problems"]] == ["CVE-2024-2874"]
    assert "ambiguously" in got["reason"]


def test_an_unreadable_notice_for_a_record_that_does_cover_the_branch_still_blocks(db):
    # The real 17.4.2 notice for CVE-2024-8970 made unreadable: the record puts
    # 17.4.1 in range, so the notice cannot be set aside.
    import_official(db, "CVE-2024-9164", "CVE-2024-8970", notice=None)
    document = feed().replace(b"prior to 17.4.2", b"up to 17.4.2")
    assert document != feed()
    import_notices(db, document)
    got = findings(db, installed="17.4.1-ce.0", offered="17.4.2-ce.0")
    assert got["claimed"] is False
    assert any("ambiguously" in p["reason"] for p in got["notices"]["problems"])
