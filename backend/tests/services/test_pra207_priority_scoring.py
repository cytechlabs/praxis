"""PRA-207 - the explainable patch priority score, without a database.

The score ranks findings; it never decides one. The cases pin the contract an
operator relies on: every input is explained with the points it gave, an input
Praxis does not have is reported as missing and is never read as good news, and
the order built from the scores is total and stable.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.services import patch_priority_scoring as scoring
from app.services.patch_priority_scoring import ScoreInputs, score_finding

NOW = datetime(2026, 12, 1, 12, 0, 0)


def _inputs(**kw) -> ScoreInputs:
    base = dict(
        verdict="confirmed_affected",
        severity="high",
        kev_status="not_listed",
        environment="production",
        first_detected_at=NOW,
        restart_outstanding=False,
    )
    base.update(kw)
    return ScoreInputs(**base)


def _component(result, key):
    return next(c for c in result["components"] if c["key"] == key)


def test_weights_sum_to_the_stated_maximum():
    maxima = [c["max_points"] for c in score_finding(_inputs(), now=NOW)["components"]]
    assert sum(maxima) == 100
    assert score_finding(_inputs(), now=NOW)["max_score"] == 100


def test_every_input_is_explained_with_its_points():
    result = score_finding(_inputs(), now=NOW)
    assert [c["key"] for c in result["components"]] == [
        "severity",
        "exploitation",
        "applicability",
        "criticality",
        "age",
        "activation",
    ]
    assert result["score"] == sum(c["points"] for c in result["components"])
    for component in result["components"]:
        assert component["detail"] and component["status"] in ("known", "missing")
    assert result["summary"].startswith(f"Score {result['score']}")


def test_a_known_exploited_finding_outranks_the_same_finding_without_it():
    plain = score_finding(_inputs(), now=NOW)
    exploited = score_finding(_inputs(kev_status="listed"), now=NOW)
    assert exploited["score"] - plain["score"] == scoring.EXPLOITATION_MAX
    detail = _component(exploited, "exploitation")["detail"]
    assert "Known Exploited Vulnerabilities" in detail


def test_known_exploitation_can_outrank_a_higher_vendor_severity():
    exploited_medium = score_finding(
        _inputs(severity="medium", kev_status="listed"), now=NOW
    )
    critical = score_finding(_inputs(severity="critical"), now=NOW)
    assert exploited_medium["score"] > critical["score"]


def test_ransomware_use_and_due_date_are_stated_not_hidden():
    result = score_finding(
        _inputs(kev_status="listed", kev_ransomware=True, kev_due_date="2026-12-15"),
        now=NOW,
    )
    detail = _component(result, "exploitation")["detail"]
    assert "ransomware" in detail and "2026-12-15" in detail


def test_not_being_listed_is_not_claimed_as_not_exploited():
    detail = _component(score_finding(_inputs(), now=NOW), "exploitation")["detail"]
    assert "not that none exists" in detail


def test_a_confirmed_finding_outranks_a_potential_one_with_the_same_evidence():
    confirmed = score_finding(_inputs(), now=NOW)
    potential = score_finding(_inputs(verdict="potentially_vulnerable"), now=NOW)
    assert confirmed["score"] > potential["score"]
    assert "not confirmed" in _component(potential, "applicability")["detail"]


@pytest.mark.parametrize("severity", [None, "", "unknown", "unspecified"])
def test_a_missing_severity_scores_as_medium_and_says_so(severity):
    missing = score_finding(_inputs(severity=severity), now=NOW)
    medium = score_finding(_inputs(severity="medium"), now=NOW)
    component = _component(missing, "severity")
    assert component["status"] == "missing"
    assert component["points"] == _component(medium, "severity")["points"]
    assert "severity" in missing["missing_inputs"]
    assert "not low" in component["detail"]


@pytest.mark.parametrize("standing", ["unknown", "no_cve_id"])
def test_exploitation_that_cannot_be_looked_up_is_a_conservative_share_not_zero(
    standing,
):
    result = score_finding(_inputs(kev_status=standing), now=NOW)
    component = _component(result, "exploitation")
    assert component["status"] == "missing"
    assert 0 < component["points"] < scoring.EXPLOITATION_MAX
    assert component["points"] > scoring.EXPLOITATION_POINTS["not_listed"]
    assert "exploitation" in result["missing_inputs"]


def test_missing_intelligence_never_lands_a_finding_in_the_low_band():
    # Everything that can lower a score is at its floor except the intelligence
    # that is missing, which must hold the finding out of "low".
    result = score_finding(
        _inputs(
            severity=None,
            kev_status="unknown",
            environment="development",
            verdict="potentially_vulnerable",
            restart_outstanding=False,
        ),
        now=NOW,
    )
    assert result["score"] < 35  # would be low on score alone
    assert result["band"] == "medium"
    assert result["confidence"] == "reduced"


def test_a_finding_with_complete_low_intelligence_is_low():
    result = score_finding(
        _inputs(
            severity="low",
            environment="development",
            verdict="potentially_vulnerable",
        ),
        now=NOW,
    )
    assert result["band"] == "low" and result["confidence"] == "complete"


def test_a_missing_environment_scores_as_production_and_is_reported():
    unknown = score_finding(_inputs(environment=None), now=NOW)
    prod = score_finding(_inputs(environment="production"), now=NOW)
    assert (
        _component(unknown, "criticality")["points"]
        == _component(prod, "criticality")["points"]
    )
    assert _component(unknown, "criticality")["status"] == "missing"
    dev = score_finding(_inputs(environment="development"), now=NOW)
    assert dev["score"] < prod["score"]


def test_age_grows_with_time_since_first_detection_and_is_capped():
    def points(days):
        return _component(
            score_finding(
                _inputs(first_detected_at=NOW - timedelta(days=days)), now=NOW
            ),
            "age",
        )["points"]

    assert [points(d) for d in (0, 6, 7, 14, 30, 60, 90, 400)] == [
        0,
        0,
        2,
        4,
        6,
        8,
        10,
        10,
    ]


def test_age_falls_back_to_the_advisory_date_and_then_to_missing():
    advisory = score_finding(
        _inputs(
            first_detected_at=None,
            advisory_published_at=NOW - timedelta(days=40),
        ),
        now=NOW,
    )
    component = _component(advisory, "age")
    assert (
        component["status"] == "known"
        and "advisory was published" in component["detail"]
    )
    none = _component(score_finding(_inputs(first_detected_at=None), now=NOW), "age")
    assert none["status"] == "missing" and none["points"] == scoring.UNKNOWN_AGE_POINTS


def test_a_restart_outstanding_raises_the_score_and_an_unreported_one_is_neutral():
    base = score_finding(_inputs(restart_outstanding=False), now=NOW)
    pending = score_finding(_inputs(restart_outstanding=True), now=NOW)
    unreported = score_finding(_inputs(restart_outstanding=None), now=NOW)
    assert pending["score"] > unreported["score"] > base["score"]
    assert _component(unreported, "activation")["status"] == "missing"


def test_stale_evidence_lowers_confidence_never_the_score():
    fresh = score_finding(_inputs(), now=NOW)
    stale = score_finding(
        _inputs(stale_evidence=("installed package inventory",)), now=NOW
    )
    assert stale["score"] == fresh["score"]
    assert fresh["confidence"] == "complete" and stale["confidence"] == "reduced"
    assert stale["stale_evidence"] == ["installed package inventory"]


def test_the_score_never_exceeds_one_hundred():
    result = score_finding(
        _inputs(
            severity="critical",
            kev_status="listed",
            first_detected_at=NOW - timedelta(days=500),
            restart_outstanding=True,
        ),
        now=NOW,
    )
    assert result["score"] == 100 and result["band"] == "urgent"


def _key(**kw):
    base = dict(
        score=50,
        kev_listed=False,
        severity="high",
        finding_key="CVE-2024-0001",
        hostname="a.example",
        system_id=1,
        package_name="openssl",
        package_arch="amd64",
    )
    base.update(kw)
    return scoring.ordering_key(**base)


def test_the_ordering_is_total_and_breaks_ties_by_exploitation_then_identity():
    keys = [
        _key(score=60),
        _key(score=50, kev_listed=True),
        _key(score=50, severity="critical"),
        _key(score=50, finding_key="CVE-2024-0002"),
        _key(score=50, hostname="b.example", system_id=2),
        _key(score=50),
    ]
    order = sorted(range(len(keys)), key=lambda i: keys[i])
    # Score, then known exploitation, then severity, then CVE, then host.
    assert order == [0, 1, 2, 5, 4, 3]
    assert len(set(keys)) == len(keys)
    # Re-sorting in any starting order gives the same answer.
    assert sorted(reversed(keys)) == sorted(keys)
