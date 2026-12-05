"""Explainable patch priority score.

The score ranks open findings (confirmed affected or potentially vulnerable) so
an operator can see what to look at first. It never decides whether a host is
affected, whether a fix exists, or whether anything may be patched: those stay
with vendor package evidence and the patch approval and execution policy.

Every input is reported with the points it contributed, and an input Praxis does
not have is reported as ``missing`` rather than dropped. Missing intelligence is
never treated as good news:

* an unknown vendor severity scores as medium;
* an exploitation standing that cannot be established (no catalog loaded, or no
  CVE to look up) scores a conservative share of the exploitation weight;
* an unknown host environment scores as production;
* stale evidence lowers the stated confidence, never the score.

The ordering built from these scores is stable: ties break on exploitation,
severity and then identity, so the same data always yields the same order.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

SEVERITY_POINTS = {
    "critical": 35,
    "high": 27,
    "medium": 18,
    "low": 8,
    "negligible": 3,
}
# An unknown severity is scored as medium: no label is not a low label.
UNKNOWN_SEVERITY_POINTS = SEVERITY_POINTS["medium"]
SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "unknown": 3,
    "low": 2,
    "negligible": 1,
}

SEVERITY_MAX = 35
EXPLOITATION_MAX = 30
APPLICABILITY_MAX = 10
CRITICALITY_MAX = 10
AGE_MAX = 10
ACTIVATION_MAX = 5

APPLICABILITY_POINTS = {
    "confirmed_affected": 10,
    "potentially_vulnerable": 4,
    # An evaluation that no longer matches current evidence cannot be asserted,
    # and an unproven finding is not a clear one.
    "unknown": 4,
}

# Exploitation standing (see ``kev.prioritization_for_cves``).
EXPLOITATION_POINTS = {
    "listed": 30,
    # CISA dropped the listing: it was exploited at some point, so it keeps a
    # share rather than falling to zero.
    "removed": 12,
    "not_listed": 0,
    # The question could not be asked: a conservative share, never zero.
    "unknown": 10,
    "no_cve_id": 10,
}

ENVIRONMENT_POINTS = {
    "production": 10,
    "prod": 10,
    "staging": 5,
    "stage": 5,
    "test": 3,
    "testing": 3,
    "qa": 3,
    "development": 2,
    "dev": 2,
}
# An environment nobody recorded is scored as production.
UNKNOWN_ENVIRONMENT_POINTS = 10

# Days since Praxis first detected the finding on the host, as (minimum, points).
AGE_STEPS = ((90, 10), (60, 8), (30, 6), (14, 4), (7, 2), (0, 0))
# No observation date at all: a neutral share, flagged missing.
UNKNOWN_AGE_POINTS = 5

BANDS = (("urgent", 75), ("high", 55), ("medium", 35), ("low", 0))
# A finding missing severity or exploitation intelligence is never banded low.
INCOMPLETE_BAND_FLOOR = "medium"
_BAND_ORDER = ["low", "medium", "high", "urgent"]


@dataclasses.dataclass
class ScoreInputs:
    verdict: str
    severity: Optional[str]
    kev_status: str
    kev_ransomware: bool = False
    kev_due_date: Optional[str] = None
    environment: Optional[str] = None
    first_detected_at: Optional[datetime] = None
    advisory_published_at: Optional[datetime] = None
    # ``True`` when a fix is installed but not active until a restart or reboot,
    # ``False`` when none is outstanding, ``None`` when the host did not report.
    restart_outstanding: Optional[bool] = None
    # Data freshness: names of evidence the finding rests on that has gone stale.
    stale_evidence: Tuple[str, ...] = ()
    # Evidence that was replaced after the finding was evaluated: the stored
    # evaluation describes something other than what Praxis holds now.
    superseded_evidence: Tuple[str, ...] = ()
    # Evidence that could not be collected at all, in operator words.
    missing_evidence: Tuple[str, ...] = ()


def normalize_severity(value: Optional[str]) -> str:
    text = (value or "").strip().lower()
    return text if text in SEVERITY_POINTS else "unknown"


def _component(
    key: str,
    label: str,
    points: int,
    maximum: int,
    status: str,
    detail: str,
    value: Any = None,
) -> Dict[str, Any]:
    return {
        "key": key,
        "label": label,
        "points": points,
        "max_points": maximum,
        "status": status,
        "value": value,
        "detail": detail,
    }


def _severity_component(inputs: ScoreInputs) -> Dict[str, Any]:
    severity = normalize_severity(inputs.severity)
    if severity == "unknown":
        return _component(
            "severity",
            "Vendor severity",
            UNKNOWN_SEVERITY_POINTS,
            SEVERITY_MAX,
            "missing",
            "The vendor published no usable severity. Scored as medium, "
            "not low, until one is published.",
            "unknown",
        )
    return _component(
        "severity",
        "Vendor severity",
        SEVERITY_POINTS[severity],
        SEVERITY_MAX,
        "known",
        f"The vendor rates this {severity}.",
        severity,
    )


def _exploitation_component(inputs: ScoreInputs) -> Dict[str, Any]:
    standing = inputs.kev_status
    points = EXPLOITATION_POINTS.get(standing, EXPLOITATION_POINTS["unknown"])
    if standing == "listed":
        detail = "Listed in the CISA Known Exploited Vulnerabilities catalog"
        if inputs.kev_ransomware:
            detail += ", with known ransomware use"
        if inputs.kev_due_date:
            detail += f". CISA remediation due date: {inputs.kev_due_date}"
        return _component(
            "exploitation",
            "Known exploitation",
            points,
            EXPLOITATION_MAX,
            "known",
            detail + ".",
            standing,
        )
    if standing == "not_listed":
        return _component(
            "exploitation",
            "Known exploitation",
            points,
            EXPLOITATION_MAX,
            "known",
            "Not listed in the CISA catalog. That means no known exploitation "
            "is recorded there, not that none exists.",
            standing,
        )
    if standing == "removed":
        return _component(
            "exploitation",
            "Known exploitation",
            points,
            EXPLOITATION_MAX,
            "known",
            "CISA listed this CVE and later removed the listing; it keeps a "
            "share of the exploitation weight.",
            standing,
        )
    reason = (
        "No CVE identifier is attached to this finding, so exploitation "
        "cannot be looked up."
        if standing == "no_cve_id"
        else "No exploitation catalog has been loaded."
    )
    return _component(
        "exploitation",
        "Known exploitation",
        points,
        EXPLOITATION_MAX,
        "missing",
        reason + " Scored at a conservative share, not zero.",
        standing,
    )


def _applicability_component(inputs: ScoreInputs) -> Dict[str, Any]:
    points = APPLICABILITY_POINTS.get(inputs.verdict, 0)
    if inputs.verdict == "confirmed_affected":
        detail = "Vendor evidence confirms this installed build is affected."
    elif inputs.verdict == "unknown":
        detail = (
            "The stored evaluation no longer matches current evidence, so the "
            "verdict cannot be asserted. Scored as a plausible match until the "
            "host is reassessed."
        )
    else:
        detail = (
            "Plausible package match that vendor evidence has not confirmed; "
            "it ranks below a confirmed finding of the same standing."
        )
    return _component(
        "applicability",
        "Host applicability",
        points,
        APPLICABILITY_MAX,
        "known",
        detail,
        inputs.verdict,
    )


def _criticality_component(inputs: ScoreInputs) -> Dict[str, Any]:
    env = (inputs.environment or "").strip().lower()
    if env and env in ENVIRONMENT_POINTS:
        return _component(
            "criticality",
            "Fleet criticality",
            ENVIRONMENT_POINTS[env],
            CRITICALITY_MAX,
            "known",
            f"The host is recorded as a {env} system.",
            env,
        )
    if env:
        return _component(
            "criticality",
            "Fleet criticality",
            UNKNOWN_ENVIRONMENT_POINTS,
            CRITICALITY_MAX,
            "missing",
            f"The host environment {env!r} is not one Praxis weighs. Scored "
            "as production.",
            env,
        )
    return _component(
        "criticality",
        "Fleet criticality",
        UNKNOWN_ENVIRONMENT_POINTS,
        CRITICALITY_MAX,
        "missing",
        "No environment is recorded for this host. Scored as production.",
        None,
    )


def _age_days(inputs: ScoreInputs, now: datetime) -> Tuple[Optional[int], str]:
    if inputs.first_detected_at is not None:
        return max(0, (now - inputs.first_detected_at).days), "first_detected"
    if inputs.advisory_published_at is not None:
        return max(0, (now - inputs.advisory_published_at).days), "advisory"
    return None, "none"


def _age_component(inputs: ScoreInputs, now: datetime) -> Dict[str, Any]:
    days, basis = _age_days(inputs, now)
    if days is None:
        return _component(
            "age",
            "Age",
            UNKNOWN_AGE_POINTS,
            AGE_MAX,
            "missing",
            "Praxis has no observation date for this finding. Scored at a "
            "neutral share.",
            None,
        )
    # The last step has a zero floor and a day count is never negative.
    points = next((p for floor, p in AGE_STEPS if days >= floor), AGE_STEPS[-1][1])
    source = (
        "since Praxis first detected it on this host"
        if basis == "first_detected"
        else "since the advisory was published (no host detection date yet)"
    )
    return _component(
        "age",
        "Age",
        points,
        AGE_MAX,
        "known",
        f"{days} day(s) {source}.",
        days,
    )


def _activation_component(inputs: ScoreInputs) -> Dict[str, Any]:
    if inputs.restart_outstanding is True:
        return _component(
            "activation",
            "Restart outstanding",
            ACTIVATION_MAX,
            ACTIVATION_MAX,
            "known",
            "The host reports a restart or reboot is outstanding, so a fix "
            "that is installed is not yet active.",
            True,
        )
    if inputs.restart_outstanding is False:
        return _component(
            "activation",
            "Restart outstanding",
            0,
            ACTIVATION_MAX,
            "known",
            "The host reports no restart or reboot is outstanding.",
            False,
        )
    return _component(
        "activation",
        "Restart outstanding",
        2,
        ACTIVATION_MAX,
        "missing",
        "The host has not reported whether a restart is outstanding. Scored "
        "at a neutral share.",
        None,
    )


def band_for(score: int, *, incomplete: bool) -> str:
    band = next((name for name, floor in BANDS if score >= floor), None)
    if band is None:
        # A score below every threshold has no band; callers get StopIteration.
        raise StopIteration
    if incomplete and _BAND_ORDER.index(band) < _BAND_ORDER.index(
        INCOMPLETE_BAND_FLOOR
    ):
        return INCOMPLETE_BAND_FLOOR
    return band


def score_finding(
    inputs: ScoreInputs, *, now: Optional[datetime] = None
) -> Dict[str, Any]:
    """The score, its band and the per-input explanation for one finding."""
    now = now or datetime.utcnow()
    components: List[Dict[str, Any]] = [
        _severity_component(inputs),
        _exploitation_component(inputs),
        _applicability_component(inputs),
        _criticality_component(inputs),
        _age_component(inputs, now),
        _activation_component(inputs),
    ]
    total = min(100, sum(c["points"] for c in components))
    missing = [c["key"] for c in components if c["status"] == "missing"]
    # Missing severity or exploitation intelligence is what keeps a finding out
    # of the low band; a missing environment or date is shown but not decisive.
    incomplete = any(k in ("severity", "exploitation") for k in missing)
    return {
        "score": total,
        "max_score": 100,
        "band": band_for(total, incomplete=incomplete),
        "confidence": (
            "reduced"
            if (missing or inputs.stale_evidence or inputs.superseded_evidence)
            else "complete"
        ),
        "confidence_reasons": (
            [f"missing input: {m}" for m in missing]
            + [f"stale: {e}" for e in inputs.stale_evidence]
            + [f"superseded: {e}" for e in inputs.superseded_evidence]
            + [f"missing evidence: {e}" for e in inputs.missing_evidence]
        ),
        "components": components,
        "missing_inputs": missing,
        "missing_evidence": list(inputs.missing_evidence),
        "stale_evidence": list(inputs.stale_evidence),
        "superseded_evidence": list(inputs.superseded_evidence),
        "summary": _summary(components, total),
    }


def _summary(components: List[Dict[str, Any]], total: int) -> str:
    drivers = sorted(
        (c for c in components if c["points"] > 0),
        key=lambda c: (-c["points"], c["key"]),
    )[:3]
    if not drivers:
        return f"Score {total}: no input raised it."
    parts = ", ".join(f"{c['label'].lower()} ({c['points']})" for c in drivers)
    return f"Score {total}: mainly {parts}."


def ordering_key(
    *,
    score: int,
    kev_listed: bool,
    severity: Optional[str],
    finding_key: str,
    hostname: str,
    system_id: int,
    package_name: str,
    package_arch: str,
) -> Tuple[Any, ...]:
    """A total, deterministic order: score first, then known exploitation and
    severity, then identity. Nothing in it depends on query order."""
    return (
        -score,
        0 if kev_listed else 1,
        -SEVERITY_RANK[normalize_severity(severity)],
        finding_key,
        hostname,
        system_id,
        package_name,
        package_arch,
    )
