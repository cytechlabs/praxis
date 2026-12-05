"""PR 78 analyzer remediation: contracts the advisory refactor must keep.

The findings snapshot decides which plan and execution details a viewer may
read, and the shared advisory leaf modules must stay importable under every
name their consumers used, without depending back on those consumers.
"""

from __future__ import annotations

import ast
import typing
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from app.db.models import AdvisoryFeedOutage
from app.services import patch_advisory_service as advisories
from app.services import patch_cve_changes_service as changes_svc
from app.services import patch_findings_service as findings
from app.services.advisory_feeds import common, cve_list
from app.services.advisory_feeds import freshness_notices as notices
from app.services.advisory_feeds import kev
from app.services.advisory_feeds import sync as feed_sync
from tests.services.test_pra207_patch_findings import (  # noqa: F401; pylint: disable=unused-import
    NOT_LISTED,
    lab,
    pick,
    quiet,
)
from tests.services.test_pra461_multi_host_runs import (  # noqa: F401; pylint: disable=unused-import
    _finalize,
    _run_across,
    three_hosts,
)

SERVICES = Path(__file__).resolve().parents[2] / "app" / "services"

PLAN_NAME = "plan-across-fleets"
RUN_DETAILS = (
    "plan_id",
    "plan_name",
    "plan_state",
    "execution_id",
    "scheduled_start_at",
)


@pytest.fixture(name="fleet_hosts")
def _fleet_hosts(request):
    """The three assessed hosts of the multi-host execution cases."""
    return request.getfixturevalue("three_hosts")


def _entries(hosts):
    return [
        (host, package, state)
        for (host, package), state in zip(hosts, ("succeeded", "failed", "succeeded"))
    ]


def _remediation(db, host, system_ids, **kw):
    snap = findings.build_snapshot(db, system_ids, **kw)
    mine = [f for f in snap.findings if f["system_id"] == host.id]
    return pick(
        findings.Snapshot(snap.now, snap.hosts, mine, snap.kev_catalog, snap.feeds, {}),
        NOT_LISTED,
    )["remediation"]


def test_a_run_reaching_outside_the_viewer_scope_is_hidden_whole(
    db, admin_user, fleet_hosts
):
    (alpha, _), (bravo, _), (charlie, _) = fleet_hosts
    run = _run_across(db, admin_user, _entries(fleet_hosts))
    _finalize(db, run, admin_user)
    hidden = {"status": "none", "reason": None, "plan_id": None}
    # The viewer scope defaults to the hosts read.
    assert _remediation(db, alpha, {alpha.id}) == hidden
    assert _remediation(db, alpha, {alpha.id, bravo.id}) == hidden
    # Narrowing what is read never narrows what the viewer may see.
    everyone = {alpha.id, bravo.id, charlie.id}
    full = _remediation(db, alpha, {alpha.id}, viewer_scope=everyone)
    assert full["plan_name"] == PLAN_NAME
    assert full["execution_id"] == run.id
    assert full["status"] == "verification_pending"
    # An empty scope is not tenant-wide.
    assert _remediation(db, alpha, {alpha.id}, viewer_scope=set()) == hidden


def test_a_redacted_run_keeps_the_hosts_own_result_and_nothing_else(
    db, admin_user, fleet_hosts
):
    (alpha, _), (bravo, _), _ = fleet_hosts
    run = _run_across(db, admin_user, _entries(fleet_hosts))
    _finalize(db, run, admin_user)
    for host, status in ((alpha, "verification_pending"), (bravo, "failed")):
        seen = _remediation(
            db, host, {host.id}, viewer_scope=None, redact_scope={host.id}
        )
        assert seen == {
            **dict.fromkeys(RUN_DETAILS),
            "status": status,
            "reason": None,
        }
    answer = findings.cve_lookup(db, {alpha.id}, NOT_LISTED)
    text = str(answer)
    assert PLAN_NAME not in text
    assert "bravo" not in text and "charlie" not in text
    assert answer["counts"]["hosts_by_outcome"]


def test_a_redacted_plan_that_has_not_run_reads_as_no_remediation(
    db, admin_user, fleet_hosts
):
    (alpha, _), (bravo, _), (charlie, _) = fleet_hosts
    _run_across(db, admin_user, _entries(fleet_hosts), execute=False)
    assert _remediation(
        db, alpha, {alpha.id}, viewer_scope=None, redact_scope={alpha.id}
    ) == {"status": "none", "reason": None, "plan_id": None}
    visible = _remediation(
        db, alpha, {alpha.id}, viewer_scope={alpha.id, bravo.id, charlie.id}
    )
    assert visible["status"] == "awaiting_window"
    assert visible["plan_name"] == PLAN_NAME


@pytest.mark.parametrize(
    "filters, expected",
    [
        ({}, True),
        ({"verdict": "fixed"}, False),
        ({"kev_only": False}, True),
        ({"kev_only": True}, False),
        ({"severity": "high"}, True),
        ({"band": "urgent"}, False),
        ({"system_id": 7, "remediation": "none"}, True),
        ({"system_id": 7, "review_status": "current"}, False),
    ],
)
def test_finding_filters_all_have_to_match(filters, expected):
    finding = {
        "verdict": "confirmed_affected",
        "next_action": {"state": "update_available"},
        "exploitation": {"status": "not_listed"},
        "vendor": None,
        "advisories": [{"severity": "high"}],
        "priority": None,
        "cve_id": None,
        "system_id": 7,
        "review": {"status": "none"},
        "remediation": {"status": "none"},
    }
    # pylint: disable-next=protected-access
    assert findings._matches(finding, **filters) is expected


def test_the_payload_type_is_one_object_and_feed_types_resolve():
    assert common.CanonicalAdvisoryPayload is advisories.CanonicalAdvisoryPayload
    hints = typing.get_type_hints(common.FeedBatch)
    assert typing.get_args(hints["advisories"]) == (
        advisories.CanonicalAdvisoryPayload,
    )


def test_feed_names_stay_importable_from_their_former_modules():
    # pylint: disable=import-outside-toplevel
    from app.services import patch_cve_transitions
    from app.services.advisory_feeds import freshness_state, scope

    assert feed_sync.derive_freshness is freshness_state.derive_freshness
    assert feed_sync.freshness_deadline is freshness_state.freshness_deadline
    assert feed_sync.stale_after is freshness_state.stale_after
    assert feed_sync.default_scope is scope.default_scope
    assert feed_sync.effective_scope is scope.effective_scope
    assert changes_svc.record_host is patch_cve_transitions.record_host
    assert changes_svc.KIND_EXPOSURE is patch_cve_transitions.KIND_EXPOSURE


def test_advisory_names_stay_importable_from_the_advisory_service():
    # pylint: disable=import-outside-toplevel,protected-access
    from app.services import advisory_evidence, advisory_payload, advisory_queue

    assert (
        advisories.CanonicalAdvisoryPayload is advisory_payload.CanonicalAdvisoryPayload
    )
    assert advisories.enqueue_hosts is advisory_queue.enqueue_hosts
    assert advisories._lock_host_assessment is advisory_queue.lock_host_assessment
    assert advisories.assessed_system_ids is advisory_evidence.assessed_system_ids
    assert advisories.host_release_matches is advisory_evidence.host_release_matches
    assert advisories._release_matches is advisory_evidence.release_matches
    assert advisories._compare_versions is advisory_evidence.compare_numeric_segments
    assert advisories.ELIGIBILITY_ELIGIBLE == advisory_evidence.ELIGIBILITY_ELIGIBLE


def _imported_modules(path: Path):
    """Every module name an import statement in ``path`` mentions, wherever it
    appears (function-level imports count as dependencies too)."""
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.update(alias.name.split("."))
        elif isinstance(node, ast.ImportFrom):
            names.update((node.module or "").split("."))
            names.update(alias.name for alias in node.names)
    return names


CONSUMERS = {
    "advisory_payload.py": {"patch_advisory_service", "advisory_feeds"},
    "advisory_evidence.py": {
        "patch_advisory_service",
        "patch_findings_service",
        "cve_enrichment_service",
        "advisory_feeds",
    },
    "advisory_queue.py": {"patch_advisory_service", "cve_enrichment_service"},
    "advisory_feeds/freshness_state.py": {"sync", "kev", "freshness_notices"},
    "patch_cve_transitions.py": {
        "patch_findings_service",
        "patch_cve_changes_service",
    },
    "advisory_feeds/common.py": {"patch_advisory_service"},
    "advisory_feeds/kev.py": {"sync", "patch_advisory_service"},
    "advisory_feeds/freshness_notices.py": {"sync", "patch_advisory_service"},
    "cve_enrichment_service.py": {"patch_advisory_service"},
    "patch_findings_service.py": {
        "patch_advisory_service",
        "patch_cve_changes_service",
        "sync",
    },
}


@pytest.mark.parametrize("module", sorted(CONSUMERS))
def test_shared_advisory_modules_do_not_import_their_consumers(module):
    assert not _imported_modules(SERVICES / module) & CONSUMERS[module]


# -- legacy call signatures ------------------------------------------------------


@pytest.fixture(name="feed_source")
def _feed_source(db, monkeypatch):
    """An enabled KEV source with feed audit output silenced."""
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE", raising=False)
    monkeypatch.setattr(feed_sync, "safe_emit", lambda **kw: None)
    feed_sync.configure_source(db, "cisa_kev", enabled=True, interval_hours=4)
    return feed_sync.get_source(db, "cisa_kev")


def _age(db, source, *, stale):
    """Store a reading under which the locked source is stale, or fresh."""
    now = datetime.utcnow()
    source.enabled_at = now - timedelta(hours=100)
    source.last_success_at = now - timedelta(hours=100) if stale else now
    db.commit()
    return now


def _open_outage_count(db):
    return (
        db.query(AdvisoryFeedOutage)
        .filter(
            AdvisoryFeedOutage.source_kind == "cisa_kev",
            AdvisoryFeedOutage.closed_at.is_(None),
        )
        .count()
    )


LEGACY_CALLS = {
    "reconcile-source-only": lambda db, s, read, now: notices.reconcile(db, s),
    "reconcile-positional": lambda db, s, read, now: notices.reconcile(
        db, s, read, now
    ),
    "reconcile-keyword": lambda db, s, read, now: notices.reconcile(
        db=db, source=s, derived=read, now=now
    ),
    "reconcile-now-keyword": lambda db, s, read, now: notices.reconcile(db, s, now=now),
    "announce-positional": lambda db, s, read, now: notices.announce(
        db, s, read, "never"
    ),
    "announce-keyword": lambda db, s, read, now: notices.announce(
        db=db, source=s, derived=read, previous="never"
    ),
}


@pytest.mark.parametrize("call", sorted(LEGACY_CALLS))
def test_the_locked_source_decides_over_the_callers_reading(db, feed_source, call):
    now = _age(db, feed_source, stale=True)
    LEGACY_CALLS[call](db, feed_source, "fresh", now)
    assert _open_outage_count(db) == 1
    now = _age(db, feed_source, stale=False)
    LEGACY_CALLS[call](db, feed_source, "stale", now)
    assert _open_outage_count(db) == 0


def test_a_stale_caller_reading_opens_nothing_for_a_fresh_source(db, feed_source):
    now = _age(db, feed_source, stale=False)
    notices.reconcile(db, feed_source, "stale", now)
    notices.announce(db, feed_source, "stale", "fresh")
    assert _open_outage_count(db) == 0


@pytest.mark.parametrize("adapter", [kev, cve_list], ids=["kev", "cve_list"])
def test_adapter_default_scope_accepts_an_optional_time(adapter):
    when = datetime(2026, 1, 2, 3, 4, 5)
    expected = adapter.default_scope()
    assert adapter.default_scope(when) == expected
    assert adapter.default_scope(now=when) == expected
    assert adapter.default_scope(None) == expected
    assert set(expected) == {"releases", "options"}


@pytest.mark.parametrize(
    "items, expected",
    [
        (None, ""),
        ([], ""),
        (["not_ready", {"code": "host_busy", "system_id": 7}], "not ready; host busy"),
        ([{"code": "held"}, "held", {"detail": "other-host"}, "", None], "held"),
        (["x" * 300], "x" * 255),
    ],
    ids=["none", "empty", "codes-only", "deduplicated", "bounded"],
)
def test_reason_text_uses_codes_only_under_both_names(items, expected):
    assert findings.reason_text(items) == expected
    # pylint: disable-next=protected-access
    assert findings._reason_text is findings.reason_text
