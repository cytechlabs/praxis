"""PRA-461 - durable CVE status changes and their operator notices.

Evidence arrives through the real importers and resolver; the history under test
is written by the same observation that writes the finding timeline. The cases
follow the acceptance contract: each material change is recorded once with the
time and meaning of the original transition, repeated scans and unchanged feed
refreshes add nothing, mixed host outcomes are grouped by CVE, every read and
every notice is limited to the viewer's fleet scope, and an operator gets one
notice per event type rather than one per host.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import date, datetime, timedelta

import pytest
from sqlalchemy.orm import sessionmaker

from app.db.models import (
    AccessGrant,
    AlertConfig,
    AlertHistory,
    Credential,
    Distro,
    FleetRole,
    Group,
    Notification,
    NotificationPreference,
    OperatorNotice,
    OperatorNoticeDelivery,
    PackageUpdate,
    PatchCveTransition,
    System,
    User,
)
from app.services import alert_service
from app.services import operator_notice_service as notice_svc
from app.services import patch_cve_changes_service as changes_svc
from app.services import patch_findings_service as findings
from app.services.advisory_feeds import sync as feed_sync
from tests.helpers import pra461_channels
from tests.helpers.enrichment_publishers import load_kev
from tests.services.test_pra207_patch_findings import (  # noqa: F401; pylint: disable=unused-import
    NOT_LISTED,
    advisory,
    compute,
    lab,
    listing,
    load_catalog,
    quiet,
    remediation,
)

FIXED = "7.88.1-10+deb12u5"
CANDIDATE = "7.88.1-10+deb12u6"


@pytest.fixture(autouse=True)
def alerts(db, monkeypatch):
    """No test sends to a real channel: the HTTP post is replaced by a recorder,
    and one external channel, ``primary``, subscribes to every event."""
    channels = pra461_channels.install(monkeypatch)
    pra461_channels.add_channel(db, "primary")
    return channels


def _curl(db, lab, name, *, fixed=FIXED, state="fixed", installed="7.88.1-10+deb12u1"):
    host = lab.host(name, "debian", "12")
    package = lab.deb(host, "curl", installed)
    advisory(db, NOT_LISTED, f"DSA-{name}", "curl", fixed, state=state)
    return host, package


def _rows(db, host=None, *, baseline=False):
    query = db.query(PatchCveTransition).filter(
        PatchCveTransition.kind != changes_svc.KIND_BASELINE,
        PatchCveTransition.baseline.is_(baseline),
    )
    if host is not None:
        query = query.filter(PatchCveTransition.system_id == host.id)
    return query.order_by(PatchCveTransition.id).all()


def _kinds(db, host):
    return sorted(r.kind for r in _rows(db, host))


def _later(seconds=0):
    return datetime.utcnow() + changes_svc.SETTLE + timedelta(seconds=seconds + 1)


@pytest.fixture
def fleet(db, lab):
    """Three hosts that share one CVE and one advisory."""
    hosts = []
    advisory(db, NOT_LISTED, "DSA-fleet", "curl", FIXED)
    for name in ("alpha", "bravo", "charlie"):
        host = lab.host(name, "debian", "12")
        hosts.append((host, lab.deb(host, "curl", "7.88.1-10+deb12u1")))
    for host, _ in hosts:
        compute(db, host)
    return hosts


def _user(db, roles, name, *, grants=()):
    from tests.conftest import _make_user

    user = _make_user(db, roles, name, ["maintainer"])
    role = db.query(FleetRole).filter_by(name="pra461-role").one_or_none()
    if role is None:
        role = FleetRole(
            name="pra461-role",
            login_mode="per_user",
            allowed_actions_json="[]",
            os_groups_json="[]",
        )
        db.add(role)
        db.flush()
    for host in grants:
        db.add(
            AccessGrant(
                user_id=user.id,
                system_id=host.id,
                fleet_role_id=role.id,
                login=user.username,
            )
        )
    db.flush()
    return user


def _first(matches):
    """The first of ``matches``, failing the test when there is none."""
    found = next(iter(matches), None)
    assert found is not None, "no matching record"
    return found


# -- recording ---------------------------------------------------------------------------


def test_each_change_is_recorded_once_however_often_the_host_is_scanned(db, lab):
    host, _ = _curl(db, lab, "once")
    compute(db, host)
    first = [(r.id, r.kind, r.occurred_at, r.updated_at) for r in _rows(db, host)]
    assert [k for _, k, _, _ in first] == [
        changes_svc.KIND_EXPOSURE,
        changes_svc.KIND_VENDOR_FIX,
    ]
    for _ in range(3):
        compute(db, host)
        assert findings.observe_host(db, host.id) == 0
    assert [(r.id, r.kind, r.occurred_at, r.updated_at) for r in _rows(db, host)] == (
        first
    )
    fix = _first(r for r in _rows(db, host) if r.kind == changes_svc.KIND_VENDOR_FIX)
    assert fix.basis == FIXED and fix.detail["fixed_version"] == FIXED


def test_an_unchanged_feed_refresh_adds_no_history(db, lab):
    host, _ = _curl(db, lab, "refresh")
    load_catalog(db)
    compute(db, host)
    before = len(_rows(db, host))
    # The same catalog again is a refresh that changes nothing.
    again = feed_sync.run_import(db, "cisa_kev", load_kev())
    assert again.status == "unchanged"
    compute(db, host)
    assert len(_rows(db, host)) == before


def test_no_fix_published_records_only_the_exposure(db, lab):
    host, _ = _curl(db, lab, "nofix", fixed=None, state="affected")
    compute(db, host)
    assert _kinds(db, host) == [changes_svc.KIND_EXPOSURE]


def test_a_qualifying_update_is_dated_by_its_listing_and_exposure_time_is_kept(db, lab):
    host, package = _curl(db, lab, "offer")
    compute(db, host)
    exposure = _first(
        r for r in _rows(db, host) if r.kind == changes_svc.KIND_EXPOSURE
    ).occurred_at
    seen = datetime.utcnow() - timedelta(hours=3)
    listing(db, host, package, CANDIDATE, observed=seen)
    compute(db, host)
    rows = {r.kind: r for r in _rows(db, host)}
    assert rows[changes_svc.KIND_UPDATE].occurred_at == seen
    assert rows[changes_svc.KIND_UPDATE].detail["candidate_version"] == CANDIDATE
    assert rows[changes_svc.KIND_EXPOSURE].occurred_at == exposure
    # The repository later withdraws the offer: history is not rewritten.
    db.query(PackageUpdate).delete()
    compute(db, host)
    assert changes_svc.KIND_UPDATE in _kinds(db, host)


def test_a_returning_finding_is_a_new_occurrence_and_the_original_is_kept(db, lab):
    host, package = _curl(db, lab, "returns")
    compute(db, host)
    original = _first(
        r for r in _rows(db, host) if r.kind == changes_svc.KIND_EXPOSURE
    ).occurred_at
    package.installed_version = FIXED
    db.flush()
    compute(db, host)
    package.installed_version = "7.88.1-10+deb12u1"
    db.flush()
    compute(db, host)
    exposures = [r for r in _rows(db, host) if r.kind == changes_svc.KIND_EXPOSURE]
    assert [r.episode for r in exposures] == [1, 2]
    assert exposures[0].occurred_at == original
    assert exposures[1].occurred_at > original
    # The read keeps the original time and reports the repeat beside it.
    shown = _first(
        t
        for t in changes_svc.changes(db, None)["items"][0]["transitions"]
        if t["kind"] == changes_svc.KIND_EXPOSURE
    )
    assert shown["first_at"] == original.isoformat() + "Z"
    assert shown["latest_at"] == exposures[1].occurred_at.isoformat() + "Z"
    assert shown["episodes"] == 2 and shown["hosts"] == 1


def test_repeats_are_counted_by_kind_not_by_the_episode_ordinal(db, lab):
    one, package = _curl(db, lab, "repeat-one")
    two, _ = _curl(db, lab, "repeat-two")
    compute(db, one)
    compute(db, two)
    # The first host has the exposure again, twice: episodes 2 and 3. The
    # fix-published fact it records in the same episodes is a different kind.
    for episode in (2, 3):
        db.add(
            PatchCveTransition(
                system_id=one.id,
                finding_key=NOT_LISTED,
                kind=changes_svc.KIND_EXPOSURE,
                basis="",
                episode=episode,
                occurred_at=datetime.utcnow() + timedelta(minutes=episode),
                detail={},
                baseline=False,
                notified_at=datetime.utcnow(),
            )
        )
    # Episode 2 of the kind is then lost (a retention sweep, a repair): the host
    # saw it in episodes 1 and 3, which is two times, not three.
    db.flush()
    db.query(PatchCveTransition).filter_by(
        system_id=one.id, kind=changes_svc.KIND_EXPOSURE, episode=2
    ).delete()
    db.flush()
    by_kind = {
        t["kind"]: t for t in changes_svc.changes(db, None)["items"][0]["transitions"]
    }
    exposure = by_kind[changes_svc.KIND_EXPOSURE]
    assert exposure["hosts"] == 2
    assert exposure["episodes"] == 2  # not the ordinal 3
    assert exposure["occurrences"] == 3 and exposure["repeated_hosts"] == 1
    # A kind that never repeated reports a single time.
    fix = by_kind[changes_svc.KIND_VENDOR_FIX]
    assert fix["episodes"] == 1 and fix["occurrences"] == 2
    assert fix["repeated_hosts"] == 0
    assert package.id


def test_a_host_that_changed_for_several_cves_is_counted_once(
    db, lab, fleet, admin_user
):
    first, second, third = (host for host, _ in fleet)
    notice = notice_svc.create_notice(
        db,
        kind=notice_svc.KIND_CVE,
        event_type=changes_svc.EVENT_EXPOSURE,
        dedupe_key="cve:multi:distinct",
        payload={"heading": "Exposure confirmed"},
        hosts=[
            ("CVE-2099-0001", first.id),
            ("CVE-2099-0001", second.id),
            ("CVE-2099-0002", first.id),
            ("CVE-2099-0002", second.id),
            ("CVE-2099-0002", third.id),
        ],
    )
    notice_svc.notify_operators(
        db,
        notice,
        event_type=changes_svc.EVENT_EXPOSURE,
        title="Exposure confirmed",
        severity="warning",
        systems={first.id, second.id, third.id},
        tenant_wide_always=False,
    )
    db.flush()
    note = (
        db.query(Notification).filter_by(notice_id=notice, user_id=admin_user.id).one()
    )
    title, message = notice_svc.project(db, admin_user, [note])[note.id]
    # Three hosts changed; five (CVE, host) pairs are not five hosts.
    assert title == "Exposure confirmed: 2 CVEs"
    assert message.startswith("3 hosts in your fleets: ")
    assert "CVE-2099-0002 (3 hosts)" in message and "CVE-2099-0001 (2 hosts)" in message


def test_a_host_that_arrives_with_history_is_baselined_and_not_announced(db, lab):
    host, package = _curl(db, lab, "baseline")
    compute(db, host)
    # A host observed before this history existed: its timeline is there, its
    # transitions are not.
    db.query(PatchCveTransition).filter_by(system_id=host.id).delete()
    db.flush()
    compute(db, host)
    assert _rows(db, host) == []
    held = _rows(db, host, baseline=True)
    assert [r.kind for r in held] == [
        changes_svc.KIND_EXPOSURE,
        changes_svc.KIND_VENDOR_FIX,
    ]
    assert all(r.notified_at is not None for r in held)
    assert changes_svc.changes(db, None)["items"] == []
    assert changes_svc.dispatch_notices(db, now=_later())["claimed"] == 0
    # A change after the baseline is a real transition.
    listing(db, host, package, CANDIDATE)
    compute(db, host)
    assert changes_svc.KIND_UPDATE in _kinds(db, host)


def test_post_update_verification_follows_the_run_and_keeps_each_outcome(
    db, lab, remediation
):
    host, package = _curl(db, lab, "verify")
    compute(db, host)
    remediation(host, package, execution="succeeded", outcome="succeeded")
    package.last_audited = datetime.utcnow() - timedelta(hours=5)
    host.last_audited = datetime.utcnow()
    db.flush()
    compute(db, host)
    assert changes_svc.KIND_VERIFICATION_PENDING in _kinds(db, host)
    package.last_audited = datetime.utcnow()
    db.flush()
    compute(db, host)
    assert changes_svc.KIND_STILL_AFFECTED in _kinds(db, host)
    package.installed_version = FIXED
    db.flush()
    compute(db, host)
    kinds = _kinds(db, host)
    assert changes_svc.KIND_VERIFIED_FIXED in kinds
    # Each earlier meaning stays as it was recorded.
    assert changes_svc.KIND_VERIFICATION_PENDING in kinds
    assert changes_svc.KIND_STILL_AFFECTED in kinds
    run = {r.basis for r in _rows(db, host) if r.kind.startswith(("verif", "still"))}
    assert len(run) == 1 and next(iter(run)).startswith("run:")


# -- grouped, scoped reads ------------------------------------------------------------------


def test_changes_group_by_cve_with_host_counts_times_and_the_latest_state(
    db, lab, fleet, remediation
):
    (alpha, a_pkg), (bravo, b_pkg), (charlie, _) = fleet
    # Mixed outcomes after an update run: alpha is fixed, bravo is still
    # affected, charlie has no run.
    for host, package in ((alpha, a_pkg), (bravo, b_pkg)):
        remediation(host, package, execution="succeeded", outcome="succeeded")
        package.last_audited = datetime.utcnow()
    a_pkg.installed_version = FIXED
    db.flush()
    for host, _ in fleet:
        compute(db, host)
    view = changes_svc.changes(db, None)
    assert view["total"] == 1
    item = view["items"][0]
    assert item["cve_id"] == NOT_LISTED
    by_kind = {t["kind"]: t for t in item["transitions"]}
    assert by_kind[changes_svc.KIND_EXPOSURE]["hosts"] == 3
    assert by_kind[changes_svc.KIND_VERIFIED_FIXED]["hosts"] == 1
    assert by_kind[changes_svc.KIND_STILL_AFFECTED]["hosts"] == 1
    assert by_kind[changes_svc.KIND_EXPOSURE]["first_at"]
    assert by_kind[changes_svc.KIND_EXPOSURE]["href"] == (
        f"/patch-priorities/cve/{NOT_LISTED}?view=verdict:confirmed_affected"
    )
    # Historical and current counts differ once a host is fixed: alpha still
    # counts as once exposed, but no longer as exposed now.
    assert by_kind[changes_svc.KIND_EXPOSURE]["current_hosts"] == 2
    assert by_kind[changes_svc.KIND_STILL_AFFECTED]["current_hosts"] == 1
    assert by_kind[changes_svc.KIND_VERIFIED_FIXED]["current_hosts"] == 1
    assert by_kind[changes_svc.KIND_VERIFIED_FIXED]["href"] == (
        f"/patch-priorities/cve/{NOT_LISTED}?view=remediation:verified_fixed"
    )
    assert by_kind[changes_svc.KIND_STILL_AFFECTED]["href"].endswith(
        "?view=remediation:still_affected"
    )
    current = item["current"]
    assert current["hosts"] == 3 and current["affected_hosts"] == 2
    assert current["by_verdict"] == {"confirmed_affected": 2, "fixed": 1}
    assert current["by_remediation"]["verified_fixed"] == 1
    assert current["by_remediation"]["still_affected"] == 1
    # Latest state, not the original meaning, is what the group reports now.
    assert charlie.id not in {alpha.id, bravo.id}


def test_a_scoped_viewer_sees_counts_and_state_for_their_hosts_only(db, lab, fleet):
    (alpha, _), (bravo, _), (charlie, _) = fleet
    view = changes_svc.changes(db, {alpha.id, bravo.id})
    exposure = _first(
        t
        for t in view["items"][0]["transitions"]
        if t["kind"] == changes_svc.KIND_EXPOSURE
    )
    assert exposure["hosts"] == 2
    assert view["items"][0]["current"]["hosts"] == 2
    # A viewer with no host in the CVE sees nothing; an empty scope never reads
    # as the whole fleet.
    assert changes_svc.changes(db, {10**9})["items"] == []
    assert changes_svc.changes(db, set())["items"] == []
    assert changes_svc.changes(db, {charlie.id})["items"][0]["current"]["hosts"] == 1


def test_a_decommissioned_host_no_longer_counts(db, lab, fleet):
    (alpha, _), _, _ = fleet
    alpha.status = "Decommissioned"
    db.flush()
    item = changes_svc.changes(db, None)["items"][0]
    assert item["current"]["hosts"] == 2


def test_history_outside_the_window_is_not_listed_unless_the_cve_changed_again(
    db, lab, fleet
):
    old = datetime.utcnow() - timedelta(days=changes_svc.WINDOW_DAYS + 5)
    db.query(PatchCveTransition).update({"occurred_at": old})
    db.flush()
    assert changes_svc.changes(db, None)["items"] == []
    (alpha, a_pkg), _, _ = fleet
    listing(db, alpha, a_pkg, CANDIDATE)
    compute(db, alpha)
    item = changes_svc.changes(db, None)["items"][0]
    kinds = {t["kind"] for t in item["transitions"]}
    # The recent change brings the CVE back with its original transitions.
    assert changes_svc.KIND_UPDATE in kinds and changes_svc.KIND_EXPOSURE in kinds


# -- notices ------------------------------------------------------------------------------------


def _notes(db, user):
    return (
        db.query(Notification)
        .filter(Notification.user_id == user.id, Notification.type.like("cve.%"))
        .order_by(Notification.id)
        .all()
    )


def _stored(db, user):
    """The announcements ``user`` was pointed at."""
    ids = {n.notice_id for n in _notes(db, user)}
    return (
        db.query(OperatorNotice)
        .filter(OperatorNotice.id.in_(ids))
        .order_by(OperatorNotice.id)
        .all()
    )


def _text(db, user, note):
    """What ``user`` is shown for ``note`` now: ``(title, message)`` or None."""
    return notice_svc.project(db, user, [note])[note.id]


def test_an_operator_gets_one_notice_per_event_not_one_per_host(
    db, lab, fleet, admin_user
):
    report = changes_svc.dispatch_notices(db, now=_later())
    assert report["claimed"] == 6  # exposure and vendor fix on three hosts
    notes = _notes(db, admin_user)
    assert sorted(n.type for n in notes) == [
        changes_svc.EVENT_EXPOSURE,
        changes_svc.EVENT_FIX_PUBLISHED,
    ]
    exposure = _first(n for n in notes if n.type == changes_svc.EVENT_EXPOSURE)
    title, message = _text(db, admin_user, exposure)
    assert NOT_LISTED in title and "3 hosts" in message
    # Rescans, refreshes and a second dispatch announce nothing more.
    for host, _ in fleet:
        compute(db, host)
    assert changes_svc.dispatch_notices(db, now=_later(60))["claimed"] == 0
    assert len(_notes(db, admin_user)) == 2
    assert len({n.notice_id for n in _notes(db, admin_user)}) == 2


def test_stored_notifications_name_no_host_count_or_cve(db, lab, fleet, admin_user):
    changes_svc.dispatch_notices(db, now=_later())
    for note in _notes(db, admin_user):
        stored = f"{note.title} {note.message}"
        assert NOT_LISTED not in stored
        assert not any(ch.isdigit() for ch in stored)
        assert note.notice_id is not None
    for notice in _stored(db, admin_user):
        assert NOT_LISTED not in str(notice.payload)


def test_many_cves_are_one_digest_per_event(db, lab, admin_user):
    host = lab.host("digest", "debian", "12")
    lab.deb(host, "curl", "7.88.1-10+deb12u1")
    lab.deb(host, "openssl", "3.0.9-1")
    advisory(db, NOT_LISTED, "DSA-d1", "curl", FIXED)
    advisory(db, "CVE-2099-0002", "DSA-d2", "openssl", "3.0.11-1")
    compute(db, host)
    changes_svc.dispatch_notices(db, now=_later())
    exposure = [
        n for n in _notes(db, admin_user) if n.type == changes_svc.EVENT_EXPOSURE
    ]
    assert len(exposure) == 1
    title, message = _text(db, admin_user, exposure[0])
    assert "2 CVEs" in title
    assert NOT_LISTED in message and "CVE-2099-0002" in message


def test_a_notice_is_read_through_the_operators_own_fleet_scope(
    db, lab, fleet, admin_user, seed_roles
):
    (alpha, _), (bravo, _), _ = fleet
    two = _user(db, seed_roles, "scopetwo", grants=[alpha, bravo])
    none = _user(db, seed_roles, "scopenone")
    changes_svc.dispatch_notices(db, now=_later())
    exposure = _first(
        n for n in _notes(db, two) if n.type == changes_svc.EVENT_EXPOSURE
    )
    _, message = _text(db, two, exposure)
    assert "2 hosts" in message and "3" not in message
    assert _notes(db, none) == []
    admin = _first(
        n for n in _notes(db, admin_user) if n.type == changes_svc.EVENT_EXPOSURE
    )
    assert "3 hosts" in _text(db, admin_user, admin)[1]


def test_a_revoked_or_expired_grant_stops_showing_a_notice(db, lab, fleet, seed_roles):
    (alpha, _), (bravo, _), _ = fleet
    user = _user(db, seed_roles, "revoked", grants=[alpha, bravo])
    changes_svc.dispatch_notices(db, now=_later())
    note = _first(n for n in _notes(db, user) if n.type == changes_svc.EVENT_EXPOSURE)
    assert "2 hosts" in _text(db, user, note)[1]
    # One grant is revoked: the count follows the grant at the next read.
    db.query(AccessGrant).filter_by(user_id=user.id, system_id=bravo.id).delete()
    db.flush()
    assert "1 host " in _text(db, user, note)[1]
    # The last grant expires: the notice is gone for this reader, in the text
    # projection and in the list filter alike.
    db.query(AccessGrant).filter_by(user_id=user.id).update(
        {"expires_at": datetime.utcnow() - timedelta(minutes=1)}
    )
    db.flush()
    assert _text(db, user, note) is None
    visible = (
        db.query(Notification)
        .filter(
            Notification.user_id == user.id,
            notice_svc.visible_clause(db, user),
        )
        .all()
    )
    assert visible == []


def test_a_disabled_event_type_is_not_delivered_to_that_operator(
    db, lab, fleet, admin_user
):
    db.add(
        NotificationPreference(
            user_id=admin_user.id,
            disabled_types='["cve.fix_published"]',
        )
    )
    db.flush()
    changes_svc.dispatch_notices(db, now=_later())
    assert [n.type for n in _notes(db, admin_user)] == [changes_svc.EVENT_EXPOSURE]


def test_changes_are_held_until_a_batch_has_settled(db, lab, fleet, admin_user):
    assert changes_svc.dispatch_notices(db)["claimed"] == 0  # just written
    assert _notes(db, admin_user) == []
    assert changes_svc.dispatch_notices(db, now=_later())["claimed"] == 6


def _deliveries(db):
    return db.query(OperatorNoticeDelivery).order_by(OperatorNoticeDelivery.id).all()


def test_external_channels_get_one_generic_alert_per_notice(
    db, lab, fleet, admin_user, alerts
):
    changes_svc.dispatch_notices(db, now=_later())
    assert sorted(a["event_type"] for a in alerts) == [
        changes_svc.EVENT_EXPOSURE,
        changes_svc.EVENT_FIX_PUBLISHED,
    ]
    # An alert's history is readable beyond the fleet it was raised for, so it
    # carries no host, count or CVE, and no host that would scope it to a group.
    for alert in alerts:
        text = f"{alert['title']} {alert['message']}"
        assert NOT_LISTED not in text and "host" not in text.lower()
        assert not any(ch.isdigit() for ch in text)
    assert [d.state for d in _deliveries(db)] == ["handed_off", "handed_off"]
    # Nothing is sent a second time, by this pass or any later one.
    changes_svc.dispatch_notices(db, now=_later(120))
    notice_svc.deliver_pending_alerts(db)
    assert len(alerts) == 2


def test_each_channel_is_delivered_and_retried_on_its_own(
    db, lab, fleet, admin_user, alerts
):
    pra461_channels.add_channel(db, "secondary")
    alerts.failing.add("secondary")
    changes_svc.dispatch_notices(db, now=_later())
    # Two notices, two channels: the failing channel was attempted, recorded and
    # left to the alert queue's own retry; the healthy one is done.
    assert len(alerts.to("primary")) == 2 and alerts.to("secondary") == []
    assert len(_deliveries(db)) == 4
    assert {d.state for d in _deliveries(db)} == {"handed_off"}
    failed = (
        db.query(AlertHistory)
        .join(AlertConfig, AlertConfig.id == AlertHistory.alert_config_id)
        .filter(AlertConfig.name == "pra461-secondary")
        .all()
    )
    assert len(failed) == 2 and {r.status for r in failed} == {"failed"}
    # The channel recovers and its queue retries: only it receives anything.
    alerts.failing.clear()
    for row in failed:
        row.next_retry_at = datetime.utcnow() - timedelta(seconds=1)
    db.commit()
    assert alert_service.retry_pending_deliveries(db) == 2
    assert len(alerts.to("secondary")) == 2 and len(alerts.to("primary")) == 2
    # A later notice pass sends nothing again to either.
    notice_svc.deliver_pending_alerts(db)
    assert len(alerts) == 4


def test_a_failure_before_the_hand_off_retries_only_that_channel(
    db, lab, fleet, admin_user, alerts, monkeypatch
):
    secondary = pra461_channels.add_channel(db, "secondary")
    real = alert_service.attempt_delivery
    broken = {"on": True}

    def attempt(session, row, config):
        if config.id == secondary.id and broken["on"]:
            raise RuntimeError("queue unavailable")
        real(session, row, config)

    monkeypatch.setattr(notice_svc, "attempt_delivery", attempt)
    changes_svc.dispatch_notices(db, now=_later())
    states = {(d.alert_config_id == secondary.id, d.state) for d in _deliveries(db)}
    assert states == {(False, "handed_off"), (True, "pending")}
    assert all(d.last_error for d in _deliveries(db) if d.state == "pending")
    # The channel's record exists once; the retry resumes it, never duplicates it.
    broken["on"] = False
    notice_svc.deliver_pending_alerts(db)
    assert {d.state for d in _deliveries(db)} == {"handed_off"}
    # The failed channel had begun sending when it failed, so what came of it is
    # not known: its own retry settles it, once, and the healthy channel is not
    # touched again.
    assert alerts.to("secondary") == [] and len(alerts.to("primary")) == 2
    assert alert_service.retry_pending_deliveries(db) == 2
    assert len(alerts.to("primary")) == 2 and len(alerts.to("secondary")) == 2
    assert db.query(AlertHistory).count() == 4


def test_retries_are_bounded(db, lab, fleet, alerts, monkeypatch):
    calls = []

    def boom(*a, **k):
        calls.append(1)
        raise RuntimeError("channel down")

    # The channel's record cannot be made at all: nothing was started, so each
    # pass is a real new try, and they stop at the bound.
    monkeypatch.setattr(notice_svc, "queue_delivery", boom)
    changes_svc.dispatch_notices(db, now=_later())
    for _ in range(notice_svc.MAX_ALERT_ATTEMPTS + 3):
        notice_svc.deliver_pending_alerts(db)
    assert len(calls) == 2 * notice_svc.MAX_ALERT_ATTEMPTS
    assert {d.state for d in _deliveries(db)} == {"abandoned"}
    assert alerts == []


def _pending_delivery(db, key="fence"):
    """One notice, fanned out to the ``primary`` channel and not yet sent."""
    notice = notice_svc.create_notice(
        db,
        kind=notice_svc.KIND_CVE,
        event_type=changes_svc.EVENT_EXPOSURE,
        dedupe_key=f"cve:{key}",
        payload={
            "heading": "Exposure confirmed",
            "alert": {
                "title": "Exposure confirmed",
                "message": "CVE status changes were recorded.",
                "severity": "warning",
            },
        },
        hosts=[],
    )
    db.commit()
    notice_svc._fan_out(db, datetime.utcnow())  # pylint: disable=protected-access
    return db.query(OperatorNoticeDelivery).filter_by(notice_id=notice).one()


def _claim(db, *, at=None):
    (claimed,) = notice_svc._claim_deliveries(  # pylint: disable=protected-access
        db, at or datetime.utcnow()
    )
    return claimed


def _expire(db, delivery):
    db.query(OperatorNoticeDelivery).filter_by(id=delivery.id).update(
        {"claimed_at": datetime.utcnow() - notice_svc.CLAIM_LEASE * 2}
    )
    db.commit()


def test_every_claim_has_its_own_fencing_token(db, lab, fleet, alerts):
    delivery = _pending_delivery(db)
    first = _claim(db)
    # A live claim is not taken; once its lease has expired the next claim is a
    # new one, with a token the first owner does not hold.
    assert notice_svc._claim_deliveries(db, datetime.utcnow()) == []  # noqa
    _expire(db, delivery)
    second = _claim(db)
    assert first[0] == second[0] == delivery.id and first[3] != second[3]
    fin = notice_svc._finish  # pylint: disable=protected-access
    # The first owner can no longer record anything; the second still can.
    assert fin(db, delivery.id, first[3], state="handed_off") is False
    assert fin(db, delivery.id, first[3], state="pending", last_error="late") is False
    db.expire_all()
    assert db.get(OperatorNoticeDelivery, delivery.id).state == "in_flight"
    assert fin(db, delivery.id, second[3], state="handed_off") is True
    # Nobody, including the second owner, changes it after it is done.
    assert fin(db, delivery.id, second[3], state="pending") is False
    assert fin(db, delivery.id, first[3], state="pending") is False
    db.expire_all()
    assert db.get(OperatorNoticeDelivery, delivery.id).state == "handed_off"


def test_a_worker_that_lost_its_claim_leaves_no_record_behind(db, lab, fleet, alerts):
    delivery = _pending_delivery(db)
    first = _claim(db)
    _expire(db, delivery)
    second = _claim(db)
    # The first worker had staged its channel record when it learned its claim
    # was gone: the record is discarded with the failed update.
    stray = alert_service.queue_delivery(
        db,
        db.query(AlertConfig).filter_by(name="pra461-primary").one(),
        changes_svc.EVENT_EXPOSURE,
        "t",
        "m",
        commit=False,
    )
    assert stray.id is not None
    assert (
        notice_svc._finish(  # pylint: disable=protected-access
            db, delivery.id, first[3], alert_history_id=stray.id
        )
        is False
    )
    assert db.query(AlertHistory).count() == 0
    # A worker that arrives late gets nothing done at all.
    outcome = notice_svc._deliver_one(  # pylint: disable=protected-access
        db, first[0], first[1], first[2], first[3]
    )
    assert outcome == "lost" and alerts == [] and db.query(AlertHistory).count() == 0
    done = notice_svc._deliver_one(  # pylint: disable=protected-access
        db, second[0], second[1], second[2], second[3]
    )
    assert done == "handed_off" and len(alerts) == 1


def test_a_late_sender_cannot_send_once_its_claim_was_taken_over(
    db, lab, fleet, alerts, monkeypatch
):
    delivery = _pending_delivery(db)
    owner_a = _claim(db)
    real_begin = notice_svc._begin_send  # pylint: disable=protected-access
    taken = {}

    def interleaved(session, delivery_id, token, history_id):
        # A stalls just before its send. Its lease runs out; B takes the delivery
        # over and carries it all the way to the end.
        if not taken:
            taken["started"] = True
            _expire(session, delivery)
            owner_b = _claim(session)
            taken["b"] = notice_svc._deliver_one(  # pylint: disable=protected-access
                session, *owner_b[:3], owner_b[3]
            )
        return real_begin(session, delivery_id, token, history_id)

    monkeypatch.setattr(notice_svc, "_begin_send", interleaved)
    outcome = notice_svc._deliver_one(  # pylint: disable=protected-access
        db, *owner_a[:3], owner_a[3]
    )
    assert taken["b"] == "handed_off" and outcome == "lost"
    assert len(alerts) == 1 and db.query(AlertHistory).count() == 1
    db.expire_all()
    assert db.get(OperatorNoticeDelivery, delivery.id).state == "handed_off"


def test_a_late_finisher_cannot_overwrite_the_owner_who_took_over(
    db, lab, fleet, alerts, monkeypatch
):
    delivery = _pending_delivery(db)
    owner_a = _claim(db)
    real_attempt = alert_service.attempt_delivery
    taken = {}

    def interleaved(session, row, config):
        # A sends, then stalls before it can record the result. B takes over,
        # finds the send already made, and records the hand-off.
        real_attempt(session, row, config)
        if taken:
            return
        taken["started"] = True
        _expire(session, delivery)
        owner_b = _claim(session)
        taken["b"] = notice_svc._deliver_one(  # pylint: disable=protected-access
            session, *owner_b[:3], owner_b[3]
        )

    monkeypatch.setattr(notice_svc, "attempt_delivery", interleaved)
    outcome = notice_svc._deliver_one(  # pylint: disable=protected-access
        db, *owner_a[:3], owner_a[3]
    )
    assert taken["b"] == "handed_off" and outcome == "lost"
    assert len(alerts) == 1 and db.query(AlertHistory).count() == 1
    db.expire_all()
    assert db.get(OperatorNoticeDelivery, delivery.id).state == "handed_off"


def test_a_worker_that_died_mid_send_hands_the_unknown_outcome_to_the_channel_retry(
    db, lab, fleet, alerts
):
    delivery = _pending_delivery(db)
    owner = _claim(db)
    # The worker recorded that its send had started, then died: no result.
    config = db.query(AlertConfig).filter_by(name="pra461-primary").one()
    row = alert_service.queue_delivery(db, config, changes_svc.EVENT_EXPOSURE, "t", "m")
    row.last_attempted_at = datetime.utcnow() - notice_svc.CLAIM_LEASE * 2
    delivery.alert_history_id = row.id
    db.commit()
    _expire(db, delivery)
    notice_svc.deliver_pending_alerts(db)
    db.expire_all()
    row = db.get(AlertHistory, row.id)
    # Nothing was sent from here, and nothing was assumed: the channel's own
    # retry decides, once.
    assert alerts == [] and row.status == "failed" and row.next_retry_at is not None
    assert db.get(OperatorNoticeDelivery, delivery.id).state == "handed_off"
    assert alert_service.retry_pending_deliveries(db) == 1
    assert len(alerts) == 1
    assert owner[0] == delivery.id


def test_a_worker_that_died_after_sending_does_not_cause_a_second_send(
    db, lab, fleet, admin_user, alerts
):
    changes_svc.dispatch_notices(db, now=_later())
    assert len(alerts) == 2
    # Each delivery was sent and recorded on its channel, but its worker died
    # before marking the hand-off: the claim is left open and later expires.
    db.query(OperatorNoticeDelivery).update(
        {
            "state": "in_flight",
            "claimed_at": datetime.utcnow() - notice_svc.CLAIM_LEASE * 2,
        },
        synchronize_session=False,
    )
    db.commit()
    notice_svc.deliver_pending_alerts(db)
    assert len(alerts) == 2
    assert {d.state for d in _deliveries(db)} == {"handed_off"}
    assert db.query(AlertHistory).count() == 2


def test_a_channel_scoped_to_a_group_never_gets_a_fleet_notice(db, lab, fleet, alerts):
    from app.db.models import SmartGroup

    group = SmartGroup(name="pra461-group", description="t", rule_json="{}")
    db.add(group)
    db.flush()
    scoped = pra461_channels.add_channel(db, "scoped")
    scoped.scope_smart_group_id = group.id
    db.commit()
    changes_svc.dispatch_notices(db, now=_later())
    assert alerts.to("scoped") == [] and len(alerts.to("primary")) == 2
    assert all(d.alert_config_id != scoped.id for d in _deliveries(db))


def test_a_disabled_channel_is_never_sent_to(db, lab, fleet, alerts):
    config = db.query(AlertConfig).filter_by(name="pra461-primary").one()
    config.enabled = False
    db.commit()
    changes_svc.dispatch_notices(db, now=_later())
    assert alerts == [] and _deliveries(db) == []


# -- concurrency --------------------------------------------------------------------------------


@pytest.fixture
def committed(test_engine):
    """A committed host and operators, removed afterwards, for tests that need
    several real connections."""
    Session = sessionmaker(bind=test_engine, expire_on_commit=False)
    setup = Session()
    distro = Distro(
        name="PRA461 concurrency",
        version="1",
        release_date=date(2022, 4, 21),
        end_of_life_date=date(2099, 4, 21),
    )
    group = Group(name="pra461 concurrency", description="t")
    cred = Credential(
        name="pra461-concurrency-cred",
        auth_method="password",
        username="root",
        vault_path="x",
    )
    setup.add_all([distro, group, cred])
    setup.flush()
    system = System(
        hostname="pra461-concurrent.example",
        ip_address="203.0.113.77",
        os_version="12",
        distro_id=distro.id,
        group_id=group.id,
        credentials_id=cred.id,
        status="Active",
        last_audited=datetime.utcnow(),
    )
    setup.add(system)
    setup.commit()
    ids = {
        "system": system.id,
        "distro": distro.id,
        "group": group.id,
        "cred": cred.id,
    }
    try:
        yield Session, ids
    finally:
        cleanup = Session()
        cleanup.query(Notification).filter(
            Notification.type.like("cve.%"),
            Notification.user_id.in_(
                cleanup.query(User.id).filter(User.username.like("pra461-%"))
            ),
        ).delete(synchronize_session=False)
        cleanup.query(OperatorNotice).filter(
            OperatorNotice.dedupe_key.like("cve:%")
        ).delete(synchronize_session=False)
        cleanup.query(AlertConfig).filter(AlertConfig.name.like("pra461-%")).delete(
            synchronize_session=False
        )
        cleanup.query(PatchCveTransition).filter_by(system_id=ids["system"]).delete()
        cleanup.query(AccessGrant).filter_by(system_id=ids["system"]).delete()
        cleanup.query(FleetRole).filter_by(name="pra461-conc-role").delete()
        cleanup.query(User).filter(User.username.like("pra461-%")).delete(
            synchronize_session=False
        )
        cleanup.query(System).filter_by(id=ids["system"]).delete()
        cleanup.query(Distro).filter_by(id=ids["distro"]).delete()
        cleanup.query(Group).filter_by(id=ids["group"]).delete()
        cleanup.query(Credential).filter_by(id=ids["cred"]).delete()
        cleanup.commit()
        cleanup.close()
        setup.close()


def _synthetic(cve, version):
    return {
        "cve_id": cve,
        "finding_key": cve,
        "verdict": "confirmed_affected",
        "package": {"name": "curl", "arch": None},
        "vendor": {"fixed_version": version, "source_advisory_id": "DSA-x"},
        "backport_released": False,
        "remediation": {"status": "none"},
    }


def _in_threads(count, work):
    errors = []
    barrier = threading.Barrier(count)

    def run(index):
        try:
            barrier.wait()
            work(index)
        except Exception as exc:  # pylint: disable=broad-except
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []


def test_simultaneous_observations_of_one_host_write_each_change_once(committed):
    Session, ids = committed
    now = datetime.utcnow()
    written = []

    def observe(_):
        session = Session()
        try:
            count = changes_svc.record_host(
                session,
                ids["system"],
                [_synthetic("CVE-2099-0461", "1.2-3")],
                {},
                {},
                set(),
                now,
            )
            session.commit()
            written.append(count)
        finally:
            session.close()

    _in_threads(8, observe)
    check = Session()
    try:
        rows = check.query(PatchCveTransition).filter_by(system_id=ids["system"]).all()
    finally:
        check.close()
    kinds = sorted(r.kind for r in rows)
    assert kinds == sorted(
        [
            changes_svc.KIND_BASELINE,
            changes_svc.KIND_EXPOSURE,
            changes_svc.KIND_VENDOR_FIX,
        ]
    )
    # Exactly one observation wrote the three rows; the rest wrote none.
    assert sum(written) == 3


def test_simultaneous_dispatchers_announce_each_change_once(committed):
    Session, ids = committed
    setup = Session()
    try:
        user = User(
            username="pra461-op",
            email="pra461-op@example.test",
            hashed_password="x",
            is_active=True,
        )
        role = FleetRole(
            name="pra461-conc-role",
            login_mode="per_user",
            allowed_actions_json="[]",
            os_groups_json="[]",
        )
        setup.add_all([user, role])
        setup.flush()
        setup.add(
            AccessGrant(
                user_id=user.id,
                system_id=ids["system"],
                fleet_role_id=role.id,
                login="pra461-op",
            )
        )
        changes_svc.record_host(
            setup,
            ids["system"],
            [_synthetic("CVE-2099-0462", "1.2-3")],
            {},
            {},
            set(),
            datetime.utcnow() - timedelta(hours=1),
        )
        setup.commit()
        user_id = user.id
    finally:
        setup.close()
    claimed = []

    def dispatch(_):
        session = Session()
        try:
            report = changes_svc.dispatch_notices(session)
            claimed.append(report["claimed"])
        finally:
            session.close()

    _in_threads(6, dispatch)
    check = Session()
    try:
        notes = (
            check.query(Notification)
            .filter(Notification.user_id == user_id, Notification.type.like("cve.%"))
            .all()
        )
    finally:
        check.close()
    assert sum(claimed) == 2  # exposure and vendor fix, claimed by one run
    assert sorted(n.type for n in notes) == [
        changes_svc.EVENT_EXPOSURE,
        changes_svc.EVENT_FIX_PUBLISHED,
    ]
    assert all(n.notice_id is not None for n in notes)


def _committed_notice(Session, key):
    setup = Session()
    try:
        notice = notice_svc.create_notice(
            setup,
            kind=notice_svc.KIND_CVE,
            event_type=changes_svc.EVENT_EXPOSURE,
            dedupe_key=f"cve:{key}",
            payload={
                "heading": "Exposure confirmed",
                "alert": {
                    "title": "Exposure confirmed",
                    "message": "CVE status changes were recorded.",
                    "severity": "warning",
                },
            },
            hosts=[],
        )
        setup.commit()
        return notice
    finally:
        setup.close()


def test_simultaneous_deliveries_send_each_notice_to_each_channel_once(
    committed, alerts
):
    Session, _ = committed
    setup = Session()
    try:
        for name in ("conc-a", "conc-b"):
            config = AlertConfig(
                name=f"pra461-{name}",
                alert_type="webhook",
                destination=pra461_channels.host_of(name),
                events=json.dumps(pra461_channels.EVENTS),
                enabled=True,
            )
            setup.add(config)
        setup.commit()
    finally:
        setup.close()
    for key in ("conc-one", "conc-two", "conc-three"):
        _committed_notice(Session, key)
    alerts.clear()

    def deliver(_):
        session = Session()
        try:
            notice_svc.deliver_pending_alerts(session)
        finally:
            session.close()

    _in_threads(8, deliver)
    check = Session()
    try:
        done = check.query(OperatorNoticeDelivery).all()
        histories = check.query(AlertHistory).count()
    finally:
        check.close()
    # Three notices over two channels: six deliveries, each posted exactly once,
    # however many workers raced for them.
    assert len(done) == 6 and {d.state for d in done} == {"handed_off"}
    assert {d.attempts for d in done} == {1}
    assert histories == 6
    assert len(alerts) == 6
    assert len(alerts.to("conc-a")) == 3 and len(alerts.to("conc-b")) == 3
    # Later passes by any worker send nothing.
    deliver(0)
    assert len(alerts) == 6


def _slow_channel(committed, alerts, monkeypatch, delay):
    Session, _ = committed
    setup = Session()
    try:
        setup.add(
            AlertConfig(
                name="pra461-slow",
                alert_type="webhook",
                destination=pra461_channels.host_of("slow"),
                events=json.dumps(pra461_channels.EVENTS),
                enabled=True,
            )
        )
        setup.commit()
    finally:
        setup.close()
    _committed_notice(Session, "slow")
    alerts.clear()
    started = threading.Event()
    record = alerts.post

    def slow(url, body, secret):
        started.set()
        time.sleep(delay)
        return record(url, body, secret)

    monkeypatch.setattr(alert_service, "_post", slow)
    return Session, started


def test_a_slow_channel_within_its_lease_is_sent_once(committed, alerts, monkeypatch):
    Session, started = _slow_channel(committed, alerts, monkeypatch, 1.0)
    result = {}

    def sender():
        session = Session()
        try:
            result["first"] = notice_svc.deliver_pending_alerts(session)
        finally:
            session.close()

    worker = threading.Thread(target=sender)
    worker.start()
    assert started.wait(10)
    # Another worker passes while the channel is still answering.
    other = Session()
    try:
        meanwhile = notice_svc.deliver_pending_alerts(other)
    finally:
        other.close()
    worker.join()
    assert meanwhile["handed_off"] == 0 and meanwhile["lost"] == 0
    assert result["first"]["handed_off"] == 1 and result["first"]["lost"] == 0
    assert len(alerts) == 1
    check = Session()
    try:
        assert [d.state for d in check.query(OperatorNoticeDelivery)] == ["handed_off"]
    finally:
        check.close()


def test_a_channel_slower_than_the_lease_is_still_sent_only_once(
    committed, alerts, monkeypatch
):
    monkeypatch.setattr(notice_svc, "CLAIM_LEASE", timedelta(seconds=0.3))
    Session, started = _slow_channel(committed, alerts, monkeypatch, 1.5)
    result = {}

    def sender():
        session = Session()
        try:
            result["first"] = notice_svc.deliver_pending_alerts(session)
        finally:
            session.close()

    worker = threading.Thread(target=sender)
    worker.start()
    assert started.wait(10)
    time.sleep(0.6)  # the first worker's lease has now run out
    other = Session()
    try:
        meanwhile = notice_svc.deliver_pending_alerts(other)
    finally:
        other.close()
    worker.join()
    # The second worker took the delivery over, saw the send already under way
    # and sent nothing; the first, whose claim was gone, recorded nothing.
    assert meanwhile["handed_off"] == 1
    assert result["first"]["lost"] == 1 and result["first"]["handed_off"] == 0
    assert len(alerts) == 1
    check = Session()
    try:
        assert alert_service.retry_pending_deliveries(check) == 0
        assert [d.state for d in check.query(OperatorNoticeDelivery)] == ["handed_off"]
        assert [h.status for h in check.query(AlertHistory)] == ["sent"]
    finally:
        check.close()
    assert len(alerts) == 1


# -- hosts that were already affected when history began ----------------------------------------


def test_now_counts_and_link_destinations_agree_with_hosts_baselined_as_affected(
    db, lab
):
    old, _ = _curl(db, lab, "baseline-old")
    compute(db, old)
    # This host arrived with its history: its facts are held silently.
    db.query(PatchCveTransition).filter_by(system_id=old.id).delete()
    db.flush()
    compute(db, old)
    assert _rows(db, old) == [] and _rows(db, old, baseline=True)
    new, _ = _curl(db, lab, "baseline-new")
    compute(db, new)
    item = changes_svc.changes(db, None)["items"][0]
    by_kind = {t["kind"]: t for t in item["transitions"]}
    exposure = by_kind[changes_svc.KIND_EXPOSURE]
    fix = by_kind[changes_svc.KIND_VENDOR_FIX]
    # One host went through the change since history began; both are affected now.
    assert exposure["hosts"] == 1 and fix["hosts"] == 1
    assert exposure["current_hosts"] == 2 and fix["current_hosts"] == 2
    assert item["current"]["hosts"] == 2 and item["current"]["affected_hosts"] == 2
    # The links open exactly the hosts counted as current.
    exposed = findings.cve_lookup(db, None, NOT_LISTED, verdict="confirmed_affected")
    with_fix = findings.cve_lookup(db, None, NOT_LISTED, fix="published")
    assert exposed["total"] == exposure["current_hosts"]
    assert with_fix["total"] == fix["current_hosts"]
    assert {i["system_id"] for i in exposed["items"]} == {old.id, new.id}
    # A host that only has baselined facts is not announced as a change.
    narrow = changes_svc.changes(db, {old.id})
    assert narrow["items"] == []


# -- a delivery whose last attempt was never finished -------------------------------------------


def _last_attempt(db, delivery):
    """The state a worker leaves behind when it dies on the final attempt: it
    holds the claim, every attempt is used, and its lease has run out."""
    db.query(OperatorNoticeDelivery).filter_by(id=delivery.id).update(
        {"attempts": notice_svc.MAX_ALERT_ATTEMPTS - 1}
    )
    db.commit()
    claimed = _claim(db)
    db.expire_all()
    spent = db.get(OperatorNoticeDelivery, delivery.id)
    assert spent.attempts == notice_svc.MAX_ALERT_ATTEMPTS
    _expire(db, delivery)
    return claimed


def _link_history(db, delivery, *, status="pending", attempted=False):
    config = db.query(AlertConfig).filter_by(name="pra461-primary").one()
    row = alert_service.queue_delivery(db, config, changes_svc.EVENT_EXPOSURE, "t", "m")
    row.status = status
    row.last_attempted_at = datetime.utcnow() if attempted else None
    db.query(OperatorNoticeDelivery).filter_by(id=delivery.id).update(
        {"alert_history_id": row.id}
    )
    db.commit()
    return row


def _state(db, model, row_id):
    db.expire_all()
    return db.get(model, row_id)


def test_a_final_attempt_that_never_started_ends_in_an_explicit_terminal_state(
    db, lab, fleet, alerts
):
    delivery = _pending_delivery(db)
    _last_attempt(db, delivery)
    report = notice_svc.deliver_pending_alerts(db)
    assert report["settled"] == 1 and report["handed_off"] == 0
    spent = _state(db, OperatorNoticeDelivery, delivery.id)
    assert spent.state == "abandoned" and spent.last_error
    # Nothing is worked or sent again, however often it is passed over.
    for _ in range(3):
        assert notice_svc.deliver_pending_alerts(db)["settled"] == 0
    assert alerts == [] and _state(db, OperatorNoticeDelivery, delivery.id).state == (
        "abandoned"
    )


def test_a_final_attempt_with_a_record_that_was_never_attempted_dead_letters_it(
    db, lab, fleet, alerts
):
    delivery = _pending_delivery(db)
    _last_attempt(db, delivery)
    row = _link_history(db, delivery)
    notice_svc.deliver_pending_alerts(db)
    assert _state(db, OperatorNoticeDelivery, delivery.id).state == "abandoned"
    left = _state(db, AlertHistory, row.id)
    # The record is explicit and visible, not left pending for ever, and the
    # channel's own retry does not send it behind anyone's back.
    assert left.status == "dead_letter" and left.next_retry_at is None
    assert alerts == [] and alert_service.retry_pending_deliveries(db) == 0


def test_a_final_attempt_whose_send_is_known_finalizes_without_sending_again(
    db, lab, fleet, alerts
):
    delivery = _pending_delivery(db)
    claimed = _claim(db)
    assert (
        notice_svc._deliver_one(  # pylint: disable=protected-access
            db, *claimed[:3], claimed[3]
        )
        == "handed_off"
    )
    assert len(alerts) == 1
    # The worker had sent, recorded the send, and died before it could finish.
    db.query(OperatorNoticeDelivery).filter_by(id=delivery.id).update(
        {
            "state": "in_flight",
            "attempts": notice_svc.MAX_ALERT_ATTEMPTS,
            "claim_token": "dead-worker",
        }
    )
    db.commit()
    _expire(db, delivery)
    report = notice_svc.deliver_pending_alerts(db)
    assert report["settled"] == 1
    assert _state(db, OperatorNoticeDelivery, delivery.id).state == "handed_off"
    assert len(alerts) == 1 and alert_service.retry_pending_deliveries(db) == 0
    assert [h.status for h in db.query(AlertHistory)] == ["sent"]


def test_a_final_attempt_with_an_unknown_outcome_enters_the_channel_retry_policy(
    db, lab, fleet, alerts
):
    delivery = _pending_delivery(db)
    _last_attempt(db, delivery)
    row = _link_history(db, delivery, attempted=True)
    notice_svc.deliver_pending_alerts(db)
    assert _state(db, OperatorNoticeDelivery, delivery.id).state == "handed_off"
    left = _state(db, AlertHistory, row.id)
    assert left.status == "failed" and left.next_retry_at is not None
    # Nothing was sent by the pass; the channel's own retry decides, once.
    assert alerts == []
    assert alert_service.retry_pending_deliveries(db) == 1 and len(alerts) == 1
    assert notice_svc.deliver_pending_alerts(db)["settled"] == 0


def test_a_final_attempt_that_fails_after_the_send_began_is_settled_not_assumed(
    db, lab, fleet, alerts, monkeypatch
):
    delivery = _pending_delivery(db)
    db.query(OperatorNoticeDelivery).filter_by(id=delivery.id).update(
        {"attempts": notice_svc.MAX_ALERT_ATTEMPTS - 1}
    )
    db.commit()

    def broken(session, row, config):
        raise RuntimeError("connection lost mid-send")

    monkeypatch.setattr(notice_svc, "attempt_delivery", broken)
    report = notice_svc.deliver_pending_alerts(db)
    assert report["failed"] == 1
    # The send had begun, so what came of it is unknown: handed to the retry
    # policy, not abandoned and not forgotten.
    assert _state(db, OperatorNoticeDelivery, delivery.id).state == "handed_off"
    (row,) = db.query(AlertHistory).all()
    assert row.status == "failed" and row.next_retry_at is not None
    assert alerts == []


def test_a_live_final_attempt_is_left_to_its_worker(db, lab, fleet, alerts):
    delivery = _pending_delivery(db)
    db.query(OperatorNoticeDelivery).filter_by(id=delivery.id).update(
        {"attempts": notice_svc.MAX_ALERT_ATTEMPTS - 1}
    )
    db.commit()
    claimed = _claim(db)
    assert notice_svc.deliver_pending_alerts(db)["settled"] == 0
    done = notice_svc._deliver_one(  # pylint: disable=protected-access
        db, *claimed[:3], claimed[3]
    )
    assert done == "handed_off" and len(alerts) == 1


def test_a_late_worker_cannot_act_once_its_final_attempt_was_settled(
    db, lab, fleet, alerts, monkeypatch
):
    delivery = _pending_delivery(db)
    db.query(OperatorNoticeDelivery).filter_by(id=delivery.id).update(
        {"attempts": notice_svc.MAX_ALERT_ATTEMPTS - 1}
    )
    db.commit()
    worker_a = _claim(db)
    real_begin = notice_svc._begin_send  # pylint: disable=protected-access
    settled = {}

    def interleaved(session, delivery_id, token, history_id):
        # A stalls between creating the channel record and starting its send.
        # Its lease runs out and the pass settles the delivery, which never began.
        if not settled:
            settled["report"] = True
            _expire(session, delivery)
            settled["by"] = notice_svc.deliver_pending_alerts(session)
        return real_begin(session, delivery_id, token, history_id)

    monkeypatch.setattr(notice_svc, "_begin_send", interleaved)
    outcome = notice_svc._deliver_one(  # pylint: disable=protected-access
        db, *worker_a[:3], worker_a[3]
    )
    assert settled["by"]["settled"] == 1 and outcome == "lost"
    assert alerts == []
    assert _state(db, OperatorNoticeDelivery, delivery.id).state == "abandoned"
    (row,) = db.query(AlertHistory).all()
    assert row.status == "dead_letter" and row.last_attempted_at is None


def test_a_late_worker_cannot_finish_over_a_settled_unknown_outcome(
    db, lab, fleet, alerts, monkeypatch
):
    delivery = _pending_delivery(db)
    db.query(OperatorNoticeDelivery).filter_by(id=delivery.id).update(
        {"attempts": notice_svc.MAX_ALERT_ATTEMPTS - 1}
    )
    db.commit()
    worker_a = _claim(db)
    real_attempt = alert_service.attempt_delivery
    settled = {}

    def interleaved(session, row, config):
        # A has begun its send when its lease runs out and the delivery is
        # settled as unknown; A's answer then arrives.
        if not settled:
            settled["on"] = True
            _expire(session, delivery)
            settled["by"] = notice_svc.deliver_pending_alerts(session)
        real_attempt(session, row, config)

    monkeypatch.setattr(notice_svc, "attempt_delivery", interleaved)
    outcome = notice_svc._deliver_one(  # pylint: disable=protected-access
        db, *worker_a[:3], worker_a[3]
    )
    assert settled["by"]["settled"] == 1 and outcome == "lost"
    spent = _state(db, OperatorNoticeDelivery, delivery.id)
    assert spent.state == "handed_off" and spent.claim_token != worker_a[3]
    # One send happened (A's, already on the wire) and the sweep has nothing
    # left to send for it once its answer was recorded.
    assert len(alerts) == 1
    assert [h.status for h in db.query(AlertHistory)] == ["sent"]
    assert alert_service.retry_pending_deliveries(db) == 0


# -- current state does not depend on history ----------------------------------------------------


def _without_history(db, host):
    """A host that was assessed before history existed: findings, no rows."""
    db.query(PatchCveTransition).filter_by(system_id=host.id).delete()
    db.flush()
    assert db.query(PatchCveTransition).filter_by(system_id=host.id).count() == 0


def test_current_counts_include_an_assessed_host_that_has_no_history_at_all(db, lab):
    legacy, _ = _curl(db, lab, "legacy-host")
    compute(db, legacy)
    _without_history(db, legacy)
    changed, _ = _curl(db, lab, "changed-host")
    compute(db, changed)
    item = changes_svc.changes(db, None)["items"][0]
    by_kind = {t["kind"]: t for t in item["transitions"]}
    exposure, fix = (
        by_kind[changes_svc.KIND_EXPOSURE],
        by_kind[changes_svc.KIND_VENDOR_FIX],
    )
    # History knows one host; the live findings know both.
    assert exposure["hosts"] == 1 and fix["hosts"] == 1
    assert exposure["current_hosts"] == 2 and fix["current_hosts"] == 2
    assert item["current"]["hosts"] == 2 and item["current"]["affected_hosts"] == 2
    # Every link opens exactly the hosts that are counted.
    for kind, view in (
        (changes_svc.KIND_EXPOSURE, {"verdict": "confirmed_affected"}),
        (changes_svc.KIND_VENDOR_FIX, {"fix": "published"}),
    ):
        opened = findings.cve_lookup(db, None, NOT_LISTED, **view)
        assert opened["total"] == by_kind[kind]["current_hosts"]
        assert {i["system_id"] for i in opened["items"]} == {legacy.id, changed.id}


def test_a_scoped_viewer_counts_only_their_own_live_hosts_without_history(db, lab):
    legacy, _ = _curl(db, lab, "legacy-scoped")
    compute(db, legacy)
    _without_history(db, legacy)
    changed, _ = _curl(db, lab, "changed-scoped")
    compute(db, changed)
    other, _ = _curl(db, lab, "other-scoped")
    compute(db, other)
    both = changes_svc.changes(db, {legacy.id, changed.id})["items"][0]
    exposure = _first(
        t for t in both["transitions"] if t["kind"] == changes_svc.KIND_EXPOSURE
    )
    assert exposure["hosts"] == 1 and exposure["current_hosts"] == 2
    assert both["current"]["hosts"] == 2
    # A viewer who holds only the host without history has no change to see, and
    # nothing about the other hosts is counted for the one who has.
    assert changes_svc.changes(db, {legacy.id})["items"] == []
    only = changes_svc.changes(db, {changed.id})["items"][0]
    assert only["current"]["hosts"] == 1


def test_history_stays_historical_while_the_current_count_follows_the_findings(db, lab):
    host, package = _curl(db, lab, "moves-on")
    compute(db, host)
    legacy, _ = _curl(db, lab, "legacy-moves")
    compute(db, legacy)
    _without_history(db, legacy)
    # Once the host has the fixed version, it is no longer affected now, although
    # it still went through the change; the host without history is.
    package.installed_version = FIXED
    db.flush()
    compute(db, host)
    item = changes_svc.changes(db, None)["items"][0]
    exposure = _first(
        t for t in item["transitions"] if t["kind"] == changes_svc.KIND_EXPOSURE
    )
    assert exposure["hosts"] == 1 and exposure["current_hosts"] == 1
    assert item["current"]["affected_hosts"] == 1
    opened = findings.cve_lookup(db, None, NOT_LISTED, verdict="confirmed_affected")
    assert {i["system_id"] for i in opened["items"]} == {legacy.id}


def test_notices_raised_in_order_are_sent_in_that_order(db, lab, fleet, alerts):
    for key in ("first", "second", "third", "fourth"):
        notice_svc.create_notice(
            db,
            kind=notice_svc.KIND_CVE,
            event_type=changes_svc.EVENT_EXPOSURE,
            dedupe_key=f"cve:order-{key}",
            payload={
                "heading": key,
                "alert": {"title": key, "message": "m", "severity": "info"},
            },
            hosts=[],
        )
    db.commit()
    notice_svc.deliver_pending_alerts(db)
    assert [a["title"] for a in alerts] == ["first", "second", "third", "fourth"]
