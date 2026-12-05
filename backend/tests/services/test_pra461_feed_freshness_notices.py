"""PRA-461 - operators are told once when an enabled advisory feed goes stale.

A feed that stops refreshing, with or without any run record, is announced once
for the outage, never again while it persists, and is followed by one recovery
notice when fresh data returns. A feed that is switched off, or held idle in
offline mode, raises nothing, and a source that was already stale when this was
deployed, or is still stale when offline mode ends, is announced once. Coverage
in each notice is the operator's own, matched by the canonical distribution and
release rule, and the stored notification names no count.
"""

from __future__ import annotations

import socket
import threading
from datetime import datetime, timedelta

import pytest
from sqlalchemy.orm import sessionmaker

from app.db.models import (
    AdvisoryFeedOutage,
    Notification,
    NotificationPreference,
    OperatorNotice,
    OperatorNoticeDelivery,
    PatchAdvisoryFeedSource,
)
from app.services import alert_service
from app.services import operator_notice_service as notice_svc
from app.services.advisory_feeds import freshness_notices as notices
from app.services.advisory_feeds import sync as feed_sync
from tests.helpers import pra461_channels
from tests.helpers.enrichment_lab import Lab
from tests.helpers.enrichment_publishers import load_kev

KEV = "cisa_kev"
DEBIAN = "debian_security"
UBUNTU = "ubuntu_usn"
REDHAT = "redhat_updateinfo"
T0 = datetime(2026, 11, 30, 0, 0, 0)


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    monkeypatch.setattr(feed_sync, "safe_emit", lambda **kw: None)


@pytest.fixture(autouse=True)
def alerts(db, monkeypatch):
    """No test sends to a real channel: the HTTP post is replaced by a recorder,
    and one external channel, ``primary``, subscribes to every event."""
    channels = pra461_channels.install(monkeypatch)
    pra461_channels.add_channel(db, "primary")
    return channels


def _enable(db, kind, *, interval=4, now=T0):
    feed_sync.configure_source(db, kind, enabled=True, interval_hours=interval, now=now)
    return feed_sync.get_source(db, kind)


def _go_stale(db, source, hours=9):
    return feed_sync.evaluate_freshness(db, source, now=T0 + timedelta(hours=hours))


def _feed_notes(db, user, event=None):
    query = db.query(Notification).filter(
        Notification.user_id == user.id, Notification.type.like("feed.%")
    )
    if event:
        query = query.filter(Notification.type == event)
    return query.order_by(Notification.id).all()


def _text(db, user, note):
    return notice_svc.project(db, user, [note])[note.id]


def _outages(db, kind):
    return (
        db.query(AdvisoryFeedOutage)
        .filter_by(source_kind=kind)
        .order_by(AdvisoryFeedOutage.id)
        .all()
    )


def test_a_feed_that_stops_refreshing_is_announced_once_for_the_outage(
    db, admin_user, alerts
):
    source = _enable(db, KEV)
    assert _go_stale(db, source) == "stale"
    # The watchdog, a status read and later checks see the same outage.
    for hours in (9.2, 12, 50, 400):
        now = T0 + timedelta(hours=hours)
        feed_sync.check_all_freshness(db, now=now)
        feed_sync.source_status(db, source, now=now)
        feed_sync.evaluate_freshness(db, source, now=now)
    notes = _feed_notes(db, admin_user)
    assert [n.type for n in notes] == [notices.EVENT_FEED_STALE]
    notice_svc.deliver_pending_alerts(db)
    assert len(alerts) == 1 and alerts[0]["event_type"] == notices.EVENT_FEED_STALE
    (outage,) = _outages(db, KEV)
    assert outage.notified_at is not None and outage.closed_at is None


def test_the_notice_names_the_source_last_success_coverage_and_next_action(
    db, lab_hosts, admin_user
):
    source = _enable(db, DEBIAN)
    source.last_success_at = T0 - timedelta(hours=1)
    source.freshness_state = "fresh"
    db.commit()
    feed_sync.evaluate_freshness(db, source, now=T0 + timedelta(hours=20))
    note = _feed_notes(db, admin_user)[0]
    title, message = _text(db, admin_user, note)
    assert "Debian security tracker" in title
    assert "2026-11-29 23:00 UTC" in message
    assert "2 hosts" in message  # the two Debian 12 hosts, not the others
    assert "Sync now" in message and "Patch advisories" in message
    assert note.severity == "warning"
    # What is stored carries no count: it is projected for the reader.
    assert "2" not in note.message and "hosts" not in note.message


def test_a_feed_that_never_succeeded_says_so(db, admin_user):
    source = _enable(db, KEV)
    _go_stale(db, source)
    assert "never" in _text(db, admin_user, _feed_notes(db, admin_user)[0])[1]


def test_one_recovery_notice_follows_when_fresh_data_returns(db, admin_user, alerts):
    source = _enable(db, KEV)
    _go_stale(db, source)
    result = feed_sync.run_import(db, KEV, load_kev())
    assert result.status == "success"
    db.refresh(source)
    assert feed_sync.derive_freshness(source, datetime.utcnow()) == "fresh"
    feed_sync.evaluate_freshness(db, source)
    feed_sync.check_all_freshness(db)
    notes = _feed_notes(db, admin_user)
    assert [n.type for n in notes] == [
        notices.EVENT_FEED_STALE,
        notices.EVENT_FEED_RECOVERED,
    ]
    assert notes[1].severity == "info"
    assert "Fresh data returned" in _text(db, admin_user, notes[1])[1]
    notice_svc.deliver_pending_alerts(db)
    assert [a["event_type"] for a in alerts] == [
        notices.EVENT_FEED_STALE,
        notices.EVENT_FEED_RECOVERED,
    ]
    (outage,) = _outages(db, KEV)
    assert outage.closed_by == "recovered"


def test_a_second_outage_is_announced_again(db, admin_user):
    source = _enable(db, KEV)
    _go_stale(db, source)
    feed_sync.run_import(db, KEV, load_kev())
    feed_sync.evaluate_freshness(db, source)
    later = datetime.utcnow() + timedelta(hours=100)
    assert feed_sync.evaluate_freshness(db, source, now=later) == "stale"
    assert [n.type for n in _feed_notes(db, admin_user)] == [
        notices.EVENT_FEED_STALE,
        notices.EVENT_FEED_RECOVERED,
        notices.EVENT_FEED_STALE,
    ]
    assert len(_outages(db, KEV)) == 2


def test_a_disabled_feed_raises_nothing_and_closes_a_pending_outage(db, admin_user):
    source = _enable(db, KEV)
    assert _go_stale(db, source) == "stale"
    assert len(_feed_notes(db, admin_user)) == 1
    feed_sync.configure_source(db, KEV, enabled=False, now=T0 + timedelta(hours=10))
    db.refresh(source)
    assert source.freshness_state == "disabled"
    feed_sync.check_all_freshness(db, now=T0 + timedelta(hours=500))
    assert len(_feed_notes(db, admin_user)) == 1  # no recovery, no new outage
    (outage,) = _outages(db, KEV)
    assert outage.closed_by == "disabled"
    # A feed that was never switched on is never stale.
    other = feed_sync.get_source(db, DEBIAN)
    assert feed_sync.evaluate_freshness(db, other, now=T0 + timedelta(days=90)) == (
        "disabled"
    )
    assert len(_feed_notes(db, admin_user)) == 1 and _outages(db, DEBIAN) == []


def test_offline_mode_holds_an_enabled_feed_idle_without_notices(
    db, admin_user, monkeypatch, alerts
):
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    source = _enable(db, KEV)
    assert _go_stale(db, source) == "stale"  # the state is still recorded
    assert _feed_notes(db, admin_user) == [] and alerts == []
    # Fresh data arriving by file import is not a recovery of an unannounced
    # outage, and nothing is announced while it is still offline.
    feed_sync.run_import(db, KEV, load_kev())
    feed_sync.evaluate_freshness(db, source)
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE")
    feed_sync.evaluate_freshness(db, source)
    assert _feed_notes(db, admin_user) == []
    assert [o.closed_by for o in _outages(db, KEV)] == ["offline"]


def test_an_announced_outage_restored_while_offline_closes_without_a_recovery(
    db, admin_user, monkeypatch
):
    source = _enable(db, KEV)
    _go_stale(db, source)
    assert len(_feed_notes(db, admin_user)) == 1
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    feed_sync.run_import(db, KEV, load_kev())
    feed_sync.evaluate_freshness(db, source)
    assert len(_feed_notes(db, admin_user)) == 1
    assert [o.closed_by for o in _outages(db, KEV)] == ["offline"]


def test_a_feed_still_stale_when_offline_mode_ends_is_announced_once(
    db, admin_user, monkeypatch
):
    monkeypatch.setenv("ADVISORY_FEEDS_OFFLINE", "1")
    source = _enable(db, KEV)
    _go_stale(db, source)
    feed_sync.check_all_freshness(db, now=T0 + timedelta(hours=30))
    assert _feed_notes(db, admin_user) == []
    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE")
    for hours in (31, 32, 60):
        feed_sync.check_all_freshness(db, now=T0 + timedelta(hours=hours))
    assert [n.type for n in _feed_notes(db, admin_user)] == [notices.EVENT_FEED_STALE]
    (outage,) = _outages(db, KEV)
    assert outage.notified_at is not None


def test_a_source_already_stale_at_deployment_is_announced_once(db, admin_user):
    # Its stale state was recorded before outages existed: there is no edge to
    # catch, only a state to reconcile.
    source = _enable(db, KEV)
    source.freshness_state = "stale"
    source.stale_since = T0 + timedelta(hours=5)
    db.commit()
    assert _outages(db, KEV) == []
    for hours in (9, 10, 100):
        feed_sync.check_all_freshness(db, now=T0 + timedelta(hours=hours))
    assert [n.type for n in _feed_notes(db, admin_user)] == [notices.EVENT_FEED_STALE]
    (outage,) = _outages(db, KEV)
    assert outage.started_at == T0 + timedelta(hours=5)


def test_an_operator_who_disabled_the_event_type_is_not_notified(db, admin_user):
    db.add(
        NotificationPreference(user_id=admin_user.id, disabled_types='["feed.stale"]')
    )
    db.flush()
    _go_stale(db, _enable(db, KEV))
    assert _feed_notes(db, admin_user) == []


def test_coverage_in_a_notice_is_the_operators_own_fleet(
    db, lab_hosts, admin_user, seed_roles
):
    from tests.services.test_pra461_cve_status_changes import _user

    debian_a, debian_b, ubuntu = lab_hosts[:3]
    one = _user(db, seed_roles, "feedone", grants=[debian_a])
    elsewhere = _user(db, seed_roles, "feedelsewhere", grants=[ubuntu])
    nowhere = _user(db, seed_roles, "feednowhere")
    source = _enable(db, DEBIAN)
    feed_sync.evaluate_freshness(db, source, now=T0 + timedelta(hours=60))
    assert "2 hosts" in _text(db, admin_user, _feed_notes(db, admin_user)[0])[1]
    assert "1 host " in _text(db, one, _feed_notes(db, one)[0])[1]
    # No host of theirs relies on this feed, so there is nothing to act on.
    assert _feed_notes(db, elsewhere) == [] and _feed_notes(db, nowhere) == []
    assert debian_b.id != debian_a.id


def test_a_revoked_grant_stops_showing_the_notice(db, lab_hosts, seed_roles):
    from app.db.models import AccessGrant
    from tests.services.test_pra461_cve_status_changes import _user

    debian_a = lab_hosts[0]
    user = _user(db, seed_roles, "feedrevoked", grants=[debian_a])
    feed_sync.evaluate_freshness(db, _enable(db, DEBIAN), now=T0 + timedelta(hours=60))
    note = _feed_notes(db, user)[0]
    assert _text(db, user, note) is not None
    db.query(AccessGrant).filter_by(user_id=user.id).delete()
    db.flush()
    assert _text(db, user, note) is None


def test_coverage_follows_the_canonical_distribution_and_release_rule(db, lab_hosts):
    debian_a, debian_b, ubuntu, ubuntu_old, rhel9, rocky9, rhel7 = lab_hosts
    cover = lambda kind: notices.covered_system_ids(  # noqa: E731
        db, feed_sync.get_source(db, kind)
    )
    # Debian 12 is bookworm and Ubuntu 22.04 is jammy; focal is not imported.
    assert cover(DEBIAN) == {debian_a.id, debian_b.id}
    assert cover(UBUNTU) == {ubuntu.id}
    # Red Hat advisories apply to rhel hosts on an imported major release, not to
    # a rebuild reporting another distribution, nor to an unimported release.
    assert cover(REDHAT) == {rhel9.id}
    # The enrichment feeds apply to every host.
    assert cover(KEV) == {h.id for h in lab_hosts}
    rhel9.status = "Decommissioned"
    db.flush()
    assert cover(REDHAT) == set()
    assert rocky9.id and rhel7.id and ubuntu_old.id


def test_an_alert_the_queue_refused_is_retried_and_the_notice_is_kept(
    db, admin_user, monkeypatch, alerts
):
    real = alert_service.attempt_delivery
    calls = []

    def flaky(session, row, config):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("queue unavailable")
        real(session, row, config)

    monkeypatch.setattr(notice_svc, "attempt_delivery", flaky)
    source = _enable(db, KEV)
    _go_stale(db, source)
    assert len(_feed_notes(db, admin_user)) == 1
    notice_svc.deliver_pending_alerts(db)
    (delivery,) = db.query(OperatorNoticeDelivery).all()
    assert delivery.state == "pending" and delivery.attempts == 1
    assert delivery.last_error and alerts == []
    notice_svc.deliver_pending_alerts(db)
    db.refresh(delivery)
    # The first try died after it began sending, so the outcome is unknown: the
    # channel's own retry, not this pass, decides, and sends it once.
    assert delivery.state == "handed_off" and delivery.attempts == 2
    assert alerts == []
    assert alert_service.retry_pending_deliveries(db) == 1
    assert len(alerts) == 1
    db.refresh(source)
    assert source.freshness_state == "stale"


def _held(db):
    """The source as another worker read it earlier: a detached copy that keeps
    the state it was loaded in while the row moves on."""
    held = feed_sync.get_source(db, KEV)
    db.expunge(held)
    return held


def _stale_announced(db, admin_user):
    source = _enable(db, KEV)
    _go_stale(db, source)
    assert len(_feed_notes(db, admin_user, notices.EVENT_FEED_STALE)) == 1
    return source


def test_a_stale_reading_taken_before_a_recovery_does_not_reopen_the_outage(
    db, admin_user
):
    source = _stale_announced(db, admin_user)
    # Another worker loaded the source while it was stale...
    held = _held(db)
    assert held.freshness_state == "stale"
    # ...and meanwhile a refresh succeeded and was evaluated.
    source = feed_sync.get_source(db, KEV)
    source.last_success_at = T0 + timedelta(hours=9)
    db.flush()
    feed_sync.evaluate_freshness(db, source, now=T0 + timedelta(hours=9))
    assert len(_feed_notes(db, admin_user, notices.EVENT_FEED_RECOVERED)) == 1
    # The late worker still holds the stale reading. It must judge the row as it
    # is now, not announce a second outage over the recovery.
    assert (
        feed_sync.evaluate_freshness(db, held, now=T0 + timedelta(hours=10)) == "fresh"
    )
    assert len(_feed_notes(db, admin_user, notices.EVENT_FEED_STALE)) == 1
    assert [o.closed_by for o in _outages(db, KEV)] == ["recovered"]


def test_a_stale_reading_taken_before_the_feed_was_disabled_raises_nothing(
    db, admin_user
):
    _stale_announced(db, admin_user)
    held = _held(db)
    feed_sync.configure_source(db, KEV, enabled=False, interval_hours=4, now=T0)
    assert feed_sync.get_source(db, KEV).freshness_state == "disabled"
    assert (
        feed_sync.evaluate_freshness(db, held, now=T0 + timedelta(hours=12))
        == "disabled"
    )
    assert len(_feed_notes(db, admin_user, notices.EVENT_FEED_STALE)) == 1
    assert [o.closed_by for o in _outages(db, KEV)] == ["disabled"]
    assert _feed_notes(db, admin_user, notices.EVENT_FEED_RECOVERED) == []


def test_a_fresh_reading_taken_before_the_feed_went_stale_is_corrected(db, admin_user):
    source = _enable(db, KEV)
    source.last_success_at = T0
    db.flush()
    feed_sync.evaluate_freshness(db, source, now=T0 + timedelta(hours=1))
    held = _held(db)
    assert held.freshness_state == "fresh"
    source = feed_sync.get_source(db, KEV)
    _go_stale(db, source, hours=20)
    # The late worker's own evaluation, far past the deadline, agrees with the
    # recorded outage and adds nothing.
    assert (
        feed_sync.evaluate_freshness(db, held, now=T0 + timedelta(hours=21)) == "stale"
    )
    assert len(_feed_notes(db, admin_user, notices.EVENT_FEED_STALE)) == 1
    assert len(_outages(db, KEV)) == 1


def _extend(db, hours=24, at=9):
    """Lengthen the refresh interval, which moves the deadline."""
    return feed_sync.configure_source(
        db, KEV, enabled=True, interval_hours=hours, now=T0 + timedelta(hours=at)
    )


def test_a_longer_interval_is_not_fresh_data_returning(db, admin_user):
    source = _stale_announced(db, admin_user)
    assert source.last_success_at is None
    _extend(db)
    source = feed_sync.get_source(db, KEV)
    # The source is no longer past its deadline, but nothing has succeeded.
    assert source.freshness_state == "never" and source.last_success_at is None
    assert _feed_notes(db, admin_user, notices.EVENT_FEED_RECOVERED) == []
    (outage,) = _outages(db, KEV)
    assert outage.closed_at is None
    # Later checks add nothing either.
    feed_sync.evaluate_freshness(db, source, now=T0 + timedelta(hours=12))
    assert _feed_notes(db, admin_user, notices.EVENT_FEED_RECOVERED) == []
    assert [o.closed_at for o in _outages(db, KEV)] == [None]


def test_recovery_follows_only_a_success_newer_than_the_outage_began_with(
    db, admin_user
):
    source = _stale_announced(db, admin_user)
    _extend(db)
    source = feed_sync.get_source(db, KEV)
    assert _feed_notes(db, admin_user, notices.EVENT_FEED_RECOVERED) == []
    # The feed then really refreshes.
    source.last_success_at = T0 + timedelta(hours=11)
    db.flush()
    feed_sync.evaluate_freshness(db, source, now=T0 + timedelta(hours=11))
    recovered = _feed_notes(db, admin_user, notices.EVENT_FEED_RECOVERED)
    assert len(recovered) == 1
    assert [o.closed_by for o in _outages(db, KEV)] == ["recovered"]
    assert "Fresh data returned" in _text(db, admin_user, recovered[0])[1]


def test_a_source_that_went_stale_again_after_a_longer_interval_is_one_outage(
    db, admin_user
):
    source = _stale_announced(db, admin_user)
    _extend(db)
    source = feed_sync.get_source(db, KEV)
    # Past the new deadline it is stale again, with no refresh in between: the
    # same outage, already announced, so nothing more is said.
    feed_sync.evaluate_freshness(db, source, now=T0 + timedelta(hours=60))
    assert source.freshness_state == "stale"
    assert len(_feed_notes(db, admin_user, notices.EVENT_FEED_STALE)) == 1
    assert _feed_notes(db, admin_user, notices.EVENT_FEED_RECOVERED) == []
    assert len(_outages(db, KEV)) == 1


def test_an_outage_after_an_earlier_success_needs_a_later_one_to_recover(
    db, admin_user
):
    source = _enable(db, KEV)
    source.last_success_at = T0 + timedelta(hours=1)
    db.flush()
    _go_stale(db, source, hours=20)
    assert len(_feed_notes(db, admin_user, notices.EVENT_FEED_STALE)) == 1
    (outage,) = _outages(db, KEV)
    assert outage.last_success_at == T0 + timedelta(hours=1)
    _extend(db, hours=48, at=20)
    source = feed_sync.get_source(db, KEV)
    assert source.freshness_state == "fresh"
    assert _feed_notes(db, admin_user, notices.EVENT_FEED_RECOVERED) == []
    # A success no newer than the one the outage began with is not new data.
    source.last_success_at = T0 + timedelta(hours=1)
    db.flush()
    feed_sync.evaluate_freshness(db, source, now=T0 + timedelta(hours=21))
    assert _feed_notes(db, admin_user, notices.EVENT_FEED_RECOVERED) == []
    source.last_success_at = T0 + timedelta(hours=22)
    db.flush()
    feed_sync.evaluate_freshness(db, source, now=T0 + timedelta(hours=22))
    assert len(_feed_notes(db, admin_user, notices.EVENT_FEED_RECOVERED)) == 1


def test_switching_the_feed_off_still_ends_an_outage_kept_open_by_a_longer_interval(
    db, admin_user
):
    _stale_announced(db, admin_user)
    _extend(db)
    feed_sync.configure_source(
        db, KEV, enabled=False, interval_hours=24, now=T0 + timedelta(hours=12)
    )
    assert [o.closed_by for o in _outages(db, KEV)] == ["disabled"]
    assert _feed_notes(db, admin_user, notices.EVENT_FEED_RECOVERED) == []


def test_a_failure_while_announcing_is_retried_by_the_next_check(
    db, admin_user, monkeypatch
):
    real = notices._announce  # pylint: disable=protected-access
    calls = []

    def flaky(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("database hiccup")
        return real(*args, **kwargs)

    monkeypatch.setattr(notices, "_announce", flaky)
    source = _enable(db, KEV)
    assert _go_stale(db, source) == "stale"
    assert _feed_notes(db, admin_user) == []
    (outage,) = _outages(db, KEV)
    assert outage.notified_at is None  # the claim was rolled back with the notice
    feed_sync.check_all_freshness(db, now=T0 + timedelta(hours=10))
    assert [n.type for n in _feed_notes(db, admin_user)] == [notices.EVENT_FEED_STALE]


def test_opposite_freshness_changes_at_once_leave_one_consistent_record(
    test_engine, monkeypatch
):
    monkeypatch.setattr(
        notice_svc, "scoped_system_ids", lambda db, user, now=None: None
    )
    Session = sessionmaker(bind=test_engine, expire_on_commit=False)
    from app.db.models import User

    setup = Session()
    user = User(
        username="pra461-feed-opposite",
        email="pra461-feed-opposite@example.test",
        hashed_password="x",
        is_active=True,
    )
    setup.add(user)
    setup.commit()
    user_id = user.id
    errors = []
    try:
        for _ in range(6):
            feed_sync.configure_source(
                setup, KEV, enabled=True, interval_hours=4, now=T0
            )
            barrier = threading.Barrier(5)
            at = T0 + timedelta(hours=9)

            def stale(start, moment):
                session = Session()
                try:
                    source = feed_sync.get_source(session, KEV)
                    start.wait()
                    feed_sync.evaluate_freshness(session, source, now=moment)
                except Exception as exc:  # pylint: disable=broad-except
                    errors.append(exc)
                finally:
                    session.close()

            def recover(start, moment):
                session = Session()
                try:
                    source = feed_sync.get_source(session, KEV)
                    start.wait()
                    source.last_success_at = moment
                    session.commit()
                    feed_sync.evaluate_freshness(session, source, now=moment)
                except Exception as exc:  # pylint: disable=broad-except
                    errors.append(exc)
                finally:
                    session.close()

            threads = [
                threading.Thread(target=target, args=(barrier, at))
                for target in (stale, stale, stale, stale, recover)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            check = Session()
            try:
                source = feed_sync.get_source(check, KEV)
                counts = {
                    event: check.query(Notification)
                    .filter(Notification.user_id == user_id, Notification.type == event)
                    .count()
                    for event in (
                        notices.EVENT_FEED_STALE,
                        notices.EVENT_FEED_RECOVERED,
                    )
                }
                open_outages = (
                    check.query(AdvisoryFeedOutage)
                    .filter_by(source_kind=KEV, closed_at=None)
                    .count()
                )
            finally:
                check.close()
            # The data is fresh, so whichever order they ran in: nothing is left
            # open, and every announced outage was recovered exactly once.
            assert errors == []
            assert source.freshness_state == "fresh" and open_outages == 0
            assert (
                counts[notices.EVENT_FEED_STALE] == counts[notices.EVENT_FEED_RECOVERED]
            )
            assert counts[notices.EVENT_FEED_STALE] <= 1
            cleanup = Session()
            cleanup.query(Notification).filter(
                Notification.type.like("feed.%"), Notification.user_id == user_id
            ).delete(synchronize_session=False)
            cleanup.query(OperatorNotice).filter(
                OperatorNotice.dedupe_key.like("feed:%")
            ).delete(synchronize_session=False)
            cleanup.query(AdvisoryFeedOutage).filter_by(source_kind=KEV).delete()
            cleanup.query(PatchAdvisoryFeedSource).filter_by(source_kind=KEV).delete()
            cleanup.commit()
            cleanup.close()
    finally:
        cleanup = Session()
        cleanup.query(User).filter_by(id=user_id).delete()
        cleanup.commit()
        cleanup.close()
        setup.close()


def test_simultaneous_watchdogs_announce_an_outage_once(test_engine, monkeypatch):
    # The operator is tenant-wide; their scope is not what is under test.
    monkeypatch.setattr(
        notice_svc, "scoped_system_ids", lambda db, user, now=None: None
    )
    Session = sessionmaker(bind=test_engine, expire_on_commit=False)
    setup = Session()
    # Committed, so each thread's own connection sees the same source.
    from app.db.models import User

    user = User(
        username="pra461-feed-op",
        email="pra461-feed-op@example.test",
        hashed_password="x",
        is_active=True,
    )
    setup.add(user)
    setup.commit()
    user_id = user.id
    feed_sync.configure_source(setup, KEV, enabled=True, interval_hours=4, now=T0)
    barrier = threading.Barrier(6)
    errors = []

    def watchdog():
        session = Session()
        try:
            barrier.wait()
            source = feed_sync.get_source(session, KEV)
            feed_sync.evaluate_freshness(session, source, now=T0 + timedelta(hours=9))
        except Exception as exc:  # pylint: disable=broad-except
            errors.append(exc)
        finally:
            session.close()

    try:
        threads = [threading.Thread(target=watchdog) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        check = Session()
        try:
            stale = (
                check.query(Notification)
                .filter(
                    Notification.user_id == user_id,
                    Notification.type == notices.EVENT_FEED_STALE,
                )
                .count()
            )
            outages = check.query(AdvisoryFeedOutage).filter_by(source_kind=KEV).count()
        finally:
            check.close()
        assert errors == [] and stale == 1 and outages == 1
    finally:
        cleanup = Session()
        cleanup.query(Notification).filter(
            Notification.type.like("feed.%"), Notification.user_id == user_id
        ).delete(synchronize_session=False)
        cleanup.query(OperatorNotice).filter(
            OperatorNotice.dedupe_key.like("feed:%")
        ).delete(synchronize_session=False)
        cleanup.query(AdvisoryFeedOutage).filter_by(source_kind=KEV).delete()
        cleanup.query(PatchAdvisoryFeedSource).filter_by(source_kind=KEV).delete()
        cleanup.query(User).filter_by(id=user_id).delete()
        cleanup.commit()
        cleanup.close()
        setup.close()


@pytest.fixture
def lab_hosts(db, seed_distro):
    lab = Lab(db, seed_distro)
    return (
        lab.host("deb-a", "debian", "12"),
        lab.host("deb-b", "debian", "12"),
        lab.host("ubu-a", "ubuntu", "22.04"),
        lab.host("ubu-old", "ubuntu", "20.04"),
        lab.host("rhel-9", "rhel", "9.4"),
        lab.host("rocky-9", "rocky", "9.4"),
        lab.host("rhel-7", "rhel", "7.9"),
    )
