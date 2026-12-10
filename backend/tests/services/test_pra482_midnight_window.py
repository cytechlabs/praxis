"""PRA-482: a window ending at 24:00 UTC closes at the next UTC midnight.

The public maintenance-window API accepts ``end_time`` ``24:00``. The
remediation window decision must evaluate it by calendar arithmetic instead of
raising, and keep ordinary, overnight, exclusive-boundary and next-opening
behavior unchanged.

Reference dates (2026): June 1 is a Monday.
"""

import json
from datetime import datetime

import pytest

from app.db.models import MaintenanceWindow
from app.services import patch_policy_service
from app.services import patch_remediation_service as rem

EVERY_DAY = list(range(7))


def _utc(day, hour=0, minute=0, month=6):
    return datetime(2026, month, day, hour, minute)


@pytest.fixture
def make_window(db, admin_user):
    def _make(days=None, start="22:00", end="24:00", enabled=True, **extra):
        schedule = {
            "day_of_week": EVERY_DAY if days is None else days,
            "start_time": start,
            "end_time": end,
            **extra,
        }
        row = MaintenanceWindow(
            name="pra482-window",
            target_type="all",
            target_id=None,
            schedule=json.dumps(schedule),
            enabled=enabled,
            created_by=admin_user.id,
        )
        db.add(row)
        db.flush()
        return row

    return _make


def _decide(db, window, instant):
    return rem.window_decision(db, window.id, now=instant)


def test_open_before_midnight_closes_at_next_midnight(db, make_window):
    out = _decide(db, make_window(), _utc(1, 23, 59))
    assert out["state"] == "open"
    assert out["closes_at"] == "2026-06-02T00:00:00Z"


def test_open_at_start_boundary_is_inclusive(db, make_window):
    out = _decide(db, make_window(), _utc(1, 22, 0))
    assert out["state"] == "open"
    assert out["closes_at"] == "2026-06-02T00:00:00Z"


def test_closed_just_before_start_reports_next_opening(db, make_window):
    out = _decide(db, make_window(), _utc(1, 21, 59))
    assert out["state"] == "closed"
    assert out["next_open_at"] == "2026-06-01T22:00:00Z"


def test_end_is_exclusive_at_midnight(db, make_window):
    out = _decide(db, make_window(days=[0]), _utc(2, 0, 0))
    assert out["state"] == "closed"
    # Monday-only window: the next opening is the following Monday evening.
    assert out["next_open_at"] == "2026-06-08T22:00:00Z"


def test_recurring_window_reopens_the_next_evening(db, make_window):
    window = make_window()
    closed = _decide(db, window, _utc(2, 0, 0))
    assert closed["state"] == "closed"
    assert closed["next_open_at"] == "2026-06-02T22:00:00Z"
    assert _decide(db, window, _utc(2, 22, 0))["state"] == "open"


def test_day_of_week_is_respected_on_the_closing_day(db, make_window):
    window = make_window(days=[0])  # Monday only
    assert _decide(db, window, _utc(2, 23, 0))["state"] == "closed"  # Tuesday
    assert _decide(db, window, _utc(1, 23, 0))["state"] == "open"  # Monday


def test_month_and_year_end_close_on_the_next_calendar_day(db, make_window):
    window = make_window()
    out = _decide(db, window, datetime(2026, 12, 31, 23, 30))
    assert out["closes_at"] == "2027-01-01T00:00:00Z"
    out = _decide(db, window, datetime(2026, 2, 28, 23, 30))
    assert out["closes_at"] == "2026-03-01T00:00:00Z"


def test_full_day_window_is_open_all_day_and_closes_at_midnight(db, make_window):
    window = make_window(start="00:00", end="24:00")
    out = _decide(db, window, _utc(1, 0, 0))
    assert out["state"] == "open"
    assert out["closes_at"] == "2026-06-02T00:00:00Z"


def test_ordinary_window_boundaries_are_unchanged(db, make_window):
    window = make_window(start="02:00", end="04:00")
    out = _decide(db, window, _utc(1, 3, 0))
    assert (out["state"], out["closes_at"]) == ("open", "2026-06-01T04:00:00Z")
    assert _decide(db, window, _utc(1, 4, 0))["state"] == "closed"
    assert _decide(db, window, _utc(1, 1, 59))["state"] == "closed"


def test_overnight_window_boundaries_are_unchanged(db, make_window):
    window = make_window(days=[0], start="22:00", end="02:00")
    out = _decide(db, window, _utc(1, 23, 0))
    assert (out["state"], out["closes_at"]) == ("open", "2026-06-02T02:00:00Z")
    out = _decide(db, window, _utc(2, 1, 59))
    assert (out["state"], out["closes_at"]) == ("open", "2026-06-02T02:00:00Z")
    assert _decide(db, window, _utc(2, 2, 0))["state"] == "closed"


@pytest.mark.parametrize("end", ["24:01", "25:00", "12:75", "x", ""])
def test_unsupported_end_time_is_unusable_not_a_crash(db, make_window, end):
    out = _decide(db, make_window(end=end), _utc(1, 23, 0))
    assert out["state"] == "unusable"
    assert out["usable"] is False


def test_non_utc_timezone_and_disabled_window_stay_unusable(db, make_window):
    zoned = make_window(timezone="America/New_York")
    assert _decide(db, zoned, _utc(1, 23, 0))["state"] == "unusable"
    off = make_window(enabled=False)
    assert _decide(db, off, _utc(1, 23, 0))["state"] == "disabled"


def test_bound_window_updated_to_end_of_day_is_evaluated(db, make_window, admin_user):
    """A window bound to a policy, then edited through the public update path
    to end at 24:00, is evaluated rather than raising."""
    window = make_window(start="22:00", end="23:00")
    policy = patch_policy_service.create_policy(
        db,
        actor_user_id=admin_user.id,
        slug="pra482-bound",
        name="pra482 bound",
        scope_kind="security_only",
        maintenance_window_id=window.id,
    )
    schedule = json.loads(window.schedule)
    schedule["end_time"] = "24:00"
    window.schedule = json.dumps(schedule)
    db.flush()
    out = _decide(db, window, _utc(1, 23, 30))
    assert policy.maintenance_window_id == window.id
    assert out["state"] == "open"
    assert out["closes_at"] == "2026-06-02T00:00:00Z"


def _bind(db, admin_user, window, slug):
    return patch_policy_service.create_policy(
        db,
        actor_user_id=admin_user.id,
        slug=slug,
        name=slug,
        scope_kind="security_only",
        maintenance_window_id=window.id,
    )


def test_binding_accepts_a_window_that_already_ends_at_24(db, make_window, admin_user):
    window = make_window(start="22:00", end="24:00")
    policy = _bind(db, admin_user, window, "pra482-bind-24")
    assert policy.maintenance_window_id == window.id
    assert _decide(db, window, _utc(1, 23, 0))["state"] == "open"


def test_reboot_window_binding_accepts_end_of_day(db, make_window, admin_user):
    window = make_window(start="22:00", end="24:00")
    policy = patch_policy_service.create_policy(
        db,
        actor_user_id=admin_user.id,
        slug="pra482-reboot-24",
        name="pra482 reboot 24",
        scope_kind="security_only",
        reboot_window_id=window.id,
    )
    assert policy.reboot_window_id == window.id


@pytest.mark.parametrize(
    "start,end",
    [
        ("24:00", "23:00"),  # 24:00 is never a start
        ("22:00", "24:01"),
        ("22:00", "24:30"),
        ("22:00", "25:00"),
        ("22:00", "12:75"),
        ("22:00", "-1:00"),
        ("22:00", "x"),
        ("22:00", ""),
    ],
)
def test_binding_still_rejects_invalid_times(db, make_window, admin_user, start, end):
    window = make_window(start=start, end=end)
    with pytest.raises(patch_policy_service.PatchPolicyError, match="malformed"):
        _bind(db, admin_user, window, "pra482-invalid")


def test_binding_still_rejects_start_24_even_with_end_24(db, make_window, admin_user):
    window = make_window(start="24:00", end="24:00")
    with pytest.raises(patch_policy_service.PatchPolicyError, match="malformed"):
        _bind(db, admin_user, window, "pra482-start-24")


def _put_schedule(client, window_id, end):
    return client.put(
        f"/maintenance-windows/{window_id}",
        json={
            "schedule": {
                "day_of_week": EVERY_DAY,
                "start_time": "22:00",
                "end_time": end,
            }
        },
    )


def test_public_put_on_bound_window_to_24_is_evaluated(
    authed_client, db, make_window, admin_user
):
    """The public PUT accepts 24:00 on a window a policy is already bound to,
    and remediation then decides the window instead of raising."""
    window = make_window(start="22:00", end="23:00")
    policy = _bind(db, admin_user, window, "pra482-put-bound")
    res = _put_schedule(authed_client, window.id, "24:00")
    assert res.status_code == 200, res.text
    assert res.json()["window"]["schedule"]["end_time"] == "24:00"
    db.refresh(window)
    assert policy.maintenance_window_id == window.id
    out = _decide(db, window, _utc(1, 23, 30))
    assert out["state"] == "open"
    assert out["closes_at"] == "2026-06-02T00:00:00Z"
    assert _decide(db, window, _utc(2, 0, 0))["state"] == "closed"


def test_public_put_to_24_then_new_binding(authed_client, db, make_window, admin_user):
    window = make_window(start="22:00", end="23:00")
    assert _put_schedule(authed_client, window.id, "24:00").status_code == 200
    db.refresh(window)
    policy = _bind(db, admin_user, window, "pra482-put-then-bind")
    assert policy.maintenance_window_id == window.id
    assert _decide(db, window, _utc(1, 23, 59))["closes_at"] == ("2026-06-02T00:00:00Z")


def test_public_put_to_invalid_end_leaves_bound_window_unusable(
    authed_client, db, make_window, admin_user
):
    window = make_window(start="22:00", end="23:00")
    _bind(db, admin_user, window, "pra482-put-invalid")
    res = _put_schedule(authed_client, window.id, "24:01")
    assert res.status_code == 200, res.text
    db.refresh(window)
    assert _decide(db, window, _utc(1, 23, 0))["state"] == "unusable"
    with pytest.raises(patch_policy_service.PatchPolicyError, match="malformed"):
        _bind(db, admin_user, window, "pra482-put-invalid-2")


def _put_raw(client, window_id, **fields):
    schedule = {"day_of_week": EVERY_DAY, "start_time": "22:00", "end_time": "24:00"}
    schedule.update(fields)
    return client.put(f"/maintenance-windows/{window_id}", json={"schedule": schedule})


@pytest.mark.parametrize(
    "days",
    [[True], [False, 1], ["1"], [1.0], [7], [-1], [None], "1", {"a": 1}, [], None],
    ids=repr,
)
def test_public_put_malformed_weekdays_on_bound_window_are_unusable(
    authed_client, db, make_window, admin_user, days
):
    window = make_window(start="22:00", end="23:00")
    _bind(db, admin_user, window, "pra482-bad-days")
    res = _put_raw(authed_client, window.id, day_of_week=days)
    assert res.status_code == 200, res.text
    db.refresh(window)
    out = _decide(db, window, _utc(2, 23, 0))  # Tuesday: weekday 1
    assert out["state"] == "unusable"
    assert out["usable"] is False


@pytest.mark.parametrize(
    "tz", [False, 0, [], {}, True, 5, "America/New_York", "Mars/Base"], ids=repr
)
def test_public_put_malformed_or_foreign_timezone_is_unusable(
    authed_client, db, make_window, admin_user, tz
):
    window = make_window(start="22:00", end="23:00")
    _bind(db, admin_user, window, "pra482-bad-tz")
    res = _put_raw(authed_client, window.id, timezone=tz)
    assert res.status_code == 200, res.text
    db.refresh(window)
    out = _decide(db, window, _utc(1, 23, 0))
    assert out["state"] == "unusable"
    assert out["usable"] is False


@pytest.mark.parametrize("tz", [None, "", "UTC", "utc", "Z", "Etc/UTC"], ids=repr)
def test_public_put_utc_aliases_and_default_stay_usable(
    authed_client, db, make_window, admin_user, tz
):
    window = make_window(start="22:00", end="23:00")
    _bind(db, admin_user, window, "pra482-utc-tz")
    assert _put_raw(authed_client, window.id, timezone=tz).status_code == 200
    db.refresh(window)
    out = _decide(db, window, _utc(1, 23, 30))
    assert out["state"] == "open"
    assert out["closes_at"] == "2026-06-02T00:00:00Z"


def test_non_object_schedule_is_unusable(db, make_window):
    for raw in ("[1, 2]", '"x"', "7", "null", "not json"):
        window = make_window()
        window.schedule = raw
        db.flush()
        assert _decide(db, window, _utc(1, 23, 0))["state"] == "unusable"


def test_valid_overnight_bound_window_still_opens_after_put(
    authed_client, db, make_window, admin_user
):
    window = make_window(days=[0], start="20:00", end="21:00")
    _bind(db, admin_user, window, "pra482-overnight")
    res = _put_raw(
        authed_client, window.id, day_of_week=[0], start_time="22:00", end_time="02:00"
    )
    assert res.status_code == 200, res.text
    db.refresh(window)
    out = _decide(db, window, _utc(2, 1, 0))
    assert (out["state"], out["closes_at"]) == ("open", "2026-06-02T02:00:00Z")
