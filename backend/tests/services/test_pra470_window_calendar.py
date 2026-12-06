"""PRA-470: maintenance windows follow the saved time zone, weekday and times.

The effective check, the next opening, the upcoming list and the scheduled
mutating-job gate must describe the same intervals, including overnight windows
that started on the previous local day, DST changes and older records.

Reference dates (2026): March 8 and November 1 are Sundays and US DST change
days; June 1 is a Monday.
"""

import json
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from app.db.models import Credential, Group, Job, MaintenanceWindow, System
from app.services import job_service
from app.services import maintenance_window_service as mws

MON, TUE, WED, THU, FRI, SAT, SUN = range(7)
EVERY_DAY = list(range(7))
NEW_YORK = "America/New_York"
MINUTE = timedelta(minutes=1)
SECOND = timedelta(seconds=1)


# --------------------------------------------------------------- fixtures


@pytest.fixture
def cred(db):
    row = Credential(name="pra470-cred", auth_method="ssh_key", username="root")
    db.add(row)
    db.flush()
    return row


@pytest.fixture
def make_group(db):
    def _make(name="pra470-grp"):
        row = Group(name=name, description="x")
        db.add(row)
        db.flush()
        return row

    return _make


@pytest.fixture
def make_system(db, seed_distro, cred, make_group):
    count = []
    default_group = []

    def _make(group=None, status="Active"):
        count.append(1)
        if group is None:
            if not default_group:
                default_group.append(make_group("pra470-default"))
            group = default_group[0]
        row = System(
            hostname=f"pra470-host-{len(count)}",
            ip_address=f"10.147.0.{len(count)}",
            distro_id=seed_distro.id,
            os_version="22.04",
            status=status,
            group_id=group.id,
            credentials_id=cred.id,
        )
        db.add(row)
        db.flush()
        return row

    return _make


@pytest.fixture
def system(make_system):
    return make_system()


@pytest.fixture
def make_window(db, admin_user):
    def _make(
        days=None,
        start="02:00",
        end="04:00",
        tz=None,
        *,
        target_type="all",
        target_id=None,
        enabled=True,
        raw=None,
        name="pra470-window",
    ):
        if raw is None:
            schedule = {
                "day_of_week": EVERY_DAY if days is None else days,
                "start_time": start,
                "end_time": end,
            }
            if tz is not None:
                schedule["timezone"] = tz
            raw = json.dumps(schedule)
        row = MaintenanceWindow(
            name=name,
            target_type=target_type,
            target_id=target_id,
            schedule=raw,
            enabled=enabled,
            created_by=admin_user.id,
        )
        db.add(row)
        db.flush()
        return row

    return _make


@pytest.fixture
def freeze(monkeypatch):
    """Pin the service's idea of the current UTC time."""

    def _freeze(instant):
        class _Frozen(datetime):
            @classmethod
            def utcnow(cls):
                return instant

        monkeypatch.setattr(mws, "datetime", _Frozen)

    return _freeze


def _utc(day, hour, minute=0, month=6):
    return datetime(2026, month, day, hour, minute)


def _is_open(db, system, instant):
    return mws.is_in_maintenance_window(db, system.id, instant)[0]


def _spans(db, **kwargs):
    return [(u["start"], u["end"]) for u in mws.get_upcoming_windows(db, **kwargs)]


def _z(instant):
    return instant.isoformat() + "Z"


def _assert_open_exactly(db, system, start, end):
    assert not _is_open(db, system, start - SECOND)
    assert _is_open(db, system, start)
    assert _is_open(db, system, end - SECOND)
    assert not _is_open(db, system, end)


# --------------------------------------------------------------- UTC and legacy


@pytest.mark.parametrize("tz", [None, "", "UTC", "utc", "Z", "Etc/UTC", " UTC "])
def test_utc_and_older_records_keep_their_utc_times(
    db, system, make_window, freeze, tz
):
    make_window([MON], "02:00", "04:00", tz)

    _assert_open_exactly(db, system, _utc(1, 2), _utc(1, 4))
    assert not _is_open(db, system, _utc(2, 3))

    freeze(_utc(1, 0))
    assert _spans(db) == [
        (_z(_utc(1, 2)), _z(_utc(1, 4))),
        (_z(_utc(8, 2)), _z(_utc(8, 4))),
    ]
    assert mws.get_next_window(db, system.id)["next_start"] == _z(_utc(1, 2))


@pytest.mark.parametrize(
    "zone_field",
    [
        pytest.param({}, id="missing"),
        pytest.param({"timezone": None}, id="null"),
        pytest.param({"timezone": ""}, id="empty-string"),
    ],
)
def test_absent_timezone_is_utc_for_every_reader(
    db, system, make_window, freeze, zone_field
):
    schedule = {"day_of_week": [MON], "start_time": "02:00", "end_time": "04:00"}
    make_window(raw=json.dumps({**schedule, **zone_field}))
    freeze(_utc(1, 0))

    _assert_open_exactly(db, system, _utc(1, 2), _utc(1, 4))
    assert mws.get_next_window(db, system.id)["next_start"] == _z(_utc(1, 2))
    assert _spans(db, days=1) == [(_z(_utc(1, 2)), _z(_utc(1, 4)))]


def test_end_of_day_value_runs_to_midnight(db, system, make_window, freeze):
    make_window([MON], "22:00", "24:00")

    _assert_open_exactly(db, system, _utc(1, 22), _utc(2, 0))
    freeze(_utc(1, 23))
    assert _spans(db, days=1) == [(_z(_utc(1, 22)), _z(_utc(2, 0)))]


def test_aware_check_time_is_converted_to_utc(db, system, make_window):
    make_window([MON], "02:00", "04:00")
    inside = datetime(2026, 5, 31, 22, 30, tzinfo=ZoneInfo(NEW_YORK))
    outside = datetime(2026, 6, 1, 2, 30, tzinfo=ZoneInfo(NEW_YORK))

    assert _is_open(db, system, inside)
    assert not _is_open(db, system, outside)


# --------------------------------------------------------------- overnight


def test_overnight_window_belongs_to_the_day_it_starts(db, system, make_window):
    make_window([MON], "22:00", "06:00")

    _assert_open_exactly(db, system, _utc(1, 22), _utc(2, 6))
    # Monday's early hours belong to Sunday's window, which is not scheduled.
    assert not _is_open(db, system, _utc(1, 3))
    assert not _is_open(db, system, _utc(2, 22))


@pytest.mark.parametrize(
    "start,end",
    [
        (datetime(2026, 6, 7, 23, 0), datetime(2026, 6, 8, 1, 0)),  # Sun -> Mon
        (datetime(2026, 5, 31, 23, 0), datetime(2026, 6, 1, 1, 0)),  # month
        (datetime(2028, 12, 31, 23, 0), datetime(2029, 1, 1, 1, 0)),  # year
    ],
)
def test_overnight_window_crosses_week_month_and_year(
    db, system, make_window, start, end
):
    make_window([SUN], "23:00", "01:00")

    _assert_open_exactly(db, system, start, end)


def test_window_open_since_yesterday_is_listed_and_not_next(
    db, system, make_window, freeze
):
    make_window([MON], "22:00", "06:00")
    freeze(_utc(2, 3))

    assert _spans(db, days=7) == [
        (_z(_utc(1, 22)), _z(_utc(2, 6))),
        (_z(_utc(8, 22)), _z(_utc(9, 6))),
    ]
    assert mws.get_next_window(db, system.id)["next_start"] == _z(_utc(8, 22))


def test_window_is_not_listed_from_its_exclusive_end(db, make_window, freeze):
    make_window([MON], "22:00", "06:00")
    freeze(_utc(2, 6))

    assert _spans(db) == [(_z(_utc(8, 22)), _z(_utc(9, 6)))]


def test_next_window_a_week_away_at_the_exact_start(db, system, make_window, freeze):
    make_window([MON], "02:00", "04:00")
    freeze(_utc(1, 2))

    assert mws.get_next_window(db, system.id)["next_start"] == _z(_utc(8, 2))


# --------------------------------------------------------------- time zones


@pytest.mark.parametrize(
    "tz,start,end",
    [
        # Monday 02:00-04:00 local in each zone.
        (NEW_YORK, _utc(1, 6), _utc(1, 8)),
        ("America/Los_Angeles", _utc(1, 9), _utc(1, 11)),
        ("Europe/Berlin", _utc(1, 0), _utc(1, 2)),
        ("Asia/Tokyo", datetime(2026, 5, 31, 17, 0), datetime(2026, 5, 31, 19, 0)),
        (
            "Asia/Kolkata",
            datetime(2026, 5, 31, 20, 30),
            datetime(2026, 5, 31, 22, 30),
        ),
    ],
)
def test_saved_zone_sets_weekday_and_times(
    db, system, make_window, freeze, tz, start, end
):
    make_window([MON], "02:00", "04:00", tz)

    _assert_open_exactly(db, system, start, end)
    freeze(start - MINUTE)
    assert _spans(db, days=1) == [(_z(start), _z(end))]
    assert mws.get_next_window(db, system.id)["next_start"] == _z(start)


def test_upcoming_covers_the_local_day_behind_utc(db, make_window, freeze):
    # 02:00 UTC Tuesday is still Monday evening in New York.
    make_window([MON], "21:00", "23:00", NEW_YORK)
    freeze(_utc(2, 2))

    assert _spans(db, days=1) == [(_z(_utc(2, 1)), _z(_utc(2, 3)))]


def test_earliest_next_window_is_chosen_across_zones(db, system, make_window, freeze):
    # The later local time is the earlier instant.
    make_window([MON], "09:00", "10:00", "Asia/Tokyo", name="pra470-tokyo")
    make_window([MON], "02:00", "03:00", NEW_YORK, name="pra470-newyork")
    freeze(datetime(2026, 5, 31, 12, 0))

    found = mws.get_next_window(db, system.id)
    assert (found["window_name"], found["next_start"]) == (
        "pra470-tokyo",
        _z(_utc(1, 0)),
    )
    assert [u["window_name"] for u in mws.get_upcoming_windows(db, days=1)] == [
        "pra470-tokyo",
        "pra470-newyork",
    ]


# --------------------------------------------------------------- DST


def test_utc_instant_follows_the_offset_in_force(db, system, make_window, freeze):
    make_window([SAT, MON], "12:00", "13:00", NEW_YORK)
    freeze(_utc(7, 0, month=3))

    assert _spans(db, days=3) == [
        (_z(_utc(7, 17, month=3)), _z(_utc(7, 18, month=3))),
        (_z(_utc(9, 16, month=3)), _z(_utc(9, 17, month=3))),
    ]


def test_window_wholly_in_skipped_hour_does_not_occur(db, system, make_window, freeze):
    make_window([SUN], "02:00", "03:00", NEW_YORK)

    for minute in range(0, 180, 5):
        assert not _is_open(db, system, _utc(8, 6, month=3) + minute * MINUTE)

    freeze(_utc(7, 12, month=3))
    following = (_z(_utc(15, 6, month=3)), _z(_utc(15, 7, month=3)))
    assert _spans(db, days=8) == [following]
    assert mws.get_next_window(db, system.id)["next_start"] == following[0]


def test_skipped_week_after_this_weeks_opening(db, system, make_window, freeze):
    make_window([SUN], "02:00", "03:00", NEW_YORK)
    freeze(_utc(1, 7, month=3))  # exactly this week's start

    assert mws.get_next_window(db, system.id)["next_start"] == _z(_utc(15, 6, month=3))


@pytest.mark.parametrize(
    "start,end,opens,closes",
    [
        # Starts in the skipped hour: opens when the clock lands on 03:00.
        ("02:30", "03:30", _utc(8, 7, 0, 3), _utc(8, 7, 30, 3)),
        # Ends in the skipped hour: closes as the clock jumps.
        ("01:00", "02:30", _utc(8, 6, 0, 3), _utc(8, 7, 0, 3)),
        # Spans the skipped hour: one real hour shorter.
        ("01:00", "04:00", _utc(8, 6, 0, 3), _utc(8, 8, 0, 3)),
        # Fall back, spanning the repeated hour: one real hour longer.
        ("00:30", "02:30", _utc(1, 4, 30, 11), _utc(1, 7, 30, 11)),
    ],
)
def test_dst_change_inside_window(
    db, system, make_window, freeze, start, end, opens, closes
):
    make_window([SUN], start, end, NEW_YORK)

    _assert_open_exactly(db, system, opens, closes)
    freeze(opens - timedelta(hours=1))
    assert _spans(db, days=1) == [(_z(opens), _z(closes))]


def test_repeated_hour_is_open_both_times(db, system, make_window, freeze):
    make_window([SUN], "01:00", "01:30", NEW_YORK)
    first = (_utc(1, 5, 0, 11), _utc(1, 5, 30, 11))
    second = (_utc(1, 6, 0, 11), _utc(1, 6, 30, 11))

    _assert_open_exactly(db, system, *first)
    _assert_open_exactly(db, system, *second)

    freeze(_utc(1, 4, 0, 11))
    assert _spans(db, days=1) == [
        (_z(first[0]), _z(first[1])),
        (_z(second[0]), _z(second[1])),
    ]
    freeze(first[0])
    assert mws.get_next_window(db, system.id)["next_start"] == _z(second[0])


def _wall_clock_open(tz, days, start, end, instant):
    """Independent statement of the rule, from the local clock reading."""
    local = instant.replace(tzinfo=timezone.utc).astimezone(ZoneInfo(tz))
    clock = local.strftime("%H:%M")
    today = local.weekday()
    if start < end:
        return today in days and start <= clock < end
    return (today in days and clock >= start) or (
        (today - 1) % 7 in days and clock < end
    )


@pytest.mark.parametrize(
    "tz,around",
    [
        (NEW_YORK, datetime(2026, 3, 8)),
        (NEW_YORK, datetime(2026, 11, 1)),
        ("Europe/London", datetime(2026, 3, 29)),
        ("Australia/Lord_Howe", datetime(2026, 4, 5)),  # 30 minute change
        ("America/Havana", datetime(2026, 11, 1)),  # changes around midnight
        ("America/Santiago", datetime(2026, 9, 6)),  # skips midnight
        ("Pacific/Chatham", datetime(2026, 9, 27)),  # 45 minute offset
    ],
)
@pytest.mark.parametrize(
    "days,start,end",
    [
        ([SUN], "00:00", "01:45"),
        ([SAT], "23:30", "00:30"),
        ([SAT, SUN], "22:00", "03:15"),
        ([SUN], "01:45", "02:15"),
    ],
)
def test_check_upcoming_and_next_agree_across_changes(
    db, system, make_window, freeze, tz, around, days, start, end
):
    make_window(days, start, end, tz)
    first = around - timedelta(days=2)
    last = around + timedelta(days=2)
    freeze(first)
    listed = [
        (datetime.fromisoformat(a[:-1]), datetime.fromisoformat(b[:-1]))
        for a, b in _spans(db, days=10)
    ]

    instant = first
    while instant < last:
        expected = _wall_clock_open(tz, days, start, end, instant)
        assert _is_open(db, system, instant) is expected, instant
        assert any(a <= instant < b for a, b in listed) is expected, instant
        instant += timedelta(minutes=15)

    for opens, closes in listed:
        if closes < last:
            _assert_open_exactly(db, system, opens, closes)

    freeze(first)
    upcoming_starts = [a for a, _ in listed if a > first]
    assert mws.get_next_window(db, system.id)["next_start"] == _z(upcoming_starts[0])


# --------------------------------------------------------------- unusable records


def _raw(**changes):
    schedule = {"day_of_week": EVERY_DAY, "start_time": "00:00", "end_time": "23:59"}
    schedule.update(changes)
    return json.dumps(schedule)


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(_raw(timezone="Mars/Olympus"), id="unknown-zone"),
        pytest.param(_raw(timezone="America"), id="zone-directory"),
        pytest.param(_raw(timezone="../../etc/passwd"), id="zone-traversal"),
        pytest.param(_raw(timezone="x" * 5000), id="zone-too-long"),
        pytest.param(_raw(timezone=5), id="zone-number"),
        pytest.param(_raw(timezone=0), id="zone-zero"),
        pytest.param(_raw(timezone=0.0), id="zone-zero-float"),
        pytest.param(_raw(timezone=False), id="zone-false"),
        pytest.param(_raw(timezone=True), id="zone-true"),
        pytest.param(_raw(timezone=[]), id="zone-empty-list"),
        pytest.param(_raw(timezone={}), id="zone-empty-object"),
        pytest.param(_raw(timezone=["UTC"]), id="zone-list"),
        pytest.param(_raw(timezone={"name": "UTC"}), id="zone-object"),
        pytest.param(_raw(timezone="  "), id="zone-blank"),
        pytest.param(_raw(start_time="25:00"), id="start-25"),
        pytest.param(_raw(start_time="24:00"), id="start-24"),
        pytest.param(_raw(end_time="24:01"), id="end-past-day"),
        pytest.param(_raw(end_time="12:75"), id="end-minute-75"),
        pytest.param(_raw(start_time="-1:00"), id="negative-start"),
        pytest.param(_raw(end_time=None), id="end-null"),
        pytest.param(_raw(end_time="noon"), id="end-text"),
        pytest.param(_raw(day_of_week=None), id="days-null"),
        pytest.param(_raw(day_of_week=3), id="days-not-list"),
        pytest.param(_raw(day_of_week=[]), id="days-empty"),
        pytest.param(_raw(start_time="05:00", end_time="05:00"), id="zero-length"),
        pytest.param(json.dumps({"day_of_week": EVERY_DAY}), id="no-times"),
        pytest.param(json.dumps([1, 2]), id="not-object"),
        pytest.param("not json", id="not-json"),
    ],
)
def test_unusable_schedule_is_closed_and_not_advertised(
    db, system, make_window, freeze, raw
):
    make_window(raw=raw)
    freeze(_utc(1, 12))

    for hour in (0, 5, 12, 23):
        assert not _is_open(db, system, _utc(1, hour))
    assert mws.get_next_window(db, system.id) is None
    assert mws.get_upcoming_windows(db) == []


def _two_to_four(**schedule):
    return json.dumps({"start_time": "02:00", "end_time": "04:00", **schedule})


@pytest.mark.parametrize(
    "raw",
    [
        # true and false compare equal to Tuesday and Monday.
        pytest.param(_two_to_four(day_of_week=[True]), id="weekday-true"),
        pytest.param(_two_to_four(day_of_week=[False]), id="weekday-false"),
        pytest.param(_two_to_four(day_of_week=[True, THU]), id="weekday-mixed"),
        pytest.param(
            json.dumps({"day_of_week": EVERY_DAY, "end_time": "04:00"}),
            id="start-missing",
        ),
        pytest.param(
            json.dumps({"day_of_week": EVERY_DAY, "start_time": "22:00"}),
            id="end-missing",
        ),
    ],
)
def test_incomplete_or_boolean_schedule_never_opens(
    db, system, make_window, freeze, raw
):
    make_window(raw=raw)
    freeze(_utc(1, 0))

    for hour in range(7 * 24):
        instant = _utc(1, 0) + timedelta(hours=hour)
        assert not _is_open(db, system, instant), instant
    assert mws.get_next_window(db, system.id) is None
    assert mws.get_upcoming_windows(db) == []


def test_unusable_schedule_does_not_hide_a_good_one(db, system, make_window, freeze):
    make_window(tz="Mars/Olympus", name="pra470-bad")
    good = make_window([MON], "02:00", "04:00", name="pra470-good")
    freeze(_utc(1, 1))

    assert mws.is_in_maintenance_window(db, system.id, _utc(1, 3))[1] == {
        "window_id": good.id,
        "window_name": "pra470-good",
        "start_time": "02:00",
        "end_time": "04:00",
    }
    assert mws.get_next_window(db, system.id)["window_id"] == good.id
    assert {u["window_id"] for u in mws.get_upcoming_windows(db)} == {good.id}


# --------------------------------------------------------------- target scoping


@pytest.mark.parametrize("target_type", ["system", "group", "all"])
def test_window_applies_only_to_its_targets(
    db, make_group, make_system, make_window, freeze, target_type
):
    group = make_group()
    inside = make_system(group)
    other = make_system(make_group("pra470-other"))
    target_id = {"system": inside.id, "group": group.id, "all": None}[target_type]
    window = make_window(
        [MON], "22:00", "06:00", NEW_YORK, target_type=target_type, target_id=target_id
    )
    freeze(_utc(2, 3))  # Monday 23:00 in New York

    assert _is_open(db, inside, _utc(2, 3))
    assert _is_open(db, other, _utc(2, 3)) is (target_type == "all")
    assert mws.get_next_window(db, inside.id)["window_id"] == window.id
    assert (mws.get_next_window(db, other.id) is not None) is (target_type == "all")


def test_disabled_window_is_ignored(db, system, make_window, freeze):
    make_window(enabled=False)
    freeze(_utc(1, 3))

    assert not _is_open(db, system, _utc(1, 3))
    assert mws.get_next_window(db, system.id) is None
    assert mws.get_upcoming_windows(db) == []


def test_upcoming_keeps_fleet_scope(db, make_group, make_system, make_window, freeze):
    mine = make_group()
    mixed = make_group("pra470-mixed")
    a = make_system(mine)
    b = make_system(mixed)
    outsider = make_system(mixed)
    make_window(target_type="system", target_id=a.id, name="pra470-a")
    make_window(target_type="group", target_id=mine.id, name="pra470-mine")
    make_window(target_type="group", target_id=mixed.id, name="pra470-mixed")
    make_window(target_type="system", target_id=outsider.id, name="pra470-outside")
    make_window(name="pra470-all")
    freeze(_utc(1, 3))

    visible = mws.get_upcoming_windows(db, days=1, scope_system_ids={a.id, b.id})
    assert {u["window_name"] for u in visible} == {"pra470-a", "pra470-mine"}
    assert mws.get_upcoming_windows(db, scope_system_ids=set()) == []


# --------------------------------------------------------------- scheduled jobs


class _BorrowedSession:
    """The test session, left open when the job runner closes it."""

    def __init__(self, session):
        self._session = session

    def __getattr__(self, name):
        return getattr(self._session, name)

    def close(self):
        """Do nothing: the test owns the session and closes it itself."""


@pytest.fixture
def run_scheduled_update(db, admin_user, monkeypatch):
    executed = []
    monkeypatch.setattr(job_service, "SessionLocal", lambda: _BorrowedSession(db))

    def _execute(_self, _packages, _job_type, target, *_args, **_kwargs):
        executed.append(target.id)
        return {"status": "success", "message": "ok"}

    monkeypatch.setattr(job_service.JobService, "_execute_on_system", _execute)

    def _run(target):
        job = Job(
            name="pra470-update",
            job_type="update",
            status="scheduled",
            target_type="system",
            target_ids=json.dumps([target.id]),
            created_by=admin_user.id,
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        result = job_service.JobService(db).run_job(job.id, user_id=admin_user.id)
        return result, executed

    return _run


def test_scheduled_update_is_skipped_until_the_listed_start(
    db, system, make_window, freeze, run_scheduled_update
):
    make_window([MON], "22:00", "06:00", NEW_YORK)
    db.commit()
    # Monday 23:00 UTC is inside the times read as UTC, but 19:00 in New York.
    freeze(_utc(1, 23))
    listed = mws.get_upcoming_windows(db, days=1)[0]["start"]

    result, executed = run_scheduled_update(system)

    assert executed == []
    assert listed == _z(_utc(2, 2))
    assert "outside maintenance window" in result["message"]
    assert listed in json.dumps(result, default=str)


def test_scheduled_update_runs_in_a_window_opened_yesterday(
    db, system, make_window, freeze, run_scheduled_update
):
    make_window([MON], "22:00", "06:00", NEW_YORK)
    db.commit()
    freeze(_utc(2, 8))  # Tuesday 04:00 in New York
    assert mws.get_upcoming_windows(db, days=1)[0]["start"] == _z(_utc(2, 2))

    _result, executed = run_scheduled_update(system)

    assert executed == [system.id]
