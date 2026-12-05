"""PRA-463 - records of the long operations a caller names to read their outcome."""

from __future__ import annotations

import pytest

from app.services import tracked_operation_service as tracked

KEY = ("host_check", 1, "grafana")
OTHER = ("host_check", 2, "grafana")
FIRST = "a" * 32
SECOND = "b" * 32


@pytest.fixture(autouse=True)
def clean():
    tracked.forget()
    yield
    tracked.forget()


class Answered(Exception):
    def __init__(self, status_code, detail):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def test_a_request_without_an_id_is_not_tracked():
    with tracked.operation(KEY, None) as outcome:
        outcome({"state": "passed"})
        assert tracked.running_id(KEY) is None
        with tracked.operation(KEY, FIRST):
            assert tracked.running_id(KEY) == FIRST
    assert tracked.status(KEY)["state"] == "idle"


def test_the_record_follows_the_operation_from_running_to_its_result():
    with tracked.operation(KEY, FIRST) as outcome:
        for asked in (tracked.status(KEY, FIRST), tracked.status(KEY)):
            assert asked["state"] == "running" and asked["operation_id"] == FIRST
            assert asked["status_code"] is None and asked["finished_at"] is None
        outcome({"state": "passed"})
    done = tracked.status(KEY, FIRST)
    assert (done["state"], done["status_code"], done["detail"]) == (
        "finished",
        200,
        None,
    )
    assert done["result"] == {"state": "passed"}
    assert done["started_at"].endswith("Z") and done["finished_at"].endswith("Z")
    assert tracked.status(KEY)["state"] == "idle"
    assert tracked.status(KEY, SECOND)["state"] == "unknown"
    assert tracked.status(OTHER, FIRST)["state"] == "unknown"


def test_one_operation_runs_per_resource_and_an_id_is_used_once():
    ran = []
    with tracked.operation(KEY, FIRST):
        for second in (SECOND, FIRST):
            with (
                pytest.raises(tracked.OperationRefused),
                tracked.operation(KEY, second),
            ):
                ran.append(second)
        assert tracked.status(KEY, SECOND)["state"] == "unknown"
        with tracked.operation(OTHER, SECOND):
            ran.append("other resource")
    with (
        pytest.raises(tracked.OperationRefused, match="already submitted"),
        tracked.operation(KEY, FIRST),
    ):
        ran.append("replay")
    with tracked.operation(KEY, SECOND):
        ran.append("next")
    assert ran == ["other resource", "next"]


def test_an_answered_error_is_recorded_as_that_answer():
    with (
        pytest.raises(Answered),
        tracked.operation(KEY, FIRST),
    ):
        raise Answered(409, "no update is offered")
    got = tracked.status(KEY, FIRST)
    assert (got["state"], got["status_code"]) == ("finished", 409)
    assert got["detail"] == "no update is offered" and got["result"] is None


@pytest.mark.parametrize(
    "error",
    [RuntimeError("password=hunter2"), Answered("409", "x"), Answered(409, {"a": 1})],
)
def test_any_other_error_is_recorded_without_its_text(error):
    with (
        pytest.raises(type(error)),
        tracked.operation(KEY, FIRST) as outcome,
    ):
        outcome({"state": "passed"})
        raise error
    got = tracked.status(KEY, FIRST)
    assert (got["status_code"], got["result"]) == (500, None)
    assert got["detail"] == tracked.UNEXPECTED_FAILURE
    assert tracked.running_id(KEY) is None


def test_old_and_surplus_finished_records_are_dropped_and_running_ones_kept(
    monkeypatch,
):
    clock = {"now": 1000.0}
    monkeypatch.setattr(tracked.time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(tracked, "_KEEP_FINISHED", 2)
    with tracked.operation(OTHER, "r" * 32):
        for index in range(4):
            with tracked.operation(KEY, str(index) * 32):
                pass
        states = [tracked.status(KEY, str(i) * 32)["state"] for i in range(4)]
        assert states == ["unknown", "unknown", "finished", "finished"]
        clock["now"] += tracked._KEEP_SECONDS + 1
        assert tracked.status(KEY, "3" * 32)["state"] == "unknown"
        assert tracked.status(OTHER)["state"] == "running"
