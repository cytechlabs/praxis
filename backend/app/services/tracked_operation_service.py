"""Outcomes of the long operator requests a proxy may stop waiting for.

Checking a host and dispatching a batch can take longer than the web interface's
proxy waits for an answer. The request keeps running here. A caller that names
it with an operation id of its own can ask whether it is still running and how
it ended, so the outcome is read without asking for the work again.

Only a request that carries an id is tracked, and one at a time for each
resource: a second tracked request while the first runs, or one that reuses an
id, is refused before it does anything. A request without an id behaves as it
always did.

The records live in the memory of the backend process that runs the operation.
They carry a status and a short result, never host output. After a restart an id
is simply unknown; the execution, host check and audit records remain the
account of what happened.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, Iterator, Optional, Tuple

OPERATION_ID_PATTERN = r"^[A-Za-z0-9-]{16,64}$"

STATE_RUNNING = "running"
STATE_FINISHED = "finished"
#: No record of the id asked about.
STATE_UNKNOWN = "unknown"
#: No id was asked about and nothing is running for the resource.
STATE_IDLE = "idle"

UNEXPECTED_FAILURE = "the operation failed on the server; see the server log"

_KEEP_SECONDS = 3600.0
_KEEP_FINISHED = 500

Key = Tuple[Any, ...]


class OperationRefused(Exception):
    """The request was not started."""


@dataclass
class _Record:
    operation_id: str
    started_at: datetime
    state: str = STATE_RUNNING
    finished_at: Optional[datetime] = None
    finished_clock: float = 0.0
    status_code: Optional[int] = None
    detail: Optional[str] = None
    result: Optional[Dict[str, Any]] = None


_guard = threading.Lock()
_records: "OrderedDict[Tuple[Key, str], _Record]" = OrderedDict()
_running: Dict[Key, str] = {}


def _expire() -> None:
    """Drop old finished records. A running one is never dropped."""
    finished = [k for k, r in _records.items() if r.state == STATE_FINISHED]
    excess = len(finished) - _KEEP_FINISHED
    oldest = time.monotonic() - _KEEP_SECONDS
    for index, key in enumerate(finished):
        if index < excess or _records[key].finished_clock < oldest:
            del _records[key]


def _begin(key: Key, operation_id: str) -> _Record:
    with _guard:
        _expire()
        if (key, operation_id) in _records:
            raise OperationRefused("this operation was already submitted")
        if key in _running:
            raise OperationRefused(
                "this operation is already running; wait for it to finish"
            )
        record = _Record(operation_id=operation_id, started_at=datetime.utcnow())
        _records[(key, operation_id)] = record
        _running[key] = operation_id
        return record


def _finish(
    key: Key,
    record: _Record,
    status_code: int,
    detail: Optional[str],
    result: Optional[Dict[str, Any]],
) -> None:
    with _guard:
        record.state = STATE_FINISHED
        record.finished_at = datetime.utcnow()
        record.finished_clock = time.monotonic()
        record.status_code = status_code
        record.detail = detail
        record.result = result
        _records.move_to_end((key, record.operation_id))
        _running.pop(key, None)


@contextmanager
def operation(
    key: Key, operation_id: Optional[str]
) -> Iterator[Callable[[Dict[str, Any]], None]]:
    """Run the body as the tracked operation ``operation_id`` on ``key``. The
    body hands its short result to the yielded function. An error that carries
    ``status_code`` and a text ``detail`` is recorded as the answer it is; any
    other is recorded without its text. Without an id nothing is tracked."""
    if operation_id is None:
        yield lambda _result: None
        return
    record = _begin(key, operation_id)
    result: Dict[str, Any] = {}
    try:
        yield result.update
    except BaseException as exc:
        status_code = getattr(exc, "status_code", None)
        detail = getattr(exc, "detail", None)
        if not isinstance(status_code, int) or not isinstance(detail, str):
            status_code, detail = 500, UNEXPECTED_FAILURE
        _finish(key, record, status_code, detail, None)
        raise
    _finish(key, record, 200, None, result)


def _stamp(moment: Optional[datetime]) -> Optional[str]:
    return moment.isoformat() + "Z" if moment else None


def running_id(key: Key) -> Optional[str]:
    """The id of the tracked operation running on ``key``, if any."""
    with _guard:
        return _running.get(key)


def status(key: Key, operation_id: Optional[str] = None) -> Dict[str, Any]:
    """The record of ``operation_id`` on ``key``, or without an id of whatever
    is running there."""
    with _guard:
        _expire()
        wanted = operation_id or _running.get(key)
        record = _records.get((key, wanted)) if wanted else None
        if record is None:
            return {
                "operation_id": operation_id,
                "state": STATE_UNKNOWN if operation_id else STATE_IDLE,
            }
        return {
            "operation_id": record.operation_id,
            "state": record.state,
            "started_at": _stamp(record.started_at),
            "finished_at": _stamp(record.finished_at),
            "status_code": record.status_code,
            "detail": record.detail,
            "result": dict(record.result) if record.result is not None else None,
        }


def forget() -> None:
    """Drop every record. For tests."""
    with _guard:
        _records.clear()
        _running.clear()
