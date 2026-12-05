"""Bounded background execution of direct package update work.

A submission returns as soon as its operation is durable and hands each plan to
this runner, so no request waits on a package command. The runner holds no state
that matters: the queue is bounded and in memory, and anything lost to a restart
or a full queue is found again by the scheduled direct update reconcile. Running
a plan twice, in this process or another, is safe.
"""

from __future__ import annotations

import logging
import threading
from collections import deque
from typing import Callable, Deque, Set

logger = logging.getLogger(__name__)

WORKERS = 4
QUEUE_LIMIT = 200


class BoundedRunner:
    """A fixed number of daemon threads working through a bounded queue of keys.

    A key is queued at most once. One scheduled again while it is being worked
    on runs once more afterwards, so a change that arrived mid-run is not
    missed.
    """

    def __init__(
        self,
        job: Callable[[int], None],
        *,
        workers: int = WORKERS,
        limit: int = QUEUE_LIMIT,
        name: str = "direct-update",
    ) -> None:
        self._job = job
        self._name = name
        self._workers = workers
        self._limit = limit
        self._queue: Deque[int] = deque()
        self._queued: Set[int] = set()
        self._active: Set[int] = set()
        self._again: Set[int] = set()
        self._threads = 0
        self._changed = threading.Condition()

    def schedule(self, key: int) -> bool:
        """Queue ``key``. Returns False when the queue is full."""
        with self._changed:
            if key in self._active:
                self._again.add(key)
                return True
            if key in self._queued:
                return True
            if len(self._queue) >= self._limit:
                return False
            self._queue.append(key)
            self._queued.add(key)
            if self._threads < self._workers:
                self._threads += 1
                threading.Thread(
                    target=self._work, name=self._name, daemon=True
                ).start()
            self._changed.notify()
            return True

    def wait_idle(self, timeout: float) -> bool:
        """Wait until nothing is queued or running."""
        with self._changed:
            return self._changed.wait_for(
                lambda: not self._queue and not self._active, timeout
            )

    def _work(self) -> None:
        while True:
            with self._changed:
                self._changed.wait_for(lambda: bool(self._queue))
                key = self._queue.popleft()
                self._queued.discard(key)
                self._active.add(key)
            try:
                self._job(key)
            except Exception as exc:  # pylint: disable=broad-except
                logger.warning(
                    "%s work for key %s failed: %s", self._name, key, type(exc).__name__
                )
            finally:
                with self._changed:
                    self._active.discard(key)
                    if key in self._again:
                        self._again.discard(key)
                        self._queue.append(key)
                        self._queued.add(key)
                    self._changed.notify_all()


def run_plan(plan_id: int) -> None:
    """Do one plan's pending work on a session of its own."""
    from ..db.session import SessionLocal
    from . import direct_update_service

    db = SessionLocal()
    try:
        direct_update_service.process_plan(db, plan_id)
    finally:
        db.close()


_RUNNER = BoundedRunner(run_plan)


def schedule(plan_id: int) -> bool:
    """Queue a plan's work. A refused or lost entry is recovered by the
    scheduled reconcile."""
    return _RUNNER.schedule(plan_id)
