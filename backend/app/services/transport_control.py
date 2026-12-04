"""Time limits for host transports, and the last check before a host is changed.

A caller states how long it will wait for a command, and optionally a check that
must still pass once the connection is open and nothing but the command is left
to do. The default transports read this, so a stalled host cannot hold a caller
indefinitely and a check made before connecting is not the last one made.

Giving up on a command does not reliably stop it on the host: it may finish, or
end when it next writes output. A caller that sent a change and stopped waiting
has to establish the result from the host later.
"""

from __future__ import annotations

import contextlib
import contextvars
import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, Optional

# One package change command.
COMMAND_SECONDS = 600
# One read-only command against a host.
PROBE_SECONDS = 120
# A reading that runs several commands, such as a package rescan.
SCAN_SECONDS = 600
# Issuing a reboot, and confirming a host answers afterwards.
REBOOT_SECONDS = 60


@dataclass(frozen=True)
class SendControl:
    """How a caller wants the next default transport call to behave."""

    seconds: float
    # Returns why the command must not be sent any more, or ``None``.
    before_send: Optional[Callable[[], Optional[Dict[str, Any]]]] = None
    # Told the name of the transport chosen for the command, before anything is
    # written to it. A caller that keeps this can later tell how a command with
    # no result may still arrive.
    on_transport: Optional[Callable[[str], None]] = None


_CONTROL: contextvars.ContextVar[Optional[SendControl]] = contextvars.ContextVar(
    "praxis_send_control", default=None
)


@contextlib.contextmanager
def controlled(
    seconds: float,
    before_send: Optional[Callable[[], Optional[Dict[str, Any]]]] = None,
    on_transport: Optional[Callable[[str], None]] = None,
) -> Iterator[None]:
    token = _CONTROL.set(SendControl(seconds, before_send, on_transport))
    try:
        yield
    finally:
        _CONTROL.reset(token)


def current() -> Optional[SendControl]:
    return _CONTROL.get()


@contextlib.contextmanager
def watchdog(seconds: float, abort: Callable[[], Any]) -> Iterator[threading.Event]:
    """Call ``abort`` if the block is still running after ``seconds``. For
    blocking work that ends when its connection is closed underneath it. The
    event tells whether the limit was reached."""
    expired = threading.Event()

    def _expire() -> None:
        expired.set()
        abort()

    timer = threading.Timer(seconds, _expire)
    timer.daemon = True
    timer.start()
    try:
        yield expired
    finally:
        timer.cancel()
