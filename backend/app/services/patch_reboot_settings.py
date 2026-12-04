"""Timing of reboot verification and of the background reboot worker.

A value that is not a whole number in its allowed range is replaced by the
default, and logged.
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)

# How long after a send a host is first asked whether it came back.
GRACE_ENV = "PRAXIS_REBOOT_VERIFY_GRACE_SECONDS"
DEFAULT_GRACE_SECONDS = 60
# How long after a send a host has to prove that it rebooted.
TIMEOUT_ENV = "PRAXIS_REBOOT_VERIFY_TIMEOUT_SECONDS"
DEFAULT_TIMEOUT_SECONDS = 900
# Between two verification attempts of one host.
VERIFY_RETRY_SECONDS = 30

# How often the worker looks for due work.
SWEEP_SECONDS = 30
# Between two automatic attempts to send a reboot that was held.
HOLD_RETRY_SECONDS = 60
# Rows the worker takes up in one sweep, for each kind of work.
SWEEP_LIMIT = 100
# Hosts the worker of one process handles at the same time.
WORKERS = 4

# After a send whose outcome is unknown, how long before a host that still
# shows its old boot may be sent the reboot again.
RESEND_SETTLE_SECONDS = 600


def _bounded(name: str, default: int, low: int, high: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        value = None
    if value is None or not low <= value <= high:
        logger.warning(
            "%s must be a whole number from %d to %d; using %d",
            name,
            low,
            high,
            default,
        )
        return default
    return value


def grace_seconds() -> int:
    return _bounded(GRACE_ENV, DEFAULT_GRACE_SECONDS, 10, 3600)


def timeout_seconds() -> int:
    """Never shorter than the grace period and one retry."""
    return max(
        _bounded(TIMEOUT_ENV, DEFAULT_TIMEOUT_SECONDS, 60, 86400),
        grace_seconds() + VERIFY_RETRY_SECONDS,
    )
