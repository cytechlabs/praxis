"""External alert channels for the fleet-notice tests, with no real delivery.

Tests get real ``AlertConfig`` rows, so the code under test selects channels,
records deliveries and retries exactly as in production, but the only thing that
would touch the network, ``alert_service._post``, is replaced by a recorder. A
channel named in ``failing`` answers with an error, so a failed delivery is a
real failed delivery.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Set

from app.db.models import AlertConfig
from app.services import alert_service

EVENTS = [
    "cve.exposure_confirmed",
    "cve.fix_published",
    "cve.update_available",
    "cve.verification",
    "feed.stale",
    "feed.recovered",
]


def host_of(name: str) -> str:
    return f"https://{name}.pra461.invalid/hook"


class Channels(List[Dict[str, Any]]):
    """The posts made so far, as ``{channel, event_type, title, message}``, and
    the channels that currently fail."""

    def __init__(self) -> None:
        super().__init__()
        self.failing: Set[str] = set()

    def to(self, channel: str) -> List[Dict[str, Any]]:
        return [p for p in self if p["channel"] == channel]

    def post(self, url: str, body: bytes, secret: Optional[str]):
        del secret
        channel = url.split("//", 1)[1].split(".", 1)[0]
        payload = json.loads(body)
        if channel in self.failing:
            return 0, "Delivery error: simulated"
        self.append(
            {
                "channel": channel,
                "event_type": payload["event_type"],
                "title": payload["title"],
                "message": payload["message"],
            }
        )
        return 200, None


def install(monkeypatch) -> Channels:
    channels = Channels()
    monkeypatch.setattr(
        alert_service,
        "_post",
        lambda url, body, secret: channels.post(url, body, secret),
    )
    return channels


def add_channel(db, name: str, *, events: Optional[List[str]] = None) -> AlertConfig:
    config = AlertConfig(
        name=f"pra461-{name}",
        alert_type="webhook",
        destination=host_of(name),
        events=json.dumps(events if events is not None else EVENTS),
        enabled=True,
    )
    db.add(config)
    db.commit()
    return config
