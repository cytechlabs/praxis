"""Shared publisher stand-ins for the advisory feed tests.

``Publishers`` serves the real-format fixtures for all three publishers over
the in-process transport.
"""

from __future__ import annotations

import bz2
import json
from pathlib import Path

from tests.helpers.fake_publisher import FakePublisher

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "advisory_feeds"
DEBIAN_URL = "https://security-tracker.debian.org/tracker/data/json"
UBUNTU_URL = (
    "https://security-metadata.canonical.com/oval/com.ubuntu.noble.usn.oval.xml.bz2"
)
RH_BASE = "https://security.access.redhat.com/data/csaf/v2/advisories"
MUTT = "2024/rhsa-2024_2290.json"
OPENSSL = "2023/rhsa-2023_7877.json"
OSSM = "2023/rhsa-2023_0540.json"
T0 = "2026-07-24T05:11:29+00:00"


def _csv(*rows):
    return "".join(f'"{p}","{t}"\n' for p, t in rows).encode()


class Publishers(FakePublisher):
    """The three publishers, populated with the real-format fixtures."""

    def __init__(self):
        super().__init__()
        self.debian = json.loads((FIX / "debian_tracker_sample.json").read_text())
        self.publish_debian()
        self.serve(
            UBUNTU_URL,
            bz2.decompress((FIX / "ubuntu_noble_usn_sample.oval.xml.bz2").read_bytes()),
            bz2_encode=True,
        )
        self.docs = {
            MUTT: json.loads((FIX / "rhsa-2024_2290.csaf.json").read_text()),
            OPENSSL: json.loads((FIX / "rhsa-2023_7877.csaf.json").read_text()),
            OSSM: json.loads((FIX / "rhsa-2023_0540_non_rhel.csaf.json").read_text()),
        }
        self.changes = [(MUTT, T0), (OPENSSL, T0), (OSSM, T0)]
        self.deletions = []
        self.publish_rh()

    def publish_debian(self):
        self.serve(DEBIAN_URL, json.dumps(self.debian).encode(), gzip_encode=True)

    def publish_rh(self):
        self.serve(f"{RH_BASE}/changes.csv", _csv(*self.changes))
        self.serve(f"{RH_BASE}/deletions.csv", _csv(*self.deletions))
        for path, doc in self.docs.items():
            self.serve(f"{RH_BASE}/{path}", json.dumps(doc).encode())
