"""Publisher stand-ins for the CISA KEV and CVE List V5 tests.

The documents are real-format samples of what the publishers serve: a trimmed
KEV catalog and individual CVE List V5 records. ``delta`` builds a change-log
entry in the shape of the repository's ``cves/deltaLog.json``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional

from tests.helpers.fake_publisher import FakePublisher

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "advisory_feeds"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main"
DELTA_URL = f"{CVE_BASE}/cves/deltaLog.json"


def load_kev() -> dict:
    return json.loads((FIX / "cisa_kev_sample.json").read_text())


def load_record(cve_id: str) -> dict:
    return json.loads((FIX / "cve_list_v5" / f"{cve_id}.json").read_text())


def typed_record(cve_id: str, version_type: str = "semver") -> dict:
    """A real record whose version statements that name no usable ordering
    (``custom`` or no type) declare ``version_type`` instead: what a publisher
    that states its scheme serves. Everything else is the real document."""
    doc = load_record(cve_id)
    for entry in doc["containers"]["cna"].get("affected", []):
        for statement in entry.get("versions", []):
            if statement.get("versionType") in (None, "custom"):
                statement["versionType"] = version_type
    return doc


def make_record(
    cve_id: str,
    *,
    package: Optional[str] = None,
    product: Optional[str] = None,
    versions: Optional[list] = None,
    default_status: str = "unaffected",
    state: str = "PUBLISHED",
    updated: Optional[str] = "2026-11-01T00:00:00.000Z",
    published: Optional[str] = "2026-10-01T00:00:00.000Z",
    rejected: Optional[str] = None,
    **affected_extra,
) -> dict:
    """A CVE List V5 record of the real shape, for cases the samples do not cover."""
    meta = {"cveId": cve_id, "state": state, "assignerShortName": "test"}
    if updated:
        meta["dateUpdated"] = updated
    if published:
        meta["datePublished"] = published
    if rejected:
        meta["dateRejected"] = rejected
    if state == "REJECTED":
        return {
            "dataType": "CVE_RECORD",
            "dataVersion": "5.1",
            "cveMetadata": meta,
            "containers": {
                "cna": {"rejectedReasons": [{"lang": "en", "value": "withdrawn"}]}
            },
        }
    entry = {"defaultStatus": default_status, "versions": versions or []}
    if package:
        entry["packageName"] = package
    if product:
        entry["product"] = product
    entry.update(affected_extra)
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": meta,
        "containers": {
            "cna": {
                "title": f"{cve_id} test record",
                "descriptions": [{"lang": "en", "value": "test"}],
                "affected": [entry],
            }
        },
    }


def semver_range(low: str, high: str, status: str = "affected") -> dict:
    return {
        "version": low,
        "lessThan": high,
        "status": status,
        "versionType": "semver",
    }


def record_url(cve_id: str, base: str = CVE_BASE) -> str:
    _cve, year, number = cve_id.split("-")
    return f"{base}/cves/{year}/{int(number) // 1000}xxx/{cve_id}.json"


def delta(fetch_time: str, new=(), updated=()) -> dict:
    def entry(cve_id: str) -> dict:
        return {
            "cveId": cve_id,
            "cveOrgLink": f"https://www.cve.org/CVERecord?id={cve_id}",
            "githubLink": record_url(cve_id),
            "dateUpdated": fetch_time,
        }

    return {
        "fetchTime": fetch_time,
        "numberOfChanges": len(list(new)) + len(list(updated)),
        "new": [entry(c) for c in new],
        "updated": [entry(c) for c in updated],
        "error": [],
    }


class EnrichmentPublishers(FakePublisher):
    """CISA and the CVE List repository, with the real-format samples."""

    def __init__(self, typed: bool = False) -> None:
        super().__init__()
        self.kev = load_kev()
        loader = typed_record if typed else load_record
        self.records: Dict[str, dict] = {
            cid: loader(cid)
            for cid in (
                "CVE-2024-0727",
                "CVE-2024-3094",
                "CVE-2023-4911",
                "CVE-2021-4034",
                "CVE-2024-35195",
                "CVE-2025-33851",
            )
        }
        self.deltas: List[dict] = [
            delta(
                "2026-11-30T10:00:00.000Z",
                new=["CVE-2024-0727", "CVE-2024-3094", "CVE-2023-4911"],
                updated=["CVE-2021-4034"],
            ),
            delta(
                "2026-11-30T11:00:00.000Z",
                new=["CVE-2024-35195"],
                updated=["CVE-2025-33851"],
            ),
        ]
        self.publish_kev()
        self.publish_cves()

    def publish_kev(self, kev: Optional[dict] = None) -> None:
        if kev is not None:
            self.kev = kev
        self.serve(KEV_URL, json.dumps(self.kev).encode(), gzip_encode=True)

    def publish_cves(self) -> None:
        # The change log is served newest first, like the repository's.
        self.serve(DELTA_URL, json.dumps(list(reversed(self.deltas))).encode())
        for cve_id, doc in self.records.items():
            self.serve(record_url(cve_id), json.dumps(doc).encode())
