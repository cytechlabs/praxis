"""The source-neutral advisory shape shared by import and publisher feeds.

A leaf module: it imports no other service, so feed types can name the payload
without depending on the advisory service.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime
from typing import Any, Dict, List, Optional


@dataclasses.dataclass
class CanonicalAdvisoryPayload:
    """Source-neutral advisory shape consumed by :func:`.patch_advisory_service.import_advisories`.

    Per-source-kind ``normalize_*`` helpers turn a raw native dict into
    one or more of these. ``raw`` retains the original payload as JSONB
    so the source-of-truth context is never lost.
    """

    source_kind: str
    source_advisory_id: str
    advisory_class: str
    severity: str
    title: str
    distro_family: str
    summary: Optional[str] = None
    published_at: Optional[datetime] = None
    source_updated_at: Optional[datetime] = None
    cve_ids: Optional[List[str]] = None
    external_refs: Optional[List[str]] = None
    raw: Optional[Dict[str, Any]] = None
    fixed_packages: List[Dict[str, Any]] = dataclasses.field(default_factory=list)
    # ``feed`` payloads come from a publisher sync and may later be withdrawn by
    # it; ``manual`` payloads come from operator import.
    origin: str = "manual"
    source_revision: Optional[str] = None
