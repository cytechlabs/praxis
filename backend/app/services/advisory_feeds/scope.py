"""The release and option scope a feed source is read under."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional

from ...db.models import PatchAdvisoryFeedSource
from ..patch_advisory_service import SOURCE_KIND_DEBIAN_SECURITY, SOURCE_KIND_UBUNTU_USN
from . import cve_list, debian_tracker, kev, redhat_csaf, ubuntu_oval
from .cve_list import SOURCE_KIND_CVE_LIST_V5
from .kev import SOURCE_KIND_CISA_KEV


def default_scope(kind: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    if kind == SOURCE_KIND_CISA_KEV:
        return kev.default_scope(now)
    if kind == SOURCE_KIND_CVE_LIST_V5:
        return cve_list.default_scope(now)
    if kind == SOURCE_KIND_DEBIAN_SECURITY:
        return debian_tracker.default_scope(now)
    if kind == SOURCE_KIND_UBUNTU_USN:
        return ubuntu_oval.default_scope()
    return redhat_csaf.default_scope(now)


def effective_scope(
    source: PatchAdvisoryFeedSource, now: Optional[datetime] = None
) -> Dict[str, Any]:
    stored = source.scope or {}
    base = default_scope(source.source_kind, now)
    options = dict(base.get("options") or {})
    options.update(stored.get("options") or {})
    return {"releases": stored.get("releases") or base["releases"], "options": options}
