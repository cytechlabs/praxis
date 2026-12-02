"""CISA KEV and CVE record enrichment, read side.

* ``GET "/summary"`` - the stored catalog's provenance and freshness, how it
  joins to advisories, and the CVE record counts.
* ``GET "/kev"`` and ``GET "/kev/{cve_id}"`` - catalog listings, with the
  advisories each one joins to, by exact CVE identifier.
* ``GET "/cve-records"`` and ``GET "/cve-records/{cve_id}"`` - stored CVE
  records, including rejected ones.

Mounted at ``/patch/advisories/enrichment`` and included before the advisory
router so the literal segments are never read as an advisory id. The catalog and
the records are fleet-wide public data; per-host evidence is served by the
host routes under the caller's fleet scope.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.db.models import CisaKevEntry, CveRecord, PatchAdvisory
from app.db.session import get_db
from app.services import cve_enrichment_service
from app.services.advisory_feeds import kev
from app.services.advisory_feeds.common import normalize_cve_id

router = APIRouter(tags=["patch-advisory-enrichment"], redirect_slashes=False)


def _cve_or_404(cve_id: str) -> str:
    value = normalize_cve_id(cve_id)
    if value is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="not a CVE identifier",
        )
    return value


def _joined_advisories(db: Session, cve_id: str) -> List[Dict[str, Any]]:
    rows = (
        db.query(PatchAdvisory)
        .filter(
            PatchAdvisory.withdrawn_at.is_(None),
            kev.advisory_names([cve_id], "joined_cve"),
        )
        .order_by(PatchAdvisory.id.asc())
        .limit(50)
        .all()
    )
    return [
        {
            "id": a.id,
            "source_kind": a.source_kind,
            "source_advisory_id": a.source_advisory_id,
            "severity": a.severity,
            "title": a.title,
        }
        for a in rows
    ]


@router.get("/summary")
def get_enrichment_summary(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    return {
        "kev": {"catalog": kev.catalog_state(db), **kev.join_summary(db)},
        "cve_records": cve_enrichment_service.record_counts(db),
    }


@router.get("/kev")
def list_kev(
    entry_status: str = Query("active", alias="status"),
    joined: Optional[bool] = Query(
        None,
        description="Only listings that do (true) or do not (false) join to an advisory.",
    ),
    ransomware: Optional[bool] = None,
    offset: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    if entry_status not in ("active", "removed", "all"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="status must be one of active, removed, all",
        )
    if offset < 0 or not 1 <= limit <= 500:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="offset must be >= 0 and limit 1..500",
        )
    query = db.query(CisaKevEntry)
    if entry_status == "active":
        query = query.filter(CisaKevEntry.removed_at.is_(None))
    elif entry_status == "removed":
        query = query.filter(CisaKevEntry.removed_at.isnot(None))
    if ransomware is not None:
        known = CisaKevEntry.known_ransomware_use == "Known"
        query = query.filter(known if ransomware else ~known)
    if joined is not None:
        named = kev.advisory_cve_ids(db)
        ids = sorted(named)
        if joined:
            query = query.filter(CisaKevEntry.cve_id.in_(ids or [""]))
        elif ids:
            query = query.filter(~CisaKevEntry.cve_id.in_(ids))
    rows = (
        query.order_by(
            CisaKevEntry.date_added.desc().nullslast(), CisaKevEntry.id.desc()
        )
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "catalog": kev.catalog_state(db),
        "entries": [kev.entry_to_dict(r) for r in rows],
    }


@router.get("/kev/{cve_id}")
def get_kev_entry(
    cve_id: str,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    cve = _cve_or_404(cve_id)
    row = db.query(CisaKevEntry).filter(CisaKevEntry.cve_id == cve).one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"{cve} is not in the stored KEV catalog",
        )
    return {
        "entry": kev.entry_to_dict(row),
        "catalog": kev.catalog_state(db),
        "advisories": _joined_advisories(db, cve),
    }


@router.get("/cve-records")
def list_cve_records(
    record_state: Optional[str] = Query(None, alias="state"),
    offset: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    if record_state is not None and record_state not in ("published", "rejected"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="state must be published or rejected",
        )
    if offset < 0 or not 1 <= limit <= 500:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="offset must be >= 0 and limit 1..500",
        )
    query = db.query(CveRecord)
    if record_state is not None:
        query = query.filter(CveRecord.state == record_state)
    rows = (
        query.order_by(CveRecord.date_updated.desc().nullslast(), CveRecord.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return [cve_enrichment_service.record_to_dict(r) for r in rows]


@router.get("/cve-records/{cve_id}")
def get_cve_record(
    cve_id: str,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),  # pylint: disable=unused-argument
) -> Any:
    cve = _cve_or_404(cve_id)
    row = db.query(CveRecord).filter(CveRecord.cve_id == cve).one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"{cve} has no stored CVE record",
        )
    return {
        "record": cve_enrichment_service.record_to_dict(row, detail=True),
        "prioritization": kev.prioritization_for_cves(db, [[cve]])[0],
        "advisories": _joined_advisories(db, cve),
    }
