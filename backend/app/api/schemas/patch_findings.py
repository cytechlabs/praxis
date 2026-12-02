"""Request bodies for the patch finding routes.

The read side returns the service's own JSON shapes (``Dict[str, Any]``): a
finding carries nested evidence whose sections are documented in
``docs/patch-prioritization.md``.
"""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field


class FindingReviewRequest(BaseModel):
    """A reasoned review of one potentially vulnerable finding."""

    finding_key: str = Field(
        ...,
        min_length=1,
        max_length=160,
        description="The exact CVE identifier, or the advisory marker the "
        "finding carries when no CVE is named.",
    )
    package_name: str = Field(..., min_length=1, max_length=255)
    package_arch: Optional[str] = Field(default="", max_length=32)
    decision: str = Field(
        ...,
        description="likely_affected, likely_not_affected or needs_investigation. "
        "A decision annotates the finding; it never marks a package fixed or "
        "authorizes remediation.",
    )
    reason: str = Field(..., min_length=1, max_length=1000)
    evidence_basis: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="The review_basis the finding carried when the operator was "
        "shown it. A review is accepted only against that evidence.",
    )
    previous_event_id: Optional[int] = Field(
        default=None,
        ge=1,
        description="The review.event_id the operator saw (null when the finding "
        "had no review). A different current review makes the request stale.",
    )
