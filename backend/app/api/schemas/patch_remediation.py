"""Request bodies for the patch remediation routes.

Reads return the services' own JSON shapes; they are documented in
``docs/patch-remediation.md``.
"""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field


class Selection(BaseModel):
    """One package change on one host. Only identity is accepted: the CVEs the
    change addresses and the candidate version are derived by the backend."""

    system_id: int = Field(..., ge=1)
    package_name: str = Field(..., min_length=1, max_length=255)


class PreviewRequest(BaseModel):
    cve_ids: Optional[List[str]] = Field(default=None, max_length=200)
    system_ids: Optional[List[int]] = Field(default=None, max_length=500)


class CreatePlansRequest(BaseModel):
    selections: List[Selection] = Field(..., min_length=1, max_length=500)
    name: Optional[str] = Field(default=None, min_length=1, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1000)
    maintenance_window_id: Optional[int] = Field(default=None, ge=1)
    reboot_window_id: Optional[int] = Field(default=None, ge=1)
    scheduled_start_at: Optional[datetime] = None


class Criteria(BaseModel):
    kev_only: bool = False
    min_severity: Optional[str] = None
    cve_ids: Optional[List[str]] = Field(default=None, max_length=200)


class RuleCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1000)
    mode: str = "stage"
    scope_kind: str = "all"
    scope_id: Optional[int] = Field(default=None, ge=1)
    criteria: Criteria


class RuleUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1000)
    mode: Optional[str] = None
    scope_kind: Optional[str] = None
    scope_id: Optional[int] = Field(default=None, ge=1)
    criteria: Optional[Criteria] = None


class RuleEnable(BaseModel):
    confirmation: str = Field(
        ...,
        min_length=1,
        max_length=1024,
        description="The confirmation returned by this operator's preview of the rule.",
    )
