"""Request and response shapes for third-party update discovery."""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field


class TrustedOriginCreate(BaseModel):
    """A repository an administrator trusts as a source of package updates."""

    model_config = ConfigDict(extra="forbid")

    label: str = Field(..., min_length=1, max_length=120)
    package_manager: str = Field(..., pattern="^(apt|rpm)$")
    origin: str = Field(..., min_length=1, max_length=500)
    channels: Optional[List[str]] = None
    enabled: bool = True
    allow_installed_origin_change: bool = False
    notes: Optional[str] = Field(None, max_length=500)


class TrustedOriginUpdate(BaseModel):
    """Fields of a trusted origin that may change. Identity is fixed."""

    model_config = ConfigDict(extra="forbid")

    label: Optional[str] = Field(None, min_length=1, max_length=120)
    channels: Optional[List[str]] = None
    enabled: Optional[bool] = None
    allow_installed_origin_change: Optional[bool] = None
    notes: Optional[str] = Field(None, max_length=500)


class TrustedOriginRead(BaseModel):
    id: int
    label: str
    package_manager: str
    origin: str
    channels: List[str]
    enabled: bool
    allow_installed_origin_change: bool
    notes: Optional[str] = None
    created_by: Optional[int] = None
    updated_by: Optional[int] = None
    created_at: datetime
    updated_at: datetime


class CandidateValidationRequest(BaseModel):
    """The explicit candidate to check, as ``name=version``."""

    model_config = ConfigDict(extra="forbid")

    package: str = Field(..., min_length=1, max_length=256)
    version: str = Field(..., min_length=1, max_length=255)
    architecture: Optional[str] = Field(None, max_length=32)
    epoch: Optional[int] = Field(None, ge=0)
