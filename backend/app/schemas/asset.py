from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel

LifecycleStatus = Literal["ACTIVE", "PENDING_DECOMMISSION", "OBSOLETE"]


class AssetCreate(BaseModel):
    asset_key: str = Field(pattern=r"^[a-z0-9-]+$", max_length=100)
    owner_team: str = Field(min_length=1, max_length=120)
    zone: str = Field(min_length=1, max_length=60)
    selectors: dict[str, Any] = Field(default_factory=dict)
    exposure_flags: dict[str, bool] = Field(default_factory=dict)
    lifecycle_status: LifecycleStatus = "ACTIVE"


class AssetUpdate(BaseModel):
    owner_team: str | None = Field(default=None, min_length=1, max_length=120)
    zone: str | None = Field(default=None, min_length=1, max_length=60)
    selectors: dict[str, Any] | None = None
    exposure_flags: dict[str, bool] | None = None
    lifecycle_status: LifecycleStatus | None = None


class AssetOut(ORMModel):
    asset_id: UUID
    project_id: UUID
    asset_key: str
    owner_team: str
    zone: str
    selectors: dict[str, Any]
    exposure_flags: dict[str, bool]
    lifecycle_status: str
    created_at: datetime
    updated_at: datetime
