from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel


class UnmappedOut(ORMModel):
    unmapped_id: UUID
    project_id: UUID
    unmapped_target: str
    target_kind: str
    total_findings: int
    severity_breakdown: dict[str, Any]
    sample_cves: list[Any]
    status: str
    bound_asset_key: str | None
    bound_owner_type: str | None
    bound_by: str | None
    bound_at: datetime | None


class UnmappedBulkBindRequest(BaseModel):
    unmapped_ids: list[UUID] = Field(min_length=1, max_length=200)
    asset_key: str = Field(pattern=r"^[a-z0-9-]+$", max_length=100)
    owner_type: Literal["APP", "INFRA_SIDECAR", "SHARED_BASE"] = "APP"
