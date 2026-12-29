from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    ai_policy: Literal["DISABLED", "CLOUD_ZDR"] = "DISABLED"
    glossary_terms: list[str] = Field(default_factory=list, max_length=500)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    ai_policy: Literal["DISABLED", "CLOUD_ZDR"] | None = None
    glossary_terms: list[str] | None = Field(default=None, max_length=500)


class ProjectOut(ORMModel):
    project_id: UUID
    tenant_id: str
    name: str
    ai_policy: str
    glossary_terms: list[str]
    created_at: datetime
    updated_at: datetime
