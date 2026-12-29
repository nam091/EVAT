from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel


class DiagramUpload(BaseModel):
    dfd_xml: str = Field(min_length=1, max_length=5_000_000)
    version: int | None = Field(default=None, ge=1)


class DiagramLintRequest(BaseModel):
    dfd_xml: str = Field(min_length=1, max_length=5_000_000)


class DiagramOut(ORMModel):
    diagram_id: UUID
    project_id: UUID
    version: int
    uploaded_by: str
    created_at: datetime


class DiagramDetailOut(DiagramOut):
    dfd_xml: str
