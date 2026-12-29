from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel

MemberRole = Literal["VA_LEAD", "VA_ENGINEER", "DEV_INFRA"]


class MemberAdd(BaseModel):
    user_subject: str = Field(min_length=1, max_length=200)
    role: MemberRole


class MemberOut(ORMModel):
    project_id: UUID
    user_subject: str
    role: str
    granted_by: str
    created_at: datetime
