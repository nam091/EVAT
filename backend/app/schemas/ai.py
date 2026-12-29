from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel


class AiAnalyzeRequest(BaseModel):
    confirm_token: str = Field(min_length=10, max_length=4096)


class AiDismissRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


class AiProposalOut(ORMModel):
    proposal_id: UUID
    project_id: UUID
    target_id: str
    target_kind: Literal["ASSET", "FLOW"]
    title: str
    severity: Literal["Critical", "High", "Medium", "Low"]
    evidence_flag: str
    rationale: str
    recommendation: str
    status: Literal["PENDING_REVIEW", "ACCEPTED", "DISMISSED"]
    payload_sha256: str
    model: str | None
    created_by: str
    created_at: datetime
    reviewed_by: str | None
    reviewed_at: datetime | None
    dismiss_reason: str | None
    finding_id: UUID | None
