from __future__ import annotations

from pydantic import BaseModel, Field


class MeOut(BaseModel):
    subject: str
    username: str
    email: str | None
    role: str
    tenant_id: str
    project_ids: list[str]
    permissions: dict[str, bool]
    features: dict[str, bool] = Field(default_factory=dict)


class SessionAck(BaseModel):
    recorded: bool
