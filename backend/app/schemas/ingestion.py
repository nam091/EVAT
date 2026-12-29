from __future__ import annotations

from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class K8sIngestRequest(BaseModel):
    sanitized: Any = Field(default_factory=list)
    clusterrolebindings: Any = Field(default_factory=list)
    rbac_roles: Any = Field(default_factory=list)
    ownership_rules: dict[str, Any] | None = None


class VaIngestRequest(BaseModel):
    csv_text: str = Field(min_length=1, max_length=10_000_000)
    ownership_rules: dict[str, Any] | None = None


class JiraWebhookPayload(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=120)
    project_id: UUID
    issue_key: str = Field(min_length=1, max_length=80)
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    status: str | None = Field(default=None, max_length=80)
    comment: str | None = Field(default=None, max_length=4000)
