from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel

VerifyState = Literal["UNKNOWN", "VERIFIED_TRUE", "VERIFIED_FALSE"]
DataClass = Literal["PII", "FINANCIAL_TX", "AUTH_TOKEN", "PUBLIC", "INTERNAL"]
AuthMode = Literal["JWT", "MTLS", "API_KEY", "OAUTH2", "PUBLIC_AUTH_ENDPOINT", "WEBHOOK_SIGNATURE", "NONE"]
OpType = Literal["MONEY_MUTATION", "PRIVILEGE_CHANGE", "WRITE", "READ_ONLY"]


class FlowCreate(BaseModel):
    flow_key: str = Field(pattern=r"^[a-z0-9-]+->[a-z0-9-]+:[a-z0-9-]+$", max_length=200)
    crosses_trust_boundary: bool = False
    data_class: list[DataClass] = Field(default_factory=list)
    auth_mode: AuthMode
    op_type: OpType
    has_object_id_param: bool = False
    idempotency_implemented: VerifyState = "UNKNOWN"
    object_level_authz_verified: VerifyState = "UNKNOWN"
    sensitive_logging_masked: VerifyState = "UNKNOWN"
    rate_limit_and_lockout_verified: VerifyState = "UNKNOWN"
    webhook_hmac_and_replay_verified: VerifyState = "UNKNOWN"


class FlowUpdate(BaseModel):
    crosses_trust_boundary: bool | None = None
    data_class: list[DataClass] | None = None
    auth_mode: AuthMode | None = None
    op_type: OpType | None = None
    has_object_id_param: bool | None = None
    idempotency_implemented: VerifyState | None = None
    object_level_authz_verified: VerifyState | None = None
    sensitive_logging_masked: VerifyState | None = None
    rate_limit_and_lockout_verified: VerifyState | None = None
    webhook_hmac_and_replay_verified: VerifyState | None = None


class FlowVerificationUpdate(BaseModel):
    idempotency_implemented: VerifyState | None = None
    object_level_authz_verified: VerifyState | None = None
    sensitive_logging_masked: VerifyState | None = None
    rate_limit_and_lockout_verified: VerifyState | None = None
    webhook_hmac_and_replay_verified: VerifyState | None = None


class FlowOut(ORMModel):
    flow_id: UUID
    project_id: UUID
    flow_key: str
    source_asset_key: str
    target_asset_key: str
    crosses_trust_boundary: bool
    data_class: list[str]
    auth_mode: str
    op_type: str
    has_object_id_param: bool
    idempotency_implemented: str
    object_level_authz_verified: str
    sensitive_logging_masked: str
    rate_limit_and_lockout_verified: str
    webhook_hmac_and_replay_verified: str
    created_at: datetime
    updated_at: datetime
