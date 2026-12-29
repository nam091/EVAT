from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class IngestJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    job_id: UUID
    tenant_id: str
    project_id: UUID
    created_by: str
    job_type: str
    status: str
    files_total: int
    files_done: int
    current_file: str | None
    bytes_total: int
    records_processed: int
    findings_created: int
    findings_updated: int
    compliance_processed: int
    unmapped_groups: int
    error_message: str | None
    created_at: datetime
    updated_at: datetime
    finished_at: datetime | None
