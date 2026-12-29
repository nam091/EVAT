from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, ForeignKeyConstraint, Integer, Text, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin

INGEST_JOB_TYPES = ("VA_MULTI",)
INGEST_JOB_STATUSES = ("QUEUED", "RUNNING", "CANCELLING", "CANCELLED", "COMPLETED", "FAILED")


class IngestJob(TimestampMixin, Base):
    __tablename__ = "ingest_jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_ingest_jobs_project",
            ondelete="CASCADE",
        ),
        CheckConstraint("job_type IN ('VA_MULTI')", name="job_type_valid"),
        CheckConstraint(
            "status IN ('QUEUED','RUNNING','CANCELLING','CANCELLED','COMPLETED','FAILED')",
            name="status_valid",
        ),
        CheckConstraint(
            "files_total >= 0 AND files_done >= 0 AND bytes_total >= 0 "
            "AND records_processed >= 0 AND findings_created >= 0 AND findings_updated >= 0 "
            "AND compliance_processed >= 0 AND unmapped_groups >= 0",
            name="counts_nonnegative",
        ),
    )

    job_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    created_by: Mapped[str] = mapped_column(Text, nullable=False)
    job_type: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'VA_MULTI'"))
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'QUEUED'"))
    files_total: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    files_done: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    current_file: Mapped[str | None] = mapped_column(Text, nullable=True)
    bytes_total: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    records_processed: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    findings_created: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    findings_updated: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    compliance_processed: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    unmapped_groups: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(nullable=True)
