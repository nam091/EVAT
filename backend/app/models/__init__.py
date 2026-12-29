from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


ROLES = ("PLATFORM_ADMIN", "VA_LEAD", "VA_ENGINEER", "DEV_INFRA")
PROJECT_STATUSES = ("DRAFT", "ACTIVE", "TEST", "FINALIZED")
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
RESIDUAL_SEVERITIES = ("NONE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SOURCE_DOMAINS = ("VA", "K8S", "NETWORK", "AD", "HOST_AUDIT", "MANUAL")
LAYERS = ("NETWORK", "APP_K8S", "AD")
NODE_KINDS = (
    "EXTERNAL_ENTITY",
    "PROCESS",
    "DATA_STORE",
    "FIREWALL",
    "ROUTER",
    "SWITCH",
    "ZONE",
    "NETWORK",
    "HOST",
    "SERVICE",
    "INGRESS",
    "WORKLOAD",
    "NAMESPACE",
    "NODE",
    "DOMAIN",
    "USER",
    "GROUP",
    "COMPUTER",
    "OU",
)
MACHINE_SEGREGATIONS = (
    "EXTERNAL",
    "PERIMETER",
    "INTERNAL",
    "CONTROL_PLANE",
    "WORKER_NODE",
    "HOST_NAMESPACE",
    "NONE",
)
EDGE_KINDS = (
    "FLOW",
    "EXPOSE",
    "ROUTE",
    "ALLOW",
    "MEMBER_OF",
    "ADMIN_TO",
    "HAS_SESSION",
    "CAN_RDP",
    "CAN_PSREMOTE",
    "DCSYNC",
    "GENERIC_ALL",
    "WRITE_DACL",
    "FORCE_CHANGE_PASSWORD",
    "GENERIC_WRITE",
    "TRUST",
    "CONTAINS",
    "JOINED_DOMAIN",
    "BRIDGE",
    "DEPENDS_ON",
)
PROVENANCES = ("OBSERVED", "INFERRED")
EDGE_STATUSES = ("ACTIVE", "CONFIRMED", "DISMISSED")
VERIFICATION_STATUSES = ("UNVERIFIED", "CONFIRMED", "MITIGATED_BY_CONTROL", "FALSE_POSITIVE", "NOT_APPLICABLE")
COMPENSATING_CONTROL_TYPES = (
    "SEGMENTATION",
    "K8S_NETWORK_POLICY",
    "PERIMETER_FIREWALL",
    "WAF",
    "MTLS_AUTH",
    "INTERNAL_ONLY",
    "OTHER",
)
EFFECTIVE_EXPOSURES = ("PUBLIC", "FILTERED_INTERNAL", "ISOLATED", "NOT_APPLICABLE")
STRIDE_CATEGORIES = ("S", "T", "R", "I", "D", "E")
STRIDE_TARGET_TYPES = ("NODE_CLUSTER", "FLOW")
SNAPSHOT_KINDS = ("BASELINE", "RETEST")
INGEST_SOURCE_KINDS = ("NESSUS", "K8S", "NETWORK", "AD", "ARCHITECTURE", "HOST_AUDIT")
SOURCE_MODES = ("LIVE_SNAPSHOT", "STATIC_MANIFEST", "ARCHITECTURE", "CONFIG", "BLOODHOUND", "NESSUS", "HOST_AUDIT")

PROJECT_DATA_TABLES = (
    "projects",
    "ingest_batches",
    "graph_nodes",
    "graph_edges",
    "findings",
    "finding_verifications",
    "stride_assessments",
    "assessment_snapshots",
    "audit_logs",
    "evidence_attachments",
)

EVIDENCE_EXTENSIONS = (".png", ".jpg", ".jpeg", ".webp", ".txt", ".log", ".json", ".csv", ".pdf")
EVIDENCE_MAX_BYTES = 10 * 1024 * 1024
MANUAL_NODE_KINDS = ("EXTERNAL_ENTITY", "PROCESS", "DATA_STORE")


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )


def _ts() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(Text, nullable=False)
    slug: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    created_at: Mapped[datetime] = _ts()


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role IN ('PLATFORM_ADMIN','VA_LEAD','VA_ENGINEER','DEV_INFRA')",
            name="ck_users_role",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    username: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(Text, nullable=False, default="")
    email: Mapped[str] = mapped_column(Text, nullable=False, default="")
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(Text, primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())
    updated_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (
        CheckConstraint("status IN ('DRAFT','ACTIVE','TEST','FINALIZED')", name="ck_projects_status"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    code: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="DRAFT")
    crown_jewel_roles: Mapped[list] = mapped_column(JSONB, nullable=False, default=lambda: ["Database"], server_default=text("'[\"Database\"]'::jsonb"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())
    finalized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IngestBatch(Base):
    __tablename__ = "ingest_batches"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    source_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    filename: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="")
    stats: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    warnings: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = _ts()


class GraphNode(Base):
    __tablename__ = "graph_nodes"
    __table_args__ = (UniqueConstraint("project_id", "node_key", name="uq_graph_nodes_project_key"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    node_key: Mapped[str] = mapped_column(Text, nullable=False)
    layer: Mapped[str] = mapped_column(String(16), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    role_tech: Mapped[str] = mapped_column(Text, nullable=False, default="")
    zone: Mapped[str] = mapped_column(Text, nullable=False, default="")
    trust_boundary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    machine_segregation: Mapped[str] = mapped_column(String(24), nullable=False, default="NONE")
    source_domain: Mapped[str] = mapped_column(String(16), nullable=False)
    layers: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    manual_overrides: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    merged_from_keys: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    attributes: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    first_batch_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    last_batch_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())


class GraphEdge(Base):
    __tablename__ = "graph_edges"
    __table_args__ = (UniqueConstraint("project_id", "edge_key", name="uq_graph_edges_project_key"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    edge_key: Mapped[str] = mapped_column(Text, nullable=False)
    layer: Mapped[str] = mapped_column(String(16), nullable=False)
    source_key: Mapped[str] = mapped_column(Text, nullable=False)
    target_key: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False, default="FLOW")
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    label: Mapped[str] = mapped_column(Text, nullable=False, default="")
    provenance: Mapped[str] = mapped_column(String(16), nullable=False, default="OBSERVED")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ACTIVE")
    is_boundary_crossing: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_tls: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_auth: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    attributes: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    batch_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("project_id", "finding_ref_id", name="uq_findings_project_ref"),
        CheckConstraint("severity IN ('INFO','LOW','MEDIUM','HIGH','CRITICAL')", name="ck_findings_severity"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    finding_ref_id: Mapped[str] = mapped_column(String(32), nullable=False)
    source_domain: Mapped[str] = mapped_column(String(16), nullable=False)
    asset_key: Mapped[str] = mapped_column(Text, nullable=False)
    asset_name: Mapped[str] = mapped_column(Text, nullable=False)
    vuln_id: Mapped[str] = mapped_column(Text, nullable=False)
    cve: Mapped[str | None] = mapped_column(Text, nullable=True)
    cwe: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    recommendation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Numeric(4, 1), nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(Text, nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    stride_labels: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    stride_unmapped: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    structured_flags: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    evidence: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    required_evidence_hint: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    first_batch_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    last_batch_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())


class FindingVerification(Base):
    __tablename__ = "finding_verifications"
    __table_args__ = (
        UniqueConstraint("project_id", "finding_ref_id", name="uq_verifications_project_ref"),
        CheckConstraint(
            "status IN ('UNVERIFIED','CONFIRMED','MITIGATED_BY_CONTROL','FALSE_POSITIVE','NOT_APPLICABLE')",
            name="ck_verifications_status",
        ),
        CheckConstraint(
            "compensating_control_type IS NULL OR compensating_control_type IN "
            "('SEGMENTATION','K8S_NETWORK_POLICY','PERIMETER_FIREWALL','WAF','MTLS_AUTH','INTERNAL_ONLY','OTHER')",
            name="ck_verifications_control",
        ),
        CheckConstraint(
            "residual_severity IN ('NONE','INFO','LOW','MEDIUM','HIGH','CRITICAL')",
            name="ck_verifications_residual",
        ),
        CheckConstraint(
            "effective_exposure IN ('PUBLIC','FILTERED_INTERNAL','ISOLATED','NOT_APPLICABLE')",
            name="ck_verifications_exposure",
        ),
        CheckConstraint("length(btrim(evidence_note)) > 0", name="ck_verifications_evidence_note"),
        CheckConstraint(
            "status <> 'MITIGATED_BY_CONTROL' OR compensating_control_type IS NOT NULL",
            name="ck_verifications_mitigated_control",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    finding_ref_id: Mapped[str] = mapped_column(String(32), nullable=False)
    source_domain: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    evidence_note: Mapped[str] = mapped_column(Text, nullable=False)
    compensating_control_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    original_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    residual_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    effective_exposure: Mapped[str] = mapped_column(String(24), nullable=False)
    lateral_movement_warning: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    verified_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())


class StrideAssessment(Base):
    __tablename__ = "stride_assessments"
    __table_args__ = (
        UniqueConstraint("project_id", "target_type", "target_key", "stride_category", name="uq_stride_target_cell"),
        CheckConstraint("target_type IN ('NODE_CLUSTER','FLOW')", name="ck_stride_target_type"),
        CheckConstraint("stride_category IN ('S','T','R','I','D','E')", name="ck_stride_category"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    target_type: Mapped[str] = mapped_column(String(16), nullable=False)
    target_key: Mapped[str] = mapped_column(Text, nullable=False)
    stride_category: Mapped[str] = mapped_column(String(1), nullable=False)
    manual_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    manual_result: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())


class AssessmentSnapshot(Base):
    __tablename__ = "assessment_snapshots"
    __table_args__ = (CheckConstraint("kind IN ('BASELINE','RETEST')", name="ck_snapshots_kind"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    label: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False, default="BASELINE")
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = _ts()


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    actor_username: Mapped[str] = mapped_column(Text, nullable=False, default="")
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    target_id: Mapped[str] = mapped_column(Text, nullable=False, default="")
    detail: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = _ts()


class EvidenceAttachment(Base):
    __tablename__ = "evidence_attachments"
    __table_args__ = (
        CheckConstraint(
            "finding_ref_id IS NOT NULL OR stride_assessment_id IS NOT NULL",
            name="ck_evidence_target",
        ),
        CheckConstraint("size_bytes > 0 AND size_bytes <= 10485760", name="ck_evidence_size"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    finding_ref_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    stride_assessment_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("stride_assessments.id", ondelete="SET NULL"), nullable=True)
    filename: Mapped[str] = mapped_column(Text, nullable=False)
    stored_name: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    content_type: Mapped[str] = mapped_column(String(80), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = _ts()


class KnowledgeOverride(Base):
    __tablename__ = "knowledge_overrides"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False, default="cve_cwe")
    filename: Mapped[str] = mapped_column(Text, nullable=False, default="")
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    entry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())
