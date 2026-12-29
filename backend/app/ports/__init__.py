"""Abstract ports (hexagonal architecture). Domain engines and API depend only on these."""
from app.ports.ai import AiPolicyDisabledError, AiProviderError, AiRequest, AiResponse, IAiProvider
from app.ports.audit import AuditEvent, AuditSinkError, IAuditLogReader, IAuditSink
from app.ports.diagram import DiagramEmbedConfig, IDiagramProvider
from app.ports.exporter import IReportExporter, ReportBundle
from app.ports.issue_tracker import IIssueTracker, IssueDraft, IssueRef, IssueTrackerError, IssueUpdate
from app.ports.kms import IKmsProvider, KmsAccessDenied, KmsContext, KmsError
from app.ports.va_ingestor import IVaIngestor, VaRecord

__all__ = [
    "AiPolicyDisabledError",
    "AiProviderError",
    "AiRequest",
    "AiResponse",
    "AuditEvent",
    "AuditSinkError",
    "DiagramEmbedConfig",
    "IAiProvider",
    "IAuditLogReader",
    "IAuditSink",
    "IDiagramProvider",
    "IIssueTracker",
    "IKmsProvider",
    "IReportExporter",
    "IVaIngestor",
    "IssueDraft",
    "IssueRef",
    "IssueTrackerError",
    "IssueUpdate",
    "KmsAccessDenied",
    "KmsContext",
    "KmsError",
    "ReportBundle",
    "VaRecord",
]
