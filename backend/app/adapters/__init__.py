from __future__ import annotations

from app.adapters.ai_disabled import DisabledAiAdapter
from app.adapters.ai_zdr import EnterpriseZdrAiAdapter
from app.adapters.cyclonedx_tmbom import CycloneDxTmBomExporter
from app.adapters.audit_file import AppendOnlyFileSink
from app.adapters.audit_hec import SyslogHecAuditSink
from app.adapters.diagram_drawio import DrawioOfflineAdapter
from app.adapters.excel_exporter import Excel6SheetExporter
from app.adapters.jira import JiraAdapter
from app.adapters.kms_local import LocalDevKmsAdapter
from app.adapters.kms_vault import VaultTransitKmsAdapter
from app.adapters.va_auto import AutoVaIngestor
from app.adapters.word_exporter import WordExporter
from app.core.config import Settings
from app.ports.ai import IAiProvider
from app.ports.audit import IAuditSink
from app.ports.diagram import IDiagramProvider
from app.ports.exporter import IReportExporter
from app.ports.issue_tracker import IIssueTracker
from app.ports.kms import IKmsProvider
from app.ports.va_ingestor import IVaIngestor


def build_kms_provider(settings: Settings) -> IKmsProvider:
    if settings.kms_provider == "local":
        return LocalDevKmsAdapter(settings.kms_local_kek_b64, settings.kms_local_key_id)
    if settings.kms_provider == "vault":
        return VaultTransitKmsAdapter(
            addr=settings.vault_addr,
            token=settings.vault_token,
            key_name=settings.vault_transit_key,
            derived=settings.vault_transit_derived,
            timeout=settings.vault_timeout_seconds,
        )
    raise ValueError(f"Unsupported KMS provider: {settings.kms_provider}")


def build_audit_sink(settings: Settings) -> IAuditSink:
    if settings.audit_sink == "file":
        return AppendOnlyFileSink(settings.audit_file_path)
    if settings.audit_sink == "syslog_hec":
        return SyslogHecAuditSink(
            hec_url=settings.audit_hec_url,
            token=settings.audit_hec_token,
            index=settings.audit_hec_index,
            verify_tls=settings.audit_hec_verify_tls,
        )
    raise ValueError(f"Unsupported audit sink: {settings.audit_sink}")


def build_diagram_provider(settings: Settings) -> IDiagramProvider:
    return DrawioOfflineAdapter(
        public_path=settings.drawio_public_path,
        expected_origin=settings.drawio_expected_origin,
    )


def build_ai_provider(settings: Settings) -> IAiProvider:
    if settings.ai_provider == "disabled":
        return DisabledAiAdapter()
    if settings.ai_provider == "enterprise_zdr":
        return EnterpriseZdrAiAdapter(
            endpoint=settings.ai_endpoint,
            api_key=settings.ai_api_key,
            model=settings.ai_model,
            zdr_enabled=settings.ai_zdr_enabled,
            timeout_seconds=settings.ai_timeout_seconds,
        )
    raise ValueError(f"Unsupported AI provider: {settings.ai_provider}")


def build_va_ingestor(settings: Settings) -> IVaIngestor:
    return AutoVaIngestor()


def build_report_exporter(settings: Settings) -> IReportExporter:
    return Excel6SheetExporter()


def build_issue_tracker(settings: Settings) -> IIssueTracker | None:
    if settings.jira_base_url and settings.jira_email and settings.jira_api_token:
        return JiraAdapter(
            base_url=settings.jira_base_url,
            email=settings.jira_email,
            api_token=settings.jira_api_token,
        )
    return None
