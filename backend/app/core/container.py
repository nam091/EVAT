from __future__ import annotations

from dataclasses import dataclass

from app.adapters import (
    CycloneDxTmBomExporter,
    WordExporter,
    build_ai_provider,
    build_audit_sink,
    build_diagram_provider,
    build_issue_tracker,
    build_kms_provider,
    build_report_exporter,
    build_va_ingestor,
)
from app.core.audit import AuditService
from app.core.config import Settings, get_settings
from app.core.crypto import EnvelopeCipher
from app.core.security import KeycloakJwtVerifier
from app.ports.ai import IAiProvider
from app.ports.audit import IAuditSink
from app.ports.diagram import IDiagramProvider
from app.ports.exporter import IReportExporter
from app.ports.issue_tracker import IIssueTracker
from app.ports.kms import IKmsProvider
from app.ports.va_ingestor import IVaIngestor


@dataclass
class Container:
    settings: Settings
    kms: IKmsProvider
    cipher: EnvelopeCipher
    audit_sink: IAuditSink
    audit: AuditService
    verifier: KeycloakJwtVerifier
    diagram_provider: IDiagramProvider
    ai_provider: IAiProvider
    va_ingestor: IVaIngestor
    report_exporter: IReportExporter
    word_exporter: IReportExporter
    tmbom_exporter: IReportExporter
    issue_tracker: IIssueTracker | None


_container: Container | None = None


def build_container(
    settings: Settings | None = None,
    *,
    verifier: KeycloakJwtVerifier | None = None,
    issue_tracker: IIssueTracker | None = None,
) -> Container:
    settings = settings or get_settings()
    kms = build_kms_provider(settings)
    sink = build_audit_sink(settings)
    resolved_verifier = verifier or KeycloakJwtVerifier(
        issuer=settings.keycloak_issuer,
        audience=settings.keycloak_audience,
        jwks_url=settings.keycloak_jwks_url,
        cache_ttl_seconds=settings.keycloak_jwks_cache_ttl_seconds,
        leeway_seconds=settings.keycloak_leeway_seconds,
    )
    return Container(
        settings=settings,
        kms=kms,
        cipher=EnvelopeCipher(kms),
        audit_sink=sink,
        audit=AuditService(sink),
        verifier=resolved_verifier,
        diagram_provider=build_diagram_provider(settings),
        ai_provider=build_ai_provider(settings),
        va_ingestor=build_va_ingestor(settings),
        report_exporter=build_report_exporter(settings),
        word_exporter=WordExporter(),
        tmbom_exporter=CycloneDxTmBomExporter(),
        issue_tracker=issue_tracker if issue_tracker is not None else build_issue_tracker(settings),
    )


def get_container() -> Container:
    global _container
    if _container is None:
        _container = build_container()
    return _container


def set_container(container: Container | None) -> None:
    global _container
    _container = container


def reset_container() -> None:
    set_container(None)
