from __future__ import annotations

import ast
from pathlib import Path

import pytest

from app.adapters import (
    AppendOnlyFileSink,
    CycloneDxTmBomExporter,
    DisabledAiAdapter,
    DrawioOfflineAdapter,
    LocalDevKmsAdapter,
    SyslogHecAuditSink,
    VaultTransitKmsAdapter,
    WordExporter,
)
from app.ports import (
    AiPolicyDisabledError,
    AiRequest,
    IAuditLogReader,
    IAuditSink,
    IAiProvider,
    IDiagramProvider,
    IIssueTracker,
    IKmsProvider,
    IReportExporter,
    IVaIngestor,
)

BACKEND_DIR = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "port, methods",
    [
        (IDiagramProvider, {"embed_config", "provider_info"}),
        (IKmsProvider, {"wrap_dek", "unwrap_dek", "health"}),
        (IAuditSink, {"emit", "health"}),
        (IAuditLogReader, {"read_events"}),
        (IIssueTracker, {"create_issue", "update_issue", "get_issue", "health"}),
        (IVaIngestor, {"parse"}),
        (IAiProvider, {"is_enabled", "complete", "health"}),
        (IReportExporter, {"export"}),
    ],
)
def test_ports_are_abstract_with_expected_methods(port: type, methods: set[str]) -> None:
    assert port.__abstractmethods__ >= methods
    with pytest.raises(TypeError):
        port()  # type: ignore[abstract]


def test_all_seven_ports_exist() -> None:
    ports = [IDiagramProvider, IKmsProvider, IAuditSink, IIssueTracker, IVaIngestor, IAiProvider, IReportExporter]
    assert len(ports) == 7
    for port in ports:
        assert port.__abstractmethods__, f"{port.__name__} must declare abstract methods"


def test_adapters_implement_their_ports() -> None:
    assert issubclass(LocalDevKmsAdapter, IKmsProvider)
    assert issubclass(VaultTransitKmsAdapter, IKmsProvider)
    assert issubclass(AppendOnlyFileSink, IAuditSink)
    assert issubclass(AppendOnlyFileSink, IAuditLogReader)
    assert issubclass(SyslogHecAuditSink, IAuditSink)
    assert issubclass(DrawioOfflineAdapter, IDiagramProvider)
    assert issubclass(DisabledAiAdapter, IAiProvider)
    assert issubclass(WordExporter, IReportExporter)
    assert issubclass(CycloneDxTmBomExporter, IReportExporter)


def _imports_of(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_domain_core_and_ports_never_import_adapters() -> None:
    for folder in ("app/ports", "app/engines", "app/ai_gateway"):
        for file in (BACKEND_DIR / folder).glob("*.py"):
            imports = _imports_of(file)
            offending = [m for m in imports if m.startswith("app.adapters") or m.startswith("app.api")]
            assert not offending, f"{file} must not import {offending}"


def test_disabled_ai_adapter_refuses_every_call() -> None:
    adapter = DisabledAiAdapter()
    assert adapter.is_enabled() is False
    with pytest.raises(AiPolicyDisabledError):
        adapter.complete(AiRequest(model="any", system_prompt="x", user_payload={}))
    assert adapter.health()["status"] == "disabled_by_policy"


def test_drawio_offline_adapter_embed_contract() -> None:
    adapter = DrawioOfflineAdapter(public_path="/drawio/", expected_origin=None)
    cfg = adapter.embed_config(project_id="p1")
    assert cfg.offline is True
    assert cfg.allowed_cloud_integrations == ()
    assert cfg.embed_url == "/drawio/?embed=1&proto=json&spin=1&noSaveBtn=1&libraries=1&offline=1&format=0"
    assert cfg.expected_origin == ""
    info = adapter.provider_info()
    assert info["offline"] is True
    assert info["cloud_integrations"] == []
    assert info["embed_params"] == "embed=1&proto=json&spin=1&noSaveBtn=1&libraries=1&offline=1&format=0"
