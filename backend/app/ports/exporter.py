"""Port: report exporter (Excel 6-sheet now, Word / CycloneDX TM-BOM later)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ReportBundle:
    project_id: str
    project_name: str
    generated_at: str
    project_meta: dict = field(default_factory=dict)
    assets: list[dict] = field(default_factory=list)
    flows: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    questions: list[dict] = field(default_factory=list)
    unmapped: list[dict] = field(default_factory=list)
    vex_suppressed: list[dict] = field(default_factory=list)
    assumptions: list[dict] = field(default_factory=list)
    snapshots: list[dict] = field(default_factory=list)
    risks: list[dict] = field(default_factory=list)
    scenarios: list[dict] = field(default_factory=list)
    kill_chain: list[dict] = field(default_factory=list)
    posture: dict = field(default_factory=dict)
    kpi: dict = field(default_factory=dict)
    verifications: list[dict] = field(default_factory=list)


class IReportExporter(ABC):
    @property
    @abstractmethod
    def exporter_name(self) -> str: ...

    @property
    @abstractmethod
    def content_type(self) -> str: ...

    @property
    @abstractmethod
    def file_extension(self) -> str: ...

    @abstractmethod
    def export(self, bundle: ReportBundle) -> bytes: ...
