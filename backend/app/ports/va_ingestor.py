"""Port: VA/SBOM finding ingestor (CSV, Nessus XML; Trivy JSON later)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Iterator


@dataclass(frozen=True)
class VaRecord:
    cve_id: str
    severity: str
    image_repo: str = ""
    host: str = ""
    vex_status: str = "AFFECTED"
    title: str = ""
    finding_id: str = ""
    jira_tag: str = "VA-CVE"
    status: str = "OPEN"
    va_metadata: dict[str, Any] = field(default_factory=dict)
    evidence_flags: dict[str, bool] = field(default_factory=dict)
    evidence_only: bool = False


class IVaIngestor(ABC):
    @property
    @abstractmethod
    def ingestor_name(self) -> str: ...

    @abstractmethod
    def parse(self, raw: bytes) -> list[VaRecord]: ...

    def parse_stream(self, stream: BinaryIO) -> list[VaRecord]:
        return self.parse(stream.read())

    def iter_stream(self, stream: BinaryIO) -> Iterator[VaRecord]:
        yield from self.parse_stream(stream)
