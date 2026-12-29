"""Port: diagram authoring provider (Draw.io offline now, React Flow later)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class DiagramEmbedConfig:
    provider: str
    embed_url: str
    expected_origin: str
    offline: bool
    allowed_cloud_integrations: tuple[str, ...] = ()


class IDiagramProvider(ABC):
    @abstractmethod
    def embed_config(self, *, project_id: str, diagram_id: str | None = None) -> DiagramEmbedConfig:
        """Return the iframe embed configuration the frontend must use."""

    @abstractmethod
    def provider_info(self) -> dict:
        """Return non-secret provider metadata for the admin config endpoint."""
