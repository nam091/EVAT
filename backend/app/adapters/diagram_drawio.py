from __future__ import annotations

from app.ports.diagram import DiagramEmbedConfig, IDiagramProvider

DRAWIO_EMBED_PARAMS = "embed=1&proto=json&spin=1&noSaveBtn=1&libraries=1&offline=1&format=0"


class DrawioOfflineAdapter(IDiagramProvider):
    """Air-gapped Draw.io served same-origin behind the reverse proxy at /drawio/."""

    def __init__(self, *, public_path: str = "/drawio/", expected_origin: str | None = None) -> None:
        self._public_path = public_path if public_path.endswith("/") else public_path + "/"
        self._expected_origin = expected_origin

    @property
    def provider_name(self) -> str:
        return "drawio-offline"

    def embed_config(self, *, project_id: str, diagram_id: str | None = None) -> DiagramEmbedConfig:
        return DiagramEmbedConfig(
            provider=self.provider_name,
            embed_url=f"{self._public_path}?{DRAWIO_EMBED_PARAMS}",
            expected_origin=self._expected_origin or "",
            offline=True,
            allowed_cloud_integrations=(),
        )

    def provider_info(self) -> dict:
        return {
            "provider": self.provider_name,
            "public_path": self._public_path,
            "offline": True,
            "cloud_integrations": [],
            "embed_params": DRAWIO_EMBED_PARAMS,
            "expected_origin": self._expected_origin or "same-origin",
        }
