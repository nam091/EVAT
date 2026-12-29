from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from app.services.graph_store import IngestWriter


@dataclass(frozen=True)
class IngestorSpec:
    kind: str
    label: str
    detect: Callable[[bytes, str], bool]
    ingest: Callable[[bytes, str, IngestWriter], dict[str, Any]]


_REGISTRY: dict[str, IngestorSpec] = {}
_LOADED = False


def register_ingestor(spec: IngestorSpec) -> IngestorSpec:
    _REGISTRY[spec.kind.upper()] = spec
    return spec


def ensure_loaded() -> None:
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    from app.ingestors import builtins as _builtins  # noqa: F401


def get_ingestor(kind: str) -> IngestorSpec | None:
    ensure_loaded()
    return _REGISTRY.get(str(kind or "").strip().upper())


def list_ingestors() -> list[IngestorSpec]:
    ensure_loaded()
    return sorted(_REGISTRY.values(), key=lambda spec: spec.kind)


def supported_kinds() -> tuple[str, ...]:
    ensure_loaded()
    return tuple(sorted(_REGISTRY.keys()))


def detect_ingestor(data: bytes, filename: str) -> IngestorSpec | None:
    ensure_loaded()
    for spec in sorted(_REGISTRY.values(), key=lambda item: item.kind):
        try:
            if spec.detect(data, filename):
                return spec
        except Exception:  # noqa: BLE001
            continue
    return None
