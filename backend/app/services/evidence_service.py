"""Evidence grounding for exposure flags: track VERIFIED_INGEST vs MANUAL in selectors._flag_sources."""
from __future__ import annotations

from typing import Any, Mapping

FLAG_SOURCES_KEY = "_flag_sources"
VERIFIED_INGEST = "VERIFIED_INGEST"
MANUAL = "MANUAL"


def get_flag_sources(selectors: Mapping[str, Any] | None) -> dict[str, str]:
    raw = (selectors or {}).get(FLAG_SOURCES_KEY)
    if not isinstance(raw, Mapping):
        return {}
    return {str(k): str(v) for k, v in raw.items() if v in (VERIFIED_INGEST, MANUAL)}


def _with_sources(selectors: Mapping[str, Any] | None, sources: Mapping[str, str]) -> dict[str, Any]:
    updated = dict(selectors or {})
    if sources:
        updated[FLAG_SOURCES_KEY] = dict(sources)
    else:
        updated.pop(FLAG_SOURCES_KEY, None)
    return updated


def initialize_manual_sources(selectors: Mapping[str, Any] | None, flags: Mapping[str, bool] | None) -> dict[str, Any]:
    """Manual asset creation: every supplied flag is MANUAL; ignore client-supplied sources."""
    base = dict(selectors or {})
    base.pop(FLAG_SOURCES_KEY, None)
    sources = {str(key): MANUAL for key in (flags or {})}
    return _with_sources(base, sources)


def apply_ingested_flags(asset: Any, flags: Mapping[str, bool]) -> bool:
    """Merge ingested flags and mark each supplied flag VERIFIED_INGEST. Returns True if changed."""
    merged = {str(k): bool(v) for k, v in (asset.exposure_flags or {}).items()}
    sources = get_flag_sources(asset.selectors)
    changed = False
    for key, value in flags.items():
        key = str(key)
        if merged.get(key) != bool(value):
            merged[key] = bool(value)
            changed = True
        if sources.get(key) != VERIFIED_INGEST:
            sources[key] = VERIFIED_INGEST
            changed = True
    if changed:
        asset.exposure_flags = merged
        asset.selectors = _with_sources(asset.selectors, sources)
    return changed


def apply_manual_flags(asset: Any, new_flags: Mapping[str, bool]) -> None:
    """Replace flags from a manual edit; keep VERIFIED_INGEST only when the value is unchanged."""
    old_flags = {str(k): bool(v) for k, v in (asset.exposure_flags or {}).items()}
    old_sources = get_flag_sources(asset.selectors)
    merged = {str(k): bool(v) for k, v in new_flags.items()}
    sources: dict[str, str] = {}
    for key, value in merged.items():
        if key in old_flags and old_flags[key] == value and old_sources.get(key) == VERIFIED_INGEST:
            sources[key] = VERIFIED_INGEST
        else:
            sources[key] = MANUAL
    asset.exposure_flags = merged
    asset.selectors = _with_sources(asset.selectors, sources)


def preserve_sources_on_selector_edit(
    old_selectors: Mapping[str, Any] | None, new_selectors: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Keep server-owned _flag_sources when the UI sends selectors without it."""
    base = dict(new_selectors or {})
    base.pop(FLAG_SOURCES_KEY, None)
    return _with_sources(base, get_flag_sources(old_selectors))
