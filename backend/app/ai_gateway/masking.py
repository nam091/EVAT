"""In-RAM de-masking: NODE_xx -> asset_key, FLOW_xx -> flow_key (mapping never persisted)."""
from __future__ import annotations

import re
from typing import Any, Mapping

from app.ai_gateway.grounding import GroundedItem

_TOKEN_RE = re.compile(r"\b(?:NODE_\d+|FLOW_\d+)\b")


def _replace_tokens(text: str, mapping: Mapping[str, str]) -> str:
    return _TOKEN_RE.sub(lambda match: mapping.get(match.group(0), match.group(0)), text)


def de_mask_items(
    items: list[GroundedItem],
    node_mapping: Mapping[str, str],
    flow_mapping: Mapping[str, str],
) -> list[dict[str, Any]]:
    combined = {**node_mapping, **flow_mapping}
    demasked: list[dict[str, Any]] = []
    for item in items:
        target_key = combined.get(item.target_id)
        if target_key is None:
            continue
        target_kind = "ASSET" if item.target_id in node_mapping else "FLOW"
        demasked.append(
            {
                "target_id": target_key,
                "target_kind": target_kind,
                "title": _replace_tokens(item.title, combined),
                "severity": item.severity,
                "evidence_flag": item.evidence_flag,
                "rationale": _replace_tokens(item.rationale, combined),
                "recommendation": _replace_tokens(item.recommendation, combined),
            }
        )
    return demasked
