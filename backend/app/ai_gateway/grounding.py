"""Grounding check: drop every AI item that does not cite a real target + real evidence flag."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

SEVERITIES = ("Critical", "High", "Medium", "Low")
MAX_ITEMS = 50
MAX_TITLE = 300
MAX_TEXT = 2000


@dataclass(frozen=True)
class GroundedItem:
    target_id: str
    title: str
    severity: str
    evidence_flag: str
    rationale: str
    recommendation: str

    def as_dict(self) -> dict[str, str]:
        return {
            "target_id": self.target_id,
            "title": self.title,
            "severity": self.severity,
            "evidence_flag": self.evidence_flag,
            "rationale": self.rationale,
            "recommendation": self.recommendation,
        }


def valid_evidence_tokens(payload: Mapping[str, Any]) -> dict[str, set[str]]:
    """Build the exact set of evidence tokens that exist in the outbound payload."""
    tokens: dict[str, set[str]] = {}
    for node in payload.get("nodes", []) or []:
        if not isinstance(node, Mapping):
            continue
        node_id = str(node.get("node_id", ""))
        if not node_id:
            continue
        allowed = {
            f"zone_enum={node.get('zone_enum')}",
            f"role_enum={node.get('role_enum')}",
        }
        flags = node.get("exposure_flags")
        if isinstance(flags, Mapping):
            for key, value in flags.items():
                if isinstance(value, bool):
                    allowed.add(f"exposure_flags.{key}={'true' if value else 'false'}")
        tokens[node_id] = allowed
    for flow in payload.get("flows", []) or []:
        if not isinstance(flow, Mapping):
            continue
        flow_id = str(flow.get("flow_id", ""))
        if not flow_id:
            continue
        allowed = {
            f"auth_mode={flow.get('auth_mode')}",
            f"op_type={flow.get('op_type')}",
            f"has_object_id_param={'true' if flow.get('has_object_id_param') is True else 'false'}",
            f"crosses_trust_boundary={'true' if flow.get('crosses_trust_boundary') is True else 'false'}",
        }
        for item in flow.get("data_class", []) or []:
            allowed.add(f"data_class={item}")
        states = flow.get("verification_states")
        if isinstance(states, Mapping):
            for field, state in states.items():
                allowed.add(f"verification.{field}={state}")
        tokens[flow_id] = allowed
    return tokens


def _clean_text(value: Any, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.replace("\x00", " ").split()).strip()
    if not cleaned:
        return None
    return cleaned[:limit]


def ground_items(raw_items: Any, payload: Mapping[str, Any]) -> tuple[list[GroundedItem], int]:
    """Validate schema + target_id + evidence_flag against the outbound payload.

    Returns (valid_items, dropped_count). Anything hallucinated or malformed is dropped.
    """
    if not isinstance(raw_items, list):
        return [], 0
    tokens = valid_evidence_tokens(payload)
    valid: list[GroundedItem] = []
    dropped = 0
    seen: set[tuple[str, str, str]] = set()
    for raw in raw_items[: MAX_ITEMS * 2]:
        if not isinstance(raw, Mapping):
            dropped += 1
            continue
        target_id = raw.get("target_id")
        evidence_flag = raw.get("evidence_flag")
        severity = raw.get("severity")
        title = _clean_text(raw.get("title"), MAX_TITLE)
        rationale = _clean_text(raw.get("rationale"), MAX_TEXT)
        recommendation = _clean_text(raw.get("recommendation"), MAX_TEXT)
        if (
            not isinstance(target_id, str)
            or target_id not in tokens
            or not isinstance(evidence_flag, str)
            or evidence_flag not in tokens[target_id]
            or severity not in SEVERITIES
            or title is None
            or rationale is None
            or recommendation is None
        ):
            dropped += 1
            continue
        key = (target_id, title, evidence_flag)
        if key in seen:
            dropped += 1
            continue
        seen.add(key)
        valid.append(
            GroundedItem(
                target_id=target_id,
                title=title,
                severity=str(severity),
                evidence_flag=evidence_flag,
                rationale=rationale,
                recommendation=recommendation,
            )
        )
        if len(valid) >= MAX_ITEMS:
            break
    return valid, dropped
