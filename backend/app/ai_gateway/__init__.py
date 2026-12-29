"""Secure Cloud AI gateway: outbound allowlist projection, guardrail, stateless confirm token, grounding."""
from app.ai_gateway.confirm_token import (
    ConfirmClaims,
    ConfirmTokenError,
    issue_confirm_token,
    verify_confirm_token,
)
from app.ai_gateway.grounding import GroundedItem, ground_items, valid_evidence_tokens
from app.ai_gateway.guardrail import GuardrailViolation, GuardrailViolationError, assert_clean, scan_payload
from app.ai_gateway.masking import de_mask_items
from app.ai_gateway.projection import ProjectionResult, build_outbound_projection, canonical_payload_json, payload_sha256

__all__ = [
    "ConfirmClaims",
    "ConfirmTokenError",
    "GroundedItem",
    "GuardrailViolation",
    "GuardrailViolationError",
    "ProjectionResult",
    "assert_clean",
    "build_outbound_projection",
    "canonical_payload_json",
    "de_mask_items",
    "ground_items",
    "issue_confirm_token",
    "payload_sha256",
    "scan_payload",
    "valid_evidence_tokens",
    "verify_confirm_token",
]
