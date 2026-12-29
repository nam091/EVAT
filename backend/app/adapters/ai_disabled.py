from __future__ import annotations

from app.ports.ai import AiPolicyDisabledError, AiRequest, AiResponse, IAiProvider


class DisabledAiAdapter(IAiProvider):
    """Default provider for NDA Cap 1 projects: every call is refused."""

    @property
    def provider_name(self) -> str:
        return "disabled"

    def is_enabled(self) -> bool:
        return False

    def complete(self, request: AiRequest) -> AiResponse:
        raise AiPolicyDisabledError("AI is disabled by policy (project.ai_policy=DISABLED)")

    def health(self) -> dict:
        return {"provider": self.provider_name, "status": "disabled_by_policy"}
