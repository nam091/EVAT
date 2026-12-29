"""Enterprise ZDR AI adapter (OpenAI-compatible / Azure OpenAI ZDR endpoint).

Hard requirements:
- Zero Data Retention contract must be explicitly enabled (zdr_enabled=True) before any call.
- temperature is clamped to <= 0.2 regardless of what the caller asks for.
- Strict timeout; no retries that could duplicate spend; no secrets in health().
"""
from __future__ import annotations

import json
from typing import Any

import httpx

from app.ports.ai import AiProviderError, AiRequest, AiResponse, IAiProvider

MAX_TEMPERATURE = 0.2


class EnterpriseZdrAiAdapter(IAiProvider):
    def __init__(
        self,
        *,
        endpoint: str,
        api_key: str,
        model: str,
        zdr_enabled: bool,
        timeout_seconds: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._endpoint = (endpoint or "").strip().rstrip("/")
        self._api_key = api_key or ""
        self._model = (model or "").strip()
        self._zdr_enabled = bool(zdr_enabled)
        self._timeout = max(1.0, float(timeout_seconds))
        self._transport = transport

    @property
    def provider_name(self) -> str:
        return "enterprise_zdr"

    def is_enabled(self) -> bool:
        return bool(self._zdr_enabled and self._endpoint and self._api_key and self._model)

    def complete(self, request: AiRequest) -> AiResponse:
        if not self._zdr_enabled:
            raise AiProviderError("ZDR contract is not enabled; refusing to call Cloud AI")
        if not self.is_enabled():
            raise AiProviderError("Enterprise ZDR AI provider is not configured")
        temperature = min(max(float(request.temperature), 0.0), MAX_TEMPERATURE)
        url = f"{self._endpoint}/chat/completions"
        body: dict[str, Any] = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": request.system_prompt},
                {
                    "role": "user",
                    "content": json.dumps(request.user_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
                },
            ],
            "temperature": temperature,
            "max_tokens": int(request.max_tokens),
            "response_format": {"type": "json_object"},
        }
        headers = {"Authorization": f"Bearer {self._api_key}", "Content-Type": "application/json"}
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                response = client.post(url, json=body, headers=headers)
        except httpx.TimeoutException as exc:
            raise AiProviderError("AI provider request timed out") from exc
        except httpx.HTTPError as exc:
            raise AiProviderError(f"AI provider transport error: {exc.__class__.__name__}") from exc
        if response.status_code >= 400:
            raise AiProviderError(f"AI provider returned HTTP {response.status_code}")
        try:
            data = response.json()
            content = data["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise AiProviderError("AI provider returned a malformed response") from exc
        if not isinstance(content, str):
            raise AiProviderError("AI provider returned non-text content")
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        return AiResponse(
            content=content,
            model=str(data.get("model") or self._model),
            request_id=str(request.request_id or data.get("id") or ""),
            usage={str(k): int(v) for k, v in usage.items() if isinstance(v, (int, float))},
        )

    def health(self) -> dict:
        return {
            "provider": self.provider_name,
            "status": "ok" if self.is_enabled() else "not_configured",
            "zdr_enabled": self._zdr_enabled,
            "endpoint_configured": bool(self._endpoint),
            "model": self._model,
        }
