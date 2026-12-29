"""Port: AI provider. Disabled by default for NDA Cap 1 projects."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(frozen=True)
class AiRequest:
    model: str
    system_prompt: str
    user_payload: Mapping[str, Any]
    temperature: float = 0.1
    max_tokens: int = 2048
    request_id: str = ""


@dataclass(frozen=True)
class AiResponse:
    content: str
    model: str
    request_id: str
    usage: Mapping[str, int] = field(default_factory=dict)


class AiPolicyDisabledError(Exception):
    pass


class AiProviderError(Exception):
    pass


class IAiProvider(ABC):
    @property
    @abstractmethod
    def provider_name(self) -> str: ...

    @abstractmethod
    def is_enabled(self) -> bool: ...

    @abstractmethod
    def complete(self, request: AiRequest) -> AiResponse: ...

    @abstractmethod
    def health(self) -> dict: ...
