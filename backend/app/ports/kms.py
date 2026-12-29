"""Port: key management provider for AES-256-GCM envelope encryption."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class KmsContext:
    purpose: str
    tenant_id: str
    project_id: str
    actor_role: str


class KmsError(Exception):
    pass


class KmsAccessDenied(KmsError):
    pass


class IKmsProvider(ABC):
    @property
    @abstractmethod
    def provider_name(self) -> str: ...

    @abstractmethod
    def wrap_dek(self, dek: bytes, context: KmsContext) -> bytes:
        """Protect a 32-byte data encryption key with the KEK held by the KMS."""

    @abstractmethod
    def unwrap_dek(self, wrapped_dek: bytes, context: KmsContext) -> bytes:
        """Recover the plaintext DEK. Must deny roles without kms:Decrypt (PLATFORM_ADMIN)."""

    @abstractmethod
    def health(self) -> dict: ...
