from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.ports.kms import IKmsProvider, KmsAccessDenied, KmsContext, KmsError

WRAP_PREFIX = b"L1"
NONCE_SIZE = 12
DEK_SIZE = 32


class LocalDevKmsAdapter(IKmsProvider):
    """Dev/test KMS: KEK loaded from env (base64, 32 bytes). Mirrors the Vault policy where
    PLATFORM_ADMIN has no kms:Decrypt capability."""

    def __init__(self, kek_b64: str, key_id: str = "sac-tm-dev-kek-v1") -> None:
        if not kek_b64:
            raise KmsError("SAC_KMS_LOCAL_KEK_B64 is not configured")
        try:
            kek = base64.b64decode(kek_b64, validate=True)
        except Exception as exc:
            raise KmsError("SAC_KMS_LOCAL_KEK_B64 is not valid base64") from exc
        if len(kek) != 32:
            raise KmsError("KEK must be exactly 32 bytes (AES-256)")
        self._kek = kek
        self._key_id = key_id

    @property
    def provider_name(self) -> str:
        return "local-dev-kms"

    def _aad(self, context: KmsContext) -> bytes:
        return f"{self._key_id}|{context.purpose}|{context.tenant_id}|{context.project_id}".encode("utf-8")

    @staticmethod
    def _deny_platform_admin(context: KmsContext) -> None:
        if context.actor_role == "PLATFORM_ADMIN":
            raise KmsAccessDenied("PLATFORM_ADMIN has no kms:Decrypt/kms:Encrypt capability")

    def wrap_dek(self, dek: bytes, context: KmsContext) -> bytes:
        self._deny_platform_admin(context)
        if len(dek) != DEK_SIZE:
            raise KmsError("DEK must be 32 bytes")
        nonce = os.urandom(NONCE_SIZE)
        ciphertext = AESGCM(self._kek).encrypt(nonce, dek, self._aad(context))
        return WRAP_PREFIX + nonce + ciphertext

    def unwrap_dek(self, wrapped_dek: bytes, context: KmsContext) -> bytes:
        self._deny_platform_admin(context)
        if not wrapped_dek.startswith(WRAP_PREFIX) or len(wrapped_dek) < len(WRAP_PREFIX) + NONCE_SIZE + 16:
            raise KmsError("malformed wrapped DEK")
        nonce = wrapped_dek[len(WRAP_PREFIX) : len(WRAP_PREFIX) + NONCE_SIZE]
        ciphertext = wrapped_dek[len(WRAP_PREFIX) + NONCE_SIZE :]
        try:
            return AESGCM(self._kek).decrypt(nonce, ciphertext, self._aad(context))
        except InvalidTag as exc:
            raise KmsError("wrapped DEK authentication failed") from exc

    def health(self) -> dict:
        return {"provider": self.provider_name, "status": "ok", "key_id": self._key_id}
