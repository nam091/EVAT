from __future__ import annotations

import base64

import httpx

from app.ports.kms import IKmsProvider, KmsAccessDenied, KmsContext, KmsError


class VaultTransitKmsAdapter(IKmsProvider):
    """HashiCorp Vault Transit KMS adapter. The app token only has encrypt/decrypt on the
    transit key; PLATFORM_ADMIN operators have no decrypt capability on that key."""

    def __init__(
        self,
        *,
        addr: str,
        token: str,
        key_name: str,
        derived: bool = True,
        timeout: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        if not addr or not token or not key_name:
            raise KmsError("Vault KMS requires SAC_VAULT_ADDR, SAC_VAULT_TOKEN and SAC_VAULT_TRANSIT_KEY")
        self._addr = addr.rstrip("/")
        self._token = token
        self._key_name = key_name
        self._derived = derived
        self._client = client or httpx.Client(timeout=timeout)

    @property
    def provider_name(self) -> str:
        return "vault-transit"

    @staticmethod
    def _deny_platform_admin(context: KmsContext) -> None:
        if context.actor_role == "PLATFORM_ADMIN":
            raise KmsAccessDenied("PLATFORM_ADMIN has no kms:Decrypt capability on the transit key")

    @staticmethod
    def _context_b64(context: KmsContext) -> str:
        raw = f"{context.purpose}|{context.tenant_id}|{context.project_id}".encode("utf-8")
        return base64.b64encode(raw).decode("ascii")

    def _post(self, path: str, body: dict) -> dict:
        try:
            response = self._client.post(
                f"{self._addr}/v1/{path}",
                json=body,
                headers={"X-Vault-Token": self._token},
            )
        except httpx.HTTPError as exc:
            raise KmsError(f"Vault request failed: {exc}") from exc
        if response.status_code in (401, 403):
            raise KmsAccessDenied(f"Vault denied {path} (HTTP {response.status_code})")
        if response.status_code >= 400:
            raise KmsError(f"Vault {path} failed with HTTP {response.status_code}")
        return response.json()

    def wrap_dek(self, dek: bytes, context: KmsContext) -> bytes:
        self._deny_platform_admin(context)
        if len(dek) != 32:
            raise KmsError("DEK must be 32 bytes")
        body: dict = {"plaintext": base64.b64encode(dek).decode("ascii")}
        if self._derived:
            body["context"] = self._context_b64(context)
        data = self._post(f"transit/encrypt/{self._key_name}", body)
        ciphertext = (data.get("data") or {}).get("ciphertext")
        if not ciphertext:
            raise KmsError("Vault transit encrypt returned no ciphertext")
        return ciphertext.encode("utf-8")

    def unwrap_dek(self, wrapped_dek: bytes, context: KmsContext) -> bytes:
        self._deny_platform_admin(context)
        try:
            ciphertext = wrapped_dek.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise KmsError("malformed Vault ciphertext") from exc
        body: dict = {"ciphertext": ciphertext}
        if self._derived:
            body["context"] = self._context_b64(context)
        data = self._post(f"transit/decrypt/{self._key_name}", body)
        plaintext = (data.get("data") or {}).get("plaintext")
        if not plaintext:
            raise KmsError("Vault transit decrypt returned no plaintext")
        try:
            dek = base64.b64decode(plaintext, validate=True)
        except Exception as exc:
            raise KmsError("Vault transit returned invalid base64 plaintext") from exc
        if len(dek) != 32:
            raise KmsError("Vault transit returned a DEK with invalid length")
        return dek

    def health(self) -> dict:
        try:
            response = self._client.get(
                f"{self._addr}/v1/transit/keys/{self._key_name}",
                headers={"X-Vault-Token": self._token},
            )
            status = "ok" if response.status_code == 200 else "degraded"
        except httpx.HTTPError:
            status = "unreachable"
        return {"provider": self.provider_name, "status": status, "key_name": self._key_name}
