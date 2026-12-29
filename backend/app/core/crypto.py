from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.ports.kms import IKmsProvider, KmsContext, KmsError

CIPHER_VERSION = 1
NONCE_SIZE = 12
DEK_SIZE = 32
TAG_SIZE = 16


class PayloadDecryptionError(Exception):
    pass


@dataclass(frozen=True)
class EncryptedPayload:
    ciphertext: bytes
    dek_wrapped: bytes


def build_aad(table: str, column: str, tenant_id: str, project_id: str, row_id: str) -> str:
    return f"sac-tm:v{CIPHER_VERSION}:{table}:{column}:{tenant_id}:{project_id}:{row_id}"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EnvelopeCipher:
    """AES-256-GCM envelope encryption.

    One random 32-byte DEK per row; the DEK is wrapped by the KEK held in IKmsProvider.
    AAD binds table, column, tenant, project and row id so ciphertext cannot be swapped
    between rows or tenants.
    """

    def __init__(self, kms: IKmsProvider) -> None:
        self._kms = kms

    @staticmethod
    def _kms_context(table: str, tenant_id: str, project_id: str, actor_role: str) -> KmsContext:
        return KmsContext(purpose=f"{table}.row", tenant_id=tenant_id, project_id=project_id, actor_role=actor_role)

    def encrypt_row(
        self,
        fields: Mapping[str, bytes],
        *,
        table: str,
        tenant_id: str,
        project_id: str,
        row_id: str,
        actor_role: str,
    ) -> tuple[dict[str, bytes], bytes]:
        dek = os.urandom(DEK_SIZE)
        wrapped = self._kms.wrap_dek(dek, self._kms_context(table, tenant_id, project_id, actor_role))
        ciphertexts: dict[str, bytes] = {}
        for column, plaintext in fields.items():
            aad = build_aad(table, column, tenant_id, project_id, row_id).encode("utf-8")
            nonce = os.urandom(NONCE_SIZE)
            body = AESGCM(dek).encrypt(nonce, plaintext, aad)
            ciphertexts[column] = bytes([CIPHER_VERSION]) + nonce + body
        return ciphertexts, wrapped

    def decrypt_column(
        self,
        ciphertext: bytes,
        dek_wrapped: bytes,
        *,
        table: str,
        column: str,
        tenant_id: str,
        project_id: str,
        row_id: str,
        actor_role: str,
    ) -> bytes:
        aad = build_aad(table, column, tenant_id, project_id, row_id).encode("utf-8")
        blob = ciphertext
        if len(blob) < 1 + NONCE_SIZE + TAG_SIZE or blob[0] != CIPHER_VERSION:
            raise PayloadDecryptionError("unsupported ciphertext format")
        nonce = blob[1 : 1 + NONCE_SIZE]
        body = blob[1 + NONCE_SIZE :]
        try:
            dek = self._kms.unwrap_dek(dek_wrapped, self._kms_context(table, tenant_id, project_id, actor_role))
        except KmsError as exc:
            raise PayloadDecryptionError(f"KMS unwrap failed: {exc}") from exc
        if len(dek) != DEK_SIZE:
            raise PayloadDecryptionError("invalid DEK length")
        try:
            return AESGCM(dek).decrypt(nonce, body, aad)
        except InvalidTag as exc:
            raise PayloadDecryptionError("ciphertext authentication failed (tampered or wrong AAD)") from exc

    def reencrypt_column(
        self,
        plaintext: bytes,
        dek_wrapped: bytes,
        *,
        table: str,
        column: str,
        tenant_id: str,
        project_id: str,
        row_id: str,
        actor_role: str,
    ) -> bytes:
        """Encrypt one column with the row's existing DEK and a fresh 96-bit nonce.

        Used when updating a single encrypted column (e.g. findings.sac_exploit_notes_enc) while
        another column on the same row shares dek_wrapped: the other column's ciphertext is left
        untouched and remains decryptable.
        """
        aad = build_aad(table, column, tenant_id, project_id, row_id).encode("utf-8")
        try:
            dek = self._kms.unwrap_dek(dek_wrapped, self._kms_context(table, tenant_id, project_id, actor_role))
        except KmsError as exc:
            raise PayloadDecryptionError(f"KMS unwrap failed: {exc}") from exc
        if len(dek) != DEK_SIZE:
            raise PayloadDecryptionError("invalid DEK length")
        nonce = os.urandom(NONCE_SIZE)
        body = AESGCM(dek).encrypt(nonce, plaintext, aad)
        return bytes([CIPHER_VERSION]) + nonce + body

    def encrypt(
        self,
        plaintext: bytes,
        *,
        table: str,
        column: str,
        tenant_id: str,
        project_id: str,
        row_id: str,
        actor_role: str,
    ) -> EncryptedPayload:
        ciphertexts, wrapped = self.encrypt_row(
            {column: plaintext},
            table=table,
            tenant_id=tenant_id,
            project_id=project_id,
            row_id=row_id,
            actor_role=actor_role,
        )
        return EncryptedPayload(ciphertext=ciphertexts[column], dek_wrapped=wrapped)

    def decrypt(
        self,
        payload: EncryptedPayload,
        *,
        table: str,
        column: str,
        tenant_id: str,
        project_id: str,
        row_id: str,
        actor_role: str,
    ) -> bytes:
        return self.decrypt_column(
            payload.ciphertext,
            payload.dek_wrapped,
            table=table,
            column=column,
            tenant_id=tenant_id,
            project_id=project_id,
            row_id=row_id,
            actor_role=actor_role,
        )
