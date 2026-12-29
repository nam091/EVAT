from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import text

from app.adapters.kms_local import LocalDevKmsAdapter
from app.adapters.kms_vault import VaultTransitKmsAdapter
from app.core.crypto import EnvelopeCipher, PayloadDecryptionError, sha256_hex
from app.ports.kms import KmsAccessDenied, KmsContext, KmsError
from tests.conftest import TEST_KEK_B64, auth
from tests.helpers import TENANT_A, fingerprint_for, seed_asset, seed_finding, seed_project

API = "/api/v1"
ROOT_DIR = Path(__file__).resolve().parents[2]


def _ctx(role: str = "VA_LEAD", purpose: str = "diagrams.row", project: str = "p1") -> KmsContext:
    return KmsContext(purpose=purpose, tenant_id=TENANT_A, project_id=project, actor_role=role)


# --------------------------------------------------------------------------- LocalDevKmsAdapter
def test_local_kms_wrap_unwrap_roundtrip_and_context_binding() -> None:
    kms = LocalDevKmsAdapter(TEST_KEK_B64, "test-kek")
    dek = os.urandom(32)
    wrapped = kms.wrap_dek(dek, _ctx())
    assert wrapped != dek
    assert dek not in wrapped
    assert kms.unwrap_dek(wrapped, _ctx()) == dek
    # Context (purpose / tenant / project) is bound as AAD: a different context cannot unwrap.
    with pytest.raises(KmsError):
        kms.unwrap_dek(wrapped, _ctx(purpose="findings.row"))
    with pytest.raises(KmsError):
        kms.unwrap_dek(wrapped, _ctx(project="p2"))
    # Tampering with the wrapped blob is detected.
    tampered = bytearray(wrapped)
    tampered[-1] ^= 0x01
    with pytest.raises(KmsError):
        kms.unwrap_dek(bytes(tampered), _ctx())
    assert kms.health()["status"] == "ok"


def test_local_kms_denies_platform_admin() -> None:
    kms = LocalDevKmsAdapter(TEST_KEK_B64, "test-kek")
    dek = os.urandom(32)
    with pytest.raises(KmsAccessDenied):
        kms.wrap_dek(dek, _ctx(role="PLATFORM_ADMIN"))
    wrapped = kms.wrap_dek(dek, _ctx())
    with pytest.raises(KmsAccessDenied):
        kms.unwrap_dek(wrapped, _ctx(role="PLATFORM_ADMIN"))


@pytest.mark.parametrize("bad_kek", ["", "not-base64!!!", base64.b64encode(b"short").decode(), base64.b64encode(b"x" * 16).decode()])
def test_local_kms_rejects_invalid_kek(bad_kek: str) -> None:
    with pytest.raises(KmsError):
        LocalDevKmsAdapter(bad_kek, "test-kek")


# --------------------------------------------------------------------------- EnvelopeCipher
def test_envelope_cipher_roundtrip_randomized_and_aad_bound() -> None:
    cipher = EnvelopeCipher(LocalDevKmsAdapter(TEST_KEK_B64, "test-kek"))
    plaintext = b"<mxfile><diagram>confidential DFD</diagram></mxfile>"
    kwargs = dict(table="diagrams", column="dfd_xml_enc", tenant_id=TENANT_A, project_id="p1", row_id="row-1", actor_role="VA_LEAD")
    first = cipher.encrypt(plaintext, **kwargs)
    second = cipher.encrypt(plaintext, **kwargs)
    assert first.ciphertext != second.ciphertext  # random DEK + nonce per encryption
    assert first.dek_wrapped != second.dek_wrapped
    assert plaintext not in first.ciphertext
    assert cipher.decrypt(first, **kwargs) == plaintext
    assert cipher.decrypt(second, **kwargs) == plaintext

    # Row binding: ciphertext cannot be moved to another row / project / column.
    for override in ({"row_id": "row-2"}, {"project_id": "p2"}, {"column": "frozen_bundle_enc"}, {"tenant_id": "tenant-b"}):
        with pytest.raises(PayloadDecryptionError):
            cipher.decrypt(first, **{**kwargs, **override})
    # Swapping ciphertext between rows fails.
    swapped = type(first)(ciphertext=second.ciphertext, dek_wrapped=first.dek_wrapped)
    with pytest.raises(PayloadDecryptionError):
        cipher.decrypt(swapped, **kwargs)


def test_envelope_cipher_detects_tampering() -> None:
    cipher = EnvelopeCipher(LocalDevKmsAdapter(TEST_KEK_B64, "test-kek"))
    kwargs = dict(table="findings", column="sac_exploit_notes_enc", tenant_id=TENANT_A, project_id="p1", row_id="f1", actor_role="VA_LEAD")
    payload = cipher.encrypt(b"exploit notes", **kwargs)
    tampered_ct = bytearray(payload.ciphertext)
    tampered_ct[-1] ^= 0x01
    with pytest.raises(PayloadDecryptionError):
        cipher.decrypt(type(payload)(ciphertext=bytes(tampered_ct), dek_wrapped=payload.dek_wrapped), **kwargs)
    tampered_dek = bytearray(payload.dek_wrapped)
    tampered_dek[-1] ^= 0x01
    with pytest.raises(PayloadDecryptionError):
        cipher.decrypt(type(payload)(ciphertext=payload.ciphertext, dek_wrapped=bytes(tampered_dek)), **kwargs)
    with pytest.raises(PayloadDecryptionError):
        cipher.decrypt(type(payload)(ciphertext=b"short", dek_wrapped=payload.dek_wrapped), **kwargs)


# --------------------------------------------------------------------------- VaultTransitKmsAdapter
class _FakeVault:
    def __init__(self, kek: bytes) -> None:
        self.kek = kek
        self.calls: list[tuple[str, str, dict]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        self.calls.append((request.method, request.url.path, body))
        if request.headers.get("X-Vault-Token") != "app-token":
            return httpx.Response(403, json={"errors": ["permission denied"]})
        if request.url.path == "/v1/transit/encrypt/sac-tm-kek":
            nonce = os.urandom(12)
            ct = AESGCM(self.kek).encrypt(nonce, base64.b64decode(body["plaintext"]), body.get("context", "").encode())
            return httpx.Response(200, json={"data": {"ciphertext": "vault:v1:" + base64.b64encode(nonce + ct).decode()}})
        if request.url.path == "/v1/transit/decrypt/sac-tm-kek":
            raw = base64.b64decode(body["ciphertext"].removeprefix("vault:v1:"))
            pt = AESGCM(self.kek).decrypt(raw[:12], raw[12:], body.get("context", "").encode())
            return httpx.Response(200, json={"data": {"plaintext": base64.b64encode(pt).decode()}})
        if request.url.path == "/v1/transit/keys/sac-tm-kek":
            return httpx.Response(200, json={"data": {"name": "sac-tm-kek"}})
        return httpx.Response(404, json={"errors": ["not found"]})


def test_vault_transit_adapter_roundtrip_with_mock_transport() -> None:
    fake = _FakeVault(os.urandom(32))
    client = httpx.Client(transport=httpx.MockTransport(fake.handler))
    adapter = VaultTransitKmsAdapter(addr="http://vault.test:8200", token="app-token", key_name="sac-tm-kek", client=client)
    dek = os.urandom(32)
    wrapped = adapter.wrap_dek(dek, _ctx())
    assert wrapped.startswith(b"vault:v1:")
    assert adapter.unwrap_dek(wrapped, _ctx()) == dek
    assert fake.calls[0][0:2] == ("POST", "/v1/transit/encrypt/sac-tm-kek")
    assert "plaintext" in fake.calls[0][2] and "context" in fake.calls[0][2]
    assert fake.calls[1][0:2] == ("POST", "/v1/transit/decrypt/sac-tm-kek")
    assert adapter.health()["status"] == "ok"

    # PLATFORM_ADMIN is denied locally, without any Vault call.
    calls_before = len(fake.calls)
    with pytest.raises(KmsAccessDenied):
        adapter.unwrap_dek(wrapped, _ctx(role="PLATFORM_ADMIN"))
    assert len(fake.calls) == calls_before


def test_vault_transit_adapter_maps_403_to_access_denied() -> None:
    fake = _FakeVault(os.urandom(32))
    client = httpx.Client(transport=httpx.MockTransport(fake.handler))
    adapter = VaultTransitKmsAdapter(addr="http://vault.test:8200", token="wrong-token", key_name="sac-tm-kek", client=client)
    with pytest.raises(KmsAccessDenied):
        adapter.wrap_dek(os.urandom(32), _ctx())


def test_vault_policy_grants_only_app_token_encrypt_decrypt() -> None:
    policy = (ROOT_DIR / "deploy" / "vault" / "transit-policy.hcl").read_text(encoding="utf-8")
    assert 'path "transit/encrypt/sac-tm-kek"' in policy
    assert 'path "transit/decrypt/sac-tm-kek"' in policy
    assert "PLATFORM_ADMIN" in policy and "MUST NOT" in policy
    assert "sudo" not in policy and 'capabilities = ["*"]' not in policy


# --------------------------------------------------------------------------- At-rest encryption through the API
def test_diagram_payload_is_encrypted_at_rest_and_roundtrips_via_api(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    seed_asset(admin_engine, TENANT_A, pid, "svc-payment-gw", owner_team="Team-Payment", zone="APP")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    xml = (
        '<mxfile host="app.diagrams.net"><diagram id="d1" name="DFD"><mxGraphModel><root><mxCell id="0"/>'
        '<object label="Payment Gateway" asset_key="svc-payment-gw" id="c1"><mxCell vertex="1" parent="1"/></object>'
        "</root></mxGraphModel></diagram></mxfile>"
    )
    response = client.post(f"{API}/projects/{pid}/diagrams", json={"dfd_xml": xml}, headers=auth(token))
    assert response.status_code == 201, response.text
    diagram_id = response.json()["diagram_id"]

    with admin_engine.connect() as conn:
        row = conn.execute(
            text("SELECT dfd_xml_enc, dek_wrapped, encode(dfd_xml_enc, 'escape') AS escaped FROM diagrams WHERE diagram_id = :d"),
            {"d": diagram_id},
        ).one()
    ciphertext = bytes(row.dfd_xml_enc)
    wrapped = bytes(row.dek_wrapped)
    assert ciphertext != xml.encode("utf-8")
    assert b"mxfile" not in ciphertext and b"svc-payment-gw" not in ciphertext and b"Payment Gateway" not in ciphertext
    assert "mxfile" not in row.escaped and "svc-payment-gw" not in row.escaped
    assert b"mxfile" not in wrapped and len(wrapped) > 32

    got = client.get(f"{API}/projects/{pid}/diagrams/{diagram_id}", headers=auth(token))
    assert got.status_code == 200
    assert got.json()["dfd_xml"] == xml

    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    assert client.get(f"{API}/projects/{pid}/diagrams/{diagram_id}", headers=auth(dev)).json()["dfd_xml"] == xml


def test_finding_secrets_are_encrypted_at_rest(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    seed_asset(admin_engine, TENANT_A, pid, "svc-payment-gw")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    notes = "Exploit chain: reuse session token via IDOR on /payments/{id} - internal SAC only"
    raw_evidence = "raw scanner output: 10.20.30.50:5432 password=hunter2"
    body = {
        "fingerprint": fingerprint_for(pid, "encrypted-finding"),
        "jira_tag": "TM-Design",
        "owner_type": "APP",
        "owner_team": "Team-Payment",
        "severity": "High",
        "title": "IDOR on payment object",
        "rule_id": "R2",
        "affected_asset_keys": ["svc-payment-gw"],
        "sac_exploit_notes": notes,
        "va_raw_evidence": raw_evidence,
    }
    created = client.post(f"{API}/projects/{pid}/findings", json=body, headers=auth(token))
    assert created.status_code == 201, created.text
    finding_id = created.json()["finding_id"]

    with admin_engine.connect() as conn:
        row = conn.execute(
            text("SELECT sac_exploit_notes_enc, va_raw_evidence_enc, dek_wrapped FROM findings WHERE finding_id = :f"),
            {"f": finding_id},
        ).one()
    assert row.sac_exploit_notes_enc is not None
    assert row.va_raw_evidence_enc is not None
    assert row.dek_wrapped is not None
    assert b"Exploit chain" not in bytes(row.sac_exploit_notes_enc)
    assert b"hunter2" not in bytes(row.va_raw_evidence_enc)
    assert b"hunter2" not in bytes(row.dek_wrapped)
    assert b"10.20.30.50" not in bytes(row.va_raw_evidence_enc)

    sac_view = client.get(f"{API}/projects/{pid}/findings/{finding_id}", headers=auth(token)).json()
    assert sac_view["sac_exploit_notes"] == notes
    assert sac_view["va_raw_evidence"] == raw_evidence

    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    dev_view = client.get(f"{API}/projects/{pid}/findings/{finding_id}", headers=auth(dev)).json()
    assert "sac_exploit_notes" not in dev_view
    assert "va_raw_evidence" not in dev_view


def test_snapshot_bundle_is_encrypted_at_rest(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    seed_asset(admin_engine, TENANT_A, pid, "svc-payment-gw")
    finding_id = seed_finding(admin_engine, TENANT_A, pid, title="Accepted finding")
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    owner = make_token("VA_LEAD", TENANT_A, [str(pid)])
    justification = "Accepted with compensating WAF and 24x7 monitoring for Q1"
    response = client.post(
        f"{API}/projects/{pid}/findings/{finding_id}/risk-acceptance",
        json={"review_date": "2027-03-01", "external_approver_name": "Nguyen Van A — CISO", "approval_reference": "BB-2026-001", "justification": justification},
        headers=auth(owner),
    )
    assert response.status_code == 201, response.text
    snapshot_id = response.json()["snapshot_id"]

    with admin_engine.connect() as conn:
        row = conn.execute(
            text("SELECT frozen_bundle_enc, dek_wrapped, frozen_payload_hash FROM assessment_snapshots WHERE snapshot_id = :s"),
            {"s": snapshot_id},
        ).one()
    ciphertext = bytes(row.frozen_bundle_enc)
    assert b"sac-tm.snapshot.v1" not in ciphertext
    assert b"svc-payment-gw" not in ciphertext
    assert b"compensating WAF" not in ciphertext
    assert b"sac-tm.snapshot.v1" not in bytes(row.dek_wrapped)
    assert len(row.frozen_payload_hash) == 64

    detail = client.get(f"{API}/projects/{pid}/snapshots/{snapshot_id}", headers=auth(sac))
    assert detail.status_code == 200
    body = detail.json()
    assert body["hash_verified"] is True
    assert body["bundle"]["justification"] == justification
    assert body["bundle"]["assets"][0]["asset_key"] == "svc-payment-gw"
    assert sha256_hex(json.dumps(body["bundle"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")) == row.frozen_payload_hash
