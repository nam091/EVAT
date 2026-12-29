from __future__ import annotations

from sqlalchemy import text

from app.core.crypto import EnvelopeCipher, NONCE_SIZE
from app.ports.kms import KmsContext
from tests.conftest import auth
from tests.helpers import TENANT_A, fingerprint_for, seed_asset, seed_project

API = "/api/v1"


def _nonce(blob: bytes) -> bytes:
    return blob[1 : 1 + NONCE_SIZE]


def _create_finding(client, token, pid, *, notes="NOTES-V1", evidence="EVIDENCE-V1", title="Nonce finding"):
    body = {
        "fingerprint": fingerprint_for(pid, title),
        "jira_tag": "TM-Design",
        "owner_type": "APP",
        "owner_team": "Team-Payment",
        "severity": "High",
        "title": title,
        "rule_id": "R1",
        "evidence_summary": "idempotency_implemented=VERIFIED_FALSE",
        "recommendation": "Use idempotency keys",
        "affected_asset_keys": [],
        "sac_exploit_notes": notes,
        "va_raw_evidence": evidence,
    }
    resp = client.post(f"{API}/projects/{pid}/findings", json=body, headers=auth(token))
    assert resp.status_code == 201, resp.text
    return resp.json()["finding_id"]


def _row(admin_engine, finding_id):
    with admin_engine.connect() as conn:
        return conn.execute(
            text(
                "SELECT sac_exploit_notes_enc, va_raw_evidence_enc, dek_wrapped FROM findings WHERE finding_id = :f"
            ),
            {"f": finding_id},
        ).one()


def test_updating_one_encrypted_column_uses_fresh_nonce_and_keeps_the_other_decryptable(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    finding_id = _create_finding(client, sac, pid)

    initial = _row(admin_engine, finding_id)
    notes_v1 = bytes(initial.sac_exploit_notes_enc)
    evidence_v1 = bytes(initial.va_raw_evidence_enc)
    dek_v1 = bytes(initial.dek_wrapped)
    assert _nonce(notes_v1) != _nonce(evidence_v1)
    assert len(_nonce(notes_v1)) == 12

    # Update ONLY sac_exploit_notes: fresh nonce, evidence ciphertext untouched, same DEK.
    r1 = client.patch(f"{API}/projects/{pid}/findings/{finding_id}/sac-notes", json={"sac_exploit_notes": "NOTES-V2"}, headers=auth(sac))
    assert r1.status_code == 200, r1.text
    assert r1.json()["sac_exploit_notes"] == "NOTES-V2"
    assert r1.json()["va_raw_evidence"] == "EVIDENCE-V1"
    after1 = _row(admin_engine, finding_id)
    notes_v2 = bytes(after1.sac_exploit_notes_enc)
    evidence_after1 = bytes(after1.va_raw_evidence_enc)
    assert notes_v2 != notes_v1
    assert _nonce(notes_v2) != _nonce(notes_v1)
    assert evidence_after1 == evidence_v1
    assert bytes(after1.dek_wrapped) == dek_v1

    # Update ONLY va_raw_evidence: fresh nonce, notes ciphertext untouched, same DEK.
    r2 = client.patch(f"{API}/projects/{pid}/findings/{finding_id}/sac-notes", json={"va_raw_evidence": "EVIDENCE-V2"}, headers=auth(sac))
    assert r2.status_code == 200, r2.text
    assert r2.json()["sac_exploit_notes"] == "NOTES-V2"
    assert r2.json()["va_raw_evidence"] == "EVIDENCE-V2"
    after2 = _row(admin_engine, finding_id)
    notes_after2 = bytes(after2.sac_exploit_notes_enc)
    evidence_v2 = bytes(after2.va_raw_evidence_enc)
    assert notes_after2 == notes_v2
    assert evidence_v2 != evidence_after1
    assert _nonce(evidence_v2) != _nonce(evidence_after1)
    assert bytes(after2.dek_wrapped) == dek_v1

    # Re-encrypting the SAME plaintext still produces a fresh nonce and different ciphertext.
    r3 = client.patch(f"{API}/projects/{pid}/findings/{finding_id}/sac-notes", json={"sac_exploit_notes": "NOTES-V2"}, headers=auth(sac))
    assert r3.status_code == 200
    after3 = _row(admin_engine, finding_id)
    notes_v3 = bytes(after3.sac_exploit_notes_enc)
    assert notes_v3 != notes_after2
    assert _nonce(notes_v3) != _nonce(notes_after2)
    assert bytes(after3.va_raw_evidence_enc) == evidence_v2
    assert bytes(after3.dek_wrapped) == dek_v1

    # Both columns still decrypt through the API for SAC; DEV_INFRA never receives them.
    got = client.get(f"{API}/projects/{pid}/findings/{finding_id}", headers=auth(sac))
    assert got.json()["sac_exploit_notes"] == "NOTES-V2"
    assert got.json()["va_raw_evidence"] == "EVIDENCE-V2"
    dev_got = client.get(f"{API}/projects/{pid}/findings/{finding_id}", headers=auth(dev))
    assert dev_got.status_code == 200
    assert "sac_exploit_notes" not in dev_got.json()
    assert "va_raw_evidence" not in dev_got.json()


def test_first_secret_write_creates_dek_then_second_column_reuses_it(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    body = {
        "fingerprint": fingerprint_for(pid, "No secrets yet"),
        "jira_tag": "TM-Design",
        "owner_type": "APP",
        "owner_team": "Team-Payment",
        "severity": "Medium",
        "title": "No secrets yet",
        "rule_id": "R4",
        "evidence_summary": "sensitive_logging_masked=VERIFIED_FALSE",
        "recommendation": "Mask logs",
        "affected_asset_keys": [],
    }
    created = client.post(f"{API}/projects/{pid}/findings", json=body, headers=auth(sac))
    assert created.status_code == 201, created.text
    finding_id = created.json()["finding_id"]
    assert created.json()["sac_exploit_notes"] is None
    assert _row(admin_engine, finding_id).dek_wrapped is None

    r1 = client.patch(f"{API}/projects/{pid}/findings/{finding_id}/sac-notes", json={"sac_exploit_notes": "FIRST-NOTE"}, headers=auth(sac))
    assert r1.status_code == 200, r1.text
    row1 = _row(admin_engine, finding_id)
    assert row1.dek_wrapped is not None
    assert row1.va_raw_evidence_enc is None
    dek = bytes(row1.dek_wrapped)
    notes_v1 = bytes(row1.sac_exploit_notes_enc)

    r2 = client.patch(f"{API}/projects/{pid}/findings/{finding_id}/sac-notes", json={"va_raw_evidence": "SECOND-EVIDENCE"}, headers=auth(sac))
    assert r2.status_code == 200, r2.text
    row2 = _row(admin_engine, finding_id)
    assert bytes(row2.dek_wrapped) == dek
    assert bytes(row2.sac_exploit_notes_enc) == notes_v1
    assert row2.va_raw_evidence_enc is not None
    assert _nonce(bytes(row2.va_raw_evidence_enc)) != _nonce(notes_v1)

    got = client.get(f"{API}/projects/{pid}/findings/{finding_id}", headers=auth(sac))
    assert got.json()["sac_exploit_notes"] == "FIRST-NOTE"
    assert got.json()["va_raw_evidence"] == "SECOND-EVIDENCE"


def test_reencrypt_column_unit_fresh_nonce_shared_dek() -> None:
    from app.adapters.kms_local import LocalDevKmsAdapter
    import base64

    kek = base64.b64encode(bytes(range(32))).decode("ascii")
    cipher = EnvelopeCipher(LocalDevKmsAdapter(kek, "test-kek"))
    ciphertexts, dek_wrapped = cipher.encrypt_row(
        {"sac_exploit_notes_enc": b"notes-1", "va_raw_evidence_enc": b"evidence-1"},
        table="findings",
        tenant_id="tenant-a",
        project_id="p1",
        row_id="row-1",
        actor_role="VA_LEAD",
    )
    kwargs = dict(
        table="findings",
        tenant_id="tenant-a",
        project_id="p1",
        row_id="row-1",
        actor_role="VA_LEAD",
    )
    new_notes_1 = cipher.reencrypt_column(b"notes-1", dek_wrapped, column="sac_exploit_notes_enc", **kwargs)
    new_notes_2 = cipher.reencrypt_column(b"notes-1", dek_wrapped, column="sac_exploit_notes_enc", **kwargs)
    assert new_notes_1 != new_notes_2
    assert _nonce(new_notes_1) != _nonce(new_notes_2)
    assert _nonce(new_notes_1) != _nonce(ciphertexts["sac_exploit_notes_enc"])
    assert cipher.decrypt_column(new_notes_1, dek_wrapped, column="sac_exploit_notes_enc", **kwargs) == b"notes-1"
    assert cipher.decrypt_column(new_notes_2, dek_wrapped, column="sac_exploit_notes_enc", **kwargs) == b"notes-1"
    # The other column sharing the same dek_wrapped is untouched and still decryptable.
    assert cipher.decrypt_column(ciphertexts["va_raw_evidence_enc"], dek_wrapped, column="va_raw_evidence_enc", **kwargs) == b"evidence-1"
