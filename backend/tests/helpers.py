from __future__ import annotations

import hashlib
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import text

TENANT_A = "tenant-a"
TENANT_B = "tenant-b"


def fingerprint_for(project_id: UUID | str, scope: str, rule: str = "R1") -> str:
    return hashlib.sha256(f"{project_id}|{scope}|{rule}".encode("utf-8")).hexdigest()


def seed_project(
    engine: Any,
    tenant_id: str,
    name: str,
    *,
    project_id: UUID | None = None,
    ai_policy: str = "DISABLED",
    glossary_terms: list[str] | None = None,
) -> UUID:
    pid = project_id or uuid4()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO projects (project_id, tenant_id, name, ai_policy, glossary_terms) "
                "VALUES (:pid, :tenant, :name, :policy, CAST(:glossary AS jsonb))"
            ),
            {
                "pid": pid,
                "tenant": tenant_id,
                "name": name,
                "policy": ai_policy,
                "glossary": __import__("json").dumps(glossary_terms or []),
            },
        )
    return pid


def seed_asset(
    engine: Any,
    tenant_id: str,
    project_id: UUID,
    asset_key: str,
    *,
    owner_team: str = "Team-Payment",
    zone: str = "APP",
    selectors: dict | None = None,
    exposure_flags: dict | None = None,
    lifecycle_status: str = "ACTIVE",
) -> UUID:
    aid = uuid4()
    import json

    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO assets (asset_id, tenant_id, project_id, asset_key, owner_team, zone, selectors, exposure_flags, lifecycle_status) "
                "VALUES (:aid, :tenant, :pid, :key, :owner, :zone, CAST(:selectors AS jsonb), CAST(:flags AS jsonb), :lifecycle)"
            ),
            {
                "aid": aid,
                "tenant": tenant_id,
                "pid": project_id,
                "key": asset_key,
                "owner": owner_team,
                "zone": zone,
                "selectors": json.dumps(selectors or {}),
                "flags": json.dumps(exposure_flags or {}),
                "lifecycle": lifecycle_status,
            },
        )
    return aid


def seed_flow(
    engine: Any,
    tenant_id: str,
    project_id: UUID,
    flow_key: str,
    *,
    source: str | None = None,
    target: str | None = None,
    auth_mode: str = "JWT",
    op_type: str = "WRITE",
    data_class: list[str] | None = None,
    crosses_trust_boundary: bool = True,
    has_object_id_param: bool = False,
    idempotency_implemented: str = "UNKNOWN",
    object_level_authz_verified: str = "UNKNOWN",
    sensitive_logging_masked: str = "UNKNOWN",
    rate_limit_and_lockout_verified: str = "UNKNOWN",
    webhook_hmac_and_replay_verified: str = "UNKNOWN",
) -> UUID:
    fid = uuid4()
    if source is None or target is None:
        left = flow_key.split(":", 1)[0]
        source, target = left.split("->", 1)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO flows (flow_id, tenant_id, project_id, flow_key, source_asset_key, target_asset_key, "
                "crosses_trust_boundary, data_class, auth_mode, op_type, has_object_id_param, idempotency_implemented, "
                "object_level_authz_verified, sensitive_logging_masked, rate_limit_and_lockout_verified, webhook_hmac_and_replay_verified) "
                "VALUES (:fid, :tenant, :pid, :fk, :src, :tgt, :cross, :dc, :auth, :op, :obj, :idem, :obj_authz, :log_mask, :rate_limit, :webhook)"
            ),
            {
                "fid": fid,
                "tenant": tenant_id,
                "pid": project_id,
                "fk": flow_key,
                "src": source,
                "tgt": target,
                "cross": crosses_trust_boundary,
                "dc": data_class or ["PII"],
                "auth": auth_mode,
                "op": op_type,
                "obj": has_object_id_param,
                "idem": idempotency_implemented,
                "obj_authz": object_level_authz_verified,
                "log_mask": sensitive_logging_masked,
                "rate_limit": rate_limit_and_lockout_verified,
                "webhook": webhook_hmac_and_replay_verified,
            },
        )
    return fid


def seed_finding(
    engine: Any,
    tenant_id: str,
    project_id: UUID,
    *,
    fingerprint: str | None = None,
    title: str = "Test finding",
    severity: str = "High",
    status: str = "OPEN",
    disposition: str = "MITIGATE",
    jira_tag: str = "TM-Design",
    owner_type: str = "APP",
    owner_team: str = "Team-Payment",
    rule_id: str = "R1",
    target_key: str | None = None,
    notes_enc: bytes | None = None,
    evidence_enc: bytes | None = None,
    dek_wrapped: bytes | None = None,
    finding_id: UUID | None = None,
) -> UUID:
    fid = finding_id or uuid4()
    fp = fingerprint or fingerprint_for(project_id, title)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO findings (finding_id, tenant_id, project_id, fingerprint, jira_tag, owner_type, owner_team, "
                "severity, status, disposition, rule_id, target_key, title, sac_exploit_notes_enc, va_raw_evidence_enc, dek_wrapped) "
                "VALUES (:fid, :tenant, :pid, :fp, :tag, :otype, :team, :sev, :status, :disp, :rule, :target_key, :title, :notes, :evid, :dek)"
            ),
            {
                "fid": fid,
                "tenant": tenant_id,
                "pid": project_id,
                "fp": fp,
                "tag": jira_tag,
                "otype": owner_type,
                "team": owner_team,
                "sev": severity,
                "status": status,
                "disp": disposition,
                "rule": rule_id,
                "target_key": target_key,
                "title": title,
                "notes": notes_enc,
                "evid": evidence_enc,
                "dek": dek_wrapped,
            },
        )
    return fid


def link_finding_asset(engine: Any, tenant_id: str, project_id: UUID, finding_id: UUID, asset_id: UUID) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO finding_affected_assets (finding_id, asset_id, tenant_id, project_id) "
                "VALUES (:fid, :aid, :tenant, :pid)"
            ),
            {"fid": finding_id, "aid": asset_id, "tenant": tenant_id, "pid": project_id},
        )
