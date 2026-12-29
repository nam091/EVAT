from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.models import KnowledgeOverride, User
from app.services.audit_service import write_audit


CVE_KEY_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CWE_VALUE_RE = re.compile(r"^(?:CWE-)?(\d+)$", re.IGNORECASE)


def serialize_knowledge_override(row: KnowledgeOverride | None) -> dict[str, Any]:
    if row is None:
        return {"kind": "cve_cwe", "present": False, "entry_count": 0, "cwe_count": 0, "filename": None, "updated_at": None}
    payload = row.payload or {}
    cwes = {str(item) for values in payload.values() if isinstance(values, list) for item in values}
    return {
        "kind": row.kind,
        "present": True,
        "filename": row.filename,
        "entry_count": row.entry_count,
        "cwe_count": len(cwes),
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        "sample_keys": sorted(payload.keys())[:10],
    }


def get_knowledge_state(session: Session, admin: User) -> dict[str, Any]:
    row = session.scalar(
        select(KnowledgeOverride)
        .where(KnowledgeOverride.tenant_id == admin.tenant_id, KnowledgeOverride.kind == "cve_cwe")
        .order_by(KnowledgeOverride.updated_at.desc())
    )
    return {"cve_cwe": serialize_knowledge_override(row)}


def upload_cve_cwe_override(session: Session, admin: User, filename: str, data: bytes) -> dict[str, Any]:
    clean_name = str(filename or "cve_cwe.json").replace("\\", "/").rsplit("/", 1)[-1][:160]
    if not clean_name.lower().endswith(".json"):
        raise ApiError(422, "INVALID_KNOWLEDGE_FILE", "Tệp cập nhật kho tra cứu phải có phần mở rộng .json.")
    if not data or len(data) > 2 * 1024 * 1024:
        raise ApiError(422, "INVALID_KNOWLEDGE_FILE", "Tệp JSON cần có dung lượng từ 1 byte đến 2 MB.")
    try:
        parsed = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApiError(422, "INVALID_KNOWLEDGE_JSON", "Tệp không phải JSON hợp lệ (UTF-8).") from exc
    if not isinstance(parsed, dict) or not parsed:
        raise ApiError(422, "INVALID_KNOWLEDGE_SCHEMA", "JSON phải là đối tượng ánh xạ CVE → danh sách mã CWE.")
    if len(parsed) > 5000:
        raise ApiError(422, "INVALID_KNOWLEDGE_SCHEMA", "Tệp vượt quá giới hạn 5000 bản ghi CVE.")
    normalized: dict[str, list[str]] = {}
    invalid: list[str] = []
    for raw_key, raw_values in parsed.items():
        key = str(raw_key or "").strip().upper()
        if not CVE_KEY_RE.match(key):
            invalid.append(f"{raw_key}: mã CVE không hợp lệ")
            if len(invalid) >= 5:
                break
            continue
        if not isinstance(raw_values, list) or not raw_values or len(raw_values) > 20:
            invalid.append(f"{key}: giá trị phải là danh sách CWE không rỗng (tối đa 20)")
            if len(invalid) >= 5:
                break
            continue
        values: list[str] = []
        for item in raw_values:
            match = CWE_VALUE_RE.match(str(item).strip())
            if not match:
                invalid.append(f"{key}: CWE không hợp lệ ({item})")
                break
            token = match.group(1)
            if token not in values:
                values.append(token)
        if len(invalid) >= 5:
            break
        if not values:
            continue
        normalized[key] = values
    if invalid:
        raise ApiError(422, "INVALID_KNOWLEDGE_SCHEMA", "Schema JSON không hợp lệ: " + "; ".join(invalid[:5]))
    if not normalized:
        raise ApiError(422, "INVALID_KNOWLEDGE_SCHEMA", "Tệp JSON không chứa bản ghi CVE hợp lệ nào.")
    existing = session.scalar(
        select(KnowledgeOverride)
        .where(KnowledgeOverride.tenant_id == admin.tenant_id, KnowledgeOverride.kind == "cve_cwe")
        .order_by(KnowledgeOverride.updated_at.desc())
    )
    if existing is None:
        existing = KnowledgeOverride(
            tenant_id=admin.tenant_id,
            kind="cve_cwe",
            filename=clean_name,
            payload=normalized,
            entry_count=len(normalized),
            uploaded_by=admin.id,
        )
        session.add(existing)
    else:
        existing.filename = clean_name
        existing.payload = normalized
        existing.entry_count = len(normalized)
        existing.uploaded_by = admin.id
        existing.updated_at = datetime.now(timezone.utc)
    session.flush()
    write_audit(
        session,
        tenant_id=admin.tenant_id,
        project_id=None,
        actor=admin,
        action="knowledge.override_updated",
        target_type="knowledge_override",
        target_id=str(existing.id),
        detail={"kind": "cve_cwe", "filename": clean_name, "entry_count": len(normalized)},
    )
    return {"cve_cwe": serialize_knowledge_override(existing)}


def delete_cve_cwe_override(session: Session, admin: User) -> dict[str, Any]:
    rows = session.scalars(
        select(KnowledgeOverride).where(KnowledgeOverride.tenant_id == admin.tenant_id, KnowledgeOverride.kind == "cve_cwe")
    ).all()
    for row in rows:
        session.delete(row)
    session.flush()
    write_audit(
        session,
        tenant_id=admin.tenant_id,
        project_id=None,
        actor=admin,
        action="knowledge.override_deleted",
        target_type="knowledge_override",
        target_id="cve_cwe",
        detail={"kind": "cve_cwe", "removed": len(rows)},
    )
    return {"deleted": True, "removed": len(rows), "cve_cwe": serialize_knowledge_override(None)}
