from __future__ import annotations

import hashlib
import io
import json
import os
import re
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import ApiError
from app.engines.verification import VerificationValidationError, compute_residual, validate_verification_payload
from app.models import (
    EDGE_STATUSES,
    LAYERS,
    MACHINE_SEGREGATIONS,
    PROVENANCES,
    SEVERITIES,
    SNAPSHOT_KINDS,
    SOURCE_DOMAINS,
    STRIDE_CATEGORIES,
    STRIDE_TARGET_TYPES,
    VERIFICATION_STATUSES,
    AssessmentSnapshot,
    EvidenceAttachment,
    Finding,
    FindingVerification,
    GraphEdge,
    GraphNode,
    Project,
    StrideAssessment,
    User,
)
from app.services.analysis_service import edge_to_dict, finding_to_dict, node_to_dict, verification_to_dict
from app.services.audit_service import write_audit
from app.services.evidence_service import _validate_content, _validate_filename, evidence_root
from app.services.project_service import _counts_for, _serialize

BUNDLE_SCHEMA = "evat.bundle.v1"
BUNDLE_PROJECT_SCHEMA = "evat.bundle.project.v1"
MAX_SINGLE_JSON_BYTES = 32 * 1024 * 1024
MAX_EVIDENCE_BYTES = 10 * 1024 * 1024
ALLOWED_BUNDLE_PREFIXES = ("evidences/",)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_code(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9-]+", "-", str(value or "").strip().upper()).strip("-")
    return cleaned[:32] or "EVAT"


def _parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _as_dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list) else []


def _invalid(message: str, details: dict[str, Any] | None = None) -> ApiError:
    return ApiError(422, "BUNDLE_INVALID", message, details=details)


def _zip_entry_bytes(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    try:
        with zf.open(info, "r") as handle:
            data = handle.read(limit + 1)
    except (RuntimeError, zipfile.BadZipFile, OSError, EOFError) as exc:
        raise _invalid("Không đọc được tệp trong bundle (tệp hỏng hoặc được mã hóa).", {"entry": info.filename}) from exc
    if len(data) > limit:
        raise ApiError(422, "BUNDLE_ZIP_BOMB", "Tệp bundle vượt quá giới hạn kích thước sau giải nén.")
    if len(data) != info.file_size:
        raise ApiError(422, "BUNDLE_INTEGRITY_ERROR", "Kích thước tệp trong bundle không khớp khai báo.")
    return data


def _validate_zip_name(name: str) -> str:
    if not name or "\x00" in name or "\\" in name:
        raise _invalid("Tên tệp trong bundle không hợp lệ.")
    if name.startswith("/") or name.startswith("./") or re.match(r"^[A-Za-z]:", name):
        raise _invalid("Bundle chứa đường dẫn tuyệt đối hoặc không an toàn.")
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise _invalid("Bundle chứa đường dẫn không an toàn (path traversal).", {"entry": name})
    normalized = "/".join(path.parts)
    if normalized not in {"manifest.json", "project.json"} and not normalized.startswith(ALLOWED_BUNDLE_PREFIXES):
        raise _invalid("Bundle chứa tệp ngoài danh mục cho phép.", {"entry": normalized})
    return normalized


def export_bundle(session: Session, project: Project) -> tuple[bytes, str]:
    settings = get_settings()
    exported_at = datetime.now(timezone.utc).isoformat()
    nodes = [
        node_to_dict(node)
        for node in session.scalars(select(GraphNode).where(GraphNode.project_id == project.id).order_by(GraphNode.node_key))
    ]
    edges = [
        edge_to_dict(edge)
        for edge in session.scalars(select(GraphEdge).where(GraphEdge.project_id == project.id).order_by(GraphEdge.edge_key))
    ]
    findings = [
        finding_to_dict(row)
        for row in session.scalars(select(Finding).where(Finding.project_id == project.id).order_by(Finding.finding_ref_id))
    ]
    verifications = [
        verification_to_dict(row)
        for row in session.scalars(select(FindingVerification).where(FindingVerification.project_id == project.id).order_by(FindingVerification.finding_ref_id))
    ]
    stride_rows = session.scalars(
        select(StrideAssessment).where(StrideAssessment.project_id == project.id).order_by(StrideAssessment.created_at, StrideAssessment.id)
    ).all()
    stride_assessments = [
        {
            "id": str(row.id),
            "target_type": row.target_type,
            "target_key": row.target_key,
            "stride_category": row.stride_category,
            "manual_note": row.manual_note or "",
            "manual_result": row.manual_result,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        }
        for row in stride_rows
    ]
    snapshots = [
        {
            "id": str(row.id),
            "label": row.label,
            "kind": row.kind,
            "payload": row.payload or {},
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in session.scalars(
            select(AssessmentSnapshot).where(AssessmentSnapshot.project_id == project.id).order_by(AssessmentSnapshot.created_at, AssessmentSnapshot.id)
        )
    ]

    root = evidence_root()
    archive_files: list[tuple[str, bytes]] = []
    evidences: list[dict[str, Any]] = []
    missing_evidences: list[str] = []
    evidence_rows = session.scalars(
        select(EvidenceAttachment).where(EvidenceAttachment.project_id == project.id).order_by(EvidenceAttachment.created_at, EvidenceAttachment.id)
    ).all()
    for row in evidence_rows:
        path = (root / row.stored_name).resolve()
        if root not in path.parents or not path.is_file():
            missing_evidences.append(str(row.id))
            continue
        data = path.read_bytes()
        ext = PurePosixPath(row.filename).suffix.lower()
        archive_path = f"evidences/{row.id}{ext}"
        archive_files.append((archive_path, data))
        evidences.append(
            {
                "id": str(row.id),
                "finding_ref_id": row.finding_ref_id,
                "stride_assessment_id": str(row.stride_assessment_id) if row.stride_assessment_id else None,
                "filename": row.filename,
                "content_type": row.content_type,
                "size_bytes": row.size_bytes,
                "sha256": row.sha256,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "archive_path": archive_path,
            }
        )

    project_document = {
        "schema": BUNDLE_PROJECT_SCHEMA,
        "exported_at": exported_at,
        "app_version": settings.app_version,
        "project": {
            "name": project.name,
            "code": project.code,
            "description": project.description,
            "status": project.status,
            "crown_jewel_roles": project.crown_jewel_roles or ["Database"],
        },
        "nodes": nodes,
        "edges": edges,
        "findings": findings,
        "verifications": verifications,
        "manual_overrides": [
            {"node_key": node["node_key"], "fields": node["manual_overrides"]}
            for node in nodes
            if node.get("manual_overrides")
        ],
        "stride_assessments": stride_assessments,
        "snapshots": snapshots,
        "evidences": evidences,
        "counts": {
            "nodes": len(nodes),
            "edges": len(edges),
            "findings": len(findings),
            "verifications": len(verifications),
            "manual_overrides": sum(1 for node in nodes if node.get("manual_overrides")),
            "stride_assessments": len(stride_assessments),
            "snapshots": len(snapshots),
            "evidences": len(evidences),
        },
    }
    project_bytes = json.dumps(project_document, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    files_for_manifest: list[tuple[str, bytes]] = [("project.json", project_bytes), *archive_files]
    manifest = {
        "schema": BUNDLE_SCHEMA,
        "app_version": settings.app_version,
        "exported_at": exported_at,
        "project": {
            "name": project.name,
            "code": project.code,
            "status": project.status,
        },
        "counts": project_document["counts"],
        "missing_evidences": missing_evidences,
        "files": [
            {"path": name, "size_bytes": len(data), "sha256": _sha256(data)}
            for name, data in sorted(files_for_manifest, key=lambda item: item[0])
        ],
    }
    manifest_bytes = json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for name, data in [("manifest.json", manifest_bytes), *sorted(files_for_manifest, key=lambda item: item[0])]:
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16
            zf.writestr(info, data)
    filename = f"evat-{_safe_code(project.code)}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M')}.evat.zip"
    return buffer.getvalue(), filename


def _read_bundle_zip(data: bytes) -> tuple[dict[str, Any], dict[str, Any], dict[str, bytes]]:
    settings = get_settings()
    max_upload = int(settings.max_upload_bytes)
    if not data:
        raise _invalid("Tệp bundle rỗng.")
    if len(data) > max_upload:
        raise ApiError(413, "BUNDLE_TOO_LARGE", "Tệp bundle vượt quá dung lượng cho phép.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        raise _invalid("Tệp tải lên không phải bundle ZIP hợp lệ.") from exc
    with zf:
        infos = zf.infolist()
        if len(infos) > int(settings.max_zip_entries):
            raise ApiError(422, "BUNDLE_ZIP_BOMB", "Bundle có quá nhiều tệp.")
        total_uncompressed = 0
        seen: set[str] = set()
        contents: dict[str, bytes] = {}
        for info in infos:
            if info.is_dir():
                raise _invalid("Bundle không được chứa thư mục.", {"entry": info.filename})
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise _invalid("Bundle không được chứa symbolic link.", {"entry": info.filename})
            name = _validate_zip_name(info.filename)
            if name in seen:
                raise _invalid("Bundle chứa tệp trùng tên.", {"entry": name})
            seen.add(name)
            total_uncompressed += int(info.file_size)
            if total_uncompressed > int(settings.max_zip_uncompressed_bytes):
                raise ApiError(422, "BUNDLE_ZIP_BOMB", "Tổng dung lượng giải nén của bundle vượt giới hạn.")
            limit = MAX_EVIDENCE_BYTES if name.startswith("evidences/") else MAX_SINGLE_JSON_BYTES
            if int(info.file_size) > limit:
                raise ApiError(422, "BUNDLE_ZIP_BOMB", "Một tệp trong bundle vượt quá giới hạn kích thước.")
            if info.file_size > 1024 * 1024 and info.compress_size > 0:
                if info.file_size / info.compress_size > int(settings.max_zip_compression_ratio):
                    raise ApiError(422, "BUNDLE_ZIP_BOMB", "Tỷ lệ nén của bundle bất thường (nghi zip-bomb).")
            contents[name] = _zip_entry_bytes(zf, info, limit)

    if "manifest.json" not in contents or "project.json" not in contents:
        raise _invalid("Bundle thiếu manifest.json hoặc project.json.")
    try:
        manifest = json.loads(contents["manifest.json"].decode("utf-8"))
        project_doc = json.loads(contents["project.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _invalid("Manifest hoặc project.json trong bundle không phải JSON hợp lệ.") from exc
    if not isinstance(manifest, dict) or manifest.get("schema") != BUNDLE_SCHEMA:
        raise _invalid("Schema manifest không được hỗ trợ.")
    if not isinstance(project_doc, dict) or project_doc.get("schema") != BUNDLE_PROJECT_SCHEMA:
        raise _invalid("Schema project.json không được hỗ trợ.")
    manifest_files = manifest.get("files")
    if not isinstance(manifest_files, list) or not manifest_files:
        raise _invalid("Manifest thiếu danh sách files.")
    expected: dict[str, dict[str, Any]] = {}
    for entry in manifest_files:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise _invalid("Mục files trong manifest không hợp lệ.")
        path = _validate_zip_name(entry["path"])
        if path in expected:
            raise _invalid("Manifest lặp đường dẫn tệp.", {"entry": path})
        expected[path] = entry
    actual_paths = set(contents) - {"manifest.json"}
    if set(expected) != actual_paths:
        raise ApiError(
            422,
            "BUNDLE_INTEGRITY_ERROR",
            "Danh sách tệp trong bundle không khớp manifest.",
            details={"missing": sorted(set(expected) - actual_paths), "unexpected": sorted(actual_paths - set(expected))},
        )
    mismatches: list[dict[str, Any]] = []
    for path, entry in expected.items():
        raw = contents[path]
        expected_sha = str(entry.get("sha256") or "").lower()
        if expected_sha != _sha256(raw) or entry.get("size_bytes") not in (None, len(raw)):
            mismatches.append({"path": path, "reason": "SHA256_OR_SIZE_MISMATCH"})
    if mismatches:
        raise ApiError(
            422,
            "BUNDLE_INTEGRITY_ERROR",
            f"Bundle không toàn vẹn: {len(mismatches)} tệp lệch SHA-256/kích thước so với manifest.",
            details={"mismatches": mismatches},
        )
    return manifest, project_doc, contents


def _validate_project_document(project_doc: dict[str, Any], contents: dict[str, bytes]) -> dict[str, Any]:
    project_meta = project_doc.get("project")
    if not isinstance(project_meta, dict):
        raise _invalid("project.json thiếu thông tin dự án.")
    name = str(project_meta.get("name") or "").strip()
    if len(name) < 2:
        raise _invalid("Tên dự án trong bundle không hợp lệ.")
    roles_raw = project_meta.get("crown_jewel_roles")
    roles = [str(item).strip() for item in roles_raw if isinstance(item, str) and str(item).strip()] if isinstance(roles_raw, list) else ["Database"]
    if not roles:
        roles = ["Database"]

    raw_nodes = project_doc.get("nodes")
    raw_edges = project_doc.get("edges")
    raw_findings = project_doc.get("findings")
    raw_verifications = project_doc.get("verifications")
    raw_stride = project_doc.get("stride_assessments", [])
    raw_snapshots = project_doc.get("snapshots", [])
    raw_evidences = project_doc.get("evidences", [])
    for label, value in (
        ("nodes", raw_nodes),
        ("edges", raw_edges),
        ("findings", raw_findings),
        ("verifications", raw_verifications),
        ("stride_assessments", raw_stride),
        ("snapshots", raw_snapshots),
        ("evidences", raw_evidences),
    ):
        if not isinstance(value, list):
            raise _invalid(f"project.json thiếu mảng {label}.")

    nodes: list[dict[str, Any]] = []
    node_keys: set[str] = set()
    for index, item in enumerate(raw_nodes):
        if not isinstance(item, dict):
            raise _invalid("Phần tử nodes không hợp lệ.", {"index": index})
        node_key = str(item.get("node_key") or "").strip()
        if not node_key or node_key in node_keys:
            raise _invalid("node_key thiếu hoặc bị trùng.", {"index": index, "node_key": node_key})
        layer = str(item.get("layer") or "").upper()
        if layer not in LAYERS:
            raise _invalid("Layer của node không hợp lệ.", {"node_key": node_key, "layer": layer})
        kind = str(item.get("kind") or "PROCESS")
        segregation = str(item.get("machine_segregation") or "NONE").upper()
        if segregation not in MACHINE_SEGREGATIONS:
            segregation = "NONE"
        node_keys.add(node_key)
        nodes.append(
            {
                "node_key": node_key,
                "layer": layer,
                "kind": kind,
                "name": str(item.get("name") or node_key),
                "role_tech": str(item.get("role_tech") or ""),
                "zone": str(item.get("zone") or ""),
                "trust_boundary": str(item.get("trust_boundary") or ""),
                "machine_segregation": segregation,
                "source_domain": str(item.get("source_domain") or "ARCH"),
                "layers": [str(x).upper() for x in _as_list(item.get("layers")) if str(x).upper() in LAYERS],
                "manual_overrides": [str(x) for x in _as_list(item.get("manual_overrides")) if str(x).strip()],
                "merged_from_keys": [str(x) for x in _as_list(item.get("merged_from_keys")) if str(x).strip()],
                "attributes": _as_dict(item.get("attributes")),
            }
        )

    edges: list[dict[str, Any]] = []
    edge_keys: set[str] = set()
    for index, item in enumerate(raw_edges):
        if not isinstance(item, dict):
            raise _invalid("Phần tử edges không hợp lệ.", {"index": index})
        edge_key = str(item.get("edge_key") or "").strip()
        if not edge_key or edge_key in edge_keys:
            raise _invalid("edge_key thiếu hoặc bị trùng.", {"index": index, "edge_key": edge_key})
        source_key = str(item.get("source_key") or "").strip()
        target_key = str(item.get("target_key") or "").strip()
        if source_key not in node_keys or target_key not in node_keys:
            raise _invalid("Edge tham chiếu node không tồn tại.", {"edge_key": edge_key, "source_key": source_key, "target_key": target_key})
        layer = str(item.get("layer") or "NETWORK").upper()
        if layer not in LAYERS:
            layer = "NETWORK"
        status = str(item.get("status") or "ACTIVE").upper()
        if status not in EDGE_STATUSES:
            status = "ACTIVE"
        provenance = str(item.get("provenance") or "OBSERVED").upper()
        if provenance not in PROVENANCES:
            provenance = "OBSERVED"
        port_value = item.get("port")
        try:
            port = int(port_value) if port_value is not None else None
        except (TypeError, ValueError) as exc:
            raise _invalid("Cổng của edge không hợp lệ.", {"edge_key": edge_key}) from exc
        edge_keys.add(edge_key)
        edges.append(
            {
                "edge_key": edge_key,
                "layer": layer,
                "source_key": source_key,
                "target_key": target_key,
                "kind": str(item.get("kind") or "FLOW"),
                "protocol": str(item.get("protocol")) if item.get("protocol") is not None else None,
                "port": port,
                "label": str(item.get("label") or ""),
                "provenance": provenance,
                "status": status,
                "is_boundary_crossing": bool(item.get("is_boundary_crossing")),
                "has_tls": bool(item.get("has_tls")),
                "has_auth": bool(item.get("has_auth")),
                "attributes": _as_dict(item.get("attributes")),
            }
        )

    findings: list[dict[str, Any]] = []
    finding_by_ref: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(raw_findings):
        if not isinstance(item, dict):
            raise _invalid("Phần tử findings không hợp lệ.", {"index": index})
        ref = str(item.get("finding_ref_id") or "").strip()
        if not ref or ref in finding_by_ref:
            raise _invalid("finding_ref_id thiếu hoặc bị trùng.", {"index": index, "finding_ref_id": ref})
        severity = str(item.get("severity") or "").upper()
        if severity not in SEVERITIES:
            raise _invalid("Mức độ phát hiện không hợp lệ.", {"finding_ref_id": ref, "severity": severity})
        domain = str(item.get("source_domain") or "VA").upper()
        if domain not in SOURCE_DOMAINS:
            raise _invalid("source_domain của phát hiện không hợp lệ.", {"finding_ref_id": ref, "source_domain": domain})
        cvss_raw = item.get("cvss_score")
        try:
            cvss = float(cvss_raw) if cvss_raw is not None else None
        except (TypeError, ValueError) as exc:
            raise _invalid("CVSS không hợp lệ.", {"finding_ref_id": ref}) from exc
        port_raw = item.get("port")
        try:
            port = int(port_raw) if port_raw is not None else None
        except (TypeError, ValueError) as exc:
            raise _invalid("Cổng của phát hiện không hợp lệ.", {"finding_ref_id": ref}) from exc
        finding = {
            "finding_ref_id": ref,
            "source_domain": domain,
            "asset_key": str(item.get("asset_key") or ""),
            "asset_name": str(item.get("asset_name") or ""),
            "vuln_id": str(item.get("vuln_id") or ""),
            "cve": str(item.get("cve")) if item.get("cve") is not None else None,
            "cwe": [str(x) for x in _as_list(item.get("cwe"))],
            "title": str(item.get("title") or ref),
            "description": str(item.get("description") or ""),
            "recommendation": str(item.get("recommendation") or ""),
            "severity": severity,
            "cvss_score": cvss,
            "cvss_vector": str(item.get("cvss_vector")) if item.get("cvss_vector") is not None else None,
            "port": port,
            "protocol": str(item.get("protocol")) if item.get("protocol") is not None else None,
            "stride_labels": [str(x) for x in _as_list(item.get("stride_labels"))],
            "stride_unmapped": bool(item.get("stride_unmapped")),
            "structured_flags": _as_dict(item.get("structured_flags")),
            "evidence": _as_dict(item.get("evidence")),
            "required_evidence_hint": str(item.get("required_evidence_hint") or ""),
            "is_active": bool(item.get("is_active", True)),
        }
        finding_by_ref[ref] = finding
        findings.append(finding)

    verifications: list[dict[str, Any]] = []
    verification_refs: set[str] = set()
    for index, item in enumerate(raw_verifications):
        if not isinstance(item, dict):
            raise _invalid("Phần tử verifications không hợp lệ.", {"index": index})
        ref = str(item.get("finding_ref_id") or "").strip()
        if ref not in finding_by_ref:
            raise _invalid("Xác minh tham chiếu phát hiện không tồn tại.", {"finding_ref_id": ref})
        if ref in verification_refs:
            raise _invalid("Xác minh bị trùng finding_ref_id.", {"finding_ref_id": ref})
        status_raw = str(item.get("status") or "").upper()
        if status_raw not in VERIFICATION_STATUSES:
            raise _invalid("Trạng thái xác minh không hợp lệ.", {"finding_ref_id": ref, "status": status_raw})
        try:
            status, note, control = validate_verification_payload(
                status=status_raw,
                evidence_note=item.get("evidence_note"),
                compensating_control_type=item.get("compensating_control_type"),
            )
        except VerificationValidationError as exc:
            raise _invalid(f"Xác minh không hợp lệ: {exc}", {"finding_ref_id": ref}) from exc
        lateral = bool(item.get("lateral_movement_warning"))
        finding = finding_by_ref[ref]
        try:
            residual, exposure = compute_residual(
                original_severity=finding["severity"],
                status=status,
                compensating_control_type=control,
                lateral_movement_warning=lateral,
            )
        except VerificationValidationError as exc:
            raise _invalid(f"Không tính được tồn dư: {exc}", {"finding_ref_id": ref}) from exc
        verification_refs.add(ref)
        verifications.append(
            {
                "finding_ref_id": ref,
                "source_domain": finding["source_domain"],
                "status": status,
                "evidence_note": note,
                "compensating_control_type": control,
                "original_severity": finding["severity"],
                "residual_severity": residual,
                "effective_exposure": exposure,
                "lateral_movement_warning": lateral,
            }
        )

    stride_assessments: list[dict[str, Any]] = []
    stride_seen: set[tuple[str, str, str]] = set()
    stride_id_map: dict[str, uuid.UUID] = {}
    for index, item in enumerate(raw_stride):
        if not isinstance(item, dict):
            raise _invalid("Phần tử stride_assessments không hợp lệ.", {"index": index})
        target_type = str(item.get("target_type") or "").upper()
        category = str(item.get("stride_category") or "").upper()
        target_key = str(item.get("target_key") or "").strip()
        if target_type not in STRIDE_TARGET_TYPES or category not in STRIDE_CATEGORIES or not target_key:
            raise _invalid("Bản ghi STRIDE không hợp lệ.", {"index": index})
        composite = (target_type, target_key, category)
        if composite in stride_seen:
            raise _invalid("Bản ghi STRIDE bị trùng.", {"target_type": target_type, "target_key": target_key, "category": category})
        stride_seen.add(composite)
        new_id = uuid.uuid4()
        old_id = str(item.get("id") or "").strip()
        if old_id:
            stride_id_map[old_id] = new_id
        stride_assessments.append(
            {
                "id": new_id,
                "target_type": target_type,
                "target_key": target_key,
                "stride_category": category,
                "manual_note": str(item.get("manual_note") or ""),
                "manual_result": str(item.get("manual_result")) if item.get("manual_result") is not None else None,
                "created_at": _parse_datetime(item.get("created_at")),
            }
        )

    snapshots: list[dict[str, Any]] = []
    for index, item in enumerate(raw_snapshots):
        if not isinstance(item, dict):
            raise _invalid("Phần tử snapshots không hợp lệ.", {"index": index})
        label = str(item.get("label") or "").strip()
        if len(label) < 2:
            raise _invalid("Snapshot thiếu label hợp lệ.", {"index": index})
        kind = str(item.get("kind") or "BASELINE").upper()
        if kind not in SNAPSHOT_KINDS:
            raise _invalid("kind snapshot không hợp lệ.", {"index": index, "kind": kind})
        payload = item.get("payload")
        if not isinstance(payload, dict):
            raise _invalid("payload snapshot không hợp lệ.", {"index": index})
        snapshots.append(
            {
                "label": label[:160],
                "kind": kind,
                "payload": payload,
                "created_at": _parse_datetime(item.get("created_at")),
            }
        )

    evidences: list[dict[str, Any]] = []
    for index, item in enumerate(raw_evidences):
        if not isinstance(item, dict):
            raise _invalid("Phần tử evidences không hợp lệ.", {"index": index})
        archive_path = str(item.get("archive_path") or "")
        if archive_path not in contents:
            raise _invalid("Bằng chứng trong bundle thiếu tệp nội dung.", {"archive_path": archive_path})
        data = contents[archive_path]
        try:
            clean_name, ext = _validate_filename(str(item.get("filename") or ""))
            canonical_type = _validate_content(data, ext, str(item.get("content_type") or ""))
        except ApiError as exc:
            raise _invalid(f"Bằng chứng không hợp lệ: {exc.message}", {"filename": item.get("filename")}) from exc
        expected_sha = str(item.get("sha256") or "").lower()
        actual_sha = _sha256(data)
        if expected_sha != actual_sha:
            raise ApiError(
                422,
                "BUNDLE_INTEGRITY_ERROR",
                "Bằng chứng trong bundle lệch SHA-256 so với project.json.",
                details={"filename": clean_name},
            )
        finding_ref = str(item.get("finding_ref_id") or "").strip() or None
        if finding_ref and finding_ref not in finding_by_ref:
            raise _invalid("Bằng chứng tham chiếu phát hiện không tồn tại.", {"finding_ref_id": finding_ref})
        old_stride = str(item.get("stride_assessment_id") or "").strip() or None
        new_stride_id = stride_id_map.get(old_stride) if old_stride else None
        if old_stride and new_stride_id is None:
            raise _invalid("Bằng chứng tham chiếu đánh giá STRIDE không tồn tại.", {"stride_assessment_id": old_stride})
        if not finding_ref and not new_stride_id:
            raise _invalid("Bằng chứng không có đối tượng liên kết.", {"filename": clean_name})
        evidences.append(
            {
                "finding_ref_id": finding_ref,
                "stride_assessment_id": new_stride_id,
                "filename": clean_name,
                "ext": ext,
                "content_type": canonical_type,
                "size_bytes": len(data),
                "sha256": actual_sha,
                "data": data,
                "created_at": _parse_datetime(item.get("created_at")),
            }
        )

    return {
        "project": {
            "name": name,
            "code": str(project_meta.get("code") or "").strip(),
            "description": str(project_meta.get("description") or ""),
            "crown_jewel_roles": roles,
        },
        "nodes": nodes,
        "edges": edges,
        "findings": findings,
        "verifications": verifications,
        "stride_assessments": stride_assessments,
        "snapshots": snapshots,
        "evidences": evidences,
    }


def _unique_project_code(session: Session, desired: str) -> str:
    base = _safe_code(desired)
    candidate = base
    if session.scalar(select(Project.id).where(Project.code == candidate)) is None:
        return candidate
    candidate = f"{base[:26]}-IMP"
    if session.scalar(select(Project.id).where(Project.code == candidate)) is None:
        return candidate
    for index in range(2, 1000):
        suffix = f"-IMP{index}"
        candidate = f"{base[:32 - len(suffix)]}{suffix}"
        if session.scalar(select(Project.id).where(Project.code == candidate)) is None:
            return candidate
    return f"{base[:20]}-{uuid.uuid4().hex[:6].upper()}"


def import_bundle(session: Session, user: User, *, filename: str, data: bytes) -> dict[str, Any]:
    clean_filename = str(filename or "").strip()
    if clean_filename and not clean_filename.lower().endswith(".zip"):
        raise _invalid("Tệp bundle phải có phần mở rộng .zip hoặc .evat.zip.")
    manifest, project_doc, contents = _read_bundle_zip(data)
    parsed = _validate_project_document(project_doc, contents)

    code = _unique_project_code(session, parsed["project"]["code"] or parsed["project"]["name"])
    project = Project(
        tenant_id=user.tenant_id,
        name=parsed["project"]["name"][:200],
        code=code,
        description=parsed["project"]["description"],
        status="DRAFT",
        crown_jewel_roles=parsed["project"]["crown_jewel_roles"],
        created_by=user.id,
    )
    session.add(project)
    session.flush()

    written_paths: list[str] = []
    root = evidence_root()
    try:
        for node in parsed["nodes"]:
            session.add(GraphNode(tenant_id=project.tenant_id, project_id=project.id, **node))
        for edge in parsed["edges"]:
            session.add(GraphEdge(tenant_id=project.tenant_id, project_id=project.id, **edge))
        for finding in parsed["findings"]:
            session.add(Finding(tenant_id=project.tenant_id, project_id=project.id, **finding))
        for verification in parsed["verifications"]:
            session.add(
                FindingVerification(
                    tenant_id=project.tenant_id,
                    project_id=project.id,
                    verified_by=user.id,
                    **verification,
                )
            )
        for stride in parsed["stride_assessments"]:
            session.add(
                StrideAssessment(
                    id=stride["id"],
                    tenant_id=project.tenant_id,
                    project_id=project.id,
                    target_type=stride["target_type"],
                    target_key=stride["target_key"],
                    stride_category=stride["stride_category"],
                    manual_note=stride["manual_note"],
                    manual_result=stride["manual_result"],
                    updated_by=user.id,
                    created_at=stride["created_at"] or datetime.now(timezone.utc),
                )
            )
        for snapshot in parsed["snapshots"]:
            session.add(
                AssessmentSnapshot(
                    tenant_id=project.tenant_id,
                    project_id=project.id,
                    label=snapshot["label"],
                    kind=snapshot["kind"],
                    payload=snapshot["payload"],
                    created_by=user.id,
                    created_at=snapshot["created_at"] or datetime.now(timezone.utc),
                )
            )
        session.flush()
        for evidence in parsed["evidences"]:
            stored_name = f"{uuid.uuid4().hex}{evidence['ext']}"
            target = (root / stored_name).resolve()
            if root not in target.parents:
                raise ApiError(400, "INVALID_PATH", "Đường dẫn lưu bằng chứng không hợp lệ.")
            temp = target.with_name(f".tmp-{uuid.uuid4().hex}")
            with open(temp, "wb") as handle:
                handle.write(evidence["data"])
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, target)
            written_paths.append(str(target))
            session.add(
                EvidenceAttachment(
                    tenant_id=project.tenant_id,
                    project_id=project.id,
                    finding_ref_id=evidence["finding_ref_id"],
                    stride_assessment_id=evidence["stride_assessment_id"],
                    filename=evidence["filename"],
                    stored_name=stored_name,
                    content_type=evidence["content_type"],
                    size_bytes=evidence["size_bytes"],
                    sha256=evidence["sha256"],
                    uploaded_by=user.id,
                    created_at=evidence["created_at"] or datetime.now(timezone.utc),
                )
            )
        session.flush()
        write_audit(
            session,
            tenant_id=project.tenant_id,
            project_id=project.id,
            actor=user,
            action="project.bundle_imported",
            target_type="project",
            target_id=str(project.id),
            detail={
                "source_filename": clean_filename,
                "source_sha256": _sha256(data),
                "code": code,
                "counts": {
                    "nodes": len(parsed["nodes"]),
                    "edges": len(parsed["edges"]),
                    "findings": len(parsed["findings"]),
                    "verifications": len(parsed["verifications"]),
                    "stride_assessments": len(parsed["stride_assessments"]),
                    "snapshots": len(parsed["snapshots"]),
                    "evidences": len(parsed["evidences"]),
                },
            },
        )
    except Exception:
        for path in written_paths:
            try:
                os.unlink(path)
            except OSError:
                pass
        raise

    return {
        "project": _serialize(project, _counts_for(session, project)),
        "imported": {
            "nodes": len(parsed["nodes"]),
            "edges": len(parsed["edges"]),
            "findings": len(parsed["findings"]),
            "verifications": len(parsed["verifications"]),
            "stride_assessments": len(parsed["stride_assessments"]),
            "snapshots": len(parsed["snapshots"]),
            "evidences": len(parsed["evidences"]),
        },
        "manifest": {
            "schema": manifest.get("schema"),
            "app_version": manifest.get("app_version"),
            "exported_at": manifest.get("exported_at"),
            "files": len(manifest.get("files", [])),
        },
        "source_filename": clean_filename,
    }
