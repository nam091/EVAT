from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Project
from app.services.analysis_service import analyze_project
from app.services.stride_service import build_stride_matrix
from app.engines.tcvn_mapper import TCVN_DISCLAIMER
from app.services.tcvn_service import build_tcvn_summary, finding_tcvn_groups
from app.services.verification_service import list_findings_with_verification

UTC7 = timezone(timedelta(hours=7))

DOMAIN_LABELS = {
    "VA": "Lỗ hổng VA",
    "K8S": "Kubernetes",
    "NETWORK": "Mạng",
    "AD": "Active Directory",
    "FLOW": "Luồng dữ liệu",
    "HOST_AUDIT": "Kiểm tra cấu hình host",
}
STATUS_LABELS = {
    "UNVERIFIED": "Chưa xác minh",
    "CONFIRMED": "Đã xác nhận",
    "MITIGATED_BY_CONTROL": "Giảm thiểu bằng kiểm soát",
    "FALSE_POSITIVE": "Dương tính giả",
    "NOT_APPLICABLE": "Không áp dụng",
}
CONTROL_LABELS = {
    "SEGMENTATION": "Phân vùng cách ly",
    "K8S_NETWORK_POLICY": "K8s NetworkPolicy",
    "PERIMETER_FIREWALL": "Firewall vành đai",
    "WAF": "WAF",
    "MTLS_AUTH": "mTLS / Xác thực dịch vụ",
    "INTERNAL_ONLY": "Chỉ nội bộ",
    "OTHER": "Khác",
}
EXPOSURE_LABELS = {
    "PUBLIC": "Công khai",
    "FILTERED_INTERNAL": "Nội bộ có lọc",
    "ISOLATED": "Cách ly",
    "NOT_APPLICABLE": "Không áp dụng",
}
SEVERITY_LABELS = {"CRITICAL": "Nghiêm trọng", "HIGH": "Cao", "MEDIUM": "Trung bình", "LOW": "Thấp", "INFO": "Thông tin", "NONE": "Không còn"}
TCVN_MAP = {
    "CRITICAL": "Cấp 4 – Nghiêm trọng",
    "HIGH": "Cấp 3 – Cao",
    "MEDIUM": "Cấp 2 – Trung bình",
    "LOW": "Cấp 1 – Thấp",
    "INFO": "Cấp 1 – Thông tin",
    "NONE": "Đã xử lý / loại trừ",
}


def vn_time(dt: datetime | None = None) -> str:
    moment = dt or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(UTC7).strftime("%d/%m/%Y %H:%M:%S UTC+7")


def _finding_row(item: dict[str, Any], index: int) -> dict[str, Any]:
    verification = item.get("verification") or {}
    return {
        "stt": index,
        "reference": item.get("cve") or item.get("vuln_id"),
        "finding_ref_id": item["finding_ref_id"],
        "domain": item["source_domain"],
        "domain_label": DOMAIN_LABELS.get(item["source_domain"], item["source_domain"]),
        "asset_name": item["asset_name"],
        "vuln_id": item["vuln_id"],
        "cve": item.get("cve"),
        "cwe": item.get("cwe") or [],
        "title": item["title"],
        "description": item.get("description") or "",
        "recommendation": item.get("recommendation") or "",
        "original_severity": item["severity"],
        "residual_severity": item["residual_severity"],
        "cvss_score": item.get("cvss_score"),
        "cvss_vector": item.get("cvss_vector"),
        "stride": item.get("stride_labels") or [],
        "stride_unmapped": bool(item.get("stride_unmapped")),
        "verification_status": item["verification_status"],
        "verification_status_label": STATUS_LABELS.get(item["verification_status"], item["verification_status"]),
        "evidence_note": verification.get("evidence_note") or "",
        "compensating_control_type": verification.get("compensating_control_type"),
        "compensating_control_label": CONTROL_LABELS.get(verification.get("compensating_control_type") or "", ""),
        "effective_exposure": item["effective_exposure"],
        "effective_exposure_label": EXPOSURE_LABELS.get(item["effective_exposure"], item["effective_exposure"]),
        "lateral_movement_warning": bool(item.get("lateral_movement_warning")),
        "required_evidence_hint": item.get("required_evidence_hint") or "",
        "tcvn_11930": TCVN_MAP.get(item["residual_severity"], ""),
        "tcvn_groups": finding_tcvn_groups(item),
        "tcvn_group_names": [g["name"] for g in finding_tcvn_groups(item)],
        "evidence": item.get("evidence") or {},
    }


def build_export_context(session: Session, project: Project) -> dict[str, Any]:
    listing = list_findings_with_verification(session, project)
    analysis = analyze_project(session, project)
    stride = build_stride_matrix(session, project)
    tcvn = build_tcvn_summary(session, project, listing)
    raw_sim = analysis["raw_sim"]
    findings = [_finding_row(item, idx + 1) for idx, item in enumerate(listing["findings"])]
    paths = [
        {
            "canonical_path_hash": p["hash"],
            "cost": p["cost"],
            "cluster_keys": p["cluster_keys"],
            "cluster_labels": p["cluster_labels"],
            "narrative": p["display_narrative"],
            "crosses_domains": p["crosses_domains"],
            "layers": p["layers"],
            "findings": [
                {
                    "finding_ref_id": f["finding_ref_id"],
                    "vuln_id": f["vuln_id"],
                    "cve": f.get("cve"),
                    "title": f["title"],
                    "severity": f["severity"],
                    "residual_severity": f["residual_severity"],
                    "asset_name": f["asset_name"],
                }
                for f in p["findings"]
            ],
        }
        for p in analysis["paths"]
    ]
    return {
        "schema": "evat.export.v2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_at_utc7": vn_time(),
        "project": {
            "id": str(project.id),
            "name": project.name,
            "code": project.code,
            "description": project.description,
            "status": project.status,
            "crown_jewel_roles": project.crown_jewel_roles or ["Database"],
        },
        "summary": {
            "three_layers": listing["summary"],
            "attack_paths": raw_sim["summary"],
            "stride": stride["summary"],
            "tcvn": tcvn["overall"],
        },
        "findings": findings,
        "attack_paths": {
            "paths": paths,
            "choke_points": analysis["choke_points"],
        },
        "stride_matrix": [
            {
                "target_type": row["target_type"],
                "target_key": row["target_key"],
                "label": row["label"],
                "sublabel": row["sublabel"],
                "cells": {
                    cat: {
                        "status": cell["status"],
                        "auto_count": cell["auto_count"],
                        "auto_refs": [a["vuln_id"] for a in cell["auto"]],
                        "manual_note": cell["manual_note"],
                    }
                    for cat, cell in row["cells"].items()
                },
            }
            for row in stride["rows"]
        ],
        "tcvn_11930_summary": tcvn,
        "tcvn_disclaimer": TCVN_DISCLAIMER,
        "mappings": {
            "domains": DOMAIN_LABELS,
            "verification_statuses": STATUS_LABELS,
            "compensating_controls": CONTROL_LABELS,
            "effective_exposures": EXPOSURE_LABELS,
            "tcvn_11930_2017": TCVN_MAP,
            "tcvn_disclaimer": TCVN_DISCLAIMER,
        },
    }

