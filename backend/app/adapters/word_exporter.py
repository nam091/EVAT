"""Word (.docx) report exporter — SAC Threat Modeling & VA assessment report (python-docx)."""
from __future__ import annotations

from io import BytesIO
from typing import Any, Iterable, Sequence

from docx import Document
from docx.shared import Pt, RGBColor

from app.ports.exporter import IReportExporter, ReportBundle

OWNER_TYPES = ("APP", "INFRA_SIDECAR", "SHARED_BASE")
PRIVILEGE_LABELS = {
    "ANONYMOUS": "Ẩn danh",
    "STANDARD_USER": "Người dùng thường",
    "OPERATOR": "Vận hành",
    "PRIVILEGED_ADMIN": "Quản trị đặc quyền",
}
ACTOR_LABELS = {
    "COMPROMISED": "Tài khoản bị chiếm quyền",
    "NEGLIGENT": "Bất cẩn",
    "MALICIOUS_INSIDER": "Nội bộ độc hại",
}


def _privilege_label(value: Any) -> str:
    return PRIVILEGE_LABELS.get(str(value), _fmt(value))


def _actor_label(value: Any) -> str:
    return ACTOR_LABELS.get(str(value), _fmt(value))


def _fmt(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) if value else "—"
    return str(value)


def _add_table(doc: Document, headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> None:
    rows = list(rows)
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    header_cells = table.rows[0].cells
    for index, header in enumerate(headers):
        header_cells[index].text = str(header)
        for paragraph in header_cells[index].paragraphs:
            for run in paragraph.runs:
                run.bold = True
                run.font.size = Pt(8)
    for row in rows:
        cells = table.add_row().cells
        for index, value in enumerate(row):
            cells[index].text = _fmt(value)
            for paragraph in cells[index].paragraphs:
                for run in paragraph.runs:
                    run.font.size = Pt(8)
    doc.add_paragraph()


def _flags_summary(flags: dict[str, Any] | None) -> str:
    if not flags:
        return "—"
    active = sorted(k for k, v in flags.items() if v is True)
    return ", ".join(active) if active else "none"


VERIFICATION_COLUMNS = [
    "original_severity",
    "verification_status",
    "compensating_control_type",
    "residual_severity",
    "effective_exposure",
    "lateral_movement_warning",
    "evidence_note",
    "evidence_ref",
    "verified_by",
    "verified_at",
]


def _verification_cells(finding: dict[str, Any]) -> list[Any]:
    original = finding.get("original_severity") or str(finding.get("severity") or "").upper()
    return [
        original,
        finding.get("verification_status") or "UNVERIFIED",
        finding.get("compensating_control_type"),
        finding.get("residual_severity") or original,
        finding.get("effective_exposure"),
        bool(finding.get("lateral_movement_warning")),
        finding.get("evidence_note"),
        finding.get("evidence_ref"),
        finding.get("verified_by"),
        finding.get("verified_at"),
    ]


class WordExporter(IReportExporter):
    """Professional SAC assessment report (.docx). Never includes SAC Exploit Notes / VA Raw Evidence."""

    @property
    def exporter_name(self) -> str:
        return "word-docx"

    @property
    def content_type(self) -> str:
        return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

    @property
    def file_extension(self) -> str:
        return "docx"

    def export(self, bundle: ReportBundle) -> bytes:
        doc = Document()
        style = doc.styles["Normal"]
        style.font.name = "Calibri"
        style.font.size = Pt(10)

        title = doc.add_heading("SAC Threat Modeling & VA Assessment Report", level=0)
        for run in title.runs:
            run.font.color.rgb = RGBColor(0x1F, 0x29, 0x37)
        doc.add_paragraph(f"Project: {bundle.project_name} · Generated at: {bundle.generated_at}")

        meta = bundle.project_meta or {}
        kpi = bundle.kpi or {}
        findings_kpi = kpi.get("findings", {})
        ai_kpi = kpi.get("ai_advisory", {})
        gov_kpi = kpi.get("governance", {})

        # 1. Project info & scope
        doc.add_heading("1. Thông tin dự án & Scope", level=1)
        _add_table(
            doc,
            ["Trường", "Giá trị"],
            [
                ["Tên dự án", bundle.project_name],
                ["project_id", bundle.project_id],
                ["tenant_id", meta.get("tenant_id", "—")],
                ["ai_policy", meta.get("ai_policy", "—")],
                ["glossary_terms (số lượng)", len(meta.get("glossary_terms") or [])],
                ["Thời điểm xuất báo cáo", bundle.generated_at],
                ["Phạm vi", "Threat Modeling (TM-Design) + VA/VEX (VA-CVE) + Assumptions + Risk Acceptance / Immutable Snapshots"],
            ],
        )

        # 2. Executive KPI
        doc.add_heading("2. Tóm tắt Executive KPI", level=1)
        by_sev = findings_kpi.get("by_severity", {})
        _add_table(
            doc,
            ["Chỉ số", "Giá trị"],
            [
                ["Tổng findings", findings_kpi.get("total", 0)],
                ["Critical", by_sev.get("Critical", 0)],
                ["High", by_sev.get("High", 0)],
                ["Medium", by_sev.get("Medium", 0)],
                ["Low", by_sev.get("Low", 0)],
                ["TM-Design", findings_kpi.get("tm_design", {}).get("total", 0)],
                ["VA-CVE", findings_kpi.get("va_cve", {}).get("total", 0)],
                ["Compliance", findings_kpi.get("compliance", {}).get("total", 0)],
                ["VEX Suppressed", findings_kpi.get("vex_suppressed", 0)],
                ["Pending Decommission", findings_kpi.get("pending_decommission", 0)],
                ["AI Advisory Acceptance Rate", ai_kpi.get("acceptance_rate")],
                ["AI Advisory False Positive Rate", ai_kpi.get("false_positive_rate")],
                ["Assumptions quá hạn", gov_kpi.get("assumptions_overdue", 0)],
                ["Risk Acceptance quá hạn", gov_kpi.get("risk_acceptance_overdue", 0)],
                ["Tier-1 (Critical/High) closure rate", gov_kpi.get("tier1_closure_rate")],
            ],
        )

        # 3. Asset / Flow registry
        doc.add_heading("3. Asset / Flow Registry", level=1)
        doc.add_heading("3.1 Assets", level=2)
        _add_table(
            doc,
            ["asset_key", "owner_team", "zone", "lifecycle_status", "exposure_flags (true)"],
            [
                [
                    a.get("asset_key"),
                    a.get("owner_team"),
                    a.get("zone"),
                    a.get("lifecycle_status"),
                    _flags_summary(a.get("exposure_flags")),
                ]
                for a in bundle.assets
            ],
        )
        doc.add_heading("3.2 Flows", level=2)
        _add_table(
            doc,
            ["flow_key", "source", "target", "data_class", "auth_mode", "op_type", "crosses_trust_boundary", "verification"],
            [
                [
                    f.get("flow_key"),
                    f.get("source_asset_key"),
                    f.get("target_asset_key"),
                    f.get("data_class"),
                    f.get("auth_mode"),
                    f.get("op_type"),
                    f.get("crosses_trust_boundary"),
                    (
                        f"idem={f.get('idempotency_implemented')}; obj_authz={f.get('object_level_authz_verified')}; "
                        f"log_mask={f.get('sensitive_logging_masked')}; rate_limit={f.get('rate_limit_and_lockout_verified')}; "
                        f"webhook={f.get('webhook_hmac_and_replay_verified')}"
                    ),
                ]
                for f in bundle.flows
            ],
        )

        # 4. TM-Design findings
        doc.add_heading("4. Lỗ hổng thiết kế (TM-Design)", level=1)
        tm_findings = [f for f in bundle.findings if f.get("jira_tag") == "TM-Design"]
        _add_table(
            doc,
            ["fingerprint", "rule_id", "target_key", "severity", "title", "evidence_summary", "recommendation", "status", "disposition", "owner_team"],
            [
                [
                    f.get("fingerprint"),
                    f.get("rule_id"),
                    f.get("target_key"),
                    f.get("severity"),
                    f.get("title"),
                    f.get("evidence_summary"),
                    f.get("recommendation"),
                    f.get("status"),
                    f.get("disposition"),
                    f.get("owner_team"),
                ]
                for f in tm_findings
            ],
        )

        # 5. VA-CVE findings split by owner_type
        doc.add_heading("5. Lỗ hổng VA/VEX (VA-CVE)", level=1)
        va_findings = [
            f for f in bundle.findings if f.get("jira_tag") == "VA-CVE" and f.get("status") != "SUPPRESSED_BY_VEX"
        ]
        for index, owner_type in enumerate(OWNER_TYPES, start=1):
            doc.add_heading(f"5.{index} {owner_type}", level=2)
            rows = [f for f in va_findings if f.get("owner_type") == owner_type]
            _add_table(
                doc,
                ["fingerprint", "CVE / rule_id", "target_key", "severity", "vex_status", "status", "title", "affected_asset_keys", "owner_team", "recommendation", *VERIFICATION_COLUMNS],
                [
                    [
                        f.get("fingerprint"),
                        f.get("cve_id") or f.get("rule_id"),
                        f.get("target_key"),
                        f.get("severity"),
                        f.get("vex_status"),
                        f.get("status"),
                        f.get("title"),
                        f.get("affected_asset_keys"),
                        f.get("owner_team"),
                        f.get("recommendation"),
                        *_verification_cells(f),
                    ]
                    for f in rows
                ],
            )

        compliance_findings = [
            f for f in bundle.findings if f.get("jira_tag") == "COMPLIANCE" and f.get("status") != "SUPPRESSED_BY_VEX"
        ]
        if compliance_findings:
            doc.add_heading("5.4 Compliance (Nessus)", level=2)
            _add_table(
                doc,
                ["fingerprint", "check_id", "target_key", "severity", "status", "title", "affected_asset_keys", "owner_team", "recommendation", *VERIFICATION_COLUMNS],
                [
                    [
                        f.get("fingerprint"),
                        f.get("rule_id"),
                        f.get("target_key"),
                        f.get("severity"),
                        f.get("status"),
                        f.get("title"),
                        f.get("affected_asset_keys"),
                        f.get("owner_team"),
                        f.get("recommendation"),
                        *_verification_cells(f),
                    ]
                    for f in compliance_findings
                ],
            )

        # 6. VEX Suppressed
        doc.add_heading("6. Danh sách VEX Suppressed", level=1)
        _add_table(
            doc,
            ["fingerprint", "CVE / rule_id", "severity", "vex_status", "title", "affected_asset_keys", "status"],
            [
                [
                    f.get("fingerprint"),
                    f.get("cve_id") or f.get("rule_id"),
                    f.get("severity"),
                    f.get("vex_status"),
                    f.get("title"),
                    f.get("affected_asset_keys"),
                    f.get("status"),
                ]
                for f in bundle.vex_suppressed
            ],
        )

        # 7. Assumptions
        doc.add_heading("7. Bảng Assumptions", level=1)
        _add_table(
            doc,
            ["assumption", "impact_if_wrong", "verifier", "owner", "due_date", "status"],
            [
                [
                    a.get("assumption"),
                    a.get("impact_if_wrong"),
                    a.get("verifier"),
                    a.get("owner"),
                    a.get("due_date"),
                    a.get("status"),
                ]
                for a in bundle.assumptions
            ],
        )

        # 8. Risk Acceptance / Immutable Snapshots
        doc.add_heading("8. Danh mục Risk Acceptance / Immutable Snapshots", level=1)
        doc.add_heading("8.1 Risk Acceptance (disposition = ACCEPT)", level=2)
        accepted = [f for f in bundle.findings if f.get("disposition") == "ACCEPT"]
        _add_table(
            doc,
            ["fingerprint", "title", "severity", "risk_acceptance_review_date", "external_approver_name", "approval_reference"],
            [
                [
                    f.get("fingerprint"),
                    f.get("title"),
                    f.get("severity"),
                    f.get("risk_acceptance_review_date"),
                    f.get("external_approver_name"),
                    f.get("approval_reference"),
                ]
                for f in accepted
            ],
        )
        doc.add_heading("8.2 Immutable Snapshots", level=2)
        _add_table(
            doc,
            [
                "snapshot_id",
                "approved_by",
                "recorded_by",
                "external_approver_name",
                "approval_reference",
                "review_date",
                "approved_at",
                "frozen_payload_hash",
                "finding_id",
            ],
            [
                [
                    s.get("snapshot_id"),
                    s.get("approved_by"),
                    s.get("recorded_by"),
                    s.get("external_approver_name"),
                    s.get("approval_reference"),
                    s.get("review_date"),
                    s.get("approved_at"),
                    s.get("frozen_payload_hash"),
                    s.get("finding_id"),
                ]
                for s in bundle.snapshots
            ],
        )

        if bundle.posture or bundle.kill_chain:
            doc.add_heading("9. Kịch bản Đường tấn công & Đánh giá Tự động (Posture & Kill Chain)", level=1)
            posture = bundle.posture or {}
            confidence = posture.get("confidence") or {}
            doc.add_heading("9.1 Đánh giá Tự động (Posture Suite)", level=2)
            doc.add_paragraph(
                f"Độ tin cậy mô hình: {confidence.get('score', '—')}% · "
                f"Tổng kiểm tra: {(posture.get('summary') or {}).get('total_checks', 0)} · "
                f"Đạt: {(posture.get('summary') or {}).get('passed', 0)} · "
                f"Không đạt: {(posture.get('summary') or {}).get('failed', 0)} · "
                f"Cần xem xét: {(posture.get('summary') or {}).get('needs_check', 0)}"
            )
            reasons = confidence.get("reasons") or []
            drift = confidence.get("drift_warnings") or []
            if reasons:
                doc.add_paragraph("Lý do trừ điểm: " + "; ".join(str(item) for item in reasons))
            if drift:
                doc.add_paragraph("Cảnh báo Drift / Shadow Assets: " + "; ".join(str(item) for item in drift))
            checks = [*(posture.get("toxic_combinations") or []), *(posture.get("dynamic_playbooks") or [])]
            _add_table(
                doc,
                ["Nhóm", "Mã", "Tiêu đề", "Trạng thái", "Chi tiết"],
                [
                    [
                        check.get("group"),
                        check.get("id"),
                        check.get("title"),
                        check.get("status"),
                        check.get("detail"),
                    ]
                    for check in checks
                ],
            )
            choke_points = posture.get("choke_points") or []
            if choke_points:
                doc.add_paragraph("Top Choke Points:")
                _add_table(
                    doc,
                    ["Node", "Số đường tấn công", "Số đường bị chặt đứt", "Khuyến nghị"],
                    [
                        [point.get("asset_key"), point.get("path_count"), point.get("cut_count"), point.get("recommendation")]
                        for point in choke_points
                    ],
                )
            blast_radius = posture.get("blast_radius") or []
            if blast_radius:
                doc.add_paragraph("Blast Radius (Assume Breach):")
                _add_table(
                    doc,
                    ["Node", "Zone", "Tài sản bị lan tới", "Tổng tài sản", "%", "Crown Jewel bị chạm"],
                    [
                        [
                            row.get("asset_key"),
                            row.get("zone"),
                            row.get("reached_assets"),
                            row.get("total_assets"),
                            row.get("percent"),
                            _fmt(row.get("crown_jewel_keys")),
                        ]
                        for row in blast_radius
                    ],
                )
            for index, chain in enumerate(bundle.kill_chain, start=2):
                doc.add_heading(f"9.{index} {chain.get('scenario_name') or 'Kịch bản'}", level=2)
                summary = chain.get("summary") or {}
                doc.add_paragraph(
                    f"Điểm bắt đầu: {chain.get('entry_asset_key') or '—'} · Mục tiêu: {chain.get('target_asset_key') or 'Tất cả đích'} · "
                    f"Tác nhân: {_actor_label(chain.get('actor_mode')) if chain.get('actor_mode') else 'mặc định'} · Bậc quyền cao nhất: {_privilege_label(summary.get('peak_privilege'))} · "
                    f"Node bị chạm: {summary.get('exploited_nodes', 0)} · Điểm chặn: {summary.get('blocked_nodes', 0)} · "
                    f"Điểm cần xác minh: {summary.get('conditional_nodes', 0)} · Đích trọng yếu: {_fmt(summary.get('affected_crown_jewels'))}"
                )
                _add_table(
                    doc,
                    ["Bước", "Pha", "Node / Flow", "Kỹ thuật", "Trạng thái", "Bậc quyền trước → sau", "Nhật ký khai thác"],
                    [
                        [
                            step.get("step_no"),
                            step.get("phase"),
                            step.get("asset_key") or step.get("flow_key") or "—",
                            step.get("mitre_technique") or "—",
                            step.get("status"),
                            f"{_privilege_label(step.get('privilege_before'))} → {_privilege_label(step.get('privilege_after'))}",
                            step.get("log_message"),
                        ]
                        for step in chain.get("steps") or []
                    ],
                )

        if bundle.verifications:
            doc.add_heading("10. Xác minh bằng chứng & Rủi ro tồn dư (3 lớp)", level=1)
            doc.add_paragraph(
                "3 lớp rủi ro: (1) original_severity → (2) verification_status + evidence/compensating_control → "
                "(3) residual_severity + effective_exposure. Residual risk do engine tất định tính, không ghi đè severity gốc."
            )
            _add_table(
                doc,
                [
                    "source_domain",
                    "finding_ref_id",
                    "original_severity",
                    "verification_status",
                    "compensating_control_type",
                    "evidence_note",
                    "evidence_ref",
                    "residual_severity",
                    "effective_exposure",
                    "lateral_movement_warning",
                    "verified_by",
                    "verified_at",
                ],
                [
                    [
                        v.get("source_domain"),
                        v.get("finding_ref_id"),
                        v.get("original_severity"),
                        v.get("verification_status"),
                        v.get("compensating_control_type"),
                        v.get("evidence_note"),
                        v.get("evidence_ref"),
                        v.get("residual_severity"),
                        v.get("effective_exposure"),
                        v.get("lateral_movement_warning"),
                        v.get("verified_by"),
                        v.get("verified_at"),
                    ]
                    for v in bundle.verifications
                ],
            )

        doc.add_paragraph(
            "Ghi chú bảo mật: báo cáo này không bao gồm SAC Exploit Notes hoặc VA Raw Evidence (dữ liệu mã hóa chỉ dành cho vai trò được cấp quyền xem trong ứng dụng)."
        )

        buffer = BytesIO()
        doc.save(buffer)
        return buffer.getvalue()
