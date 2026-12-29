from __future__ import annotations

from io import BytesIO

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from app.ports.exporter import IReportExporter, ReportBundle

SEV_FILLS = {
    "Critical": ("8B0000", "FFFFFF"),
    "High": ("D9534F", "FFFFFF"),
    "Medium": ("F0AD4E", "000000"),
    "Low": ("5BC0DE", "000000"),
}

SHEET_NAMES = (
    "01_Asset_Flow_Registry",
    "02_Design_Threats",
    "03_Correlated_VA_Findings",
    "04_Unmapped_Queue",
    "05_Comodeling_Questions",
    "06_VEX_Suppressed",
)
VERIFICATION_SHEET_NAME = "07_Verification_Residual_Risk"

VERIFICATION_HEADERS = [
    "Original Severity",
    "Verification Status",
    "Compensating Control",
    "Residual Severity",
    "Effective Exposure",
    "Lateral Movement Warning",
    "Evidence Note",
    "Evidence Ref",
    "Verified By",
    "Verified At",
]


def _verification_cells(finding: dict) -> list:
    original = finding.get("original_severity") or str(finding.get("severity") or "").upper()
    return [
        original,
        finding.get("verification_status") or "UNVERIFIED",
        finding.get("compensating_control_type") or "",
        finding.get("residual_severity") or original,
        finding.get("effective_exposure") or "",
        bool(finding.get("lateral_movement_warning")),
        finding.get("evidence_note") or "",
        finding.get("evidence_ref") or "",
        finding.get("verified_by") or "",
        finding.get("verified_at") or "",
    ]


def _style_sheet(ws, headers, rows, sev_col_idx=None):
    thin = Side(border_style="thin", color="CCCCCC")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    hdr_fill = PatternFill("solid", fgColor="1F4E78")
    hdr_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")

    ws.append(headers)
    for c in range(1, len(headers) + 1):
        cell = ws.cell(row=1, column=c)
        cell.fill = hdr_fill
        cell.font = hdr_font
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = border

    for r_idx, row in enumerate(rows, start=2):
        ws.append(row)
        for c in range(1, len(headers) + 1):
            cell = ws.cell(row=r_idx, column=c)
            cell.font = Font(name="Calibri", size=10)
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            cell.border = border
            if sev_col_idx and c == sev_col_idx:
                sv = str(cell.value or "")
                if sv in SEV_FILLS:
                    bg, fg = SEV_FILLS[sv]
                    cell.fill = PatternFill("solid", fgColor=bg)
                    cell.font = Font(name="Calibri", size=10, bold=True, color=fg)
                    cell.alignment = Alignment(horizontal="center", vertical="top")

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(1, len(rows) + 1)}"
    for c in range(1, len(headers) + 1):
        max_len = max(len(str(ws.cell(row=r, column=c).value or "")) for r in range(1, len(rows) + 2))
        ws.column_dimensions[get_column_letter(c)].width = min(max(max_len + 4, 14), 52)


class Excel6SheetExporter(IReportExporter):
    """Phase 1 report exporter: 6-sheet Excel workbook (openpyxl)."""

    @property
    def exporter_name(self) -> str:
        return "excel-6-sheet"

    @property
    def content_type(self) -> str:
        return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

    @property
    def file_extension(self) -> str:
        return "xlsx"

    def export(self, bundle: ReportBundle) -> bytes:
        wb = Workbook()

        # Sheet 1: 01_Asset_Flow_Registry
        ws1 = wb.active
        ws1.title = SHEET_NAMES[0]
        s1_headers = [
            "Type", "Key (asset_key / flow_key)", "Owner Team", "Zone / Trust Boundary",
            "Draw.io Linted", "Public Ingress", "Nginx Snippet", "Cloud IAM",
            "Root/Priv", "HostPath", "Sens Plaintext Env", "Sens CLI Arg",
            "NetPol In/Out", "Overly Permissive NetPol", "Business Context (Flows)",
        ]
        s1_rows = []
        for a in bundle.assets:
            fl = a.get("exposure_flags") or {}
            np_str = f"{fl.get('has_network_policy_ingress', False)} / {fl.get('has_network_policy_egress', False)}" if fl else "N/A"
            on_diagram = a.get("on_diagram")
            diagram_state = "NO_DIAGRAM" if on_diagram is None else ("OK" if on_diagram else "NOT_ON_DIAGRAM")
            s1_rows.append(
                [
                    "ASSET", a.get("asset_key", ""), a.get("owner_team", ""), a.get("zone", ""),
                    diagram_state,
                    fl.get("is_public_ingress", False), fl.get("has_custom_nginx_snippet", False),
                    fl.get("has_cloud_iam_role", False), fl.get("runs_as_root_or_privileged", False),
                    fl.get("mounts_host_path", False), fl.get("has_sensitive_plaintext_env", False),
                    fl.get("has_sensitive_cli_arg", False), np_str,
                    fl.get("has_overly_permissive_netpol", False),
                    a.get("description", ""),
                ]
            )
        for f in bundle.flows:
            on_diagram = f.get("on_diagram")
            diagram_state = "NO_DIAGRAM" if on_diagram is None else ("OK" if on_diagram else "NOT_ON_DIAGRAM")
            ctx = f"data={f.get('data_class')}, auth={f.get('auth_mode')}, op={f.get('op_type')}"
            s1_rows.append(
                [
                    "FLOW", f.get("flow_key", ""), f.get("owner_team", ""),
                    f"cross_tb={f.get('crosses_trust_boundary', False)}", diagram_state,
                    "", "", "", "", "", "", "", "", "", ctx,
                ]
            )
        _style_sheet(ws1, s1_headers, s1_rows)

        # Sheet 2: 02_Design_Threats (TM-Design)
        ws2 = wb.create_sheet(SHEET_NAMES[1])
        s2_headers = [
            "Fingerprint", "Jira Tag", "Rule ID", "Target Key (Asset/Flow)",
            "Severity", "Finding Title", "Evidence Summary (Structured Flags/Enums)",
            "Owner Team", "Recommendation", "Dev Accepted?", "Status", "Jira Issue",
        ]
        tm_findings = [f for f in bundle.findings if f.get("jira_tag") == "TM-Design"]
        s2_rows = [
            [
                f.get("fingerprint", ""), f.get("jira_tag", ""), f.get("rule_id", ""), f.get("target_key", ""),
                f.get("severity", ""), f.get("title", ""), f.get("evidence_summary", ""), f.get("owner_team", ""),
                f.get("recommendation", ""), "PENDING", f.get("status", ""), f.get("jira_issue_key") or "",
            ]
            for f in tm_findings
        ]
        _style_sheet(ws2, s2_headers, s2_rows, sev_col_idx=5)
        dv_acc = DataValidation(type="list", formula1='"PENDING,ACCEPTED,REJECTED_WRONG_ARCH,RISK_ACCEPTED"', allow_blank=True)
        ws2.add_data_validation(dv_acc)
        dv_acc.add(f"J2:J{max(2, len(s2_rows) + 10)}")

        # Sheet 3: 03_Correlated_VA_Findings (VA-CVE active)
        ws3 = wb.create_sheet(SHEET_NAMES[2])
        s3_headers = [
            "Fingerprint", "Jira Tag", "Owner Type", "Owner Team",
            "Affected asset_key(s)", "Image / Host Source", "CVE / Finding ID",
            "Severity", "VEX Status", "Title", "Status", "Jira Issue",
            *VERIFICATION_HEADERS,
        ]
        va_findings = [
            f
            for f in bundle.findings
            if f.get("jira_tag") in ("VA-CVE", "COMPLIANCE") and f.get("status") != "SUPPRESSED_BY_VEX"
        ]
        s3_rows = [
            [
                f.get("fingerprint", ""), f.get("jira_tag", ""), f.get("owner_type", ""), f.get("owner_team", ""),
                ", ".join(f.get("affected_asset_keys") or []), f.get("source_ref", ""), f.get("cve_id") or f.get("rule_id", ""),
                f.get("severity", ""), f.get("vex_status", ""), f.get("title", ""), f.get("status", ""), f.get("jira_issue_key") or "",
                *_verification_cells(f),
            ]
            for f in va_findings
        ]
        _style_sheet(ws3, s3_headers, s3_rows, sev_col_idx=8)

        # Sheet 4: 04_Unmapped_Queue
        ws4 = wb.create_sheet(SHEET_NAMES[3])
        s4_headers = [
            "Unmapped Image / Host", "Total Findings", "Severity Breakdown",
            "Sample CVEs", "Bulk-Bind asset_key", "Bulk-Bind owner_type", "Status",
        ]
        s4_rows = [
            [
                u.get("unmapped_target", ""), u.get("total_findings", 0),
                ", ".join(f"{k}:{v}" for k, v in sorted((u.get("severity_breakdown") or {}).items())),
                ", ".join(u.get("sample_cves") or []), u.get("bound_asset_key") or "",
                u.get("bound_owner_type") or "", u.get("status", "OPEN"),
            ]
            for u in bundle.unmapped
        ]
        _style_sheet(ws4, s4_headers, s4_rows)

        # Sheet 5: 05_Comodeling_Questions
        ws5 = wb.create_sheet(SHEET_NAMES[4])
        s5_headers = [
            "Rule ID", "flow_key", "Owner Team", "Field in flows",
            "Current State", "Question for 90-min Co-modeling Session",
            "Severity If VERIFIED_FALSE", "Dev Answer (Update flows)",
        ]
        s5_rows = [
            [
                q.get("rule_id", ""), q.get("flow_key", ""), q.get("owner_team", ""), q.get("verification_field", ""),
                q.get("current_state", "UNKNOWN"), q.get("question_for_dev", ""), q.get("if_false_severity", ""), "",
            ]
            for q in bundle.questions
        ]
        _style_sheet(ws5, s5_headers, s5_rows, sev_col_idx=7)

        # Sheet 6: 06_VEX_Suppressed (audit trail only - never pushed to Jira)
        ws6 = wb.create_sheet(SHEET_NAMES[5])
        s6_headers = [
            "CVE / Finding ID", "Severity", "VEX Status", "Jira Action",
            "Matched asset_key(s)", "Image / Host Source", "Title", "Fingerprint",
        ]
        vex_rows = bundle.vex_suppressed or [
            f for f in bundle.findings if f.get("status") == "SUPPRESSED_BY_VEX"
        ]
        s6_rows = [
            [
                s.get("cve_id", ""), s.get("severity", ""), s.get("vex_status", ""),
                s.get("jira_action", "SUPPRESSED_BY_VEX"), ", ".join(s.get("affected_asset_keys") or s.get("asset_keys") or []),
                s.get("source_ref", ""), s.get("title", ""), s.get("fingerprint", ""),
            ]
            for s in vex_rows
        ]
        _style_sheet(ws6, s6_headers, s6_rows, sev_col_idx=2)

        # Sheet 7: 07_Verification_Residual_Risk (only when evidence verification overlays exist)
        if bundle.verifications:
            ws7 = wb.create_sheet(VERIFICATION_SHEET_NAME)
            s7_headers = [
                "Source Domain",
                "Finding Ref",
                "Original Severity",
                "Verification Status",
                "Compensating Control",
                "Evidence Note",
                "Evidence Ref",
                "Residual Severity",
                "Effective Exposure",
                "Lateral Movement Warning",
                "Verified By",
                "Verified At",
            ]
            s7_rows = [
                [
                    v.get("source_domain", ""),
                    v.get("finding_ref_id", ""),
                    v.get("original_severity", ""),
                    v.get("verification_status", ""),
                    v.get("compensating_control_type") or "",
                    v.get("evidence_note") or "",
                    v.get("evidence_ref") or "",
                    v.get("residual_severity", ""),
                    v.get("effective_exposure", ""),
                    bool(v.get("lateral_movement_warning")),
                    v.get("verified_by") or "",
                    v.get("verified_at") or "",
                ]
                for v in bundle.verifications
            ]
            _style_sheet(ws7, s7_headers, s7_rows, sev_col_idx=3)
            for row_idx in range(2, len(s7_rows) + 2):
                residual_cell = ws7.cell(row=row_idx, column=8)
                residual_value = str(residual_cell.value or "").title()
                if residual_value in SEV_FILLS:
                    bg, fg = SEV_FILLS[residual_value]
                    residual_cell.fill = PatternFill("solid", fgColor=bg)
                    residual_cell.font = Font(name="Calibri", size=10, bold=True, color=fg)
                    residual_cell.alignment = Alignment(horizontal="center", vertical="top")

        buffer = BytesIO()
        wb.save(buffer)
        return buffer.getvalue()
