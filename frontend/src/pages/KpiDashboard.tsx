import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Download, FileText, RefreshCw } from "lucide-react";

import { Button, Card, CardBody, Modal, MoreMenu } from "../components/ui";
import { useAnimatedPresence } from "../hooks/useAnimatedPresence";
import { useIngestJobs } from "../contexts/IngestJobContext";
import { apiDownload, apiFetch, errorMessage } from "../lib/api";
import { POSTURE_GROUP_LABELS, privilegeLabel } from "../lib/diagram";
import { downloadBlob, formatDateTime, shortHash } from "../lib/format";
import type { KpiResponse, WordPreview, WordPreviewFinding } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";

const SEVERITIES = ["Critical", "High", "Medium", "Low"] as const;
const SEVERITY_COLOR: Record<string, string> = {
  Critical: "var(--sev-critical-bg)",
  High: "var(--sev-high-bg)",
  Medium: "var(--sev-medium-bg)",
  Low: "var(--sev-low-border)",
};
const OWNER_TYPES = ["APP", "INFRA_SIDECAR", "SHARED_BASE"] as const;
const OWNER_COLOR: Record<string, string> = {
  APP: "var(--primary)",
  INFRA_SIDECAR: "var(--advisory)",
  SHARED_BASE: "var(--warn)",
};

function formatPercent(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  return `${Math.round(value * 100)}%`;
}

function KpiCard({ title, value, hint, testId }: { title: string; value: ReactNode; hint?: ReactNode; testId?: string }) {
  return (
    <Card>
      <CardBody className="space-y-1">
        <p className="text-card-title font-medium text-muted">{title}</p>
        <p className="text-kpi font-bold tabular-nums" data-testid={testId}>
          {value}
        </p>
        {hint ? <p className="text-badge text-muted">{hint}</p> : null}
      </CardBody>
    </Card>
  );
}

function SeverityBars({ bySeverity }: { bySeverity: Record<string, number> }) {
  const max = Math.max(1, ...SEVERITIES.map((s) => bySeverity[s] ?? 0));
  const [mounted, setMounted] = useState(false);
  useEffect(() => {
    const timer = window.setTimeout(() => setMounted(true), 0);
    return () => window.clearTimeout(timer);
  }, []);
  return (
    <svg viewBox="0 0 340 124" role="img" aria-label="Findings theo mức độ" data-testid="kpi-severity-bars" className="w-full">
      {SEVERITIES.map((severity, index) => {
        const value = bySeverity[severity] ?? 0;
        const y = index * 30 + 4;
        const width = Math.round((value / max) * 200);
        return (
          <g key={severity}>
            <text x="0" y={y + 13} fontSize="11" fill="currentColor">
              {severity}
            </text>
            <rect x="70" y={y} width="200" height="16" rx="4" fill="var(--border-subtle)" opacity="0.5" />
            <rect
              x="70"
              y={y}
              width={mounted ? width : 0}
              height="16"
              rx="4"
              fill={SEVERITY_COLOR[severity]}
              className="kpi-bar-fill"
            />
            <text x="336" y={y + 13} fontSize="11" textAnchor="end" fill="currentColor" className="tabular-nums">
              {value}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

function StackedBar({
  label,
  segments,
  testId,
}: {
  label: string;
  segments: { label: string; value: number; color: string }[];
  testId: string;
}) {
  const total = segments.reduce((sum, item) => sum + item.value, 0);
  const [mounted, setMounted] = useState(false);
  useEffect(() => {
    const timer = window.setTimeout(() => setMounted(true), 0);
    return () => window.clearTimeout(timer);
  }, []);
  return (
    <div className="w-full space-y-1.5" data-testid={testId}>
      <p className="text-left text-badge font-medium text-muted">{label}</p>
      <div
        role="img"
        aria-label={label}
        data-testid={`${testId}-bar`}
        className="h-3.5 w-full overflow-hidden rounded bg-subtle/50"
      >
        {total > 0 ? (
          <div className="flex h-full w-full">
            {segments.map((segment) => {
              const pct = (segment.value / total) * 100;
              if (pct <= 0) return null;
              return (
                <div
                  key={segment.label}
                  className="kpi-bar-fill h-full"
                  style={{ width: mounted ? `${pct}%` : "0%", backgroundColor: segment.color }}
                />
              );
            })}
          </div>
        ) : null}
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-badge">
        {segments.map((segment) => (
          <span key={segment.label} className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: segment.color }} aria-hidden="true" />
            <span className="font-mono">{segment.label}</span>
            <span className="tabular-nums font-semibold">{segment.value}</span>
          </span>
        ))}
      </div>
    </div>
  );
}

function WordTable({ headers, rows }: { headers: string[]; rows: ReactNode[][] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-[12px]">
        <thead>
          <tr>
            {headers.map((header) => (
              <th key={header} className="border border-[#d1d5db] bg-[#f3f4f6] px-2 py-1 text-left font-semibold">
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={headers.length} className="border border-[#d1d5db] px-2 py-1 text-[#6b7280]">
                —
              </td>
            </tr>
          ) : (
            rows.map((row, index) => (
              <tr key={index}>
                {row.map((cell, cellIndex) => (
                  <td key={cellIndex} className="border border-[#d1d5db] px-2 py-1 align-top">
                    {cell}
                  </td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

function WordSection({ title, children, testId }: { title: string; children: ReactNode; testId?: string }) {
  return (
    <section className="space-y-2" data-testid={testId}>
      <h3 className="text-card-title font-bold">{title}</h3>
      {children}
    </section>
  );
}

function findingRow(finding: WordPreviewFinding): ReactNode[] {
  return [
    finding.severity,
    finding.cve_id ?? finding.rule_id ?? "—",
    finding.title,
    finding.target_key ?? "—",
    finding.status,
    finding.disposition,
    finding.vex_status,
  ];
}

function vaFindingRow(finding: WordPreviewFinding): ReactNode[] {
  const original = finding.original_severity ?? finding.severity.toUpperCase();
  return [
    ...findingRow(finding),
    original,
    finding.verification_status ?? "UNVERIFIED",
    finding.compensating_control_type ?? "—",
    finding.residual_severity ?? original,
    finding.effective_exposure ?? "—",
    finding.evidence_note || "—",
  ];
}

const VA_FINDING_HEADERS = [
  "severity",
  "CVE / rule_id",
  "title",
  "target_key",
  "status",
  "disposition",
  "vex_status",
  "original",
  "verification",
  "control",
  "residual",
  "exposure",
  "evidence",
];

function WordPreviewBody({ preview }: { preview: WordPreview }) {
  const kpi = preview.kpi;
  const accepted = [...preview.tm_findings, ...preview.va_findings.APP, ...preview.va_findings.INFRA_SIDECAR, ...preview.va_findings.SHARED_BASE].filter(
    (finding) => finding.disposition === "ACCEPT",
  );
  const complianceFindings = preview.compliance_findings ?? [];
  return (
    <div className="word-page space-y-5 rounded-card border border-subtle p-5" data-testid="word-page">
      <header className="space-y-1 border-b border-[#d1d5db] pb-3">
        <h2 className="text-page-title font-bold">SAC Threat Modeling &amp; VA Assessment Report</h2>
        <p className="text-body">
          Dự án: {preview.project.name ?? "—"} · Generated at: {formatDateTime(preview.generated_at)}
        </p>
      </header>

      <WordSection title="1. Thông tin dự án & Scope">
        <WordTable
          headers={["Trường", "Giá trị"]}
          rows={[
            ["Tên dự án", preview.project.name ?? "—"],
            ["project_id", preview.project.project_id ?? "—"],
            ["tenant_id", preview.project.tenant_id ?? "—"],
            ["ai_policy", preview.project.ai_policy ?? "—"],
            ["glossary_terms (số lượng)", String(preview.project.glossary_terms?.length ?? 0)],
            ["Thời điểm xuất báo cáo", formatDateTime(preview.generated_at)],
          ]}
        />
      </WordSection>

      <WordSection title="2. Tóm tắt Executive KPI">
        <WordTable
          headers={["Chỉ số", "Giá trị"]}
          rows={[
            ["Tổng findings", String(kpi.findings.total)],
            ["Critical / High / Medium / Low", `${kpi.findings.by_severity.Critical ?? 0} / ${kpi.findings.by_severity.High ?? 0} / ${kpi.findings.by_severity.Medium ?? 0} / ${kpi.findings.by_severity.Low ?? 0}`],
            ["TM-Design / VA-CVE / Compliance", `${kpi.findings.tm_design.total} / ${kpi.findings.va_cve.total} / ${kpi.findings.compliance?.total ?? 0}`],
            ["VEX Suppressed", String(kpi.findings.vex_suppressed)],
            ["Pending Decommission", String(kpi.findings.pending_decommission)],
            ["AI Acceptance Rate", formatPercent(kpi.ai_advisory.acceptance_rate)],
            ["AI False Positive Rate", formatPercent(kpi.ai_advisory.false_positive_rate)],
            ["Assumptions quá hạn", String(kpi.governance.assumptions_overdue)],
            ["Risk Acceptance quá hạn", String(kpi.governance.risk_acceptance_overdue)],
            ["Tier-1 closure rate", formatPercent(kpi.governance.tier1_closure_rate)],
          ]}
        />
      </WordSection>

      <WordSection title="3. Asset / Flow Registry">
        <p className="text-body font-semibold">3.1 Assets</p>
        <WordTable
          headers={["asset_key", "owner_team", "zone", "lifecycle_status"]}
          rows={preview.assets.map((asset) => [asset.asset_key, asset.owner_team, asset.zone, asset.lifecycle_status])}
        />
        <p className="text-body font-semibold">3.2 Flows</p>
        <WordTable
          headers={["flow_key", "source", "target", "auth_mode", "op_type"]}
          rows={preview.flows.map((flow) => [flow.flow_key, flow.source_asset_key, flow.target_asset_key, flow.auth_mode, flow.op_type])}
        />
      </WordSection>

      <WordSection title="4. Lỗ hổng thiết kế (TM-Design)">
        <WordTable
          headers={["severity", "rule_id", "title", "target_key", "status", "disposition", "vex_status"]}
          rows={preview.tm_findings.map(findingRow)}
        />
      </WordSection>

      <WordSection title="5. Lỗ hổng VA/VEX (VA-CVE)">
        <p className="text-body font-semibold">5.1 APP</p>
        <WordTable
          headers={VA_FINDING_HEADERS}
          rows={preview.va_findings.APP.map(vaFindingRow)}
        />
        <p className="text-body font-semibold">5.2 INFRA_SIDECAR</p>
        <WordTable
          headers={VA_FINDING_HEADERS}
          rows={preview.va_findings.INFRA_SIDECAR.map(vaFindingRow)}
        />
        <p className="text-body font-semibold">5.3 SHARED_BASE</p>
        <WordTable
          headers={VA_FINDING_HEADERS}
          rows={preview.va_findings.SHARED_BASE.map(vaFindingRow)}
        />
        {complianceFindings.length > 0 ? (
          <>
            <p className="text-body font-semibold">5.4 Compliance (Nessus)</p>
            <WordTable
              headers={VA_FINDING_HEADERS.map((header) => (header === "CVE / rule_id" ? "check_id" : header))}
              rows={complianceFindings.map(vaFindingRow)}
            />
          </>
        ) : null}
      </WordSection>

      <WordSection title="6. Danh sách VEX Suppressed">
        <WordTable
          headers={["severity", "CVE / rule_id", "title", "target_key", "status", "disposition", "vex_status"]}
          rows={preview.vex_suppressed.map(findingRow)}
        />
      </WordSection>

      <WordSection title="7. Bảng Assumptions">
        <WordTable
          headers={["assumption", "impact_if_wrong", "verifier", "owner", "due_date", "status"]}
          rows={preview.assumptions.map((item) => [item.assumption, item.impact_if_wrong, item.verifier, item.owner, item.due_date ?? "—", item.status])}
        />
      </WordSection>

      <WordSection title="8. Danh mục Risk Acceptance / Immutable Snapshots">
        <p className="text-body font-semibold">8.1 Risk Acceptance (disposition = ACCEPT)</p>
        <WordTable
          headers={["title", "severity", "risk_acceptance_review_date", "external_approver_name", "approval_reference"]}
          rows={accepted.map((finding) => [
            finding.title,
            finding.severity,
            finding.risk_acceptance_review_date ?? "—",
            finding.external_approver_name ?? "—",
            finding.approval_reference ?? "—",
          ])}
        />
        <p className="text-body font-semibold">8.2 Immutable Snapshots</p>
        <WordTable
          headers={["snapshot_id", "approved_by", "recorded_by", "external_approver_name", "approval_reference", "review_date", "frozen_payload_hash"]}
          rows={preview.snapshots.map((snapshot) => [
            shortHash(snapshot.snapshot_id, 12),
            snapshot.approved_by,
            snapshot.recorded_by ?? "—",
            snapshot.external_approver_name ?? "—",
            snapshot.approval_reference ?? "—",
            snapshot.review_date,
            snapshot.frozen_payload_hash,
          ])}
        />
      </WordSection>

      {preview.posture || (preview.kill_chain && preview.kill_chain.length > 0) ? (
        <WordSection title="9. Kịch bản Đường tấn công & Đánh giá Tự động (Posture & Kill Chain)" testId="word-section-9">
          {preview.posture ? (
            <div className="space-y-2" data-testid="word-posture-suite">
              <p className="text-body font-semibold">9.1 Đánh giá Tự động (Posture Suite)</p>
              <p className="text-body">
                Độ tin cậy mô hình: {preview.posture.confidence.score}% · Tổng kiểm tra: {preview.posture.summary.total_checks} · Đạt:{" "}
                {preview.posture.summary.passed} · Không đạt: {preview.posture.summary.failed} · Cần xem xét: {preview.posture.summary.needs_check}
              </p>
              {preview.posture.confidence.reasons.length > 0 ? (
                <p className="text-body">Lý do trừ điểm: {preview.posture.confidence.reasons.join("; ")}</p>
              ) : null}
              {preview.posture.confidence.drift_warnings.length > 0 ? (
                <p className="text-body">Cảnh báo Drift / Shadow Assets: {preview.posture.confidence.drift_warnings.join("; ")}</p>
              ) : null}
              <WordTable
                headers={["Nhóm", "Mã", "Tiêu đề", "Trạng thái", "Chi tiết"]}
                rows={[...preview.posture.toxic_combinations, ...preview.posture.dynamic_playbooks].map((check) => [
                  POSTURE_GROUP_LABELS[check.group] ?? check.group,
                  check.id,
                  check.title,
                  check.status,
                  check.detail,
                ])}
              />
              {preview.posture.choke_points.length > 0 ? (
                <>
                  <p className="text-body font-semibold">Top Choke Points</p>
                  <WordTable
                    headers={["Node", "Số đường tấn công", "Số đường bị chặt đứt", "Khuyến nghị"]}
                    rows={preview.posture.choke_points.map((point) => [
                      point.asset_key,
                      String(point.path_count),
                      String(point.cut_count),
                      point.recommendation,
                    ])}
                  />
                </>
              ) : null}
              {preview.posture.blast_radius.length > 0 ? (
                <>
                  <p className="text-body font-semibold">Blast Radius (Assume Breach)</p>
                  <WordTable
                    headers={["Node", "Zone", "Tài sản bị lan tới", "Tổng tài sản", "%", "Crown Jewel bị chạm"]}
                    rows={preview.posture.blast_radius.map((row) => [
                      row.asset_key,
                      row.zone,
                      String(row.reached_assets),
                      String(row.total_assets),
                      `${row.percent}%`,
                      row.crown_jewel_keys.join(", ") || "—",
                    ])}
                  />
                </>
              ) : null}
            </div>
          ) : null}
          {preview.kill_chain?.map((chain, index) => (
            <div key={`${chain.scenario_id ?? "confirmed"}-${index}`} className="space-y-2" data-testid={`word-kill-chain-${index}`}>
              <p className="text-body font-semibold">
                9.{index + 2} {chain.scenario_name}
              </p>
              <p className="text-body">
                Điểm bắt đầu: {chain.entry_asset_key ?? "—"} · Mục tiêu: {chain.target_asset_key ?? "Tất cả đích"} · Tác nhân:{" "}
                {chain.actor_mode ?? "mặc định"} · Bậc quyền cao nhất: {privilegeLabel(chain.summary.peak_privilege)} · Node bị chạm:{" "}
                {chain.summary.exploited_nodes} · Điểm chặn: {chain.summary.blocked_nodes} · Điểm cần xác minh:{" "}
                {chain.summary.conditional_nodes} · Đích trọng yếu: {chain.summary.affected_crown_jewels.join(", ") || "—"}
              </p>
              <WordTable
                headers={["Bước", "Pha", "Node / Flow", "Kỹ thuật", "Trạng thái", "Bậc quyền trước → sau", "Nhật ký khai thác"]}
                rows={chain.steps.map((step) => [
                  String(step.step_no),
                  step.phase,
                  step.asset_key ?? step.flow_key ?? "—",
                  step.mitre_technique ?? "—",
                  step.status,
                  `${privilegeLabel(step.privilege_before)} → ${privilegeLabel(step.privilege_after)}`,
                  step.log_message,
                ])}
              />
            </div>
          ))}
        </WordSection>
      ) : null}

      {preview.verifications && preview.verifications.length > 0 ? (
        <WordSection title="10. Xác minh bằng chứng & Rủi ro tồn dư (3 lớp)" testId="word-section-10">
          <p className="text-body">
            3 lớp rủi ro: (1) original_severity → (2) verification_status + evidence/compensating_control → (3) residual_severity + effective_exposure.
          </p>
          <WordTable
            headers={[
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
            ]}
            rows={preview.verifications.map((verification) => [
              verification.source_domain,
              verification.finding_ref_id,
              verification.original_severity,
              verification.verification_status,
              verification.compensating_control_type ?? "—",
              verification.evidence_note || "—",
              verification.evidence_ref ?? "—",
              verification.residual_severity,
              verification.effective_exposure,
              verification.lateral_movement_warning ? "true" : "false",
              verification.verified_by ?? "—",
              verification.verified_at ? formatDateTime(verification.verified_at) : "—",
            ])}
          />
        </WordSection>
      ) : null}

      <p className="border-t border-[#d1d5db] pt-2 text-badge">
        Báo cáo không bao gồm SAC Exploit Notes hoặc VA Raw Evidence.
      </p>
    </div>
  );
}

export function KpiDashboard({ projectId }: { projectId: string }) {
  const me = useAuthStore((state) => state.me);
  const canExportWord = me?.permissions.write_project_data === true;
  const canViewAi = me?.role !== "DEV_INFRA";
  const ingestVersion = useIngestJobs().refreshVersion[projectId] ?? 0;
  const [kpi, setKpi] = useState<KpiResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuPresence = useAnimatedPresence(menuOpen, { duration: 140, exitDuration: 140 });
  const menuRef = useRef<HTMLDivElement>(null);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [preview, setPreview] = useState<WordPreview | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setKpi(await apiFetch<KpiResponse>(`/projects/${projectId}/kpi`));
    } catch (err) {
      toast("error", "Không tải được KPI", errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void load();
  }, [load, ingestVersion]);

  useEffect(() => {
    if (!menuOpen) return;
    const onDocClick = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) setMenuOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMenuOpen(false);
    };
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [menuOpen]);

  const handleExport = async (kind: "excel" | "tmbom") => {
    setBusy(kind);
    try {
      const { blob, filename } = await apiDownload(`/projects/${projectId}/reports/${kind}`);
      downloadBlob(blob, filename);
      toast("success", kind === "excel" ? "Đã xuất báo cáo Excel" : "Đã xuất CycloneDX TM-BOM", filename);
    } catch (err) {
      toast("error", "Xuất báo cáo thất bại", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const openWordPreview = async () => {
    setPreviewOpen(true);
    setPreviewLoading(true);
    setPreviewError(null);
    try {
      setPreview(await apiFetch<WordPreview>(`/projects/${projectId}/reports/word/preview`));
    } catch (err) {
      setPreviewError(errorMessage(err));
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleDownloadWord = async () => {
    setBusy("word");
    try {
      const { blob, filename } = await apiDownload(`/projects/${projectId}/reports/word`);
      downloadBlob(blob, filename);
      toast("success", "Đã xuất báo cáo Word", filename);
    } catch (err) {
      toast("error", "Xuất báo cáo Word thất bại", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const findings = kpi?.findings;
  const compliance = findings?.compliance ?? { total: 0, by_severity: {}, needs_check: 0 };
  const ai = kpi?.ai_advisory;
  const governance = kpi?.governance;

  return (
    <div className="space-y-4" data-testid="kpi-page">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[22px] font-semibold">Tổng quan KPI</h1>
        <div className="flex items-center gap-2">
          <div className="relative" ref={menuRef}>
            <Button
              size="sm"
              variant="primary"
              data-testid="kpi-export-menu"
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              icon={<Download size={14} strokeWidth={1.75} />}
              onClick={() => setMenuOpen((open) => !open)}
            >
              Xuất báo cáo <span aria-hidden="true">▾</span>
            </Button>
            {menuOpen || menuPresence.mounted ? (
              <div
                role="menu"
                data-state={menuPresence.visible ? "open" : "closed"}
                className="dropdown-panel absolute right-0 top-full z-40 mt-1 w-60 rounded-card border border-subtle bg-surface p-1 shadow-lg"
              >
                {canExportWord ? (
                  <button
                    type="button"
                    role="menuitem"
                    data-testid="kpi-export-word"
                    className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-body hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                    onClick={() => {
                      setMenuOpen(false);
                      void openWordPreview();
                    }}
                  >
                    <FileText size={14} strokeWidth={1.75} /> Báo cáo Word (.docx)
                  </button>
                ) : null}
                <button
                  type="button"
                  role="menuitem"
                  data-testid="kpi-export-excel"
                  className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-body hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                  onClick={() => {
                    setMenuOpen(false);
                    void handleExport("excel");
                  }}
                >
                  <Download size={14} strokeWidth={1.75} /> Bảng tính Excel (6 sheet)
                </button>
                <button
                  type="button"
                  role="menuitem"
                  data-testid="kpi-export-tmbom"
                  className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-body hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                  onClick={() => {
                    setMenuOpen(false);
                    void handleExport("tmbom");
                  }}
                >
                  <Download size={14} strokeWidth={1.75} /> CycloneDX TM-BOM (.json)
                </button>
              </div>
            ) : null}
          </div>
          <MoreMenu
            testId="kpi-more-menu"
            panelTestId="kpi-more-panel"
            items={[
              {
                key: "refresh",
                label: "Làm mới",
                icon: <RefreshCw size={14} strokeWidth={1.75} />,
                testId: "kpi-refresh",
                loading: loading,
                onClick: () => void load(),
              },
            ]}
          />
        </div>
      </div>

      {loading && !kpi ? <p className="text-body text-muted">Đang tải KPI…</p> : null}

      {kpi && findings && ai && governance ? (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <KpiCard
              title="Tổng findings"
              value={findings.total}
              testId="kpi-total-findings"
              hint={`TM ${findings.tm_design.total} · VA ${findings.va_cve.total} · Compliance ${compliance.total}`}
            />
            <KpiCard
              title="Compliance"
              value={compliance.total}
              testId="kpi-compliance"
              hint={`FAILED ${compliance.by_severity.High ?? 0} High · ${compliance.by_severity.Medium ?? 0} Medium · NEEDS_CHECK ${compliance.needs_check}`}
            />
            <KpiCard
              title="Đóng Critical/High"
              value={governance.tier1_closure_rate === null ? "—" : `${formatPercent(governance.tier1_closure_rate)} · ${governance.tier1_closed}/${governance.tier1_total}`}
              testId="kpi-tier1-closure"
              hint="Critical/High đã đóng"
            />
            <KpiCard title="VEX đã lọc" value={findings.vex_suppressed} testId="kpi-vex-suppressed" hint="đã lọc VEX" />
            <KpiCard title="Chờ ngừng dùng" value={findings.pending_decommission} testId="kpi-pending-decommission" hint="chờ ngừng dùng" />
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            <Card>
              <CardBody className="space-y-3">
                <p className="text-card-title font-semibold">Theo mức độ</p>
                <SeverityBars bySeverity={findings.by_severity} />
              </CardBody>
            </Card>
            <Card>
              <CardBody className="space-y-4">
                <p className="text-card-title font-semibold">Phân bổ nguồn &amp; đội ngũ</p>
                <StackedBar
                  label="TM-Design vs VA-CVE vs Compliance"
                  testId="kpi-tm-vs-va"
                  segments={[
                    { label: "TM-Design", value: findings.tm_design.total, color: "var(--primary)" },
                    { label: "VA-CVE", value: findings.va_cve.total, color: "var(--advisory)" },
                    { label: "Compliance", value: compliance.total, color: "var(--warn)" },
                  ]}
                />
                <StackedBar
                  label="APP / Sidecar / Shared Base"
                  testId="kpi-owner-type"
                  segments={OWNER_TYPES.map((ownerType) => ({
                    label: ownerType,
                    value: findings.by_owner_type[ownerType] ?? 0,
                    color: OWNER_COLOR[ownerType],
                  }))}
                />
              </CardBody>
            </Card>
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            {canViewAi ? (
              <Card data-testid="kpi-ai-card">
                <CardBody className="space-y-3">
                  <p className="text-card-title font-semibold">Hiệu quả AI</p>
                  {ai.has_proposals ? (
                    <>
                      <div className="grid grid-cols-2 gap-3">
                        <div>
                          <p className="text-badge font-medium text-muted">Tỷ lệ chấp nhận</p>
                          <p className="text-kpi font-bold tabular-nums" data-testid="kpi-acceptance-rate">
                            {formatPercent(ai.acceptance_rate)}
                          </p>
                        </div>
                        <div>
                          <p className="text-badge font-medium text-muted">Báo động giả</p>
                          <p className="text-kpi font-bold tabular-nums" data-testid="kpi-fp-rate">
                            {formatPercent(ai.false_positive_rate)}
                          </p>
                        </div>
                      </div>
                      <p className="text-badge text-muted">
                        {ai.accepted} chấp nhận · {ai.dismissed} bỏ qua · {ai.pending_review} chờ duyệt
                      </p>
                    </>
                  ) : (
                    <p className="text-body text-muted" data-testid="kpi-ai-empty">
                      Chưa có đề xuất AI
                    </p>
                  )}
                </CardBody>
              </Card>
            ) : null}
            <Card className={canViewAi ? "" : "lg:col-span-2"}>
              <CardBody className="space-y-3">
                <p className="text-card-title font-semibold">Quản trị rủi ro</p>
                <div className="grid gap-3 sm:grid-cols-3">
                  <div>
                    <p className="text-badge font-medium text-muted">Giả định quá hạn</p>
                    <p className="text-kpi font-bold tabular-nums" data-testid="kpi-overdue-assumptions">
                      {governance.assumptions_overdue}
                    </p>
                  </div>
                  <div>
                    <p className="text-badge font-medium text-muted">Chấp nhận rủi ro quá hạn</p>
                    <p className="text-kpi font-bold tabular-nums" data-testid="kpi-overdue-risk-acceptance">
                      {governance.risk_acceptance_overdue}
                    </p>
                  </div>
                  <div>
                    <p className="text-badge font-medium text-muted">Sắp đến hạn ≤ 30 ngày</p>
                    <p className="text-kpi font-bold tabular-nums" data-testid="kpi-due-soon-risk-acceptance">
                      {governance.risk_acceptance_due_soon}
                    </p>
                  </div>
                </div>
              </CardBody>
            </Card>
          </div>
        </>
      ) : null}

      <Modal
        open={previewOpen}
        onClose={() => setPreviewOpen(false)}
        title="Word Report Preview (.docx)"
        size="xl"
        paper
        footer={
          <>
            <Button onClick={() => setPreviewOpen(false)}>Đóng</Button>
            {canExportWord ? (
              <Button
                variant="primary"
                data-testid="word-download-docx"
                loading={busy === "word"}
                icon={<Download size={14} strokeWidth={1.75} />}
                onClick={() => void handleDownloadWord()}
              >
                Tải .docx
              </Button>
            ) : null}
          </>
        }
      >
        {previewLoading ? <p className="text-body text-muted">Đang dựng preview…</p> : null}
        {previewError ? (
          <p className="rounded-md border border-danger bg-danger-tint px-3 py-2 text-body text-danger" role="alert">
            {previewError}
          </p>
        ) : null}
        {preview ? <WordPreviewBody preview={preview} /> : null}
      </Modal>
    </div>
  );
}
