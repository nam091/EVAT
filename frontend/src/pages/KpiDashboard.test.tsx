import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import { apiDownload, apiFetch } from "../lib/api";
import type { KpiResponse, WordPreview } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useToastStore } from "../stores/toast";
import { KpiDashboard } from "./KpiDashboard";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, apiFetch: vi.fn(), apiDownload: vi.fn() };
});
vi.mock("../lib/format", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/format")>();
  return { ...actual, downloadBlob: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const mockedDownload = vi.mocked(apiDownload);
const PID = "11111111-1111-4111-8111-111111111111";
const HASH = "e".repeat(64);

const KPI: KpiResponse = {
  project_id: PID,
  generated_at: "2026-12-25T10:00:00Z",
  findings: {
    total: 5,
    by_severity: { Critical: 1, High: 2, Medium: 1, Low: 1 },
    by_jira_tag: { "TM-Design": 2, "VA-CVE": 3 },
    by_owner_type: { APP: 3, INFRA_SIDECAR: 1, SHARED_BASE: 1 },
    by_status: { OPEN: 2, CLOSED: 1, SUPPRESSED_BY_VEX: 1, PENDING_DECOMMISSION: 1 },
    tm_design: { total: 2, by_severity: { Critical: 1, High: 1, Medium: 0, Low: 0 } },
    va_cve: { total: 3, by_severity: { Critical: 0, High: 1, Medium: 1, Low: 1 } },
    vex_suppressed: 1,
    pending_decommission: 1,
  },
  ai_advisory: {
    has_proposals: true,
    total: 5,
    pending_review: 2,
    accepted: 2,
    dismissed: 1,
    reviewed: 3,
    acceptance_rate: 0.6667,
    false_positive_rate: 0.3333,
  },
  governance: {
    assumptions_total: 4,
    assumptions_overdue: 2,
    risk_acceptance_total: 2,
    risk_acceptance_overdue: 1,
    risk_acceptance_due_soon: 1,
    tier1_total: 3,
    tier1_closed: 1,
    tier1_closure_rate: 0.3333,
  },
};

const PREVIEW: WordPreview = {
  project: { project_id: PID, tenant_id: "tenant-a", name: "M3 Report Project", ai_policy: "DISABLED", glossary_terms: ["PAY-GW"] },
  generated_at: "2026-12-25T10:00:00Z",
  kpi: KPI,
  assets: [{ asset_key: "svc-payment-gw", owner_team: "Team-Payment", zone: "APP", lifecycle_status: "ACTIVE", exposure_flags: {} }],
  flows: [
    {
      flow_key: "ext-user->svc-payment-gw:https",
      source_asset_key: "ext-user",
      target_asset_key: "svc-payment-gw",
      data_class: ["PII"],
      auth_mode: "JWT",
      op_type: "MONEY_MUTATION",
      crosses_trust_boundary: true,
      idempotency_implemented: "UNKNOWN",
      object_level_authz_verified: "UNKNOWN",
      sensitive_logging_masked: "UNKNOWN",
      rate_limit_and_lockout_verified: "UNKNOWN",
      webhook_hmac_and_replay_verified: "UNKNOWN",
    },
  ],
  tm_findings: [
    {
      finding_id: "f1",
      fingerprint: "a".repeat(64),
      jira_tag: "TM-Design",
      owner_type: "APP",
      owner_team: "Team-Payment",
      severity: "High",
      vex_status: "AFFECTED",
      status: "OPEN",
      disposition: "ACCEPT",
      risk_acceptance_review_date: "2027-03-01",
      external_approver_name: "Nguyen Van A — CISO",
      approval_reference: "BB-2026-001",
      rule_id: "R1",
      target_key: "svc-payment-gw",
      title: "Missing idempotency on payment",
      evidence_summary: "op_type=MONEY_MUTATION",
      recommendation: "Use idempotency keys",
      affected_asset_keys: ["svc-payment-gw"],
      cve_id: null,
    },
  ],
  va_findings: {
    APP: [
      {
        finding_id: "f2",
        fingerprint: "b".repeat(64),
        jira_tag: "VA-CVE",
        owner_type: "APP",
        owner_team: "Team-Payment",
        severity: "Critical",
        vex_status: "AFFECTED",
        status: "OPEN",
        disposition: "MITIGATE",
        risk_acceptance_review_date: null,
        external_approver_name: null,
        approval_reference: null,
        rule_id: "CVE-2026-0001",
        target_key: "svc-payment-gw",
        title: "CVE APP lib",
        evidence_summary: "cvss=9.8",
        recommendation: "Upgrade",
        affected_asset_keys: ["svc-payment-gw"],
        cve_id: "CVE-2026-0001",
      },
    ],
    INFRA_SIDECAR: [],
    SHARED_BASE: [],
  },
  vex_suppressed: [],
  assumptions: [
    { assumption_id: "a1", assumption: "Gateway enforces mTLS", impact_if_wrong: "Spoofing", verifier: "DevInfra", owner: "Team-Payment", due_date: "2027-01-01", status: "OPEN" },
  ],
  snapshots: [
    {
      snapshot_id: "s1",
      project_id: PID,
      approved_by: "user-va_lead",
      recorded_by: "user-va_lead",
      external_approver_name: "Nguyen Van A — CISO",
      approval_reference: "BB-2026-001",
      approved_at: "2026-12-25T10:00:00Z",
      review_date: "2027-03-01",
      frozen_payload_hash: HASH,
      finding_id: "f1",
    },
  ],
};

function setMe(role: string, permissions: Record<string, boolean>) {
  useAuthStore.setState({
    status: "authenticated",
    tokens: null,
    error: null,
    me: { subject: `user-${role.toLowerCase()}`, username: role.toLowerCase(), email: "x@example.local", role, tenant_id: "tenant-a", project_ids: [PID], permissions },
  });
}

beforeEach(() => {
  mockedFetch.mockReset();
  mockedDownload.mockReset();
  useToastStore.setState({ toasts: [] });
  setMe("VA_LEAD", { write_project_data: true, read_project_data: true, approve_risk_acceptance: true, view_exploit_notes: true });
});

describe("KpiDashboard", () => {
  it("renders KPI cards, SVG bars and governance metrics from GET /kpi", async () => {
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/kpi`) return KPI;
      throw new Error(`unexpected ${path}`);
    });
    render(<KpiDashboard projectId={PID} />);
    expect(await screen.findByTestId("kpi-total-findings")).toHaveTextContent("5");
    expect(screen.getByTestId("kpi-vex-suppressed")).toHaveTextContent("1");
    expect(screen.getByTestId("kpi-pending-decommission")).toHaveTextContent("1");
    expect(screen.getByTestId("kpi-tier1-closure")).toHaveTextContent("33% · 1/3");
    expect(screen.getByTestId("kpi-acceptance-rate")).toHaveTextContent("67%");
    expect(screen.getByTestId("kpi-fp-rate")).toHaveTextContent("33%");
    expect(screen.getByTestId("kpi-overdue-assumptions")).toHaveTextContent("2");
    expect(screen.getByTestId("kpi-overdue-risk-acceptance")).toHaveTextContent("1");
    expect(screen.getByTestId("kpi-due-soon-risk-acceptance")).toHaveTextContent("1");
    expect(screen.getByTestId("kpi-severity-bars").tagName.toLowerCase()).toBe("svg");
    expect(screen.getByTestId("kpi-tm-vs-va")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-owner-type")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-tm-vs-va-bar").className).toContain("w-full");
    expect(screen.getByTestId("kpi-owner-type-bar").className).toContain("w-full");
    expect(screen.getByTestId("kpi-tm-vs-va-bar").querySelectorAll(".kpi-bar-fill").length).toBeGreaterThan(0);
    expect(screen.getByTestId("kpi-ai-card")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-total-findings").className).toContain("text-kpi");
    expect(screen.getByTestId("kpi-total-findings").className).toContain("tabular-nums");
    expect(screen.getByRole("heading", { name: "Tổng quan KPI" })).toBeInTheDocument();
    expect(screen.getByTestId("kpi-export-menu")).toHaveTextContent("Xuất báo cáo");
  });

  it("renders Compliance separately from VA-CVE in KPI cards and source bar", async () => {
    const withCompliance: KpiResponse = {
      ...KPI,
      findings: {
        ...KPI.findings,
        compliance: { total: 2, by_severity: { Critical: 0, High: 1, Medium: 1, Low: 0 }, needs_check: 1 },
      },
    };
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/kpi`) return withCompliance;
      throw new Error(`unexpected ${path}`);
    });
    render(<KpiDashboard projectId={PID} />);
    expect(await screen.findByTestId("kpi-compliance")).toHaveTextContent("2");
    expect(screen.getByTestId("kpi-total-findings")).toHaveTextContent("5");
    expect(screen.getByTestId("kpi-tm-vs-va")).toHaveTextContent("Compliance");
    expect(screen.getByTestId("kpi-tm-vs-va")).toHaveTextContent("VA-CVE");
    expect(screen.getByTestId("kpi-tm-vs-va-bar").querySelectorAll(".kpi-bar-fill").length).toBe(3);
  });

  it("exports Excel and CycloneDX TM-BOM from the single report dropdown", async () => {
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/kpi`) return KPI;
      throw new Error(`unexpected ${path}`);
    });
    mockedDownload.mockResolvedValue({ blob: new Blob(["x"]), filename: "report.xlsx" });
    render(<KpiDashboard projectId={PID} />);
    await screen.findByTestId("kpi-total-findings");
    expect(screen.queryByTestId("kpi-export-excel")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("kpi-export-menu"));
    fireEvent.click(screen.getByTestId("kpi-export-excel"));
    await waitFor(() => expect(mockedDownload).toHaveBeenCalledWith(`/projects/${PID}/reports/excel`));
    fireEvent.click(screen.getByTestId("kpi-export-menu"));
    mockedDownload.mockResolvedValue({ blob: new Blob(["{}"]), filename: "tmbom.json" });
    fireEvent.click(screen.getByTestId("kpi-export-tmbom"));
    await waitFor(() => expect(mockedDownload).toHaveBeenCalledWith(`/projects/${PID}/reports/tmbom`));
  });

  it("opens the Word preview modal with .word-page sections and downloads .docx", async () => {
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/kpi`) return KPI;
      if (path === `/projects/${PID}/reports/word/preview`) return PREVIEW;
      throw new Error(`unexpected ${path}`);
    });
    mockedDownload.mockResolvedValue({ blob: new Blob(["PK"]), filename: "sac-tm.docx" });
    render(<KpiDashboard projectId={PID} />);
    await screen.findByTestId("kpi-total-findings");
    fireEvent.click(screen.getByTestId("kpi-export-menu"));
    fireEvent.click(screen.getByTestId("kpi-export-word"));
    const dialog = await screen.findByRole("dialog", { name: "Word Report Preview (.docx)" });
    expect(dialog).toHaveAttribute("data-paper", "true");
    const page = await within(dialog).findByTestId("word-page");
    expect(page.className).toContain("word-page");
    expect(page.textContent).toContain("M3 Report Project");
    expect(page.textContent).toContain("5.1 APP");
    expect(page.textContent).toContain("5.2 INFRA_SIDECAR");
    expect(page.textContent).toContain("5.3 SHARED_BASE");
    expect(page.textContent).toContain("8.2 Immutable Snapshots");
    expect(page.textContent).toContain("Nguyen Van A — CISO");
    expect(page.textContent).toContain("BB-2026-001");
    expect(page.textContent).toContain("user-va_lead");
    expect(page.textContent).toContain(HASH);
    expect(page.textContent).toContain("Missing idempotency on payment");
    expect(page.textContent).toContain("CVE APP lib");
    expect(page.textContent).toContain("Gateway enforces mTLS");
    fireEvent.click(within(dialog).getByTestId("word-download-docx"));
    await waitFor(() => expect(mockedDownload).toHaveBeenCalledWith(`/projects/${PID}/reports/word`));
  });

  it("shows the empty AI state when there are no proposals", async () => {
    const empty: KpiResponse = {
      ...KPI,
      ai_advisory: { has_proposals: false, total: 0, pending_review: 0, accepted: 0, dismissed: 0, reviewed: 0, acceptance_rate: null, false_positive_rate: null },
    };
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/kpi`) return empty;
      throw new Error(`unexpected ${path}`);
    });
    render(<KpiDashboard projectId={PID} />);
    expect(await screen.findByTestId("kpi-ai-empty")).toBeInTheDocument();
    expect(screen.queryByTestId("kpi-acceptance-rate")).not.toBeInTheDocument();
  });

  it("hides the Word export and AI card for DEV_INFRA (read-only role)", async () => {
    setMe("DEV_INFRA", { write_project_data: false, read_project_data: true, approve_risk_acceptance: false, view_exploit_notes: false });
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/kpi`) return KPI;
      throw new Error(`unexpected ${path}`);
    });
    render(<KpiDashboard projectId={PID} />);
    await screen.findByTestId("kpi-total-findings");
    expect(screen.queryByTestId("kpi-ai-card")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("kpi-export-menu"));
    expect(screen.queryByTestId("kpi-export-word")).not.toBeInTheDocument();
    expect(screen.getByTestId("kpi-export-excel")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-export-tmbom")).toBeInTheDocument();
  });
});

describe("KpiDashboard Word Kill Chain preview", () => {
  it("renders section 9 with scenario summary and exploitation steps", async () => {
    const withKillChain: WordPreview = {
      ...PREVIEW,
      posture: {
        confidence: { score: 85, reasons: ["1/3 luồng cắt Zone chưa xác minh"], drift_warnings: ["registry.local/legacy · 2 findings chưa ánh xạ"], components: {} },
        toxic_combinations: [
          { id: "TC-04", group: "TOXIC_COMBINATIONS", title: "Public Ingress + CVE Critical/High + thiếu NetPol/Root", status: "FAIL", detail: "Tổ hợp độc hại tại: ing-public.", evidence: {}, replay_params: null },
        ],
        dynamic_playbooks: [
          { id: "PB-01", group: "DYNAMIC_PLAYBOOKS", title: "External → Crown Jewel", status: "FAIL", detail: "1 đường tấn công thành công.", evidence: {}, replay_params: { entry_asset_id: "id-people-customer", target_asset_id: "id-db-core", actor_mode: "COMPROMISED" } },
        ],
        blast_radius: [
          { asset_id: "id-ing-public", asset_key: "ing-public", zone: "DMZ", reached_assets: 3, total_assets: 4, percent: 75, crown_jewels_reached: 1, crown_jewel_keys: ["db-core"] },
        ],
        blast_radius_total: 1,
        choke_points: [
          { asset_id: "id-db-core", asset_key: "db-core", path_count: 1, cut_count: 1, recommendation: "Phân đoạn và kiểm soát truy cập dữ liệu" },
        ],
        summary: { total_checks: 2, passed: 0, failed: 2, needs_check: 0 },
      },
      kill_chain: [
        {
          scenario_id: "s1",
          scenario_name: "Khách hàng -> DB trọng yếu",
          entry_asset_key: "people-customer",
          target_asset_key: "db-core",
          actor_mode: "COMPROMISED",
          summary: {
            total_steps: 2,
            exploited_nodes: 2,
            blocked_nodes: 0,
            conditional_nodes: 0,
            peak_privilege: "PRIVILEGED_ADMIN",
            affected_crown_jewels: ["db-core"],
            target_reached: true,
          },
          steps: [
            {
              step_no: 1,
              phase: "ENTRY",
              asset_id: "id-people-customer",
              asset_key: "people-customer",
              flow_id: null,
              flow_key: null,
              risk_id: null,
              mitre_technique: null,
              status: "EXPLOITED",
              privilege_before: "STANDARD_USER",
              privilege_after: "STANDARD_USER",
              condition_trace: [],
              log_message: "Bắt đầu mô phỏng từ people-customer",
            },
            {
              step_no: 2,
              phase: "PRIVILEGE_ESCALATION",
              asset_id: "id-db-core",
              asset_key: "db-core",
              flow_id: null,
              flow_key: null,
              risk_id: "risk-1",
              mitre_technique: "T1190",
              status: "EXPLOITED",
              privilege_before: "OPERATOR",
              privilege_after: "PRIVILEGED_ADMIN",
              condition_trace: ["Finding VA-CVE khớp 1 bản ghi đang mở → ĐẠT"],
              log_message: "Leo thang đặc quyền tại db-core: OPERATOR → PRIVILEGED_ADMIN",
            },
          ],
        },
      ],
    };
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/kpi`) return KPI;
      if (path === `/projects/${PID}/reports/word/preview`) return withKillChain;
      throw new Error(`unexpected ${path}`);
    });
    render(<KpiDashboard projectId={PID} />);
    await screen.findByTestId("kpi-total-findings");
    fireEvent.click(screen.getByTestId("kpi-export-menu"));
    fireEvent.click(screen.getByTestId("kpi-export-word"));
    const dialog = await screen.findByRole("dialog", { name: "Word Report Preview (.docx)" });
    const page = await within(dialog).findByTestId("word-page");
    expect(within(dialog).getByTestId("word-section-9")).toBeInTheDocument();
    expect(page.textContent).toContain("9. Kịch bản Đường tấn công & Đánh giá Tự động (Posture & Kill Chain)");
    expect(page.textContent).toContain("9.1 Đánh giá Tự động (Posture Suite)");
    expect(page.textContent).toContain("Độ tin cậy mô hình: 85%");
    expect(page.textContent).toContain("TC-04");
    expect(page.textContent).toContain("PB-01");
    expect(page.textContent).toContain("Top Choke Points");
    expect(page.textContent).toContain("Blast Radius (Assume Breach)");
    expect(page.textContent).toContain("9.2 Khách hàng -> DB trọng yếu");
    expect(page.textContent).toContain("Quản trị đặc quyền");
    expect(page.textContent).toContain("Leo thang đặc quyền tại db-core");
    expect(page.textContent).toContain("db-core");
  });
});
