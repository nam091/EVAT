import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

import { apiFetch } from "../lib/api";
import type { AiProposal, Question, UnmappedItem } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useProjectStore } from "../stores/project";
import { useToastStore } from "../stores/toast";
import { useTriageStore } from "../stores/triage";
import { TriageHub } from "./TriageHub";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";

const QUESTION: Question = {
  rule_id: "R-AUTH-01",
  flow_key: "ext-user->svc-payment-gw:https",
  owner_team: "Team-Payment",
  verification_field: "object_level_authz_verified",
  current_state: "UNKNOWN",
  question_for_dev: "Endpoint có kiểm tra object-level authorization không?",
  if_false_severity: "High",
};

const UNMAPPED_OPEN: UnmappedItem = {
  unmapped_id: "u1",
  project_id: PID,
  unmapped_target: "svc-unknown-1",
  target_kind: "ASSET",
  total_findings: 2,
  severity_breakdown: { High: 2 },
  sample_cves: ["CVE-2026-0001"],
  status: "OPEN",
  bound_asset_key: null,
  bound_owner_type: null,
  bound_by: null,
  bound_at: null,
};

const UNMAPPED_OPEN_2: UnmappedItem = { ...UNMAPPED_OPEN, unmapped_id: "u2", unmapped_target: "svc-unknown-2" };
const UNMAPPED_BOUND: UnmappedItem = {
  ...UNMAPPED_OPEN,
  unmapped_id: "u3",
  unmapped_target: "svc-known",
  status: "BOUND",
  bound_asset_key: "svc-payment-gw",
  bound_owner_type: "APP",
};

const PROPOSAL: AiProposal = {
  proposal_id: "22222222-2222-4222-8222-222222222222",
  project_id: PID,
  target_id: "svc-a",
  target_kind: "ASSET",
  title: "Public ingress node needs review",
  severity: "High",
  evidence_flag: "zone_enum=APP",
  rationale: "svc-a exposes a public ingress flag.",
  recommendation: "Verify ingress authentication.",
  status: "PENDING_REVIEW",
  payload_sha256: "a".repeat(64),
  model: "mock-zdr-1",
  created_by: "user-va_lead",
  created_at: "2026-12-25T10:00:00Z",
  reviewed_by: null,
  reviewed_at: null,
  dismiss_reason: null,
  finding_id: null,
};

function setMe(role: string, permissions: Record<string, boolean>) {
  useAuthStore.setState({
    status: "authenticated",
    tokens: null,
    error: null,
    me: { subject: `user-${role.toLowerCase()}`, username: role.toLowerCase(), email: "x@example.local", role, tenant_id: "tenant-a", project_ids: [PID], permissions },
  });
}

function setProject(aiPolicy = "CLOUD_ZDR") {
  useProjectStore.setState({
    projects: [
      {
        project_id: PID,
        tenant_id: "tenant-a",
        name: "Payments",
        ai_policy: aiPolicy,
        glossary_terms: [],
        created_at: "2026-12-25T09:00:00Z",
        updated_at: "2026-12-25T09:00:00Z",
      },
    ],
    currentProjectId: PID,
    loading: false,
    error: null,
  });
}

beforeEach(() => {
  mockedFetch.mockReset();
  useToastStore.setState({ toasts: [] });
  useTriageStore.setState({ counts: { questions: 0, unmapped: 0, ai: 0 } });
  setMe("VA_LEAD", { write_project_data: true, read_project_data: true, approve_risk_acceptance: true, view_exploit_notes: true });
  setProject("CLOUD_ZDR");
  mockedFetch.mockImplementation(async (path) => {
    if (path === `/projects/${PID}/questions`) return { questions: [QUESTION], passed_controls: [] };
    if (path === `/projects/${PID}/flows`) return [];
    if (path === `/projects/${PID}/unmapped`) return [UNMAPPED_OPEN, UNMAPPED_OPEN_2, UNMAPPED_BOUND];
    if (path === `/projects/${PID}/assets`) return [];
    if (path === `/projects/${PID}/ai/proposals?status=PENDING_REVIEW`) return [PROPOSAL];
    if (path === `/projects/${PID}/ai/proposals`) return [PROPOSAL];
    throw new Error(`unexpected ${path}`);
  });
});

describe("TriageHub", () => {
  it("renders 3 tabs with counts, one primary action per tab and switches panels", async () => {
    render(<TriageHub projectId={PID} />);
    expect(await screen.findByRole("heading", { name: "Hàng đợi xử lý" })).toBeInTheDocument();

    const questionsTab = screen.getByRole("tab", { name: /Câu hỏi xác minh/ });
    const unmappedTab = screen.getByRole("tab", { name: /VA chưa khớp/ });
    const aiTab = screen.getByRole("tab", { name: /Đề xuất AI/ });
    await waitFor(() => expect(questionsTab).toHaveTextContent("1"));
    await waitFor(() => expect(unmappedTab).toHaveTextContent("2"));
    await waitFor(() => expect(aiTab).toHaveTextContent("1"));

    expect(screen.getByTestId("triage-run-rule")).toBeEnabled();
    expect(await screen.findByTestId("question-card")).toBeInTheDocument();

    fireEvent.click(unmappedTab);
    const bulk = await screen.findByTestId("unmapped-bulk-bind");
    expect(bulk).toBeDisabled();
    expect(bulk).toHaveTextContent("Gán hàng loạt (0)");
    expect(screen.queryByTestId("triage-run-rule")).not.toBeInTheDocument();

    fireEvent.click(aiTab);
    expect(await screen.findByTestId("ai-open-preview")).toBeEnabled();
    expect(await screen.findByText(PROPOSAL.title)).toBeInTheDocument();
    expect(screen.queryByTestId("triage-run-rule")).not.toBeInTheDocument();
  });

  it("opens directly on the requested legacy tab", async () => {
    render(<TriageHub projectId={PID} initialTab="unmapped" />);
    expect(await screen.findByTestId("unmapped-bulk-bind")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /VA chưa khớp/ })).toHaveAttribute("aria-selected", "true");
  });

  it("hides the AI tab and falls back to questions for DEV_INFRA", async () => {
    setMe("DEV_INFRA", { write_project_data: false, read_project_data: true, approve_risk_acceptance: false, view_exploit_notes: false });
    render(<TriageHub projectId={PID} initialTab="ai" />);
    expect(await screen.findByRole("heading", { name: "Hàng đợi xử lý" })).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: /Đề xuất AI/ })).not.toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Câu hỏi xác minh/ })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByTestId("ai-open-preview")).not.toBeInTheDocument();
    expect(screen.getByTestId("triage-run-rule")).toBeDisabled();
  });

  it("disables the AI analyze button when the project policy is DISABLED", async () => {
    setProject("DISABLED");
    render(<TriageHub projectId={PID} initialTab="ai" />);
    expect(await screen.findByTestId("ai-open-preview")).toBeDisabled();
    expect(screen.getByTestId("ai-policy-locked")).toHaveTextContent("ai_policy = DISABLED");
  });
});
