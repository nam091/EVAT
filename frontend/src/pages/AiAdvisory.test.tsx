import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import { ApiError, apiFetch } from "../lib/api";
import type { AiAcceptResponse, AiAnalyzeResponse, AiPreviewResponse, AiProposal } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useProjectStore } from "../stores/project";
import { useToastStore } from "../stores/toast";
import { TriageHub } from "./TriageHub";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";
const SHA = "a".repeat(64);

const PREVIEW: AiPreviewResponse = {
  project_id: PID,
  ai_policy: "CLOUD_ZDR",
  payload: {
    schema: "sac_ai_outbound_v1",
    nodes: [{ node_id: "NODE_01", role_enum: "APP_SERVICE", zone_enum: "APP", exposure_flags: { is_public_ingress: true } }],
    flows: [
      {
        flow_id: "FLOW_01",
        source_node: "NODE_01",
        target_node: "NODE_01",
        data_class: ["PII"],
        auth_mode: "JWT",
        op_type: "WRITE",
        has_object_id_param: true,
        crosses_trust_boundary: true,
        verification_states: { object_level_authz_verified: "UNKNOWN" },
      },
    ],
  },
  payload_sha256: SHA,
  confirm_token: "confirm-token-abc.def",
  expires_in_seconds: 600,
  guardrail: {
    ok: true,
    checks: ["secret_regex", "uri_ip_fqdn_regex", "vietnamese_text", "prompt_injection", "glossary_terms"],
    violations: [],
  },
  counts: { nodes: 1, flows: 1 },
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
  payload_sha256: SHA,
  model: "mock-zdr-1",
  created_by: "user-va_lead",
  created_at: "2026-12-25T10:00:00Z",
  reviewed_by: null,
  reviewed_at: null,
  dismiss_reason: null,
  finding_id: null,
};

const ANALYZE: AiAnalyzeResponse = {
  payload_sha256: SHA,
  model: "mock-zdr-1",
  proposals: [PROPOSAL],
  proposed_count: 3,
  grounded_count: 1,
  dropped_count: 2,
  duplicates_skipped: 0,
};

const ACCEPT: AiAcceptResponse = {
  proposal: { ...PROPOSAL, status: "ACCEPTED", reviewed_by: "user-va_lead", reviewed_at: "2026-12-25T10:05:00Z", finding_id: "33333333-3333-4333-8333-333333333333" },
  finding: {
    finding_id: "33333333-3333-4333-8333-333333333333",
    fingerprint: "b".repeat(64),
    jira_tag: "TM-Design",
    rule_id: "AI-ADVISORY",
    target_key: "svc-a",
    title: PROPOSAL.title,
    severity: "High",
    status: "OPEN",
  },
  finding_created: true,
};

function setProject(aiPolicy: string) {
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

function baseMock(handler: (path: string, options?: RequestInit) => unknown) {
  mockedFetch.mockImplementation(async (path, options) => {
    if (path === `/projects/${PID}/questions`) return { questions: [], passed_controls: [] };
    if (path === `/projects/${PID}/unmapped`) return [];
    if (path === `/projects/${PID}/ai/proposals?status=PENDING_REVIEW`) return [];
    return handler(path, options);
  });
}

beforeEach(() => {
  mockedFetch.mockReset();
  useToastStore.setState({ toasts: [] });
  useAuthStore.setState({
    status: "authenticated",
    tokens: null,
    error: null,
    me: {
      subject: "user-va_lead",
      username: "va-lead",
      email: "va-lead@example.local",
      role: "VA_LEAD",
      tenant_id: "tenant-a",
      project_ids: [PID],
      permissions: { write_project_data: true, read_project_data: true, approve_risk_acceptance: true, view_exploit_notes: true },
    },
  });
  setProject("CLOUD_ZDR");
});

describe("TriageHub — AI Advisory tab", () => {
  it("locks the AI tab when ai_policy is DISABLED and never calls preview/analyze", async () => {
    setProject("DISABLED");
    baseMock((path) => {
      if (path === `/projects/${PID}/ai/proposals`) return [];
      throw new Error(`unexpected ${path}`);
    });
    render(<TriageHub projectId={PID} initialTab="ai" />);

    expect(await screen.findByTestId("ai-policy-badge")).toHaveTextContent("ai_policy: DISABLED");
    expect(screen.getByTestId("ai-policy-locked")).toHaveTextContent("AI đang tắt theo chính sách dự án (ai_policy = DISABLED).");
    expect(screen.getByTestId("ai-open-preview")).toBeDisabled();
    expect(mockedFetch).not.toHaveBeenCalledWith(`/projects/${PID}/ai/preview`, expect.anything());
    expect(mockedFetch).not.toHaveBeenCalledWith(`/projects/${PID}/ai/analyze`, expect.anything());
  });

  it("renders the advisory queue with AI ADVISORY badge and opens the pre-flight preview drawer with Esc + scroll lock", async () => {
    baseMock((path) => {
      if (path === `/projects/${PID}/ai/proposals`) return [PROPOSAL];
      if (path === `/projects/${PID}/ai/preview`) return PREVIEW;
      throw new Error(`unexpected ${path}`);
    });
    render(<TriageHub projectId={PID} initialTab="ai" />);

    expect(await screen.findByText(PROPOSAL.title)).toBeInTheDocument();
    const advisoryBadges = screen.getAllByText("AI ADVISORY");
    expect(advisoryBadges.length).toBeGreaterThan(0);
    expect(advisoryBadges[0].className).toContain("sev-vex");
    expect(screen.getByTestId("ai-policy-badge")).toHaveTextContent("ai_policy: CLOUD_ZDR");

    fireEvent.click(screen.getByTestId("ai-open-preview"));
    const dialog = await screen.findByRole("dialog", { name: "Pre-flight AI Preview" });
    expect(await within(dialog).findByTestId("ai-payload-sha256")).toHaveTextContent(SHA);
    const json = within(dialog).getByTestId("ai-preview-json");
    expect(json.textContent).toContain('"NODE_01"');
    expect(json.textContent).toContain('"FLOW_01"');
    expect(json.className).toContain("font-mono");
    expect(within(dialog).getByTestId("ai-guardrail-result")).toHaveTextContent("PASS");
    expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/ai/preview`, { method: "POST" });
    expect(document.body.style.overflow).toBe("hidden");

    fireEvent.keyDown(document, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Pre-flight AI Preview" })).not.toBeInTheDocument());
    expect(document.body.style.overflow).toBe("");
  });

  it("analyzes with the confirm token, shows grounded/dropped counts and reloads proposals", async () => {
    let proposalsCalls = 0;
    baseMock((path) => {
      if (path === `/projects/${PID}/ai/proposals`) {
        proposalsCalls += 1;
        return proposalsCalls === 1 ? [] : [PROPOSAL];
      }
      if (path === `/projects/${PID}/ai/preview`) return PREVIEW;
      if (path === `/projects/${PID}/ai/analyze`) return ANALYZE;
      throw new Error(`unexpected ${path}`);
    });
    render(<TriageHub projectId={PID} initialTab="ai" />);
    expect(await screen.findByText(/Chưa có đề xuất AI nào/)).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("ai-open-preview"));
    await screen.findByTestId("ai-preview-json");
    fireEvent.click(screen.getByTestId("ai-analyze"));

    await waitFor(() =>
      expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/ai/analyze`, {
        method: "POST",
        body: JSON.stringify({ confirm_token: PREVIEW.confirm_token }),
      }),
    );
    expect(await screen.findByText(PROPOSAL.title)).toBeInTheDocument();
    const toast = useToastStore.getState().toasts.at(-1);
    expect(toast?.kind).toBe("success");
    expect(toast?.message).toContain("1/3 đề xuất hợp lệ");
    expect(toast?.message).toContain("2 bị loại");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Pre-flight AI Preview" })).not.toBeInTheDocument());
  });

  it("shows guardrail violations and disables analyze when preview returns 422", async () => {
    baseMock((path) => {
      if (path === `/projects/${PID}/ai/proposals`) return [];
      if (path === `/projects/${PID}/ai/preview`) {
        throw new ApiError(422, {
          code: "guardrail_violation",
          violations: [{ rule: "GLOSSARY_TERM", field: "$.flows[0].auth_mode", preview: "JWT" }],
        });
      }
      throw new Error(`unexpected ${path}`);
    });
    render(<TriageHub projectId={PID} initialTab="ai" />);
    fireEvent.click(screen.getByTestId("ai-open-preview"));
    const dialog = await screen.findByRole("dialog", { name: "Pre-flight AI Preview" });
    expect(await within(dialog).findByTestId("ai-preview-error")).toHaveTextContent("Guardrail chặn payload");
    expect(within(dialog).getByText("GLOSSARY_TERM")).toBeInTheDocument();
    expect(screen.getByTestId("ai-analyze")).toBeDisabled();
    expect(mockedFetch).not.toHaveBeenCalledWith(`/projects/${PID}/ai/analyze`, expect.anything());
  });

  it("re-runs preview when analyze returns 409 payload_changed", async () => {
    let previewCalls = 0;
    baseMock((path) => {
      if (path === `/projects/${PID}/ai/proposals`) return [];
      if (path === `/projects/${PID}/ai/preview`) {
        previewCalls += 1;
        return PREVIEW;
      }
      if (path === `/projects/${PID}/ai/analyze`) {
        throw new ApiError(409, { code: "payload_changed", message: "Project data changed after preview" });
      }
      throw new Error(`unexpected ${path}`);
    });
    render(<TriageHub projectId={PID} initialTab="ai" />);
    fireEvent.click(screen.getByTestId("ai-open-preview"));
    await screen.findByTestId("ai-preview-json");
    fireEvent.click(screen.getByTestId("ai-analyze"));
    await waitFor(() => expect(previewCalls).toBe(2));
    const toast = useToastStore.getState().toasts.at(-1);
    expect(toast?.kind).toBe("error");
    expect(toast?.title).toBe("Payload đã thay đổi");
  });

  it("accepts a proposal and creates a TM-Design finding", async () => {
    baseMock((path) => {
      if (path === `/projects/${PID}/ai/proposals`) return [PROPOSAL];
      if (path === `/projects/${PID}/ai/proposals/${PROPOSAL.proposal_id}/accept`) return ACCEPT;
      throw new Error(`unexpected ${path}`);
    });
    render(<TriageHub projectId={PID} initialTab="ai" />);
    expect(await screen.findByText(PROPOSAL.title)).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("ai-accept"));
    await waitFor(() =>
      expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/ai/proposals/${PROPOSAL.proposal_id}/accept`, { method: "POST" }),
    );
    expect(await screen.findByText("Đã chấp nhận")).toBeInTheDocument();
    const toast = useToastStore.getState().toasts.at(-1);
    expect(toast?.kind).toBe("success");
    expect(toast?.title).toBe("Đã tạo finding TM-Design");
    expect(toast?.message).toContain("AI-ADVISORY");
  });

  it("dismisses a proposal only with a non-empty reason", async () => {
    baseMock((path) => {
      if (path === `/projects/${PID}/ai/proposals`) return [PROPOSAL];
      if (path === `/projects/${PID}/ai/proposals/${PROPOSAL.proposal_id}/dismiss`) {
        return { proposal: { ...PROPOSAL, status: "DISMISSED", reviewed_by: "user-va_lead", dismiss_reason: "False positive" } };
      }
      throw new Error(`unexpected ${path}`);
    });
    render(<TriageHub projectId={PID} initialTab="ai" />);
    expect(await screen.findByText(PROPOSAL.title)).toBeInTheDocument();
    fireEvent.click(screen.getByTestId(/^ai-row-more-/));
    fireEvent.click(screen.getByTestId("ai-dismiss"));
    const dialog = await screen.findByRole("dialog", { name: "Bỏ qua đề xuất AI (False Positive)" });
    expect(within(dialog).getByTestId("ai-dismiss-confirm")).toBeDisabled();
    fireEvent.change(within(dialog).getByTestId("ai-dismiss-reason"), { target: { value: "False positive" } });
    expect(within(dialog).getByTestId("ai-dismiss-confirm")).toBeEnabled();
    fireEvent.click(within(dialog).getByTestId("ai-dismiss-confirm"));
    await waitFor(() =>
      expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/ai/proposals/${PROPOSAL.proposal_id}/dismiss`, {
        method: "POST",
        body: JSON.stringify({ reason: "False positive" }),
      }),
    );
    expect(await screen.findByText("Đã bỏ qua")).toBeInTheDocument();
    expect(useToastStore.getState().toasts.at(-1)?.title).toBe("Đã bỏ qua đề xuất (False Positive)");
  });
});
