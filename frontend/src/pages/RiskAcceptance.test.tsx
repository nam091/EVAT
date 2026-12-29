import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import { apiFetch } from "../lib/api";
import type { Finding, Snapshot, SnapshotDetail } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useToastStore } from "../stores/toast";
import { RiskOwnerSignoff } from "./RiskOwnerSignoff";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";
const FID = "22222222-2222-4222-8222-222222222222";
const SID = "33333333-3333-4333-8333-333333333333";
const HASH = "e".repeat(64);

const FINDING: Finding = {
  finding_id: FID,
  project_id: PID,
  fingerprint: "a".repeat(64),
  jira_tag: "TM-Design",
  owner_type: "APP",
  owner_team: "Team-Payment",
  severity: "High",
  vex_status: "AFFECTED",
  status: "OPEN",
  disposition: "MITIGATE",
  risk_acceptance_review_date: null,
  external_approver_name: null,
  approval_reference: null,
  jira_issue_key: null,
  jira_pushed_at: null,
  rule_id: "R1",
  target_key: "svc-payment-gw",
  title: "Missing idempotency on payment",
  evidence_summary: "op_type=MONEY_MUTATION",
  recommendation: "Use idempotency keys",
  affected_asset_keys: ["svc-payment-gw"],
  created_at: "2026-12-25T09:00:00Z",
  updated_at: "2026-12-25T09:00:00Z",
};

const SNAPSHOT: Snapshot = {
  snapshot_id: SID,
  project_id: PID,
  approved_by: "user-va_lead",
  recorded_by: "user-va_lead",
  external_approver_name: "Nguyen Van A — CISO",
  approval_reference: "BB-2026-001",
  approved_at: "2026-12-25T10:00:00Z",
  review_date: "2027-03-01",
  frozen_payload_hash: HASH,
  finding_id: FID,
};

const DETAIL: SnapshotDetail = {
  ...SNAPSHOT,
  hash_verified: true,
  bundle: {
    schema: "sac-tm.snapshot.v1",
    project: { name: "Payments" },
    justification: "Accepted with compensating WAF + monitoring controls",
    external_approver_name: "Nguyen Van A — CISO",
    approval_reference: "BB-2026-001",
    recorded_by: "user-va_lead",
    assets: [{}],
    flows: [{}, {}],
    findings: [{}],
  },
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
  useToastStore.setState({ toasts: [] });
  setMe("VA_LEAD", { write_project_data: true, read_project_data: true, approve_risk_acceptance: true, view_exploit_notes: true });
});

describe("RiskOwnerSignoff (Risk Acceptance)", () => {
  it("opens the approve modal from the single primary button and validates before posting", async () => {
    let snapshots = [SNAPSHOT];
    mockedFetch.mockImplementation(async (path, options) => {
      if (path === `/projects/${PID}/findings` && !options) return [FINDING];
      if (path === `/projects/${PID}/snapshots` && !options) return snapshots;
      if (path === `/projects/${PID}/findings/${FID}/risk-acceptance` && options?.method === "POST") {
        snapshots = [SNAPSHOT];
        return SNAPSHOT;
      }
      throw new Error(`unexpected ${path}`);
    });
    render(<RiskOwnerSignoff projectId={PID} />);
    expect(await screen.findByRole("heading", { name: "Risk Acceptance" })).toBeInTheDocument();
    expect(screen.queryByTestId("external-approver-input")).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId("risk-acceptance-new"));
    const dialog = await screen.findByRole("dialog", { name: "Phê duyệt Risk Acceptance" });
    expect(within(dialog).getByTestId("external-approver-input")).toBeInTheDocument();
    expect(within(dialog).getByTestId("approval-reference-input")).toBeInTheDocument();
    expect(within(dialog).getByTestId("review-date-input")).toBeInTheDocument();
    expect(within(dialog).getByTestId("justification-input")).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("approve-risk-acceptance"));
    expect(useToastStore.getState().toasts.at(-1)?.title).toBe("Thiếu người phê duyệt");
    expect(mockedFetch).not.toHaveBeenCalledWith(`/projects/${PID}/findings/${FID}/risk-acceptance`, expect.anything());

    fireEvent.change(screen.getByTestId("external-approver-input"), { target: { value: "  Nguyen Van A — CISO  " } });
    fireEvent.click(screen.getByTestId("approve-risk-acceptance"));
    expect(useToastStore.getState().toasts.at(-1)?.title).toBe("Thiếu chứng từ");

    fireEvent.change(screen.getByTestId("approval-reference-input"), { target: { value: " BB-2026-001 " } });
    fireEvent.change(screen.getByTestId("review-date-input"), { target: { value: "2027-03-01" } });
    fireEvent.change(screen.getByTestId("justification-input"), { target: { value: "Accepted with compensating WAF + monitoring controls" } });
    fireEvent.click(screen.getByTestId("approve-risk-acceptance"));

    await waitFor(() =>
      expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/findings/${FID}/risk-acceptance`, {
        method: "POST",
        body: JSON.stringify({
          review_date: "2027-03-01",
          external_approver_name: "Nguyen Van A — CISO",
          approval_reference: "BB-2026-001",
          justification: "Accepted with compensating WAF + monitoring controls",
        }),
      }),
    );
    const toast = useToastStore.getState().toasts.at(-1);
    expect(toast?.kind).toBe("success");
    expect(toast?.title).toBe("Đã phê duyệt Risk Acceptance");
    expect(toast?.message).toContain("33333333");
  });

  it("shows snapshots read-only with a 'Chỉ xem' badge for VA_ENGINEER", async () => {
    setMe("VA_ENGINEER", { write_project_data: true, read_project_data: true, approve_risk_acceptance: false, view_exploit_notes: true });
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/findings`) return [FINDING];
      if (path === `/projects/${PID}/snapshots`) return [SNAPSHOT];
      throw new Error(`unexpected ${path}`);
    });
    render(<RiskOwnerSignoff projectId={PID} />);
    expect(await screen.findByTestId("risk-acceptance-readonly")).toHaveTextContent("Chỉ xem");
    expect(screen.queryByTestId("risk-acceptance-new")).not.toBeInTheDocument();
    expect(screen.queryByTestId("external-approver-input")).not.toBeInTheDocument();
    expect(screen.getByText("Nguyen Van A — CISO")).toBeInTheDocument();
    expect(screen.getByText("BB-2026-001")).toBeInTheDocument();
    expect(screen.getByText("33333333…")).toBeInTheDocument();
    const row = screen.getByText("33333333…").closest("tr");
    expect(row).not.toBeNull();
    fireEvent.click(within(row as HTMLElement).getByRole("button", { name: "Tùy chọn khác" }));
    expect(screen.getByTestId("copy-snapshot")).toBeInTheDocument();
  });

  it("opens snapshot detail with .word-page preview containing approver, reference, recorded_by and hash", async () => {
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/findings`) return [FINDING];
      if (path === `/projects/${PID}/snapshots`) return [SNAPSHOT];
      if (path === `/projects/${PID}/snapshots/${SID}`) return DETAIL;
      throw new Error(`unexpected ${path}`);
    });
    render(<RiskOwnerSignoff projectId={PID} />);
    fireEvent.click(await screen.findByRole("button", { name: "Xem" }));
    const dialog = await screen.findByRole("dialog", { name: "Chi tiết Snapshot" });
    const page = await within(dialog).findByTestId("word-page");
    expect(page.className).toContain("word-page");
    expect(page.textContent).toContain("Nguyen Van A — CISO");
    expect(page.textContent).toContain("BB-2026-001");
    expect(page.textContent).toContain("user-va_lead");
    expect(page.textContent).toContain(HASH);
    expect(within(dialog).getByText("Hash verified")).toBeInTheDocument();
  });
});
