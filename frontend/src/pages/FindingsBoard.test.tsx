import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiFetch } from "../lib/api";
import type { Finding } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useToastStore } from "../stores/toast";
import { FindingsBoard } from "./FindingsBoard";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";

function finding(overrides: Partial<Finding> & Pick<Finding, "finding_id" | "title" | "jira_tag">): Finding {
  return {
    project_id: PID,
    fingerprint: "a".repeat(64),
    owner_type: "APP",
    owner_team: "Team-Payment",
    severity: "High",
    vex_status: "AFFECTED",
    status: "OPEN",
    disposition: "MITIGATE",
    risk_acceptance_review_date: null,
    jira_issue_key: null,
    jira_pushed_at: null,
    rule_id: "R1",
    target_key: "svc-payment-gw",
    evidence_summary: "evidence",
    recommendation: "fix",
    affected_asset_keys: ["svc-payment-gw"],
    created_at: "2026-12-27T00:00:00Z",
    updated_at: "2026-12-27T00:00:00Z",
    ...overrides,
  };
}

const FINDINGS: Finding[] = [
  finding({ finding_id: "f-tm", title: "TM design issue", jira_tag: "TM-Design" }),
  finding({ finding_id: "f-va", title: "VA CVE issue", jira_tag: "VA-CVE", rule_id: "CVE-2026-0001" }),
  finding({
    finding_id: "f-comp",
    title: "TCVN PermitRootLogin no",
    jira_tag: "COMPLIANCE",
    status: "OPEN",
    rule_id: "NESSUS-21157-failedcheck0",
    va_metadata: {
      compliance_result: "FAILED",
      compliance_check_id: "failedcheck000000000000000000000000000000000000000000000000000000",
      attack_vector: "N",
      privileges_required: "L",
      cvss3_base_score: 8.1,
    },
  }),
  finding({
    finding_id: "f-warn",
    title: "TCVN manual MFA check",
    jira_tag: "COMPLIANCE",
    status: "NEEDS_CHECK",
    severity: "Low",
    rule_id: "NESSUS-21157-warningcheck",
    va_metadata: { compliance_result: "WARNING" },
  }),
  finding({ finding_id: "f-vex", title: "VEX suppressed issue", jira_tag: "VA-CVE", status: "SUPPRESSED_BY_VEX" }),
];

beforeEach(() => {
  mockedFetch.mockReset();
  useToastStore.setState({ toasts: [] });
  useAuthStore.setState({
    status: "authenticated",
    tokens: null,
    error: null,
    me: {
      subject: "user-va-lead",
      username: "va-lead",
      email: "va-lead@example.local",
      role: "VA_LEAD",
      tenant_id: "tenant-a",
      project_ids: [PID],
      permissions: { write_project_data: true, read_project_data: true, approve_risk_acceptance: true, view_exploit_notes: true },
    },
  });
});

describe("FindingsBoard compliance separation", () => {
  it("shows Compliance as a separate tab from VA-CVE and VEX", async () => {
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/findings`) return FINDINGS;
      throw new Error(`unexpected ${path}`);
    });
    render(<FindingsBoard projectId={PID} />);
    expect(await screen.findByText("TM design issue")).toBeInTheDocument();
    const tabs = screen.getAllByRole("tab").map((tab) => tab.textContent ?? "");
    expect(tabs.some((label) => label.includes("TM-Design"))).toBe(true);
    expect(tabs.some((label) => label.includes("VA-CVE"))).toBe(true);
    expect(tabs.some((label) => label.includes("Compliance"))).toBe(true);
    expect(tabs.some((label) => label.includes("VEX đã lọc"))).toBe(true);

    fireEvent.click(screen.getByRole("tab", { name: /Compliance/ }));
    expect(await screen.findByText("TCVN PermitRootLogin no")).toBeInTheDocument();
    expect(screen.getByText("TCVN manual MFA check")).toBeInTheDocument();
    expect(screen.queryByText("VA CVE issue")).not.toBeInTheDocument();
    expect(screen.queryByText("TM design issue")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /VA-CVE/ }));
    expect(await screen.findByText("VA CVE issue")).toBeInTheDocument();
    expect(screen.queryByText("TCVN PermitRootLogin no")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Compliance/ }));
    fireEvent.click(await screen.findByText("TCVN PermitRootLogin no"));
    await waitFor(() => expect(screen.getByTestId("finding-va-metadata")).toBeInTheDocument());
    expect(screen.getByTestId("finding-va-metadata")).toHaveTextContent("FAILED");
    expect(screen.getByTestId("finding-va-metadata")).toHaveTextContent("Attack vector");
    expect(screen.getByTestId("finding-va-metadata")).toHaveTextContent("8.1");
  });
});


describe("FindingsBoard compact alignment and localized status", () => {
  it("localizes statuses, removes owner badges, hides empty Jira column and aligns cells middle", async () => {
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/findings`) return FINDINGS;
      throw new Error(`unexpected ${path}`);
    });
    render(<FindingsBoard projectId={PID} />);
    expect(await screen.findByText("TM design issue")).toBeInTheDocument();
    const table = screen.getByRole("table");
    expect(within(table).getByText("Mở")).toBeInTheDocument();
    expect(within(table).queryByText("OPEN")).not.toBeInTheDocument();
    expect(within(table).queryByText("SHARED_BASE")).not.toBeInTheDocument();
    expect(within(table).queryByText("APP")).not.toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: "Jira" })).not.toBeInTheDocument();
    const ownerCell = within(table).getByText("Team-Payment").closest("td");
    expect(ownerCell?.className).toContain("whitespace-nowrap");
    expect(ownerCell?.className).toContain("align-middle");
    const row = within(table).getByText("TM design issue").closest("tr");
    expect(row?.className).toContain("align-middle");

    fireEvent.click(screen.getByRole("tab", { name: /Compliance/ }));
    expect(await screen.findByText("TCVN manual MFA check")).toBeInTheDocument();
    const complianceTable = screen.getByRole("table");
    expect(within(complianceTable).getByText("Cần kiểm tra")).toBeInTheDocument();
    expect(within(complianceTable).queryByText("NEEDS_CHECK")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /VEX đã lọc/ }));
    expect(await screen.findByText("VEX suppressed issue")).toBeInTheDocument();
    const vexTable = screen.getByRole("table");
    expect(within(vexTable).getByText("Đã lọc VEX")).toBeInTheDocument();
    expect(within(vexTable).queryByText("SUPPRESSED_BY_VEX")).not.toBeInTheDocument();
  });

  it("shows the Jira column when any visible finding has a Jira issue key", async () => {
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/findings`) {
        return [finding({ finding_id: "f-jira", title: "Jira linked", jira_tag: "TM-Design", jira_issue_key: "SAC-123" })];
      }
      throw new Error(`unexpected ${path}`);
    });
    render(<FindingsBoard projectId={PID} />);
    expect(await screen.findByText("Jira linked")).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Jira" })).toBeInTheDocument();
    expect(screen.getByText("SAC-123")).toBeInTheDocument();
  });
});

describe("FindingsBoard minimal header and filter bar", () => {
  it("keeps refresh and Jira sync in the more menu and renders a single-line 40px filter bar", async () => {
    mockedFetch.mockImplementation(async (path, options) => {
      if (path === `/projects/${PID}/findings`) return FINDINGS;
      if (path === `/projects/${PID}/jira/sync` && options?.method === "POST") return { pushed: 0, issues: [] };
      throw new Error(`unexpected ${path}`);
    });
    render(<FindingsBoard projectId={PID} />);
    expect(await screen.findByText("TM design issue")).toBeInTheDocument();
    const bar = screen.getByTestId("findings-filter-bar");
    expect(bar.className).toContain("h-10");
    expect(bar.className).toContain("flex-nowrap");
    expect(screen.queryByTestId("findings-refresh")).not.toBeInTheDocument();
    expect(screen.queryByTestId("findings-sync-jira")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("findings-more-menu"));
    expect(screen.getByTestId("findings-refresh")).toBeInTheDocument();
    expect(screen.getByTestId("findings-sync-jira")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("findings-sync-jira"));
    await waitFor(() =>
      expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/jira/sync`, { method: "POST" }),
    );
  });
});
