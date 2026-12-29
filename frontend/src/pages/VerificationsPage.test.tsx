import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiFetch } from "../lib/api";
import type { Finding, VerificationOut, VerificationSummary } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { VerificationsPage } from "./VerificationsPage";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";

const VERIFICATION: VerificationOut = {
  id: "ver-1",
  verification_id: "ver-1",
  tenant_id: "tenant-a",
  project_id: PID,
  source_domain: "VA",
  finding_ref_id: "finding-1",
  original_severity: "HIGH",
  verification_status: "MITIGATED_BY_CONTROL",
  compensating_control_type: "SEGMENTATION",
  evidence_note: "Management VLAN segmented and verified",
  evidence_ref: "NET-SEG-1",
  residual_severity: "LOW",
  effective_exposure: "ISOLATED",
  lateral_movement_warning: false,
  verified_by: "va-lead",
  verified_at: "2026-12-29T10:00:00Z",
  created_at: "2026-12-29T10:00:00Z",
  updated_at: "2026-12-29T10:00:00Z",
};

const SUMMARY: VerificationSummary = {
  total: 1,
  by_status: { MITIGATED_BY_CONTROL: 1 },
  by_source_domain: { VA: 1 },
  by_residual_severity: { LOW: 1 },
  by_effective_exposure: { ISOLATED: 1 },
  lateral_movement_warnings: 0,
};

const FINDING: Finding = {
  finding_id: "finding-1",
  project_id: PID,
  fingerprint: "a".repeat(64),
  jira_tag: "VA-CVE",
  owner_type: "APP",
  owner_team: "Team-Payment",
  severity: "High",
  vex_status: "AFFECTED",
  status: "OPEN",
  disposition: "MITIGATE",
  risk_acceptance_review_date: null,
  jira_issue_key: null,
  jira_pushed_at: null,
  rule_id: "CVE-2026-0001",
  target_key: "svc-payment-gw",
  title: "Exposed admin endpoint",
  evidence_summary: "public endpoint",
  recommendation: "upgrade",
  affected_asset_keys: ["svc-payment-gw"],
  created_at: "2026-12-29T10:00:00Z",
  updated_at: "2026-12-29T10:00:00Z",
};

function setMe(write: boolean) {
  useAuthStore.setState({
    status: "authenticated",
    tokens: null,
    error: null,
    me: {
      subject: "user-va-lead",
      username: "va-lead",
      email: "va-lead@example.local",
      role: write ? "VA_LEAD" : "DEV_INFRA",
      tenant_id: "tenant-a",
      project_ids: [PID],
      permissions: { write_project_data: write, read_project_data: true },
      features: { enable_cloud_iac: false },
    },
  });
}

beforeEach(() => {
  mockedFetch.mockReset();
  setMe(true);
});

function mockList() {
  mockedFetch.mockImplementation(async (path, options) => {
    if (path === `/projects/${PID}/verifications` && (!options || !options.method || options.method === "GET")) {
      return [VERIFICATION];
    }
    if (path === `/projects/${PID}/verifications/summary`) return SUMMARY;
    if (path === `/projects/${PID}/findings`) return [FINDING];
    if (path === `/projects/${PID}/verifications` && options?.method === "POST") return VERIFICATION;
    if (path === `/projects/${PID}/verifications/ver-1` && options?.method === "PATCH") return VERIFICATION;
    if (path === `/projects/${PID}/verifications/ver-1` && options?.method === "DELETE") return undefined;
    throw new Error(`unexpected ${options?.method ?? "GET"} ${path}`);
  });
}

describe("VerificationsPage", () => {
  it("renders the three risk layers, summary and supports recording a verification", async () => {
    mockList();
    render(<VerificationsPage projectId={PID} />);
    await screen.findByTestId("verification-row-ver-1");
    expect(screen.getByTestId("verification-summary-total")).toHaveTextContent("1");
    expect(screen.getByTestId("verification-row-ver-1")).toHaveTextContent("MITIGATED_BY_CONTROL");
    expect(screen.getByTestId("verification-row-ver-1")).toHaveTextContent("SEGMENTATION");
    expect(screen.getByTestId("verification-row-ver-1")).toHaveTextContent("LOW");
    expect(screen.getByTestId("verification-row-ver-1")).toHaveTextContent("ISOLATED");

    fireEvent.change(screen.getByTestId("verification-finding-ref"), { target: { value: "finding-1" } });
    fireEvent.change(screen.getByTestId("verification-original-severity"), { target: { value: "HIGH" } });
    fireEvent.change(screen.getByTestId("verification-status"), { target: { value: "MITIGATED_BY_CONTROL" } });
    fireEvent.change(screen.getByTestId("verification-control"), { target: { value: "SEGMENTATION" } });
    fireEvent.change(screen.getByTestId("verification-evidence-note"), {
      target: { value: "Management VLAN segmented and verified" },
    });
    fireEvent.change(screen.getByTestId("verification-evidence-ref"), { target: { value: "NET-SEG-1" } });
    fireEvent.click(screen.getByTestId("verification-submit"));

    await waitFor(() => {
      expect(mockedFetch).toHaveBeenCalledWith(
        `/projects/${PID}/verifications`,
        expect.objectContaining({
          method: "POST",
          body: expect.stringContaining('"verification_status":"MITIGATED_BY_CONTROL"'),
        }),
      );
    });
    const postCall = mockedFetch.mock.calls.find(([, options]) => options?.method === "POST");
    const payload = JSON.parse(String(postCall?.[1]?.body));
    expect(payload.source_domain).toBe("VA");
    expect(payload.finding_ref_id).toBe("finding-1");
    expect(payload.compensating_control_type).toBe("SEGMENTATION");
    expect(payload.evidence_note).toContain("Management VLAN");
  });

  it("validates required evidence/control before calling the API", async () => {
    mockList();
    render(<VerificationsPage projectId={PID} />);
    await screen.findByTestId("verification-row-ver-1");
    fireEvent.change(screen.getByTestId("verification-finding-ref"), { target: { value: "finding-1" } });
    fireEvent.change(screen.getByTestId("verification-status"), { target: { value: "MITIGATED_BY_CONTROL" } });
    fireEvent.click(screen.getByTestId("verification-submit"));
    expect(await screen.findByTestId("verification-error")).toHaveTextContent("compensating_control_type");
    expect(mockedFetch.mock.calls.some(([, options]) => options?.method === "POST")).toBe(false);

    fireEvent.change(screen.getByTestId("verification-control"), { target: { value: "WAF" } });
    fireEvent.click(screen.getByTestId("verification-submit"));
    expect(await screen.findByTestId("verification-error")).toHaveTextContent("evidence_note");
    expect(mockedFetch.mock.calls.some(([, options]) => options?.method === "POST")).toBe(false);
  });

  it("is read-only for DEV_INFRA and still displays overlays", async () => {
    setMe(false);
    mockList();
    render(<VerificationsPage projectId={PID} />);
    await screen.findByTestId("verification-row-ver-1");
    expect(screen.getByTestId("verification-readonly-note")).toBeInTheDocument();
    expect(screen.queryByTestId("verification-form")).not.toBeInTheDocument();
    expect(screen.queryByTestId("verification-delete-ver-1")).not.toBeInTheDocument();
  });
});
