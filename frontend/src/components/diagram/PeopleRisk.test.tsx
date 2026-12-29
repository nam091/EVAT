import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AssetDrawer } from "./AssetDrawer";
import { FlowDrawer } from "./FlowDrawer";
import { apiFetch } from "../../lib/api";
import type { Asset, DiagramRisk, Flow } from "../../lib/types";
import { useToastStore } from "../../stores/toast";

vi.mock("../../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";

function asset(overrides: Partial<Asset> & Pick<Asset, "asset_key">): Asset {
  return {
    asset_id: `id-${overrides.asset_key}`,
    project_id: PID,
    owner_team: "Team-Payment",
    zone: "APP",
    selectors: {},
    exposure_flags: {},
    lifecycle_status: "ACTIVE",
    created_at: "2026-12-27T00:00:00Z",
    updated_at: "2026-12-27T00:00:00Z",
    ...overrides,
  };
}

function flow(): Flow {
  return {
    flow_id: "flow-1",
    project_id: PID,
    flow_key: "people-customer->ing-public:https",
    source_asset_key: "people-customer",
    target_asset_key: "ing-public",
    crosses_trust_boundary: true,
    data_class: ["PII"],
    auth_mode: "NONE",
    op_type: "WRITE",
    has_object_id_param: false,
    idempotency_implemented: "UNKNOWN",
    object_level_authz_verified: "UNKNOWN",
    sensitive_logging_masked: "UNKNOWN",
    rate_limit_and_lockout_verified: "UNKNOWN",
    webhook_hmac_and_replay_verified: "UNKNOWN",
    created_at: "2026-12-27T00:00:00Z",
    updated_at: "2026-12-27T00:00:00Z",
  };
}

function risk(overrides: Partial<DiagramRisk> = {}): DiagramRisk {
  return {
    risk_id: "risk-1",
    project_id: PID,
    target_type: "NODE",
    asset_id: "id-svc-a",
    flow_id: null,
    asset_key: "svc-a",
    flow_key: null,
    rule_id: "RISK-1",
    source_origin: "AUTO_RULE",
    sources: ["MITRE:T1190", "OWASP:API2"],
    mitre_tactic: "Initial Access",
    mitre_technique: "T1190",
    title: "Public API lộ bề mặt",
    severity: "High",
    confidence: "VERIFIED",
    review_status: "PENDING",
    required_privilege: "ANONYMOUS",
    granted_privilege: "OPERATOR",
    condition_tree: { op: "AND", children: [{ type: "exposure_flag", flag: "is_public_ingress", value: true }] },
    compensating_control: null,
    exploit_action_template: "Kẻ tấn công gửi payload khai thác tới API công khai.",
    created_at: "2026-12-27T00:00:00Z",
    updated_at: "2026-12-27T00:00:00Z",
    ...overrides,
  };
}

beforeEach(() => {
  mockedFetch.mockReset();
  useToastStore.setState({ toasts: [] });
});

describe("People actor form", () => {
  it("edits privilege tier, actor label and identity flags without exposing raw selector keys", async () => {
    const people = asset({
      asset_key: "people-admin",
      owner_team: "Team-IAM",
      selectors: {
        component_type: "people_actor",
        privilege_tier: "PRIVILEGED_ADMIN",
        actor_label: "Quản trị viên",
        fqdn: "admin.example.local",
        _flag_sources: { has_mfa: "VERIFIED_INGEST", has_pam_jit: "MANUAL", endpoint_edr: "MANUAL" },
      },
      exposure_flags: { has_mfa: false, has_pam_jit: true, endpoint_edr: false },
    });
    mockedFetch.mockResolvedValue(people);
    const onSaved = vi.fn();
    render(
      <AssetDrawer
        asset={people}
        open
        onClose={vi.fn()}
        projectId={PID}
        findings={[]}
        flows={[]}
        canWrite
        onSaved={onSaved}
        risks={[]}
        aiPolicy="CLOUD_ZDR"
        role="VA_LEAD"
      />,
    );
    expect(screen.getByTestId("people-actor-section")).toBeInTheDocument();
    expect(screen.getByTestId("asset-privilege-tier")).toHaveValue("PRIVILEGED_ADMIN");
    expect(screen.getByTestId("asset-actor-label")).toHaveValue("Quản trị viên");
    expect(screen.getByTestId("asset-identity-has-mfa")).not.toBeChecked();
    expect(screen.getByTestId("asset-identity-has-pam-jit")).toBeChecked();
    expect(screen.getByTestId("asset-identity-endpoint-edr")).not.toBeChecked();
    expect(screen.queryByDisplayValue("privilege_tier")).not.toBeInTheDocument();
    expect(screen.queryByDisplayValue("actor_label")).not.toBeInTheDocument();
    expect(screen.queryByDisplayValue("_flag_sources")).not.toBeInTheDocument();
    expect(screen.getByDisplayValue("fqdn")).toBeInTheDocument();
    expect(screen.getByTestId("asset-identity-source-has-mfa")).toHaveTextContent("Đã xác thực");
    expect(screen.getByTestId("asset-identity-source-has-pam-jit")).toHaveTextContent("Khai báo tay");

    fireEvent.change(screen.getByTestId("asset-privilege-tier"), { target: { value: "OPERATOR" } });
    fireEvent.click(screen.getByTestId("asset-identity-has-mfa"));
    expect(screen.getByTestId("asset-identity-source-has-mfa")).toHaveTextContent("Khai báo tay");
    fireEvent.click(screen.getByTestId("asset-save"));
    await waitFor(() =>
      expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/assets/${people.asset_id}`, expect.objectContaining({ method: "PATCH" })),
    );
    const call = mockedFetch.mock.calls.find(([path, options]) => path === `/projects/${PID}/assets/${people.asset_id}` && (options as RequestInit | undefined)?.method === "PATCH");
    const body = JSON.parse(String((call?.[1] as RequestInit).body)) as { selectors: Record<string, unknown>; exposure_flags: Record<string, boolean> };
    expect(body.selectors.component_type).toBe("people_actor");
    expect(body.selectors.privilege_tier).toBe("OPERATOR");
    expect(body.selectors.actor_label).toBe("Quản trị viên");
    expect(body.selectors.fqdn).toBe("admin.example.local");
    expect(body.exposure_flags).toMatchObject({ has_mfa: true, has_pam_jit: true, endpoint_edr: false });
    expect(onSaved).toHaveBeenCalled();
  });
});

describe("Risk tab and ConditionBuilder in drawers", () => {
  it("reviews, edits conditions and adds a manual risk from AssetDrawer", async () => {
    const svc = asset({ asset_key: "svc-a", selectors: { component_type: "service_api" } });
    const existing = risk();
    mockedFetch.mockImplementation(async (path, options) => {
      const method = (options as RequestInit | undefined)?.method ?? "GET";
      if (path === `/projects/${PID}/risks/risk-1` && method === "PATCH") return existing;
      if (path === `/projects/${PID}/risks` && method === "POST") return risk({ risk_id: "risk-2", rule_id: "MANUAL-1" });
      throw new Error(`unexpected ${method} ${path}`);
    });
    const onRisksChanged = vi.fn();
    render(
      <AssetDrawer
        asset={svc}
        open
        onClose={vi.fn()}
        projectId={PID}
        findings={[]}
        flows={[]}
        canWrite
        onSaved={vi.fn()}
        risks={[existing]}
        aiPolicy="CLOUD_ZDR"
        role="VA_LEAD"
        onRisksChanged={onRisksChanged}
      />,
    );
    fireEvent.click(screen.getByTestId("asset-tab-risks"));
    expect(screen.getByTestId("risk-panel")).toBeInTheDocument();
    expect(screen.getByTestId("risk-card-RISK-1")).toHaveTextContent("Public API lộ bề mặt");
    expect(screen.getByTestId("risk-card-RISK-1")).toHaveTextContent("MITRE T1190");
    expect(screen.getByTestId("risk-card-RISK-1")).not.toHaveTextContent("MITRE:T1190");
    expect(screen.getByTestId("risk-condition-summary-RISK-1")).toHaveTextContent("Public Ingress = Bật");
    expect(screen.getByTestId("risk-ai-enrich")).not.toBeDisabled();
    expect(screen.getAllByRole("button", { name: "Đóng" }).length).toBeGreaterThan(0);
    expect(screen.queryByTestId("asset-save")).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId("risk-review-confirm-RISK-1"));
    await waitFor(() =>
      expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/risks/risk-1`, expect.objectContaining({ method: "PATCH" })),
    );
    const confirmCall = mockedFetch.mock.calls.find(([path, options]) => path === `/projects/${PID}/risks/risk-1` && (options as RequestInit | undefined)?.method === "PATCH");
    expect(JSON.parse(String((confirmCall?.[1] as RequestInit).body))).toMatchObject({ review_status: "CONFIRMED" });
    await waitFor(() => expect(onRisksChanged).toHaveBeenCalled());

    fireEvent.click(screen.getByTestId("risk-more-RISK-1"));
    fireEvent.click(screen.getByTestId("risk-edit-condition-RISK-1"));
    expect(screen.getByTestId("risk-condition-RISK-1-builder")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("risk-condition-RISK-1-op-OR"));
    fireEvent.click(screen.getByTestId("risk-save-condition-RISK-1"));
    await waitFor(() => {
      const calls = mockedFetch.mock.calls.filter(([path, options]) => path === `/projects/${PID}/risks/risk-1` && (options as RequestInit | undefined)?.method === "PATCH");
      const last = calls.at(-1);
      expect(JSON.parse(String((last?.[1] as RequestInit).body)).condition_tree.op).toBe("OR");
    });

    fireEvent.click(screen.getByTestId("risk-add-manual"));
    fireEvent.change(screen.getByTestId("risk-manual-title"), { target: { value: "Rủi ro thủ công mới" } });
    fireEvent.click(screen.getByTestId("risk-manual-save"));
    await waitFor(() => expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/risks`, expect.objectContaining({ method: "POST" })));
    const createCall = mockedFetch.mock.calls.find(([path, options]) => path === `/projects/${PID}/risks` && (options as RequestInit | undefined)?.method === "POST");
    const createBody = JSON.parse(String((createCall?.[1] as RequestInit).body)) as Record<string, unknown>;
    expect(createBody).toMatchObject({ target_type: "NODE", asset_id: "id-svc-a", title: "Rủi ro thủ công mới" });
    expect(String(createBody.rule_id)).toMatch(/^MANUAL-/);
  });

  it("disables AI when policy is DISABLED and hides it for DEV_INFRA", () => {
    const svc = asset({ asset_key: "svc-a", selectors: { component_type: "service_api" } });
    const { rerender } = render(
      <AssetDrawer
        asset={svc}
        open
        onClose={vi.fn()}
        projectId={PID}
        findings={[]}
        flows={[]}
        canWrite
        onSaved={vi.fn()}
        risks={[risk()]}
        aiPolicy="DISABLED"
        role="VA_LEAD"
      />,
    );
    fireEvent.click(screen.getByTestId("asset-tab-risks"));
    expect(screen.queryByTestId("risk-ai-enrich")).not.toBeInTheDocument();
    rerender(
      <AssetDrawer
        asset={svc}
        open
        onClose={vi.fn()}
        projectId={PID}
        findings={[]}
        flows={[]}
        canWrite
        onSaved={vi.fn()}
        risks={[risk()]}
        aiPolicy="CLOUD_ZDR"
        role="DEV_INFRA"
      />,
    );
    expect(screen.queryByTestId("risk-ai-enrich")).not.toBeInTheDocument();
  });

  it("shows flow risks in FlowDrawer tab", () => {
    const f = flow();
    const flowRisk = risk({ risk_id: "risk-flow", target_type: "FLOW", asset_id: null, flow_id: "flow-1", asset_key: null, flow_key: f.flow_key, rule_id: "FLOW-001", title: "Luồng không xác thực" });
    render(
      <FlowDrawer
        flow={f}
        open
        onClose={vi.fn()}
        projectId={PID}
        canWrite
        onSaved={vi.fn()}
        risks={[flowRisk]}
        aiPolicy="CLOUD_ZDR"
        role="VA_LEAD"
      />,
    );
    fireEvent.click(screen.getByTestId("flow-tab-risks"));
    expect(screen.getByTestId("risk-panel")).toBeInTheDocument();
    expect(screen.getByTestId("risk-card-FLOW-001")).toHaveTextContent("Luồng không xác thực");
  });
});
