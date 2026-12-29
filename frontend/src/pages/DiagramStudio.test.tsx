import type { Ref } from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiFetch } from "../lib/api";
import { downloadBlob } from "../lib/format";
import type { Asset, Diagram, Finding, Flow, LintResult } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useToastStore } from "../stores/toast";
import { DiagramStudio } from "./DiagramStudio";

const drawioSpies = vi.hoisted(() => ({
  loadXml: vi.fn(),
  requestXml: vi.fn(),
  exportImage: vi.fn(),
  lastXml: "",
  onXmlChange: null as ((xml: string) => void) | null,
}));

vi.mock("../components/DrawioEmbed", async () => {
  const React = await import("react");
  return {
    DrawioEmbed: React.forwardRef(function MockDrawio(
      props: { onReady?: () => void; onXmlChange?: (xml: string) => void },
      ref: Ref<unknown>,
    ) {
      drawioSpies.onXmlChange = props.onXmlChange ?? null;
      React.useImperativeHandle(ref, () => ({
        loadXml: (xml: string) => {
          drawioSpies.lastXml = xml;
          drawioSpies.loadXml(xml);
        },
        requestXml: () => {
          drawioSpies.requestXml();
          drawioSpies.onXmlChange?.(drawioSpies.lastXml);
        },
        exportImage: drawioSpies.exportImage,
      }));
      React.useEffect(() => {
        const timer = window.setTimeout(() => props.onReady?.(), 0);
        return () => window.clearTimeout(timer);
      }, []);
      return React.createElement("div", { "data-testid": "drawio-frame", "data-ready": "true" });
    }),
  };
});

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

vi.mock("../lib/format", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/format")>();
  return { ...actual, downloadBlob: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const mockedDownloadBlob = vi.mocked(downloadBlob);
const PID = "11111111-1111-4111-8111-111111111111";

function asset(overrides: Partial<Asset> & Pick<Asset, "asset_key" | "zone">): Asset {
  return {
    asset_id: `id-${overrides.asset_key}`,
    project_id: PID,
    owner_team: "Team-Payment",
    selectors: {},
    exposure_flags: {},
    lifecycle_status: "ACTIVE",
    created_at: "2026-12-25T10:00:00Z",
    updated_at: "2026-12-25T10:00:00Z",
    ...overrides,
  };
}

function flow(overrides: Partial<Flow> & Pick<Flow, "flow_key" | "source_asset_key" | "target_asset_key">): Flow {
  return {
    flow_id: `flow-${overrides.flow_key}`,
    project_id: PID,
    crosses_trust_boundary: false,
    data_class: ["PII"],
    auth_mode: "JWT",
    op_type: "WRITE",
    has_object_id_param: false,
    idempotency_implemented: "UNKNOWN",
    object_level_authz_verified: "UNKNOWN",
    sensitive_logging_masked: "UNKNOWN",
    rate_limit_and_lockout_verified: "UNKNOWN",
    webhook_hmac_and_replay_verified: "UNKNOWN",
    created_at: "2026-12-25T10:00:00Z",
    updated_at: "2026-12-25T10:00:00Z",
    ...overrides,
  };
}

function finding(overrides: Partial<Finding> & Pick<Finding, "finding_id" | "severity" | "affected_asset_keys">): Finding {
  return {
    project_id: PID,
    fingerprint: "a".repeat(64),
    jira_tag: "TM-Design",
    owner_type: "APP",
    owner_team: "Team-Payment",
    vex_status: "AFFECTED",
    status: "OPEN",
    disposition: "MITIGATE",
    risk_acceptance_review_date: null,
    jira_issue_key: null,
    jira_pushed_at: null,
    rule_id: "R1",
    target_key: overrides.affected_asset_keys[0] ?? null,
    title: "Finding",
    evidence_summary: null,
    recommendation: null,
    created_at: "2026-12-25T10:00:00Z",
    updated_at: "2026-12-25T10:00:00Z",
    ...overrides,
  };
}

const ASSETS: Asset[] = [
  asset({
    asset_key: "ext-user",
    zone: "EXTERNAL",
    owner_team: "Customer",
    selectors: { fqdns: ["portal.example.local"] },
    exposure_flags: { is_public_ingress: true },
  }),
  asset({
    asset_key: "svc-payment-gw",
    zone: "APP",
    owner_team: "Team-Payment",
    selectors: { k8s_workload: "payment-gw", fqdns: ["pay.example.local"], ips: ["10.0.0.5"] },
    exposure_flags: { is_public_ingress: true, has_network_policy_ingress: false, runs_as_root_or_privileged: true },
  }),
  asset({
    asset_key: "db-payments",
    zone: "DATA",
    owner_team: "Team-Data",
    selectors: { image_repos: ["registry.local/payments-db:15"] },
    exposure_flags: { has_network_policy_ingress: true },
  }),
  asset({ asset_key: "dmz-waf", zone: "DMZ", owner_team: "Team-Infra", selectors: { ips: ["10.0.0.2"] } }),
];

const FLOWS: Flow[] = [
  flow({
    flow_key: "ext-user->svc-payment-gw:https",
    source_asset_key: "ext-user",
    target_asset_key: "svc-payment-gw",
    crosses_trust_boundary: true,
    auth_mode: "JWT",
  }),
  flow({
    flow_key: "svc-payment-gw->db-payments:postgres-tls",
    source_asset_key: "svc-payment-gw",
    target_asset_key: "db-payments",
    crosses_trust_boundary: true,
    auth_mode: "MTLS",
    object_level_authz_verified: "VERIFIED_FALSE",
  }),
];

const FINDINGS: Finding[] = [
  finding({ finding_id: "f1", severity: "High", affected_asset_keys: ["svc-payment-gw"], title: "Missing idempotency" }),
  finding({ finding_id: "f2", severity: "Critical", affected_asset_keys: ["db-payments"], title: "Public DB" }),
];

const LINT_OK: LintResult = {
  ok: true,
  errors: [],
  warnings: [],
  assets: { "ext-user": "asset-ext-user", "svc-payment-gw": "asset-svc-payment-gw", "db-payments": "asset-db-payments", "dmz-waf": "asset-dmz-waf" },
  flows: { "ext-user->svc-payment-gw:https": "flow-0", "svc-payment-gw->db-payments:postgres-tls": "flow-1" },
};

function mockApi(initialDiagrams: Diagram[] = [], initialAssets: Asset[] = ASSETS) {
  const diagrams = [...initialDiagrams];
  const assets = initialAssets.map((item) => ({
    ...item,
    selectors: { ...item.selectors },
    exposure_flags: { ...item.exposure_flags },
  }));
  mockedFetch.mockImplementation(async (path, options) => {
    const method = (options as RequestInit | undefined)?.method ?? "GET";
    const body = options && "body" in options && typeof options.body === "string" ? (JSON.parse(options.body) as Record<string, unknown>) : null;
    if (path === `/projects/${PID}` && method === "GET") return { project_id: PID, name: "Test", ai_policy: "DISABLED", glossary_terms: [] };
    if (path === `/projects/${PID}/risks` && method === "GET") return [];
    if (path === `/projects/${PID}/simulations/scenarios` && method === "GET") return [];
    if (path === `/projects/${PID}/assets` && method === "GET") return assets;
    if (path === `/projects/${PID}/assets` && method === "POST") {
      return { ...assets[0], asset_key: String(body?.asset_key ?? "new-asset"), selectors: (body?.selectors as Record<string, unknown>) ?? {} };
    }
    if (path === `/projects/${PID}/flows` && method === "GET") return FLOWS;
    if (path === `/projects/${PID}/findings` && method === "GET") return FINDINGS;
    if (path === `/projects/${PID}/diagrams` && method === "GET") return [...diagrams];
    if (path === `/projects/${PID}/diagrams/lint` && method === "POST") return LINT_OK;
    if (path === `/projects/${PID}/diagrams` && method === "POST") {
      const saved: Diagram = {
        diagram_id: "d-new",
        project_id: PID,
        version: diagrams.length + 1,
        uploaded_by: "user-va_lead",
        created_at: "2026-12-25T10:05:00Z",
      };
      diagrams.push(saved);
      return saved;
    }
    if (path.startsWith(`/projects/${PID}/diagrams/`) && method === "GET") {
      return { ...diagrams[0], dfd_xml: "<mxfile>saved-v1</mxfile>" };
    }
    if (path.startsWith(`/projects/${PID}/assets/`) && method === "PATCH") {
      const target = assets.find((item) => path.endsWith(item.asset_id));
      if (target) {
        target.owner_team = String(body?.owner_team ?? target.owner_team);
        target.zone = String(body?.zone ?? target.zone);
        target.selectors = (body?.selectors as Record<string, unknown>) ?? target.selectors;
        target.exposure_flags = (body?.exposure_flags as Record<string, boolean>) ?? target.exposure_flags;
        target.lifecycle_status = String(body?.lifecycle_status ?? target.lifecycle_status);
        return target;
      }
      return assets[1];
    }
    if (path.startsWith(`/projects/${PID}/flows/`) && method === "PATCH") return FLOWS[0];
    if (path === `/projects/${PID}/architecture/import-yaml` && method === "POST") {
      return {
        mode: "merge",
        assets_created: 1,
        assets_updated: 4,
        flows_created: 1,
        flows_updated: 2,
        assets_total: 5,
        flows_total: 3,
        diagram_id: "22222222-2222-4222-8222-222222222222",
        diagram_version: 1,
        diagram_xml: '<mxfile><diagram id="sac-draft" name="SAC DFD"><mxGraphModel><root><mxCell id="0"/><mxCell id="1" parent="0"/><object label="svc-yaml" asset_key="svc-yaml" component_type="service_api" id="asset-svc-yaml"><mxCell style="rounded=1;fontSize=15;align=center;verticalAlign=middle;" vertex="1" parent="1"><mxGeometry x="10" y="10" width="148" height="54" as="geometry"/></mxCell></object></root></mxGraphModel></diagram></mxfile>',
      };
    }
    if (path === `/projects/${PID}/architecture/export-yaml` && method === "GET") {
      return new Blob(["version: '1'\nassets: []\nflows: []\n"], { type: "application/yaml" });
    }
    if (path === `/projects/${PID}/architecture/template-yaml` && method === "GET") {
      return new Blob(["version: '1'\nassets: []\nflows: []\n"], { type: "application/yaml" });
    }
    throw new Error(`unexpected ${method} ${path}`);
  });
  return diagrams;
}

beforeEach(() => {
  drawioSpies.loadXml.mockReset();
  drawioSpies.requestXml.mockReset();
  drawioSpies.exportImage.mockReset();
  drawioSpies.lastXml = "";
  drawioSpies.onXmlChange = null;
  mockedFetch.mockReset();
  mockedDownloadBlob.mockReset();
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

describe("DiagramStudio Smart Inspector", () => {
  it("groups assets by zone, filters by search/zone, collapses groups, hides raw JSON selectors and copies asset_key", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    const card = await screen.findByTestId("asset-card-svc-payment-gw");
    expect(screen.getByTestId("zone-group-EXTERNAL")).toBeInTheDocument();
    expect(screen.getByTestId("zone-group-DMZ")).toBeInTheDocument();
    expect(screen.getByTestId("zone-group-APP")).toBeInTheDocument();
    expect(screen.getByTestId("zone-group-DATA")).toBeInTheDocument();
    expect(card.textContent).toContain("Team-Payment");
    expect(card.textContent).toContain("Microservice / API");
    expect(card.textContent).toContain("K8s: payment-gw");
    expect(card.textContent).toContain("FQDN: pay.example.local");
    expect(card.textContent).not.toContain('{"k8s_workload"');
    expect(card.textContent).not.toContain("Public Ingress");
    expect(card.textContent).toContain("1 High");
    expect(card.className).not.toContain("border-l");
    expect(card.getAttribute("style")).toBeNull();

    fireEvent.change(screen.getByTestId("inspector-search"), { target: { value: "payment" } });
    expect(screen.getByTestId("asset-card-svc-payment-gw")).toBeInTheDocument();
    expect(screen.queryByTestId("asset-card-ext-user")).not.toBeInTheDocument();
    fireEvent.change(screen.getByTestId("inspector-search"), { target: { value: "" } });

    fireEvent.change(screen.getByTestId("zone-filter-select"), { target: { value: "DATA" } });
    expect(screen.getByTestId("asset-card-db-payments")).toBeInTheDocument();
    expect(screen.queryByTestId("asset-card-svc-payment-gw")).not.toBeInTheDocument();
    fireEvent.change(screen.getByTestId("zone-filter-select"), { target: { value: "ALL" } });

    fireEvent.click(screen.getByTestId("zone-group-toggle-APP"));
    expect(screen.queryByTestId("asset-card-svc-payment-gw")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("zone-group-toggle-APP"));
    expect(screen.getByTestId("asset-card-svc-payment-gw")).toBeInTheDocument();

    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    fireEvent.click(screen.getByTestId("copy-asset-svc-payment-gw"));
    expect(writeText).toHaveBeenCalledWith("svc-payment-gw");
    expect(screen.getByTestId("copy-asset-svc-payment-gw")).toHaveAttribute("data-copied", "true");
  });

  it("lists flows with verification status and opens the Flow Drawer", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    fireEvent.click(screen.getByTestId("inspector-tab-flows"));
    expect(screen.getByTestId("flow-card-ext-user->svc-payment-gw:https")).toBeInTheDocument();
    expect(screen.getByTestId("flow-verify-ext-user->svc-payment-gw:https")).toHaveTextContent("5 chờ xác minh");
    expect(screen.getByTestId("flow-verify-svc-payment-gw->db-payments:postgres-tls")).toHaveTextContent("1 chưa đạt");
    fireEvent.change(screen.getByTestId("inspector-flow-search"), { target: { value: "postgres" } });
    expect(screen.queryByTestId("flow-card-ext-user->svc-payment-gw:https")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("flow-card-svc-payment-gw->db-payments:postgres-tls"));
    const dialog = await screen.findByRole("dialog", { name: "Flow · svc-payment-gw->db-payments:postgres-tls" });
    expect(within(dialog).getByTestId("flow-drawer")).toBeInTheDocument();
    expect(within(dialog).getByTestId("flow-verify-object_level_authz_verified")).toHaveValue("VERIFIED_FALSE");
  });

  it("saves component_type from AssetDrawer into selectors.component_type and uses it in draft lint", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    fireEvent.click(screen.getByTestId("asset-card-svc-payment-gw"));
    const dialog = await screen.findByRole("dialog", { name: "Asset · svc-payment-gw" });
    const select = within(dialog).getByTestId("asset-component-type-select");
    expect(select).toHaveValue("service_api");
    expect(select.querySelectorAll("optgroup")).toHaveLength(6);
    expect(select.querySelectorAll("option")).toHaveLength(21);
    expect(within(dialog).queryByDisplayValue("component_type")).not.toBeInTheDocument();
    fireEvent.change(select, { target: { value: "database" } });
    fireEvent.click(within(dialog).getByTestId("asset-save"));
    await waitFor(() =>
      expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/assets/${ASSETS[1].asset_id}`, expect.objectContaining({ method: "PATCH" })),
    );
    const patchCall = mockedFetch.mock.calls.find(
      ([path, options]) => path === `/projects/${PID}/assets/${ASSETS[1].asset_id}` && (options as RequestInit | undefined)?.method === "PATCH",
    );
    const patchBody = JSON.parse(String((patchCall?.[1] as RequestInit).body)) as { selectors: Record<string, unknown> };
    expect(patchBody.selectors.component_type).toBe("database");
    expect(patchBody.selectors.k8s_workload).toBe("payment-gw");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Asset · svc-payment-gw" })).not.toBeInTheDocument());
    fireEvent.click(screen.getByTestId("studio-more-menu"));
    fireEvent.click(screen.getByTestId("studio-more-draft"));
    await waitFor(() => expect(drawioSpies.loadXml).toHaveBeenCalled());
    const draftXml = drawioSpies.loadXml.mock.calls.at(-1)?.[0] as string;
    const draftDoc = new DOMParser().parseFromString(draftXml, "text/xml");
    const style = draftDoc.getElementById("asset-svc-payment-gw")?.getElementsByTagName("mxCell")[0].getAttribute("style") ?? "";
    expect(style).toContain("cylinder3");
    await waitFor(() =>
      expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/diagrams/lint`, expect.objectContaining({ method: "POST" })),
    );
  });

  it("includes component type selector in the add-asset modal and saves it into selectors", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    fireEvent.click(screen.getByTestId("inspector-add-asset"));
    const dialog = await screen.findByRole("dialog", { name: "Thêm asset" });
    fireEvent.change(within(dialog).getByTestId("new-asset-key"), { target: { value: "svc-new" } });
    fireEvent.change(within(dialog).getByTestId("new-asset-owner"), { target: { value: "Team-New" } });
    fireEvent.change(within(dialog).getByTestId("new-asset-component-type"), { target: { value: "identity_sso" } });
    fireEvent.click(within(dialog).getByTestId("asset-modal-save"));
    await waitFor(() => expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/assets`, expect.objectContaining({ method: "POST" })));
    const postCall = mockedFetch.mock.calls.find(
      ([path, options]) => path === `/projects/${PID}/assets` && (options as RequestInit | undefined)?.method === "POST",
    );
    const postBody = JSON.parse(String((postCall?.[1] as RequestInit).body)) as { selectors: Record<string, unknown> };
    expect(postBody.selectors.component_type).toBe("identity_sso");
  });

  it("switches between draw and visual modes, toggles attack path and opens Asset Drawer from a topology node", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    fireEvent.click(screen.getByTestId("mode-visual"));
    expect(screen.getByTestId("topology-canvas")).toBeInTheDocument();
    expect(screen.getByTestId("topology-node-svc-payment-gw")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("attack-path-toggle"));
    expect(screen.getByTestId("attack-path-summary")).toHaveTextContent("3 node · 2 luồng");
    expect(screen.getByTestId("topology-edge-ext-user->svc-payment-gw:https")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("topology-node-svc-payment-gw"));
    const dialog = await screen.findByRole("dialog", { name: "Asset · svc-payment-gw" });
    expect(within(dialog).getByTestId("asset-drawer")).toBeInTheDocument();
    expect(dialog.textContent).toContain("Missing idempotency");
    expect(dialog.textContent).toContain("Public Ingress");
    expect(dialog.textContent).toContain("NetPol Ingress");
    expect(dialog.textContent).toContain("NetPol Egress");
    expect(dialog.textContent).not.toContain("is_public_ingress");
    expect(dialog.textContent).not.toContain("owner_team");
    expect(within(dialog).getByTestId("asset-component-type-select")).toHaveValue("service_api");
    expect(within(dialog).getByTestId("asset-drawer-header").className).not.toContain("border-l");
    expect(within(dialog).getByTestId("asset-open-findings")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("mode-draw"));
    expect(screen.getByTestId("drawio-frame")).toBeInTheDocument();
  });

  it("shows context-aware header actions and auto-collapses inspector in simulate mode", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    expect(screen.getByTestId("diagram-save")).toBeInTheDocument();
    expect(screen.getByTestId("version-pill")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("studio-more-menu"));
    fireEvent.click(screen.getByTestId("studio-more-draft"));
    expect(await screen.findByTestId("lint-badge")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("mode-visual"));
    expect(screen.queryByTestId("diagram-save")).not.toBeInTheDocument();
    expect(screen.queryByTestId("version-pill")).not.toBeInTheDocument();
    expect(screen.queryByTestId("lint-badge")).not.toBeInTheDocument();
    expect(screen.getByTestId("attack-path-toggle")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("studio-more-menu"));
    expect(screen.getByTestId("studio-more-risk-overlay")).toBeInTheDocument();
    expect(screen.queryByTestId("studio-more-draft")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("diagram-focus-quick"));
    expect(screen.queryByTestId("diagram-header")).not.toBeInTheDocument();
    expect(screen.getByTestId("simulation-focus-bar")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("focus-exit"));
    expect(screen.getByTestId("diagram-header")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("mode-simulate"));
    expect(screen.queryByTestId("diagram-save")).not.toBeInTheDocument();
    expect(screen.queryByTestId("attack-path-toggle")).not.toBeInTheDocument();
    expect(screen.queryByTestId("draft-suggest")).not.toBeInTheDocument();
    expect(screen.getByTestId("inspector-wrapper").className).toContain("w-0");
    fireEvent.click(screen.getByTestId("studio-more-menu"));
    expect(screen.queryByTestId("studio-more-risk-overlay")).not.toBeInTheDocument();
    expect(screen.getByTestId("studio-more-fullscreen")).toBeInTheDocument();
  });

  it("persists inspector collapse state and toggles fullscreen", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    const wrapper = screen.getByTestId("inspector-wrapper");
    expect(wrapper.className).toContain("w-[360px]");
    fireEvent.click(screen.getByTestId("inspector-toggle"));
    expect(wrapper.className).toContain("w-0");
    expect(window.localStorage.getItem("vaa.diagramInspector")).toBe("0");
    fireEvent.click(screen.getByTestId("inspector-toggle"));
    expect(wrapper.className).toContain("w-[360px]");
    expect(window.localStorage.getItem("vaa.diagramInspector")).toBe("1");

    const root = screen.getByTestId("diagram-studio");
    expect(root.className).toContain("h-[calc(100vh-56px)]");
    fireEvent.click(screen.getByTestId("diagram-focus-quick"));
    expect(root.className).toContain("fixed inset-0");
    expect(root).toHaveAttribute("data-focus-mode", "true");
    expect(screen.queryByTestId("diagram-header")).not.toBeInTheDocument();
    expect(screen.getByTestId("focus-pill")).toBeInTheDocument();
    expect(screen.getByTestId("inspector-wrapper").className).toContain("w-0");
    fireEvent.click(screen.getByTestId("focus-exit"));
    expect(root.className).not.toContain("fixed inset-0");
    expect(screen.getByTestId("diagram-header")).toBeInTheDocument();
    expect(screen.getByTestId("inspector-wrapper").className).toContain("w-[360px]");
  });
});

describe("DiagramStudio draft, risk overlay and save", () => {
  it("builds a draft DFD from registry, auto-lints, applies risk overlay and saves clean XML", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    expect(screen.queryByTestId("draft-suggest")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("studio-more-menu"));
    fireEvent.click(screen.getByTestId("studio-more-draft"));
    await waitFor(() => expect(drawioSpies.loadXml).toHaveBeenCalled());
    const draftXml = drawioSpies.loadXml.mock.calls.at(-1)?.[0] as string;
    expect(draftXml).toContain('asset_key="svc-payment-gw"');
    expect(draftXml).toContain('flow_key="ext-user-&gt;svc-payment-gw:https"');
    await waitFor(() => expect(screen.getByTestId("lint-badge")).toHaveTextContent("Lint OK · 4 assets, 2 flows"));

    fireEvent.click(screen.getByTestId("studio-more-menu"));
    fireEvent.click(screen.getByTestId("studio-more-risk-overlay"));
    await waitFor(() => expect(drawioSpies.loadXml.mock.calls.at(-1)?.[0]).toContain("sacRiskOverlay=1"));
    fireEvent.click(screen.getByTestId("studio-more-menu"));
    expect(screen.getByTestId("studio-more-risk-overlay")).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByTestId("studio-more-menu"));

    fireEvent.click(screen.getByTestId("diagram-save"));
    await waitFor(() =>
      expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/diagrams`, expect.objectContaining({ method: "POST" })),
    );
    const postCall = mockedFetch.mock.calls.find(
      ([path, options]) => path === `/projects/${PID}/diagrams` && (options as RequestInit | undefined)?.method === "POST",
    );
    const body = JSON.parse(String((postCall?.[1] as RequestInit).body)) as { dfd_xml: string };
    expect(body.dfd_xml).toContain('asset_key="svc-payment-gw"');
    expect(body.dfd_xml).not.toContain("sacRiskOverlay");
    expect(body.dfd_xml).not.toContain(" · 1 findings");
    fireEvent.click(screen.getByTestId("studio-more-menu"));
    expect(screen.getByTestId("studio-more-risk-overlay")).toHaveAttribute("aria-pressed", "false");
  });
});


describe("DiagramStudio Focus Mode", () => {
  it("draw focus hides header, shows compact pill with <=5 buttons, restores inspector and exits with Escape", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    fireEvent.click(screen.getByTestId("diagram-focus-quick"));
    const root = screen.getByTestId("diagram-studio");
    expect(root).toHaveAttribute("data-focus-mode", "true");
    expect(root.className).toContain("fixed inset-0");
    expect(screen.queryByTestId("diagram-header")).not.toBeInTheDocument();
    const pill = screen.getByTestId("focus-pill");
    expect(within(pill).getAllByRole("button").length).toBeLessThanOrEqual(5);
    expect(within(pill).getByTestId("focus-save")).toBeInTheDocument();
    expect(within(pill).getByTestId("focus-inspector-toggle")).toBeInTheDocument();
    expect(within(pill).getByTestId("focus-exit")).toBeInTheDocument();
    expect(screen.getByTestId("inspector-wrapper").className).toContain("w-0");
    fireEvent.click(within(pill).getByTestId("focus-inspector-toggle"));
    expect(screen.getByTestId("inspector-wrapper").className).toContain("w-[360px]");
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.getByTestId("diagram-header")).toBeInTheDocument();
    expect(root).toHaveAttribute("data-focus-mode", "false");
    expect(screen.queryByTestId("focus-pill")).not.toBeInTheDocument();
    expect(screen.getByTestId("inspector-wrapper").className).toContain("w-[360px]");
  });

  it("simulate focus shows floating bar and collapsed log, exits with Escape", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    fireEvent.click(screen.getByTestId("mode-simulate"));
    fireEvent.click(screen.getByTestId("diagram-focus-quick"));
    expect(screen.queryByTestId("diagram-header")).not.toBeInTheDocument();
    expect(screen.queryByTestId("focus-pill")).not.toBeInTheDocument();
    expect(screen.getByTestId("simulation-focus-bar")).toBeInTheDocument();
    expect(screen.getByTestId("exploitation-log-wrapper").className).toContain("h-[36px]");
    expect(screen.getByTestId("simulation-workspace")).toHaveAttribute("data-focus-mode", "true");
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.getByTestId("diagram-header")).toBeInTheDocument();
    expect(screen.queryByTestId("simulation-focus-bar")).not.toBeInTheDocument();
    expect(screen.getByTestId("exploitation-log-wrapper").className).toContain("h-[210px]");
  });

  it("visual focus uses the simulation workspace floating bar", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    fireEvent.click(screen.getByTestId("mode-visual"));
    fireEvent.click(screen.getByTestId("diagram-focus-quick"));
    expect(screen.queryByTestId("diagram-header")).not.toBeInTheDocument();
    expect(screen.getByTestId("simulation-focus-bar")).toBeInTheDocument();
    expect(screen.getByTestId("topology-canvas")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("focus-exit"));
    expect(screen.getByTestId("diagram-header")).toBeInTheDocument();
  });
});


describe("DiagramStudio Architecture YAML import/export", () => {
  it("shows YAML actions in the more menu and inspector, imports YAML into Draw.io and syncs registry", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    fireEvent.click(screen.getByTestId("studio-more-menu"));
    expect(screen.getByTestId("studio-more-import-yaml")).toBeInTheDocument();
    expect(screen.getByTestId("studio-more-export-yaml")).toBeInTheDocument();
    expect(screen.getByTestId("studio-more-template-yaml")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("studio-more-import-yaml"));
    const dialog = await screen.findByRole("dialog", { name: "Nạp Architecture YAML" });
    const file = new File(["version: '1'\nassets: []\nflows: []\n"], "architecture.yaml", { type: "application/yaml" });
    fireEvent.change(within(dialog).getByTestId("yaml-import-file"), { target: { files: [file] } });
    expect(within(dialog).getByTestId("yaml-import-mode")).toHaveValue("merge");
    fireEvent.change(within(dialog).getByTestId("yaml-import-mode"), { target: { value: "replace" } });
    expect(within(dialog).getByTestId("yaml-import-replace-warning")).toBeInTheDocument();
    fireEvent.change(within(dialog).getByTestId("yaml-import-mode"), { target: { value: "merge" } });
    fireEvent.click(within(dialog).getByTestId("yaml-import-submit"));
    await waitFor(() => expect(drawioSpies.loadXml).toHaveBeenCalled());
    expect(drawioSpies.loadXml.mock.calls.at(-1)?.[0]).toContain('asset_key="svc-yaml"');
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Nạp Architecture YAML" })).not.toBeInTheDocument());
    const toastText = useToastStore.getState().toasts.map((item) => `${item.title} ${item.message ?? ""}`).join(" | ");
    expect(toastText).toContain("Đã nạp YAML — 5 assets, 3 flows");
    expect(toastText).toContain("đã lưu phiên bản v1");
    const importCall = mockedFetch.mock.calls.find(([path]) => path === `/projects/${PID}/architecture/import-yaml`);
    expect(importCall?.[1]?.method).toBe("POST");
    expect(importCall?.[1]?.body).toBeInstanceOf(FormData);
    expect((importCall?.[1]?.body as FormData).get("mode")).toBe("merge");
    await waitFor(() =>
      expect(mockedFetch.mock.calls.some(([path]) => path === `/projects/${PID}/assets`)).toBe(true),
    );
    expect(mockedFetch.mock.calls.filter(([path]) => path === `/projects/${PID}/diagrams`).length).toBeGreaterThanOrEqual(2);
  });

  it("exports and downloads the YAML template from the inspector block", async () => {
    mockApi();
    render(<DiagramStudio projectId={PID} />);
    await screen.findByTestId("asset-card-svc-payment-gw");
    fireEvent.click(screen.getByTestId("inspector-tab-ingest"));
    expect(screen.getByTestId("yaml-inspector-import")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("yaml-inspector-export"));
    await waitFor(() =>
      expect(mockedFetch.mock.calls.some(([path]) => path === `/projects/${PID}/architecture/export-yaml`)).toBe(true),
    );
    await waitFor(() => expect(mockedDownloadBlob).toHaveBeenCalledWith(expect.any(Blob), "architecture.yaml"));
    fireEvent.click(screen.getByTestId("yaml-inspector-template"));
    await waitFor(() =>
      expect(mockedFetch.mock.calls.some(([path]) => path === `/projects/${PID}/architecture/template-yaml`)).toBe(true),
    );
    await waitFor(() => expect(mockedDownloadBlob).toHaveBeenCalledWith(expect.any(Blob), "architecture-template.yaml"));
  });
});
