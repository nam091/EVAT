import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";

import { TopologyView } from "./TopologyView";
import type { Asset, DiagramRisk, Finding, Flow } from "../../lib/types";

const PID = "11111111-1111-4111-8111-111111111111";

function asset(overrides: Partial<Asset> & Pick<Asset, "asset_key" | "zone">): Asset {
  return {
    asset_id: `id-${overrides.asset_key}`,
    project_id: PID,
    owner_team: "Team-Platform",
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
    data_class: ["INTERNAL"],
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

function risk(overrides: Partial<DiagramRisk> & Pick<DiagramRisk, "risk_id" | "flow_key" | "severity">): DiagramRisk {
  return {
    project_id: PID,
    target_type: "FLOW",
    asset_id: null,
    flow_id: null,
    asset_key: null,
    rule_id: "R1",
    source_origin: "AUTO_RULE",
    sources: [],
    mitre_tactic: null,
    mitre_technique: null,
    title: "Risk",
    confidence: "INFERRED",
    review_status: "PENDING",
    required_privilege: "ANONYMOUS",
    granted_privilege: "STANDARD_USER",
    condition_tree: { op: "AND", children: [] },
    compensating_control: null,
    exploit_action_template: "",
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
    owner_team: "Team-Platform",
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

function manyInternalFixture() {
  const assets = [
    asset({ asset_key: "ext", zone: "EXTERNAL", selectors: { component_type: "external_user" } }),
    asset({ asset_key: "waf", zone: "DMZ", selectors: { component_type: "waf_proxy" } }),
    asset({ asset_key: "svc-a", zone: "APP", selectors: { component_type: "service_api" } }),
    asset({ asset_key: "svc-b", zone: "APP", selectors: { component_type: "service_api" } }),
    asset({ asset_key: "svc-c", zone: "APP", selectors: { component_type: "service_api" } }),
  ];
  const flows: Flow[] = [
    flow({ flow_key: "ext->waf:https", source_asset_key: "ext", target_asset_key: "waf", crosses_trust_boundary: true }),
    flow({ flow_key: "waf->svc-a:https", source_asset_key: "waf", target_asset_key: "svc-a", crosses_trust_boundary: true }),
    flow({ flow_key: "svc-a->svc-c:https", source_asset_key: "svc-a", target_asset_key: "svc-c" }),
  ];
  for (let index = 0; index < 26; index += 1) {
    flows.push(
      flow({
        flow_key: `svc-a->svc-b:https-${index}`,
        source_asset_key: "svc-a",
        target_asset_key: "svc-b",
        auth_mode: "JWT",
      }),
    );
  }
  return { assets, flows };
}

describe("TopologyView v4.2.6 filter, indicator and click-to-pin", () => {
  it("defaults the flat flow filter by size and shows +N nội bộ with hidden in/out counts", () => {
    const small = manyInternalFixture();
    const { unmount } = render(
      <TopologyView assets={small.assets} flows={small.flows.slice(0, 2)} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />,
    );
    expect(screen.getByTestId("topology-flow-filter")).toHaveValue("all");
    unmount();

    const { assets, flows } = manyInternalFixture();
    render(<TopologyView assets={assets} flows={flows} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const select = screen.getByTestId("topology-flow-filter");
    expect(select).toHaveValue("risk");
    const options = Array.from(select.querySelectorAll("option")).map((option) => option.textContent);
    expect(options).toEqual(["Cắt Zone & Rủi ro", "Tất cả", "Cắt Zone", "Đường tấn công"]);
    expect(screen.getByTestId("topology-edge-ext->waf:https")).toBeInTheDocument();
    expect(screen.queryByTestId("topology-edge-bundle:svc-a<->svc-b")).not.toBeInTheDocument();

    const indicator = screen.getByTestId("topology-node-hidden-internal-svc-a");
    expect(indicator).toHaveTextContent("+27 nội bộ");
    expect(indicator.getAttribute("title")).toContain("27 luồng nội bộ");
    expect(indicator.getAttribute("title")).toContain("0 vào, 27 ra");
    expect(screen.getByTestId("topology-node-hidden-internal-svc-b")).toHaveTextContent("+26 nội bộ");
    expect(screen.getByTestId("topology-node-hidden-internal-svc-c")).toHaveTextContent("+1 nội bộ");

    fireEvent.change(select, { target: { value: "all" } });
    expect(screen.queryByTestId("topology-node-hidden-internal-svc-a")).not.toBeInTheDocument();
    const internalEdge = screen.getByTestId("topology-edge-bundle:svc-a<->svc-b");
    expect(internalEdge).toHaveAttribute("data-dimmed-internal", "true");
    expect(internalEdge.style.opacity).toBe("0.18");
    const mainPath = within(internalEdge).getByTestId("topology-edge-path-bundle:svc-a<->svc-b");
    expect(Number(mainPath.getAttribute("stroke-width"))).toBeLessThanOrEqual(1.15);
    const halo = within(internalEdge).getByTestId("topology-edge-halo-bundle:svc-a<->svc-b");
    expect(halo).toHaveAttribute("stroke", "var(--canvas)");
    expect(Number(halo.getAttribute("stroke-width"))).toBeCloseTo(Number(mainPath.getAttribute("stroke-width")) + 3.5, 2);
  });

  it("pins a node with 1-hop neighbors, reveals hidden internal flows, keeps focus after mouse leave and clears on Esc", () => {
    const { assets, flows } = manyInternalFixture();
    const onSelectAsset = vi.fn();
    render(<TopologyView assets={assets} flows={flows} findings={[]} selectedAssetKey={null} onSelectAsset={onSelectAsset} />);
    const canvas = screen.getByTestId("topology-canvas");
    expect(screen.queryByTestId("topology-edge-bundle:svc-a<->svc-b")).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId("topology-node-svc-a"));
    expect(onSelectAsset).toHaveBeenCalledWith(expect.objectContaining({ asset_key: "svc-a" }));
    expect(canvas).toHaveAttribute("data-pinned-node", "svc-a");
    const hiddenEdge = screen.getByTestId("topology-edge-bundle:svc-a<->svc-b");
    expect(hiddenEdge.style.opacity).toBe("1");
    expect(screen.getByTestId("topology-edge-label-bundle:svc-a<->svc-b")).toHaveTextContent("×26");
    expect(screen.getByTestId("topology-node-svc-a").style.opacity).toBe("1");
    expect(screen.getByTestId("topology-node-svc-b").style.opacity).toBe("1");
    expect(screen.getByTestId("topology-node-svc-c").style.opacity).toBe("1");
    expect(screen.getByTestId("topology-node-waf").style.opacity).toBe("1");
    expect(screen.getByTestId("topology-node-ext").style.opacity).toBe("0.14");
    expect(screen.getByTestId("topology-edge-ext->waf:https").style.opacity).toBe("0.14");
    expect(screen.queryByTestId("topology-node-hidden-internal-svc-a")).not.toBeInTheDocument();

    fireEvent.mouseLeave(screen.getByTestId("topology-node-svc-a"));
    fireEvent.mouseMove(canvas, { clientX: 12, clientY: 12 });
    expect(canvas).toHaveAttribute("data-pinned-node", "svc-a");
    expect(screen.getByTestId("topology-edge-bundle:svc-a<->svc-b").style.opacity).toBe("1");

    fireEvent.keyDown(document, { key: "Escape" });
    expect(canvas).toHaveAttribute("data-pinned-node", "");
    expect(screen.queryByTestId("topology-edge-bundle:svc-a<->svc-b")).not.toBeInTheDocument();
    expect(screen.getByTestId("topology-node-hidden-internal-svc-a")).toHaveTextContent("+27 nội bộ");
    expect(screen.getByTestId("topology-node-ext").style.opacity).toBe("");
  });

  it("opens FlowDetails for a bundle with every child flow and highlights the exact A→B edge", () => {
    const assets = [
      asset({ asset_key: "svc-a", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "svc-b", zone: "APP", selectors: { component_type: "service_api" } }),
    ];
    const flows = [
      flow({ flow_key: "svc-a->svc-b:https", source_asset_key: "svc-a", target_asset_key: "svc-b", auth_mode: "JWT" }),
      flow({ flow_key: "svc-a->svc-b:http", source_asset_key: "svc-a", target_asset_key: "svc-b", auth_mode: "NONE" }),
      flow({ flow_key: "svc-b->svc-a:grpc", source_asset_key: "svc-b", target_asset_key: "svc-a", auth_mode: "MTLS" }),
    ];
    const risks = [risk({ risk_id: "r1", flow_key: "svc-a->svc-b:http", severity: "High", title: "Cleartext flow" })];
    const onSelectFlow = vi.fn();
    render(
      <TopologyView assets={assets} flows={flows} findings={[]} risks={risks} selectedAssetKey={null} onSelectAsset={vi.fn()} onSelectFlow={onSelectFlow} />,
    );
    const edge = screen.getByTestId("topology-edge-bundle:svc-a<->svc-b");
    expect(screen.getByTestId("topology-edge-label-bundle:svc-a<->svc-b")).toHaveTextContent("×3");
    fireEvent.click(edge);
    const details = screen.getByTestId("topology-flow-details");
    expect(details).toHaveTextContent("3 luồng con");
    const forwardRow = within(details).getByTestId("topology-flow-detail-svc-a->svc-b:https");
    expect(forwardRow).toHaveTextContent("→");
    expect(forwardRow).toHaveTextContent("protocol:");
    expect(forwardRow).toHaveTextContent("https");
    expect(forwardRow).toHaveTextContent("port:");
    expect(forwardRow).toHaveTextContent("443");
    expect(forwardRow).toHaveTextContent("auth_mode:");
    expect(forwardRow).toHaveTextContent("JWT");
    expect(forwardRow).toHaveTextContent("risks:");
    const reverseRow = within(details).getByTestId("topology-flow-detail-svc-b->svc-a:grpc");
    expect(reverseRow).toHaveTextContent("←");
    expect(reverseRow).toHaveTextContent("MTLS");
    const riskRow = within(details).getByTestId("topology-flow-detail-svc-a->svc-b:http");
    expect(riskRow).toHaveTextContent("1 (High)");
    expect(riskRow).toHaveTextContent("Cleartext flow");
    fireEvent.click(within(forwardRow).getByRole("button", { name: "Mở flow" }));
    expect(onSelectFlow).toHaveBeenCalledWith(expect.objectContaining({ flow_key: "svc-a->svc-b:https" }));
    expect(screen.queryByTestId("topology-flow-details")).not.toBeInTheDocument();
  });

  it("highlights a clicked single edge and unpins on blank canvas click", () => {
    const assets = [
      asset({ asset_key: "svc-a", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "svc-b", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "svc-c", zone: "APP", selectors: { component_type: "service_api" } }),
    ];
    const flows = [
      flow({ flow_key: "svc-a->svc-b:https", source_asset_key: "svc-a", target_asset_key: "svc-b" }),
      flow({ flow_key: "svc-b->svc-c:https", source_asset_key: "svc-b", target_asset_key: "svc-c" }),
    ];
    const onSelectFlow = vi.fn();
    render(<TopologyView assets={assets} flows={flows} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} onSelectFlow={onSelectFlow} />);
    const canvas = screen.getByTestId("topology-canvas");
    fireEvent.click(screen.getByTestId("topology-edge-svc-a->svc-b:https"));
    expect(onSelectFlow).toHaveBeenCalledWith(expect.objectContaining({ flow_key: "svc-a->svc-b:https" }));
    expect(canvas).toHaveAttribute("data-pinned-bundle", "svc-a->svc-b:https");
    expect(screen.getByTestId("topology-edge-svc-a->svc-b:https").style.opacity).toBe("1");
    expect(screen.getByTestId("topology-edge-svc-b->svc-c:https").style.opacity).toBe("0.14");
    expect(screen.getByTestId("topology-node-svc-a").style.opacity).toBe("1");
    expect(screen.getByTestId("topology-node-svc-b").style.opacity).toBe("1");
    expect(screen.getByTestId("topology-node-svc-c").style.opacity).toBe("0.14");

    fireEvent.pointerDown(canvas, { clientX: 8, clientY: 8, pointerId: 1 });
    fireEvent.pointerUp(canvas, { clientX: 8, clientY: 8, pointerId: 1 });
    expect(canvas).toHaveAttribute("data-pinned-bundle", "");
    expect(screen.getByTestId("topology-edge-svc-b->svc-c:https").style.opacity).toBe("1");
    expect(screen.getByTestId("topology-node-svc-c").style.opacity).toBe("");
  });

  it("renders halo paths and Q corners, suppresses narrow sub-column labels until labels are pinned", () => {
    const assets = Array.from({ length: 8 }, (_, index) =>
      asset({ asset_key: `svc-${index}`, zone: "APP", selectors: { component_type: "service_api" } }),
    );
    const flows = [flow({ flow_key: "svc-0->svc-7:https", source_asset_key: "svc-0", target_asset_key: "svc-7" })];
    render(<TopologyView assets={assets} flows={flows} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const edge = screen.getByTestId("topology-edge-svc-0->svc-7:https");
    expect(edge).toHaveAttribute("data-edge-kind", "subcolumn");
    const mainPath = screen.getByTestId("topology-edge-path-svc-0->svc-7:https");
    const halo = screen.getByTestId("topology-edge-halo-svc-0->svc-7:https");
    expect(mainPath.getAttribute("d")).toContain("Q");
    expect(halo).toHaveAttribute("data-halo", "true");
    expect(halo).toHaveAttribute("stroke", "var(--canvas)");
    expect(halo).toHaveAttribute("fill", "none");
    expect(halo).toHaveAttribute("stroke-linejoin", "round");
    expect(Number(halo.getAttribute("stroke-width"))).toBeCloseTo(Number(mainPath.getAttribute("stroke-width")) + 3.5, 2);
    expect(screen.queryByTestId("topology-edge-label-svc-0->svc-7:https")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("topology-more-menu"));
    fireEvent.click(screen.getByTestId("topology-toggle-labels"));
    expect(screen.getByTestId("topology-edge-label-svc-0->svc-7:https")).toBeInTheDocument();
  });

  it("renders tree bus trunks and dot junctions with r=2.5-3px", () => {
    const assets = [
      asset({ asset_key: "waf", zone: "DMZ", selectors: { component_type: "waf_proxy" } }),
      ...Array.from({ length: 4 }, (_, index) => asset({ asset_key: `svc-${index}`, zone: "APP", selectors: { component_type: "service_api" } })),
    ];
    const flows = Array.from({ length: 4 }, (_, index) =>
      flow({ flow_key: `waf->svc-${index}:https`, source_asset_key: "waf", target_asset_key: `svc-${index}`, crosses_trust_boundary: true }),
    );
    render(<TopologyView assets={assets} flows={flows} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const bus = document.querySelector('[data-testid^="topology-bus-bus-"]');
    expect(bus).not.toBeNull();
    const busId = bus?.getAttribute("data-bus-id");
    expect(screen.getByTestId(`topology-bus-trunk-${busId}`)).toBeInTheDocument();
    const junctions = Array.from(document.querySelectorAll(`[data-bus-junction="true"][data-bus-id="${busId}"]`));
    expect(junctions.length).toBeGreaterThanOrEqual(4);
    for (const junction of junctions) {
      expect(Number(junction.getAttribute("r"))).toBeGreaterThanOrEqual(2.5);
      expect(Number(junction.getAttribute("r"))).toBeLessThanOrEqual(3);
    }
  });

  it("supports Cắt Zone and Đường tấn công filter modes", () => {
    const assets = [
      asset({ asset_key: "ext", zone: "EXTERNAL", selectors: { component_type: "external_user" } }),
      asset({ asset_key: "svc-a", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "svc-b", zone: "APP", selectors: { component_type: "service_api" } }),
    ];
    const flows = [
      flow({ flow_key: "ext->svc-a:https", source_asset_key: "ext", target_asset_key: "svc-a", crosses_trust_boundary: true }),
      flow({ flow_key: "svc-a->svc-b:http", source_asset_key: "svc-a", target_asset_key: "svc-b", auth_mode: "NONE" }),
    ];
    const findings = [finding({ finding_id: "f1", severity: "High", affected_asset_keys: ["svc-b"] })];
    render(<TopologyView assets={assets} flows={flows} findings={findings} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const select = screen.getByTestId("topology-flow-filter");
    fireEvent.change(select, { target: { value: "cross" } });
    expect(screen.getByTestId("topology-edge-ext->svc-a:https")).toBeInTheDocument();
    expect(screen.queryByTestId("topology-edge-svc-a->svc-b:http")).not.toBeInTheDocument();
    fireEvent.change(select, { target: { value: "attack" } });
    expect(screen.getByTestId("topology-edge-ext->svc-a:https")).toBeInTheDocument();
    expect(screen.getByTestId("topology-edge-svc-a->svc-b:http")).toBeInTheDocument();
    expect(screen.getByTestId("attack-path-summary")).toHaveTextContent("luồng trên đường tấn công");
  });
});
