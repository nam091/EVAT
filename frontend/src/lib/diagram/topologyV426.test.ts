import { describe, expect, it } from "vitest";

import {
  barycenterOrder,
  bundleFlows,
  defaultFlowFilterMode,
  filterBundles,
  hiddenInternalCounts,
  layoutDiagram,
  roundedOrthogonalPath,
  routeTopologyDiagram,
  subColumnCountFor,
  subColumnLayout,
} from "./index";
import type { Asset, DiagramRisk, Flow } from "../types";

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

describe("v4.2.6 flow bundles and filters", () => {
  it("defaults to Tất cả at <=25 flows and Cắt Zone & Rủi ro above 25", () => {
    expect(defaultFlowFilterMode(0)).toBe("all");
    expect(defaultFlowFilterMode(25)).toBe("all");
    expect(defaultFlowFilterMode(26)).toBe("risk");
  });

  it("bundles both directions of a pair, suffixes ×N, and inherits highest risk/attack", () => {
    const assets = [
      asset({ asset_key: "svc-a", zone: "APP" }),
      asset({ asset_key: "svc-b", zone: "APP" }),
    ];
    const flows = [
      flow({ flow_key: "svc-a->svc-b:https", source_asset_key: "svc-a", target_asset_key: "svc-b", auth_mode: "JWT" }),
      flow({ flow_key: "svc-b->svc-a:https", source_asset_key: "svc-b", target_asset_key: "svc-a", auth_mode: "JWT" }),
    ];
    const bundles = bundleFlows(flows, assets, [risk({ risk_id: "r1", flow_key: "svc-b->svc-a:https", severity: "High" })], new Set(["svc-b->svc-a:https"]));
    expect(bundles).toHaveLength(1);
    const bundle = bundles[0];
    expect(bundle.key).toBe("bundle:svc-a<->svc-b");
    expect(bundle.flows).toHaveLength(2);
    expect(bundle.bidirectional).toBe(true);
    expect(bundle.label).toBe("https · JWT · ×2");
    expect(bundle.riskCount).toBe(1);
    expect(bundle.riskSeverity).toBe("High");
    expect(bundle.attack).toBe(true);
    expect(bundle.internalSafe).toBe(false);
  });

  it("filters risk/cross/attack modes and counts hidden internal flows per node", () => {
    const assets = [
      asset({ asset_key: "ext", zone: "EXTERNAL" }),
      asset({ asset_key: "svc-a", zone: "APP" }),
      asset({ asset_key: "svc-b", zone: "APP" }),
    ];
    const flows = [
      flow({ flow_key: "ext->svc-a:https", source_asset_key: "ext", target_asset_key: "svc-a", crosses_trust_boundary: true }),
      flow({ flow_key: "svc-a->svc-b:https", source_asset_key: "svc-a", target_asset_key: "svc-b", auth_mode: "JWT" }),
      flow({ flow_key: "svc-b->svc-a:http", source_asset_key: "svc-b", target_asset_key: "svc-a", auth_mode: "NONE" }),
    ];
    const bundles = bundleFlows(flows, assets, [], new Set(["ext->svc-a:https"]));
    expect(filterBundles(bundles, "all")).toHaveLength(2);
    expect(filterBundles(bundles, "cross").map((bundle) => bundle.key)).toEqual(["ext->svc-a:https"]);
    expect(filterBundles(bundles, "attack").map((bundle) => bundle.key)).toEqual(["ext->svc-a:https"]);
    const riskVisible = filterBundles(bundles, "risk");
    expect(riskVisible.map((bundle) => bundle.key)).toEqual(["bundle:svc-a<->svc-b", "ext->svc-a:https"]);
    const hidden = hiddenInternalCounts(bundles, "cross");
    expect(hidden.get("svc-a")).toEqual({ count: 2, incoming: 1, outgoing: 1 });
    expect(hidden.get("svc-b")).toEqual({ count: 2, incoming: 1, outgoing: 1 });
  });
});

describe("v4.2.6 sub-columns and barycenter", () => {
  it("uses 1/2/3 sub-columns for <=6, 7-16 and >16 nodes", () => {
    expect(subColumnCountFor(6)).toBe(1);
    expect(subColumnCountFor(7)).toBe(2);
    expect(subColumnCountFor(16)).toBe(2);
    expect(subColumnCountFor(17)).toBe(3);
  });

  it("assigns sub-columns by flow role, not by asset name", () => {
    const assets: Asset[] = [];
    for (let index = 0; index < 6; index += 1) {
      assets.push(asset({ asset_key: `left-${index}`, zone: "APP", selectors: { component_type: "service_api" } }));
    }
    for (let index = 0; index < 5; index += 1) {
      assets.push(asset({ asset_key: `center-${index}`, zone: "APP", selectors: { component_type: index % 2 === 0 ? "identity_sso" : "message_queue" } }));
    }
    for (let index = 0; index < 6; index += 1) {
      assets.push(asset({ asset_key: `right-${index}`, zone: "APP", selectors: { component_type: "service_api" } }));
    }
    const ext = asset({ asset_key: "ext", zone: "EXTERNAL" });
    const db = asset({ asset_key: "db", zone: "DATA" });
    const allAssets = [ext, ...assets, db];
    const flows: Flow[] = [];
    for (let index = 0; index < 6; index += 1) {
      flows.push(flow({ flow_key: `ext->left-${index}:https`, source_asset_key: "ext", target_asset_key: `left-${index}`, crosses_trust_boundary: true }));
      flows.push(flow({ flow_key: `right-${index}->db:postgres-tls`, source_asset_key: `right-${index}`, target_asset_key: "db", crosses_trust_boundary: true }));
    }
    for (let index = 0; index < 5; index += 1) {
      flows.push(flow({ flow_key: `center-${index}->center-${(index + 1) % 5}:https`, source_asset_key: `center-${index}`, target_asset_key: `center-${(index + 1) % 5}` }));
    }
    const zoneColumn = new Map([["EXTERNAL", 0], ["APP", 1], ["DATA", 2]]);
    const assetByKey = new Map(allAssets.map((item) => [item.asset_key, item]));
    const subColumns = subColumnLayout(assets, flows, zoneColumn, assetByKey);
    for (let index = 0; index < 6; index += 1) expect(subColumns.get(`left-${index}`)).toBe(0);
    for (let index = 0; index < 5; index += 1) expect(subColumns.get(`center-${index}`)).toBe(1);
    for (let index = 0; index < 6; index += 1) expect(subColumns.get(`right-${index}`)).toBe(2);
  });

  it("orders nodes by barycenter with deterministic asset_key tie-break", () => {
    const assets = [
      asset({ asset_key: "svc-b", zone: "APP" }),
      asset({ asset_key: "svc-a", zone: "APP" }),
      asset({ asset_key: "svc-c", zone: "APP" }),
    ];
    const flows = [
      flow({ flow_key: "svc-a->svc-b:https", source_asset_key: "svc-a", target_asset_key: "svc-b" }),
      flow({ flow_key: "svc-a->svc-c:https", source_asset_key: "svc-a", target_asset_key: "svc-c" }),
    ];
    const centers = new Map([["svc-a", 100], ["svc-b", 300], ["svc-c", 100]]);
    const subColumns = new Map([["svc-a", 0], ["svc-b", 0], ["svc-c", 0]]);
    const ordered = barycenterOrder(assets, flows, centers, subColumns);
    expect(ordered.get(0)).toEqual(["svc-b", "svc-c", "svc-a"]);
    const tie = barycenterOrder(
      [asset({ asset_key: "svc-z", zone: "APP" }), asset({ asset_key: "svc-y", zone: "APP" })],
      [],
      new Map([["svc-z", 50], ["svc-y", 50]]),
      new Map([["svc-z", 0], ["svc-y", 0]]),
    );
    expect(tie.get(0)).toEqual(["svc-y", "svc-z"]);
  });
});

describe("v4.2.6 rounded paths and tree bus routing", () => {
  it("rounds orthogonal corners with Q and preserves endpoints", () => {
    const path = roundedOrthogonalPath([[0, 0], [100, 0], [100, 100]], 7);
    expect(path).toBe("M 0 0 L 93 0 Q 100 0 100 7 L 100 100");
    const short = roundedOrthogonalPath([[0, 0], [4, 0], [4, 100]], 7);
    expect(short).toBe("M 0 0 L 2 0 Q 4 0 4 2 L 4 100");
    const straight = roundedOrthogonalPath([[0, 0], [100, 0]], 7);
    expect(straight).toBe("M 0 0 L 100 0");
    expect(straight).not.toContain("Q");
  });

  it("routes 1→N fan-out onto one shared trunk with dot junctions and Q corners", () => {
    const assets = [
      asset({ asset_key: "waf", zone: "DMZ", selectors: { component_type: "waf_proxy" } }),
      ...Array.from({ length: 4 }, (_, index) => asset({ asset_key: `svc-${index}`, zone: "APP", selectors: { component_type: "service_api" } })),
    ];
    const flows = Array.from({ length: 4 }, (_, index) =>
      flow({ flow_key: `waf->svc-${index}:https`, source_asset_key: "waf", target_asset_key: `svc-${index}`, crosses_trust_boundary: true }),
    );
    const layout = layoutDiagram(assets, flows, "svg");
    const bundles = bundleFlows(flows, assets);
    const routed = routeTopologyDiagram(layout, bundles);
    expect(routed.buses).toHaveLength(1);
    const bus = routed.buses[0];
    expect(bus.direction).toBe("fanout");
    expect(bus.branchKeys).toHaveLength(4);
    expect(bus.junctionPoints.length).toBeGreaterThanOrEqual(bus.branchKeys.length);
    expect(routed.edges).toHaveLength(4);
    expect(routed.edges.some((edge) => edge.roundedPath?.includes("Q"))).toBe(true);
    for (const edge of routed.edges) {
      expect(edge.busId).toBe(bus.id);
      expect(edge.busRole).toBe("branch");
      expect(edge.trunkX).toBe(bus.trunkX);
      expect(edge.markerEnd).toBe(true);
      const points = edge.pathPoints ?? [];
      expect(points[0][0]).toBeCloseTo(edge.source.x + edge.source.width, 2);
      expect(points[points.length - 1][0]).toBeCloseTo(edge.target.x, 2);
      if (Math.abs(points[0][1] - points[points.length - 1][1]) > 1) {
        expect(edge.roundedPath).toContain("Q");
      }
    }
  });

  it("routes N→1 fan-in with one arrowhead into the target and endpoint <=2px", () => {
    const assets = [
      ...Array.from({ length: 4 }, (_, index) => asset({ asset_key: `svc-${index}`, zone: "DMZ", selectors: { component_type: "waf_proxy" } })),
      asset({ asset_key: "api", zone: "APP", selectors: { component_type: "service_api" } }),
    ];
    const flows = Array.from({ length: 4 }, (_, index) =>
      flow({ flow_key: `svc-${index}->api:https`, source_asset_key: `svc-${index}`, target_asset_key: "api", crosses_trust_boundary: true }),
    );
    const layout = layoutDiagram(assets, flows, "svg");
    const routed = routeTopologyDiagram(layout, bundleFlows(flows, assets));
    expect(routed.buses).toHaveLength(1);
    const bus = routed.buses[0];
    expect(bus.direction).toBe("fanin");
    const withArrow = routed.edges.filter((edge) => edge.markerEnd);
    expect(withArrow).toHaveLength(1);
    for (const edge of routed.edges) {
      const points = edge.pathPoints ?? [];
      const end = points[points.length - 1];
      expect(Math.abs(end[0] - edge.target.x)).toBeLessThanOrEqual(2);
      expect(end[1]).toBeGreaterThanOrEqual(edge.target.y);
      expect(end[1]).toBeLessThanOrEqual(edge.target.y + edge.target.height);
    }
  });

  it("splits mixed normal/risk clusters into at most two parallel trunks >=12px apart", () => {
    const assets = [
      asset({ asset_key: "waf", zone: "DMZ", selectors: { component_type: "waf_proxy" } }),
      ...Array.from({ length: 4 }, (_, index) => asset({ asset_key: `svc-${index}`, zone: "APP", selectors: { component_type: "service_api" } })),
    ];
    const flows = [
      flow({ flow_key: "waf->svc-0:https", source_asset_key: "waf", target_asset_key: "svc-0", crosses_trust_boundary: true }),
      flow({ flow_key: "waf->svc-1:https", source_asset_key: "waf", target_asset_key: "svc-1", crosses_trust_boundary: true }),
      flow({ flow_key: "waf->svc-2:http", source_asset_key: "waf", target_asset_key: "svc-2", crosses_trust_boundary: true, auth_mode: "NONE" }),
      flow({ flow_key: "waf->svc-3:http", source_asset_key: "waf", target_asset_key: "svc-3", crosses_trust_boundary: true, auth_mode: "NONE" }),
    ];
    const layout = layoutDiagram(assets, flows, "svg");
    const routed = routeTopologyDiagram(layout, bundleFlows(flows, assets));
    expect(routed.buses).toHaveLength(2);
    expect(new Set(routed.buses.map((bus) => bus.busClass))).toEqual(new Set(["normal", "risk"]));
    expect(Math.abs(routed.buses[0].trunkX - routed.buses[1].trunkX)).toBeGreaterThanOrEqual(12);
  });

  it("routes adjacent sub-column flows straight through the short gap and suppresses narrow labels", () => {
    const assets = Array.from({ length: 8 }, (_, index) =>
      asset({ asset_key: `svc-${index}`, zone: "APP", selectors: { component_type: "service_api" } }),
    );
    const flows = [
      flow({ flow_key: "svc-0->svc-7:https", source_asset_key: "svc-0", target_asset_key: "svc-7" }),
    ];
    const layout = layoutDiagram(assets, flows, "svg");
    const source = layout.positions.get("svc-0");
    const target = layout.positions.get("svc-7");
    expect(source?.subColumn).not.toBe(target?.subColumn);
    const routed = routeTopologyDiagram(layout, bundleFlows(flows, assets));
    const edge = routed.edges[0];
    expect(edge.kind).toBe("subcolumn");
    expect(edge.subColumnGap).toBe(true);
    expect(edge.labelSuppressed).toBe(true);
    const zoneSub = layout.zoneSubColumns.get("APP");
    expect(zoneSub?.count).toBe(2);
    const gapLeft = zoneSub!.columns[0].x + zoneSub!.columns[0].width;
    const gapRight = zoneSub!.columns[1].x;
    const points = edge.pathPoints ?? [];
    expect(points[1][0]).toBeGreaterThanOrEqual(gapLeft);
    expect(points[1][0]).toBeLessThanOrEqual(gapRight);
    expect(points[2][0]).toBe(points[1][0]);
    expect(points[0][0]).toBeCloseTo(source!.x + source!.width, 2);
    expect(points[3][0]).toBeCloseTo(target!.x, 2);
  });
});
