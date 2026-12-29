import { describe, expect, it } from "vitest";

import {
  ELK_ZONE_ORDER,
  buildElkGraph,
  bundleFlows,
  elkEdgeId,
  elkPortId,
  elkSectionsToPoints,
  elkSectionsToRoundedPath,
  elkToDiagramLayout,
  enforceMinArrowStem,
  pointsToRoundedPath,
  routeElkDiagram,
  runElkLayout,
} from "./index";
import type { Asset, Flow } from "../types";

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

function smallFixture() {
  const assets = [
    asset({ asset_key: "ext", zone: "EXTERNAL", selectors: { component_type: "external_user" } }),
    asset({ asset_key: "waf", zone: "DMZ", selectors: { component_type: "waf_proxy" } }),
    asset({ asset_key: "svc-a", zone: "APP", selectors: { component_type: "service_api" } }),
    asset({ asset_key: "svc-b", zone: "APP", selectors: { component_type: "service_api" } }),
    asset({ asset_key: "db", zone: "DATA", selectors: { component_type: "database" } }),
  ];
  const flows = [
    flow({ flow_key: "ext->waf:https", source_asset_key: "ext", target_asset_key: "waf", crosses_trust_boundary: true }),
    flow({ flow_key: "waf->svc-a:https", source_asset_key: "waf", target_asset_key: "svc-a", crosses_trust_boundary: true }),
    flow({ flow_key: "waf->svc-b:https", source_asset_key: "waf", target_asset_key: "svc-b", crosses_trust_boundary: true }),
    flow({ flow_key: "svc-a->db:postgres-tls", source_asset_key: "svc-a", target_asset_key: "db", crosses_trust_boundary: true }),
    flow({ flow_key: "svc-b->db:postgres-tls", source_asset_key: "svc-b", target_asset_key: "db", crosses_trust_boundary: true }),
  ];
  return { assets, flows };
}

describe("v4.2.7 ELK graph construction", () => {
  it("builds compound zones in partition order with fixed-side ports and deterministic edges", () => {
    const { assets, flows } = smallFixture();
    const bundles = bundleFlows(flows, assets);
    const first = buildElkGraph({ assets, bundles });
    const second = buildElkGraph({ assets, bundles });
    expect(JSON.stringify(first.graph)).toBe(JSON.stringify(second.graph));
    expect(first.graph.layoutOptions?.["elk.algorithm"]).toBe("layered");
    expect(first.graph.layoutOptions?.["elk.edgeRouting"]).toBe("ORTHOGONAL");
    expect(first.graph.layoutOptions?.["elk.hierarchyHandling"]).toBe("INCLUDE_CHILDREN");
    expect(first.graph.layoutOptions?.["elk.partitioning.activate"]).toBe("true");
    expect(first.graph.children?.map((child) => child.id)).toEqual(ELK_ZONE_ORDER.map((zone) => `zone-${zone}`));
    expect(first.graph.children?.map((child) => child.layoutOptions?.["elk.partitioning.partition"])).toEqual(["0", "1", "2", "3"]);
    const appZone = first.graph.children?.find((child) => child.id === "zone-APP");
    const appNode = appZone?.children?.find((child) => child.id === "svc-a");
    expect(appNode?.layoutOptions?.["elk.portConstraints"]).toBe("FIXED_SIDE");
    expect(appNode?.ports?.length).toBeGreaterThan(0);
    expect(appNode?.ports?.every((port) => port.layoutOptions?.["elk.port.side"] === "EAST" || port.layoutOptions?.["elk.port.side"] === "WEST")).toBe(true);
    expect(first.graph.edges?.map((edge) => edge.id)).toEqual(bundles.map((bundle) => elkEdgeId(bundle.key)).sort());
    for (const bundle of bundles) {
      expect(first.edgeIds.get(bundle.key)).toBe(elkEdgeId(bundle.key));
      expect(first.portOwners.get(elkPortId(bundle.key, "out"))).toBe(bundle.sourceKey);
      expect(first.portOwners.get(elkPortId(bundle.key, "in"))).toBe(bundle.targetKey);
    }
  });

  it("splits a large zone into ordered sub-layers without duplicating nodes", () => {
    const assets = [
      asset({ asset_key: "waf", zone: "DMZ", selectors: { component_type: "waf_proxy" } }),
      ...Array.from({ length: 50 }, (_, index) =>
        asset({ asset_key: `svc-${String(index).padStart(2, "0")}`, zone: "APP", selectors: { component_type: "service_api" } }),
      ),
      asset({ asset_key: "db", zone: "DATA", selectors: { component_type: "database" } }),
    ];
    const flows = Array.from({ length: 50 }, (_, index) =>
      flow({
        flow_key: `waf->svc-${String(index).padStart(2, "0")}:https`,
        source_asset_key: "waf",
        target_asset_key: `svc-${String(index).padStart(2, "0")}`,
        crosses_trust_boundary: true,
      }),
    );
    const bundles = bundleFlows(flows, assets);
    const { graph } = buildElkGraph({ assets, bundles });
    const appSubZones = (graph.children ?? []).filter((child) => child.id.startsWith("zone-APP-sub-"));
    expect(appSubZones.length).toBeGreaterThan(1);
    expect(appSubZones.every((child) => child.layoutOptions?.["elk.partitioning.partition"] === "2")).toBe(true);
    const nodeIds = appSubZones.flatMap((child) => (child.children ?? []).map((node) => node.id));
    expect(nodeIds).toHaveLength(50);
    expect(new Set(nodeIds).size).toBe(50);
    expect(nodeIds.sort()).toEqual(assets.filter((item) => item.zone === "APP").map((item) => item.asset_key).sort());
    const dummyEdges = (graph.edges ?? []).filter((edge) => edge.id.startsWith("elk-sub-edge-APP-"));
    expect(dummyEdges).toHaveLength(appSubZones.length - 1);
    expect(graph.layoutOptions?.["elk.layered.nodePlacement.strategy"]).toBe("SIMPLE");
  });
});

describe("v4.2.7 ELK layout and orthogonal routing", () => {
  it("lays out zones left-to-right, keeps nodes inside zones and routes edges orthogonally", async () => {
    const { assets, flows } = smallFixture();
    const bundles = bundleFlows(flows, assets);
    const { graph } = buildElkGraph({ assets, bundles });
    const { root, elapsedMs } = await runElkLayout(graph);
    expect(elapsedMs).toBeGreaterThanOrEqual(0);
    expect(root.width ?? 0).toBeGreaterThan(0);
    expect(root.height ?? 0).toBeGreaterThan(0);
    const layout = elkToDiagramLayout(root, assets, flows);
    expect(layout.zoneBoxes.map((box) => box.zone)).toEqual([...ELK_ZONE_ORDER]);
    for (let index = 1; index < layout.zoneBoxes.length; index += 1) {
      expect(layout.zoneBoxes[index].x).toBeGreaterThan(layout.zoneBoxes[index - 1].x);
    }
    for (const item of assets) {
      const position = layout.positions.get(item.asset_key);
      expect(position).toBeDefined();
      const zone = layout.zoneBoxes.find((box) => box.zone === item.zone);
      expect(zone).toBeDefined();
      expect(position!.x).toBeGreaterThanOrEqual(zone!.x - 1);
      expect(position!.y).toBeGreaterThanOrEqual(zone!.y - 1);
      expect(position!.x + position!.width).toBeLessThanOrEqual(zone!.x + zone!.width + 1);
      expect(position!.y + position!.height).toBeLessThanOrEqual(zone!.y + zone!.height + 1);
    }
    const routed = routeElkDiagram(root, layout, bundles);
    expect(routed.edges).toHaveLength(bundles.length);
    expect(routed.buses).toEqual([]);
    for (const edge of routed.edges) {
      const points = edge.pathPoints ?? edge.points;
      expect(points.length).toBeGreaterThanOrEqual(2);
      expect(edge.roundedPath).toContain("M ");
      for (let index = 1; index < points.length; index += 1) {
        const dx = Math.abs(points[index][0] - points[index - 1][0]);
        const dy = Math.abs(points[index][1] - points[index - 1][1]);
        expect(dx < 0.5 || dy < 0.5).toBe(true);
      }
      const start = points[0];
      const end = points[points.length - 1];
      expect(start[0]).toBeGreaterThanOrEqual(edge.source.x - 1);
      expect(start[0]).toBeLessThanOrEqual(edge.source.x + edge.source.width + 1);
      expect(start[1]).toBeGreaterThanOrEqual(edge.source.y - 1);
      expect(start[1]).toBeLessThanOrEqual(edge.source.y + edge.source.height + 1);
      expect(end[0]).toBeGreaterThanOrEqual(edge.target.x - 1);
      expect(end[0]).toBeLessThanOrEqual(edge.target.x + edge.target.width + 1);
      expect(end[1]).toBeGreaterThanOrEqual(edge.target.y - 1);
      expect(end[1]).toBeLessThanOrEqual(edge.target.y + edge.target.height + 1);
      if (edge.markerEnd) {
        const prev = points[points.length - 2];
        expect(Math.hypot(end[0] - prev[0], end[1] - prev[1])).toBeGreaterThanOrEqual(15.5);
      }
      if (edge.markerStart) {
        const next = points[1];
        expect(Math.hypot(next[0] - start[0], next[1] - start[1])).toBeGreaterThanOrEqual(15.5);
      }
    }
  });

  it("converts ELK sections to rounded orthogonal paths and enforces arrow stems", () => {
    const sections = [
      {
        id: "s0",
        startPoint: { x: 0, y: 0 },
        endPoint: { x: 100, y: 100 },
        bendPoints: [{ x: 100, y: 0 }],
      },
    ];
    expect(elkSectionsToPoints(sections)).toEqual([
      [0, 0],
      [100, 0],
      [100, 100],
    ]);
    const path = elkSectionsToRoundedPath(sections, 6);
    expect(path).toBe("M 0 0 L 94 0 Q 100 0 100 6 L 100 100");
    expect(pointsToRoundedPath([[0, 0], [100, 0], [100, 100]], 6)).toBe(path);

    const endThree = enforceMinArrowStem([[0, 0], [0, 100], [20, 100]], 16, { start: false, end: true });
    expect(endThree[endThree.length - 1][0] - endThree[endThree.length - 2][0]).toBeGreaterThanOrEqual(16);
    expect(endThree[0]).toEqual([0, 0]);
    const endFour = enforceMinArrowStem([[0, 0], [0, 100], [20, 100], [20, 104]], 16, { start: false, end: true });
    expect(endFour[endFour.length - 1][1] - endFour[endFour.length - 2][1]).toBeGreaterThanOrEqual(16);
    const startOnly = enforceMinArrowStem([[0, 0], [4, 0], [4, 100], [100, 100]], 16, { start: true, end: false });
    expect(startOnly[1][0] - startOnly[0][0]).toBeGreaterThanOrEqual(16);
    expect(startOnly[startOnly.length - 1]).toEqual([100, 100]);
  });
});
