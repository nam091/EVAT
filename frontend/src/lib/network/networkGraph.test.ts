import { describe, expect, it } from "vitest";

import { measureAdaptiveNodeBox } from "../diagram/nodeText";
import { buildNetworkSubgraph, networkClusterLabel, networkEdgeKey, networkNodeLayer } from "./networkGraph";
import type { NetworkAttackPath, NetworkGraph, NetworkNode } from "./types";

function node(overrides: Partial<NetworkNode> & Pick<NetworkNode, "node_key" | "name" | "node_type">): NetworkNode {
  return {
    vendor: "CISCO",
    zone_tier: "USER_LAN",
    is_entry: false,
    is_crown_jewel: false,
    properties: {},
    ...overrides,
  };
}

function path(overrides: Partial<NetworkAttackPath> = {}): NetworkAttackPath {
  return {
    id: "wan->srv",
    entry_key: "wan",
    entry_name: "WAN Edge",
    target_key: "srv",
    target_name: "core-db",
    length: 3,
    nodes: ["wan", "fw", "core", "srv"],
    steps: [
      { index: 0, source_key: "wan", target_key: "fw", edge_type: "CONNECTED_TO", status: "EXPLOITED", blocked_by: [], detected_by: [] },
      { index: 1, source_key: "fw", target_key: "core", edge_type: "PERMITS_TRAFFIC", status: "EXPLOITED", blocked_by: [], detected_by: [] },
      { index: 2, source_key: "core", target_key: "srv", edge_type: "CONNECTED_TO", status: "EXPLOITED", blocked_by: [], detected_by: [] },
    ],
    status: "EXPLOITED",
    blocked: false,
    blocked_at_step: null,
    blocked_by: [],
    detection_status: "NONE",
    detected_by: [],
    alerted: false,
    ...overrides,
  };
}

function buildGraph(): NetworkGraph {
  const leaves = Array.from({ length: 6 }, (_, index) =>
    node({ node_key: `leaf${index}`, name: `access-sw-${index}`, node_type: "ACCESS_SWITCH", zone_tier: "USER_LAN" }),
  );
  return {
    nodes: [
      node({ node_key: "wan", name: "WAN Edge", node_type: "WAN_INTERNET", zone_tier: "WAN", is_entry: true }),
      node({ node_key: "fw", name: "fw-1", node_type: "FIREWALL", zone_tier: "WAN", vendor: "FORTINET", properties: { legacy_mgmt: ["telnet"] } }),
      node({ node_key: "core", name: "core-1", node_type: "CORE_SWITCH", zone_tier: "SERVER_LAN" }),
      node({ node_key: "srv", name: "core-db", node_type: "SERVER_ZONE", zone_tier: "SERVER_LAN", is_crown_jewel: true }),
      ...leaves,
    ],
    links: [
      { source_key: "wan", target_key: "fw", edge_type: "CONNECTED_TO" },
      { source_key: "fw", target_key: "core", edge_type: "PERMITS_TRAFFIC", properties: { any_source: true, any_destination: true } },
      { source_key: "core", target_key: "srv", edge_type: "CONNECTED_TO" },
      ...leaves.map((leaf) => ({ source_key: "core", target_key: leaf.node_key, edge_type: "CONNECTED_TO" })),
    ],
  };
}

describe("Network subgraph adaptive clustering", () => {
  it("collapses >5 non-critical neighbors by anchor, direction, edge, node type and path status", () => {
    const graph = buildGraph();
    const paths = [path()];
    const subgraph = buildNetworkSubgraph(graph, paths, [
      { kind: "NODE", node_key: "fw", name: "fw-1", path_count: 1, path_ids: ["wan->srv"] },
    ]);
    expect(subgraph.criticalNodeIds.has("wan")).toBe(true);
    expect(subgraph.criticalNodeIds.has("fw")).toBe(true);
    expect(subgraph.criticalNodeIds.has("core")).toBe(true);
    expect(subgraph.criticalNodeIds.has("srv")).toBe(true);
    expect(subgraph.clusters).toHaveLength(1);
    const cluster = subgraph.clusters[0];
    expect(cluster.name).toBe("+6 Access Switches · CONNECTED_TO");
    expect(cluster.cluster?.anchorId).toBe("core");
    expect(cluster.cluster?.direction).toBe("out");
    expect(cluster.cluster?.edgeType).toBe("CONNECTED_TO");
    expect(cluster.cluster?.memberNodeType).toBe("ACCESS_SWITCH");
    expect(cluster.cluster?.pathStatus).toBe("NONE");
    expect(cluster.cluster?.id).toContain("core|out|CONNECTED_TO|ACCESS_SWITCH|NONE");
    expect(subgraph.nodes.some((item) => item.node_key === "leaf0")).toBe(false);
    expect(subgraph.nodes.some((item) => item.node_key === "core")).toBe(true);
    expect(subgraph.edges.find((edge) => edge.key === networkEdgeKey(graph.links[0]))?.status).toBe("EXPLOITED");
    expect(subgraph.nodes.find((item) => item.node_key === "fw")?.properties._any_any).toBe(true);
    expect(subgraph.nodes.find((item) => item.node_key === "fw")?.properties._legacy).toBe(true);

    const expanded = buildNetworkSubgraph(graph, paths, [], new Set([cluster.cluster!.id]));
    expect(expanded.nodes.some((item) => item.node_key === "leaf0")).toBe(true);
    expect(expanded.clusters).toHaveLength(0);
    expect(expanded.edges.some((edge) => edge.key === "core->leaf0:CONNECTED_TO")).toBe(true);
  });

  it("assigns WAN, intermediate and server/mgmt layers and formats cluster labels", () => {
    const graph = buildGraph();
    const byKey = new Map(graph.nodes.map((item) => [item.node_key, { ...item, kind: item.node_type }]));
    expect(networkNodeLayer(byKey.get("wan")!, byKey)).toBe(0);
    expect(networkNodeLayer(byKey.get("fw")!, byKey)).toBe(0);
    expect(networkNodeLayer(byKey.get("leaf0")!, byKey)).toBe(1);
    expect(networkNodeLayer(byKey.get("core")!, byKey)).toBe(2);
    expect(networkNodeLayer(byKey.get("srv")!, byKey)).toBe(2);
    expect(networkClusterLabel("ACCESS_SWITCH", 6, "CONNECTED_TO")).toBe("+6 Access Switches · CONNECTED_TO");
    expect(networkClusterLabel("UNKNOWN_TYPE", 2)).toBe("+2 Nodes");
  });

  it("measures network nodes with >=15.5px title, >=18px padding and nowrap badges", () => {
    const box = measureAdaptiveNodeBox(
      {
        name: "wan-1-firewall",
        kind: "FIREWALL",
        provider: "FORTINET",
        category: "FIREWALL",
        resource_type: "FIREWALL",
        is_public: true,
        is_crown_jewel: true,
        properties: {
          _zone_tier: "WAN",
          _vlan_id: 120,
          _legacy: true,
          _any_any: true,
          _weak_vpn: true,
        },
      },
      { paddingX: 18, paddingY: 18 },
    );
    expect(box.titleFontSize).toBeGreaterThanOrEqual(15.5);
    expect(box.paddingX).toBeGreaterThanOrEqual(18);
    expect(box.paddingY).toBeGreaterThanOrEqual(18);
    expect(box.badgeWhiteSpace).toBe("nowrap");
    expect(box.badges).toEqual(["FortiGate", "VLAN 120", "Public/WAN", "Crown", "Telnet/Legacy", "Any-Any", "Weak VPN"]);
    expect(box.metaLabel).toBe("Firewall");
  });
});
