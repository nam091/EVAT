import { describe, expect, it } from "vitest";

import { adEdgeKey, adNodeLayer, buildAdSubgraph } from "./adSubgraph";
import type { AdAttackPath, AdChokePoint, AdGraph, AdPrincipal } from "./types";

function principal(overrides: Partial<AdPrincipal> & Pick<AdPrincipal, "object_id" | "kind" | "name">): AdPrincipal {
  return {
    domain: "corp.local",
    enabled: true,
    is_tier0: false,
    properties: {},
    ...overrides,
  };
}

describe("AD subgraph and cluster leaf collapse", () => {
  it("keeps attack paths and choke points and collapses >5 leaf neighbors", () => {
    const nodes: AdPrincipal[] = [
      principal({ object_id: "u1", kind: "USER", name: "entry.user" }),
      principal({ object_id: "g1", kind: "GROUP", name: "Ops", is_tier0: true, properties: { admin_count: true } }),
      principal({ object_id: "dc1", kind: "COMPUTER", name: "DC-PRIMARY", is_tier0: true, properties: { is_dc: true } }),
      ...Array.from({ length: 7 }, (_, index) =>
        principal({ object_id: `leaf-u${index}`, kind: "USER", name: `leaf.user${index}` }),
      ),
      ...Array.from({ length: 6 }, (_, index) =>
        principal({ object_id: `leaf-c${index}`, kind: "COMPUTER", name: `WS-${index}` }),
      ),
    ];
    const edges = [
      { source_object_id: "u1", target_object_id: "g1", edge_type: "GenericAll", is_acl: true },
      { source_object_id: "g1", target_object_id: "dc1", edge_type: "AdminTo", is_acl: false },
      ...Array.from({ length: 7 }, (_, index) => ({
        source_object_id: `leaf-u${index}`,
        target_object_id: "g1",
        edge_type: "MemberOf",
        is_acl: false,
      })),
      ...Array.from({ length: 6 }, (_, index) => ({
        source_object_id: "dc1",
        target_object_id: `leaf-c${index}`,
        edge_type: "Contains",
        is_acl: false,
      })),
    ];
    const graph: AdGraph = { nodes, edges };
    const paths: AdAttackPath[] = [
      {
        id: "u1->dc1",
        entry_object_id: "u1",
        entry_name: "entry.user",
        target_object_id: "dc1",
        target_name: "DC-PRIMARY",
        length: 2,
        nodes: ["u1", "g1", "dc1"],
        steps: [
          { index: 0, source_object_id: "u1", target_object_id: "g1", edge_type: "GenericAll", is_acl: true, status: "EXPLOITED", blocked_by: [], detected_by: [] },
          { index: 1, source_object_id: "g1", target_object_id: "dc1", edge_type: "AdminTo", is_acl: false, status: "EXPLOITED", blocked_by: [], detected_by: [] },
        ],
        status: "EXPLOITED",
        blocked: false,
        blocked_at_step: null,
        blocked_by: [],
        detection_status: "NONE",
        alerted: false,
      },
    ];
    const chokePoints: AdChokePoint[] = [
      { kind: "NODE", object_id: "g1", name: "Ops", path_count: 1, path_ids: ["u1->dc1"] },
    ];
    const subgraph = buildAdSubgraph(graph, paths, chokePoints);
    expect(subgraph.criticalNodeIds.has("u1")).toBe(true);
    expect(subgraph.criticalNodeIds.has("g1")).toBe(true);
    expect(subgraph.criticalNodeIds.has("dc1")).toBe(true);
    expect(subgraph.clusters).toHaveLength(2);
    const userCluster = subgraph.clusters.find((cluster) => cluster.cluster.memberKind === "USER");
    const computerCluster = subgraph.clusters.find((cluster) => cluster.cluster.memberKind === "COMPUTER");
    expect(userCluster?.name).toBe("+7 Users · MemberOf");
    expect(computerCluster?.name).toBe("+6 Computers · Contains");
    expect(subgraph.nodes.some((node) => node.object_id === "leaf-u0")).toBe(false);
    expect(subgraph.edges.find((edge) => edge.key === adEdgeKey(edges[0]))?.status).toBe("EXPLOITED");

    const expanded = buildAdSubgraph(graph, paths, chokePoints, new Set([userCluster!.object_id]));
    expect(expanded.nodes.some((node) => node.object_id === "leaf-u0")).toBe(true);
    expect(expanded.clusters).toHaveLength(1);
  });

  it("assigns entry, lateral, and tier-0 layers left to right", () => {
    const nodes = [
      principal({ object_id: "u1", kind: "USER", name: "user" }),
      principal({ object_id: "g1", kind: "GROUP", name: "group" }),
      principal({ object_id: "dc1", kind: "COMPUTER", name: "dc", is_tier0: true }),
    ];
    const byId = new Map(nodes.map((node) => [node.object_id, node]));
    expect(adNodeLayer(nodes[0], byId)).toBe(0);
    expect(adNodeLayer(nodes[1], byId)).toBe(1);
    expect(adNodeLayer(nodes[2], byId)).toBe(2);
  });

  it("clusters critical leaf entry users and noncritical fan-out computers by path status", () => {
    const nodes: AdPrincipal[] = [
      principal({ object_id: "g1", kind: "GROUP", name: "Ops", is_tier0: true }),
      principal({ object_id: "dc1", kind: "COMPUTER", name: "DC-PRIMARY", is_tier0: true, properties: { is_dc: true } }),
      principal({ object_id: "domain1", kind: "DOMAIN", name: "corp.local", is_tier0: true, properties: { high_value: true } }),
      ...Array.from({ length: 6 }, (_, index) =>
        principal({ object_id: `entry-${index}`, kind: "USER", name: `entry.user${index}` }),
      ),
      ...Array.from({ length: 6 }, (_, index) =>
        principal({ object_id: `member-${index}`, kind: "USER", name: `member.user${index}` }),
      ),
      ...Array.from({ length: 6 }, (_, index) =>
        principal({ object_id: `host-${index}`, kind: "COMPUTER", name: `HOST-${index}` }),
      ),
    ];
    const edges = [
      { source_object_id: "g1", target_object_id: "dc1", edge_type: "AdminTo", is_acl: false },
      ...Array.from({ length: 6 }, (_, index) => ({
        source_object_id: `entry-${index}`,
        target_object_id: "g1",
        edge_type: "MemberOf",
        is_acl: false,
      })),
      ...Array.from({ length: 6 }, (_, index) => ({
        source_object_id: `member-${index}`,
        target_object_id: "g1",
        edge_type: "MemberOf",
        is_acl: false,
      })),
      ...Array.from({ length: 6 }, (_, index) => ({
        source_object_id: "domain1",
        target_object_id: `host-${index}`,
        edge_type: "Contains",
        is_acl: false,
      })),
    ];
    const paths: AdAttackPath[] = Array.from({ length: 6 }, (_, index) => ({
      id: `entry-${index}->dc1`,
      entry_object_id: `entry-${index}`,
      entry_name: `entry.user${index}`,
      target_object_id: "dc1",
      target_name: "DC-PRIMARY",
      length: 2,
      nodes: [`entry-${index}`, "g1", "dc1"],
      steps: [
        { index: 0, source_object_id: `entry-${index}`, target_object_id: "g1", edge_type: "MemberOf", is_acl: false, status: "EXPLOITED", blocked_by: [], detected_by: [] },
        { index: 1, source_object_id: "g1", target_object_id: "dc1", edge_type: "AdminTo", is_acl: false, status: "EXPLOITED", blocked_by: [], detected_by: [] },
      ],
      status: "EXPLOITED",
      blocked: false,
      blocked_at_step: null,
      blocked_by: [],
      detection_status: "NONE",
      alerted: false,
    }));
    const graph: AdGraph = { nodes, edges };
    const subgraph = buildAdSubgraph(graph, paths, []);
    expect(subgraph.criticalNodeIds.has("entry-0")).toBe(true);
    expect(subgraph.criticalEdgeKeys.has("entry-0->g1:MemberOf")).toBe(true);
    expect(subgraph.nodes.some((node) => node.object_id === "entry-0")).toBe(false);
    expect(subgraph.nodes.some((node) => node.object_id === "domain1")).toBe(true);
    const criticalCluster = subgraph.clusters.find((cluster) => cluster.cluster.pathStatus === "EXPLOITED");
    const nonCriticalCluster = subgraph.clusters.find(
      (cluster) => cluster.cluster.memberKind === "USER" && cluster.cluster.pathStatus === "NONE",
    );
    const computerCluster = subgraph.clusters.find((cluster) => cluster.cluster.memberKind === "COMPUTER");
    expect(criticalCluster?.name).toBe("+6 Users · MemberOf");
    expect(criticalCluster?.cluster.pathStatus).toBe("EXPLOITED");
    expect(nonCriticalCluster?.name).toBe("+6 Users · MemberOf");
    expect(nonCriticalCluster?.cluster.pathStatus).toBe("NONE");
    expect(computerCluster?.name).toBe("+6 Computers · Contains");
    expect(computerCluster?.cluster.pathStatus).toBe("NONE");
    expect(subgraph.edges.find((edge) => edge.key === criticalCluster?.object_id + "->g1:MemberOf")?.status).toBe("EXPLOITED");
    expect(subgraph.edges.find((edge) => edge.key === "domain1->" + computerCluster?.object_id + ":Contains")?.status).toBe("NONE");

    const expanded = buildAdSubgraph(graph, paths, [], new Set([criticalCluster!.object_id]));
    expect(expanded.nodes.some((node) => node.object_id === "entry-0")).toBe(true);
    expect(expanded.clusters).toHaveLength(2);
    expect(expanded.criticalNodeIds.has("entry-0")).toBe(true);
  });
});
