import { describe, expect, it } from "vitest";

import { measureAdaptiveNodeBox } from "../diagram/nodeText";
import { buildCloudSubgraph, cloudEdgeKey, cloudNodeLayer } from "./cloudGraph";
import type { CloudAttackPath, CloudGraph, CloudResource } from "./types";

function resource(overrides: Partial<CloudResource> & Pick<CloudResource, "address" | "name" | "category">): CloudResource {
  return {
    provider: "AWS",
    resource_type: `aws_${overrides.category.toLowerCase()}`,
    is_public: false,
    is_crown_jewel: false,
    properties: {},
    ...overrides,
  };
}

describe("Cloud subgraph adaptive clustering", () => {
  it("collapses >5 non-critical neighbors by anchor, direction, edge, category and path status", () => {
    const leaves = Array.from({ length: 6 }, (_, index) =>
      resource({
        address: `aws_db_instance.leaf${index}`,
        name: `leaf-db-${index}`,
        category: "DATABASE",
        is_crown_jewel: true,
      }),
    );
    const nodes: CloudResource[] = [
      resource({ address: "INTERNET", name: "Internet", category: "NETWORK", is_public: true, properties: { _synthetic: true } }),
      resource({ address: "aws_security_group.edge", name: "edge-sg", category: "SECURITY", is_public: true }),
      resource({ address: "aws_db_instance.target", name: "target-db", category: "DATABASE", is_public: true, is_crown_jewel: true }),
      resource({ address: "azurerm_resource_group.shared", name: "shared-rg", category: "OTHER", provider: "AZURE" }),
      ...leaves,
    ];
    const edges = [
      { source_address: "INTERNET", target_address: "aws_security_group.edge", edge_type: "EXPOSES" },
      { source_address: "aws_security_group.edge", target_address: "aws_db_instance.target", edge_type: "ALLOWS_INGRESS" },
      ...leaves.map((leaf) => ({
        source_address: leaf.address,
        target_address: "azurerm_resource_group.shared",
        edge_type: "REFERENCES",
      })),
    ];
    const graph: CloudGraph = { nodes, edges };
    const paths: CloudAttackPath[] = [
      {
        id: "INTERNET->aws_db_instance.target",
        entry_address: "INTERNET",
        entry_name: "Internet",
        target_address: "aws_db_instance.target",
        target_name: "target-db",
        length: 2,
        nodes: ["INTERNET", "aws_security_group.edge", "aws_db_instance.target"],
        steps: [
          { index: 0, source_address: "INTERNET", target_address: "aws_security_group.edge", edge_type: "EXPOSES", status: "EXPLOITED", blocked_by: [], detected_by: [] },
          { index: 1, source_address: "aws_security_group.edge", target_address: "aws_db_instance.target", edge_type: "ALLOWS_INGRESS", status: "EXPLOITED", blocked_by: [], detected_by: [] },
        ],
        status: "EXPLOITED",
        blocked: false,
        blocked_at_step: null,
        blocked_by: [],
        detection_status: "NONE",
        alerted: false,
      },
    ];
    const subgraph = buildCloudSubgraph(graph, paths, [
      { kind: "NODE", address: "aws_security_group.edge", name: "edge-sg", path_count: 1, path_ids: [paths[0].id] },
    ]);
    expect(subgraph.criticalNodeIds.has("INTERNET")).toBe(true);
    expect(subgraph.criticalNodeIds.has("aws_security_group.edge")).toBe(true);
    expect(subgraph.criticalNodeIds.has("aws_db_instance.target")).toBe(true);
    expect(subgraph.clusters).toHaveLength(1);
    const cluster = subgraph.clusters[0];
    expect(cluster.name).toBe("+6 Databases · REFERENCES");
    expect(cluster.cluster?.anchorId).toBe("azurerm_resource_group.shared");
    expect(cluster.cluster?.direction).toBe("in");
    expect(cluster.cluster?.edgeType).toBe("REFERENCES");
    expect(cluster.cluster?.memberCategory).toBe("DATABASE");
    expect(cluster.cluster?.pathStatus).toBe("NONE");
    expect(cluster.cluster?.id).toContain("azurerm_resource_group.shared|in|REFERENCES|DATABASE|NONE");
    expect(subgraph.nodes.some((node) => node.address === "aws_db_instance.leaf0")).toBe(false);
    expect(subgraph.nodes.some((node) => node.address === "azurerm_resource_group.shared")).toBe(true);
    expect(subgraph.edges.find((edge) => edge.key === cloudEdgeKey(edges[0]))?.status).toBe("EXPLOITED");

    const expanded = buildCloudSubgraph(graph, paths, [], new Set([cluster.cluster!.id]));
    expect(expanded.nodes.some((node) => node.address === "aws_db_instance.leaf0")).toBe(true);
    expect(expanded.clusters).toHaveLength(0);
    expect(expanded.edges.some((edge) => edge.key === "aws_db_instance.leaf0->azurerm_resource_group.shared:REFERENCES")).toBe(true);
  });

  it("assigns entry, intermediate and data layers", () => {
    const nodes = [
      resource({ address: "INTERNET", name: "Internet", category: "NETWORK", properties: { _synthetic: true } }),
      resource({ address: "aws_instance.web", name: "web", category: "COMPUTE" }),
      resource({ address: "aws_db_instance.db", name: "db", category: "DATABASE", is_crown_jewel: true }),
    ];
    const byAddress = new Map(nodes.map((node) => [node.address, { ...node, kind: node.category }]));
    expect(cloudNodeLayer(byAddress.get("INTERNET")!, byAddress)).toBe(0);
    expect(cloudNodeLayer(byAddress.get("aws_instance.web")!, byAddress)).toBe(1);
    expect(cloudNodeLayer(byAddress.get("aws_db_instance.db")!, byAddress)).toBe(2);
  });

  it("measures cloud nodes with >=15.5px title, >=18px padding and nowrap badges", () => {
    const box = measureAdaptiveNodeBox(
      {
        name: "public-customer-database",
        kind: "DATABASE",
        provider: "AWS",
        is_public: true,
        is_crown_jewel: true,
        properties: { _has_inline_secret: true, _open_ingress: true, _iam_wildcard: true, _imdsv1: true },
      },
      { paddingX: 18, paddingY: 18 },
    );
    expect(box.titleFontSize).toBeGreaterThanOrEqual(15.5);
    expect(box.paddingX).toBeGreaterThanOrEqual(18);
    expect(box.paddingY).toBeGreaterThanOrEqual(18);
    expect(box.badgeWhiteSpace).toBe("nowrap");
    expect(box.badges).toEqual(["AWS", "Public", "Crown", "Secret", "Open SG", "Wildcard", "IMDSv1"]);
    expect(box.metaLabel).toBe("Database");
  });
});
