import { describe, expect, it } from "vitest";
import type { Boundary, GraphEdge, GraphNode } from "../types";
import { buildDiagramLayout } from "./layout";
import { fitToView } from "./elkGeometry";
import { measureTextWidth, truncateToWidth } from "./text";

function node(partial: Partial<GraphNode> & { id: string; label: string; trust_boundary: string }): GraphNode {
  return {
    key: partial.id,
    name: partial.label,
    kind: "PROCESS",
    layer: "NETWORK",
    role_tech: "Service",
    machine_segregation: "NONE",
    member_count: 1,
    member_keys: [partial.id],
    severity: "MEDIUM",
    residual_max_severity: "MEDIUM",
    original_max_severity: "MEDIUM",
    finding_count: 1,
    flags: [],
    outlier: false,
    outlier_reasons: [],
    is_crown_jewel: false,
    on_attack_path: false,
    is_cluster: false,
    ...partial,
  };
}

function edge(id: string, source: string, target: string, label: string, extra: Partial<GraphEdge> = {}): GraphEdge {
  return {
    id,
    key: id,
    edge_key: id,
    source,
    target,
    source_key: source,
    target_key: target,
    kind: "FLOW",
    layer: "NETWORK",
    label,
    protocol: "tcp",
    port: 443,
    provenance: "OBSERVED",
    status: "ACTIVE",
    is_boundary_crossing: false,
    has_tls: true,
    has_auth: true,
    count: 1,
    raw_edge_ids: [id],
    raw_edge_keys: [id],
    ...extra,
  };
}

describe("diagram layout", () => {
  const nodes = [
    node({ id: "n1", label: "Edge Gateway", trust_boundary: "Perimeter" }),
    node({ id: "n2", label: "Web Frontend", trust_boundary: "AppZone", layer: "APP_K8S" }),
    node({ id: "n3", label: "Order API", trust_boundary: "AppZone", layer: "APP_K8S" }),
    node({ id: "n4", label: "Primary Store", trust_boundary: "DataZone", severity: "HIGH" }),
    node({ id: "n5", label: "Worker Node", trust_boundary: "DataZone" }),
  ];
  const edges = [
    edge("e1", "n1", "n2", "HTTPS/443", { is_boundary_crossing: true }),
    edge("e2", "n2", "n3", "RPC/8080"),
    edge("e3", "n3", "n4", "SQL/5432", { is_boundary_crossing: true, provenance: "INFERRED" }),
    edge("e4", "n4", "n5", "Replication"),
  ];
  const boundaries: Boundary[] = [
    { name: "Perimeter", trust_boundary: "Perimeter", cluster_ids: ["n1"], layers: ["NETWORK"], cluster_count: 1, member_count: 1 },
    { name: "AppZone", trust_boundary: "AppZone", cluster_ids: ["n2", "n3"], layers: ["APP_K8S"], cluster_count: 2, member_count: 2 },
    { name: "DataZone", trust_boundary: "DataZone", cluster_ids: ["n4", "n5"], layers: ["NETWORK"], cluster_count: 2, member_count: 2 },
  ];

  it("produces finite frames, nodes and edges without overlaps", async () => {
    const layout = await buildDiagramLayout({ nodes, edges, boundaries });
    expect(layout.nodes).toHaveLength(5);
    expect(layout.frames).toHaveLength(3);
    expect(layout.edges).toHaveLength(4);
    expect(layout.width).toBeGreaterThan(0);
    expect(layout.height).toBeGreaterThan(0);

    const overlaps = (a: { x: number; y: number; width: number; height: number }, b: { x: number; y: number; width: number; height: number }) =>
      a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y;

    for (const frame of layout.frames) {
      expect(layout.bounds.minX).toBeLessThanOrEqual(frame.x);
      expect(layout.bounds.minY).toBeLessThanOrEqual(frame.y);
      expect(layout.bounds.maxX).toBeGreaterThanOrEqual(frame.x + frame.width);
      expect(layout.bounds.maxY).toBeGreaterThanOrEqual(frame.y + frame.height);
    }

    for (const layoutEdge of layout.edges) {
      const labelRect = {
        x: layoutEdge.labelX - layoutEdge.labelWidth / 2,
        y: layoutEdge.labelY - layoutEdge.labelHeight / 2,
        width: layoutEdge.labelWidth,
        height: layoutEdge.labelHeight,
      };
      for (const layoutNode of layout.nodes) {
        expect(overlaps(labelRect, layoutNode)).toBe(false);
      }
      const points = layoutEdge.points;
      const first = points[0];
      const second = points[1];
      const beforeLast = points[points.length - 2];
      const last = points[points.length - 1];
      expect(Math.hypot(second[0] - first[0], second[1] - first[1])).toBeGreaterThanOrEqual(15.5);
      expect(Math.hypot(last[0] - beforeLast[0], last[1] - beforeLast[1])).toBeGreaterThanOrEqual(15.5);
      for (let index = 0; index < points.length - 1; index += 1) {
        const [x1, y1] = points[index];
        const [x2, y2] = points[index + 1];
        expect(Math.abs(x1 - x2) < 0.01 || Math.abs(y1 - y2) < 0.01).toBe(true);
      }
    }
  });

  it("keeps fit-to-view zoom above 70% for a compact graph", async () => {
    const layout = await buildDiagramLayout({ nodes, edges, boundaries });
    const fit = fitToView(1364, 880, layout.bounds, { padding: 28, maxAutoZoom: 1 });
    expect(fit.scale).toBeGreaterThanOrEqual(0.7);
  });

  it("marks inferred flows in the display label", async () => {
    const layout = await buildDiagramLayout({ nodes, edges, boundaries });
    const inferred = layout.edges.find((item) => item.id === "e3");
    expect(inferred?.displayLabel).toContain("[Inferred]");
    const observed = layout.edges.find((item) => item.id === "e1");
    expect(observed?.displayLabel).toBe("HTTPS/443");
  });
});

describe("text measurement", () => {
  it("truncates to width with an ellipsis", () => {
    const full = "A very long component name that should be clipped";
    const truncated = truncateToWidth(full, 120, 12.5, true);
    expect(truncated.endsWith("…")).toBe(true);
    expect(measureTextWidth(truncated, 12.5, true)).toBeLessThanOrEqual(120);
    expect(truncateToWidth("Short", 200, 12.5, true)).toBe("Short");
  });
});
