import type { ElkExtendedEdge, ElkNode, ElkPort } from "elkjs/lib/elk-api";

import { computeGraphBounds, resolveEdgeLabelPositions } from "../diagram/elkGeometry";
import { measureAdaptiveNodeBox } from "../diagram/nodeText";
import { estimateLabelWidth } from "../diagram/themeTokens";
import { runElkLayout } from "../diagram/topology/elkLayout";
import { elkSectionsToPoints, enforceMinArrowStem, pointsToRoundedPath } from "../diagram/topology/elkRouting";
import { adNodeLayer, type AdGraphNode, type AdSubgraphEdge } from "./adSubgraph";

const MIN_ARROW_STEM = 16;

export interface AdLayoutNode {
  object_id: string;
  kind: AdGraphNode["kind"];
  name: string;
  x: number;
  y: number;
  width: number;
  height: number;
  layer: number;
  is_tier0: boolean;
  properties: Record<string, unknown>;
  cluster?: Extract<AdGraphNode, { kind: "CLUSTER" }>["cluster"];
}

export interface AdLayoutEdge {
  key: string;
  sourceKey: string;
  targetKey: string;
  edgeType: string;
  label: string;
  points: [number, number][];
  roundedPath: string;
  labelX: number;
  labelY: number;
  labelWidth: number;
  labelHeight: number;
  status: AdSubgraphEdge["status"];
  detected: boolean;
  is_acl: boolean;
}

export interface AdLayoutResult {
  width: number;
  height: number;
  nodes: Map<string, AdLayoutNode>;
  edges: AdLayoutEdge[];
  elapsedMs: number;
}

function nodeSize(node: AdGraphNode): { width: number; height: number } {
  const box = measureAdaptiveNodeBox(node);
  return { width: box.width, height: box.height };
}

export async function layoutAdGraph(nodes: AdGraphNode[], edges: AdSubgraphEdge[]): Promise<AdLayoutResult> {
  const nodeById = new Map(nodes.map((node) => [node.object_id, node]));
  const layers = new Map(nodes.map((node) => [node.object_id, adNodeLayer(node, nodeById)]));
  const portsByNode = new Map<string, ElkPort[]>();
  const addPort = (nodeId: string, edgeIndex: number, side: "in" | "out") => {
    const portId = `${nodeId}::${edgeIndex}::${side}`;
    const list = portsByNode.get(nodeId) ?? [];
    list.push({
      id: portId,
      width: 0,
      height: 0,
      layoutOptions: { "elk.port.side": side === "out" ? "EAST" : "WEST" },
    });
    portsByNode.set(nodeId, list);
    return portId;
  };
  const edgeIds = new Map<string, string>();
  const elkEdges: ElkExtendedEdge[] = [];
  edges.forEach((edge, index) => {
    const id = `ad-edge-${index}`;
    edgeIds.set(id, edge.key);
    elkEdges.push({
      id,
      sources: [addPort(edge.source_object_id, index, "out")],
      targets: [addPort(edge.target_object_id, index, "in")],
    });
  });
  const children: ElkNode[] = nodes.map((node) => {
    const size = nodeSize(node);
    return {
      id: node.object_id,
      width: size.width,
      height: size.height,
      layoutOptions: {
        "elk.partitioning.partition": String(layers.get(node.object_id) ?? 1),
        "elk.portConstraints": "FIXED_SIDE",
      },
      ports: portsByNode.get(node.object_id) ?? [],
    };
  });
  const graph: ElkNode = {
    id: "ad-root",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "DOWN",
      "elk.edgeRouting": "ORTHOGONAL",
      "elk.partitioning.activate": "true",
      "elk.padding": "[top=24,left=24,bottom=24,right=24]",
      "elk.spacing.nodeNode": "28",
      "elk.layered.spacing.nodeNodeBetweenLayers": "50",
      "elk.spacing.edgeNode": "20",
      "elk.layered.spacing.edgeNodeBetweenLayers": "24",
      "elk.spacing.edgeEdge": "12",
      "elk.layered.spacing.edgeEdgeBetweenLayers": "14",
      "elk.spacing.portPort": "8",
      "elk.layered.unnecessaryBendpoints": "true",
      "elk.layered.nodePlacement.strategy": "NETWORK_SIMPLEX",
      "elk.layered.crossingMinimization.strategy": "LAYER_SWEEP",
      "elk.layered.considerModelOrder.strategy": "NODES_AND_EDGES",
    },
    children,
    edges: elkEdges,
  };
  const { root, elapsedMs } = await runElkLayout(graph);
  const layoutNodes = new Map<string, AdLayoutNode>();
  for (const child of root.children ?? []) {
    const source = nodeById.get(child.id);
    if (!source) continue;
    const size = nodeSize(source);
    layoutNodes.set(child.id, {
      object_id: source.object_id,
      kind: source.kind,
      name: source.name,
      x: child.x ?? 0,
      y: child.y ?? 0,
      width: child.width ?? size.width,
      height: child.height ?? size.height,
      layer: layers.get(source.object_id) ?? 1,
      is_tier0: source.is_tier0,
      properties: source.properties ?? {},
      cluster: source.kind === "CLUSTER" ? source.cluster : undefined,
    });
  }
  const elkEdgeById = new Map((root.edges ?? []).map((edge) => [edge.id, edge]));
  const layoutEdges: AdLayoutEdge[] = [];
  edges.forEach((edge, index) => {
    const id = `ad-edge-${index}`;
    const elkEdge = elkEdgeById.get(id);
    if (!elkEdge) return;
    const rawPoints = elkSectionsToPoints(elkEdge.sections);
    if (rawPoints.length < 2) return;
    const points = enforceMinArrowStem(rawPoints, MIN_ARROW_STEM, { start: false, end: true });
    layoutEdges.push({
      key: edge.key,
      sourceKey: edge.source_object_id,
      targetKey: edge.target_object_id,
      edgeType: edge.edge_type,
      label: edge.edge_type,
      points,
      roundedPath: pointsToRoundedPath(points, 6),
      labelX: (points[0][0] + points[points.length - 1][0]) / 2,
      labelY: (points[0][1] + points[points.length - 1][1]) / 2,
      labelWidth: Math.max(estimateLabelWidth(edge.edge_type), edge.edge_type.length * 6.4 + 18),
      labelHeight: 18,
      status: edge.status,
      detected: edge.detected,
      is_acl: edge.is_acl,
    });
  });
  const placements = resolveEdgeLabelPositions(
    layoutEdges.map((edge) => ({
      key: edge.key,
      label: edge.label,
      points: edge.points,
      labelWidth: edge.labelWidth,
      labelHeight: edge.labelHeight,
      status: edge.status,
      detected: edge.detected,
    })),
    [...layoutNodes.values()],
    {
      labelHeight: 18,
      gap: 6,
      bounds: { minX: 0, minY: 0, maxX: Math.max(root.width ?? 0, 320), maxY: Math.max(root.height ?? 0, 240) },
    },
  );
  layoutEdges.forEach((edge, index) => {
    const placement = placements[index];
    if (!placement) return;
    edge.labelX = placement.labelX;
    edge.labelY = placement.labelY;
    edge.labelWidth = placement.labelWidth;
    edge.labelHeight = placement.labelHeight;
  });
  const bounds = computeGraphBounds([...layoutNodes.values()], layoutEdges);
  const shiftX = bounds.minX < 0 ? -bounds.minX : 0;
  const shiftY = bounds.minY < 0 ? -bounds.minY : 0;
  if (shiftX > 0 || shiftY > 0) {
    for (const node of layoutNodes.values()) {
      node.x += shiftX;
      node.y += shiftY;
    }
    for (const edge of layoutEdges) {
      edge.points = edge.points.map(([x, y]) => [x + shiftX, y + shiftY] as [number, number]);
      edge.roundedPath = pointsToRoundedPath(edge.points, 6);
      edge.labelX += shiftX;
      edge.labelY += shiftY;
    }
  }
  const finalBounds = computeGraphBounds([...layoutNodes.values()], layoutEdges);
  return {
    width: Math.max(root.width ?? 0, finalBounds.maxX, 320),
    height: Math.max(root.height ?? 0, finalBounds.maxY, 240),
    nodes: layoutNodes,
    edges: layoutEdges,
    elapsedMs,
  };
}
