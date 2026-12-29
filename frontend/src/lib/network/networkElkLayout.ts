import type { ElkExtendedEdge, ElkNode, ElkPort } from "elkjs/lib/elk-api";

import { computeGraphBounds, resolveEdgeLabelPositions } from "../diagram/elkGeometry";
import { measureAdaptiveNodeBox } from "../diagram/nodeText";
import { estimateLabelWidth } from "../diagram/themeTokens";
import { runElkLayout } from "../diagram/topology/elkLayout";
import { elkSectionsToPoints, enforceMinArrowStem, pointsToRoundedPath } from "../diagram/topology/elkRouting";
import { networkNodeLayer, type NetworkGraphNode, type NetworkSubgraphEdge } from "./networkGraph";

const MIN_ARROW_STEM = 16;
const NETWORK_NODE_PADDING = 18;

export interface NetworkLayoutNode {
  node_key: string;
  kind: string;
  name: string;
  vendor: string;
  node_type: string;
  zone_tier: string;
  cidr?: string | null;
  vlan_id?: number | null;
  x: number;
  y: number;
  width: number;
  height: number;
  layer: number;
  is_entry: boolean;
  is_crown_jewel: boolean;
  properties: Record<string, unknown>;
  cluster?: NetworkGraphNode["cluster"];
}

export interface NetworkLayoutEdge {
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
  status: NetworkSubgraphEdge["status"];
  detected: boolean;
}

export interface NetworkLayoutResult {
  width: number;
  height: number;
  nodes: Map<string, NetworkLayoutNode>;
  edges: NetworkLayoutEdge[];
  elapsedMs: number;
}

function adaptiveInput(node: NetworkGraphNode) {
  return {
    name: node.name,
    kind: node.kind,
    provider: node.vendor,
    category: node.node_type,
    resource_type: node.node_type,
    is_public: node.zone_tier === "WAN" || node.node_type === "WAN_INTERNET",
    is_crown_jewel: node.is_crown_jewel,
    properties: {
      ...(node.properties ?? {}),
      _node_type: node.node_type,
      _zone_tier: node.zone_tier,
      _vlan_id: node.vlan_id,
      _vendor: node.vendor,
      _is_entry: node.is_entry,
      _is_crown_jewel: node.is_crown_jewel,
    },
    cluster: node.cluster,
  };
}

function nodeSize(node: NetworkGraphNode): { width: number; height: number } {
  const box = measureAdaptiveNodeBox(adaptiveInput(node), {
    paddingX: NETWORK_NODE_PADDING,
    paddingY: NETWORK_NODE_PADDING,
  });
  return { width: box.width, height: box.height };
}

export async function layoutNetworkGraph(nodes: NetworkGraphNode[], edges: NetworkSubgraphEdge[]): Promise<NetworkLayoutResult> {
  const nodeByKey = new Map(nodes.map((node) => [node.node_key, node]));
  const layers = new Map(nodes.map((node) => [node.node_key, networkNodeLayer(node, nodeByKey)]));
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
  const elkEdges: ElkExtendedEdge[] = [];
  edges.forEach((edge, index) => {
    const id = `network-edge-${index}`;
    elkEdges.push({
      id,
      sources: [addPort(edge.source_key, index, "out")],
      targets: [addPort(edge.target_key, index, "in")],
    });
  });
  const children: ElkNode[] = nodes.map((node) => {
    const size = nodeSize(node);
    return {
      id: node.node_key,
      width: size.width,
      height: size.height,
      layoutOptions: {
        "elk.partitioning.partition": String(layers.get(node.node_key) ?? 1),
        "elk.portConstraints": "FIXED_SIDE",
      },
      ports: portsByNode.get(node.node_key) ?? [],
    };
  });
  const graph: ElkNode = {
    id: "network-root",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "RIGHT",
      "elk.edgeRouting": "ORTHOGONAL",
      "elk.partitioning.activate": "true",
      "elk.padding": "[top=16,left=16,bottom=16,right=16]",
      "elk.spacing.nodeNode": "24",
      "elk.layered.spacing.nodeNodeBetweenLayers": "36",
      "elk.spacing.edgeNode": "18",
      "elk.layered.spacing.edgeNodeBetweenLayers": "20",
      "elk.spacing.edgeEdge": "10",
      "elk.layered.spacing.edgeEdgeBetweenLayers": "12",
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
  const layoutNodes = new Map<string, NetworkLayoutNode>();
  for (const child of root.children ?? []) {
    const source = nodeByKey.get(child.id);
    if (!source) continue;
    const size = nodeSize(source);
    layoutNodes.set(child.id, {
      node_key: source.node_key,
      kind: source.kind,
      name: source.name,
      vendor: source.vendor,
      node_type: source.node_type,
      zone_tier: source.zone_tier,
      cidr: source.cidr ?? null,
      vlan_id: source.vlan_id ?? null,
      x: child.x ?? 0,
      y: child.y ?? 0,
      width: child.width ?? size.width,
      height: child.height ?? size.height,
      layer: layers.get(source.node_key) ?? 1,
      is_entry: source.is_entry,
      is_crown_jewel: source.is_crown_jewel,
      properties: source.properties ?? {},
      cluster: source.kind === "CLUSTER" ? source.cluster : undefined,
    });
  }
  const elkEdgeById = new Map((root.edges ?? []).map((edge) => [edge.id, edge]));
  const layoutEdges: NetworkLayoutEdge[] = [];
  edges.forEach((edge, index) => {
    const id = `network-edge-${index}`;
    const elkEdge = elkEdgeById.get(id);
    if (!elkEdge) return;
    const rawPoints = elkSectionsToPoints(elkEdge.sections);
    if (rawPoints.length < 2) return;
    const points = enforceMinArrowStem(rawPoints, MIN_ARROW_STEM, { start: false, end: true });
    layoutEdges.push({
      key: edge.key,
      sourceKey: edge.source_key,
      targetKey: edge.target_key,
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
