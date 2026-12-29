import type { AdAttackPath, AdChokePoint, AdGraph, AdPrincipal, AdPrincipalKind, AdRelation } from "./types";

export type AdPathStatus = "EXPLOITED" | "BLOCKED" | "NONE";

export interface AdClusterNode {
  object_id: string;
  kind: "CLUSTER";
  name: string;
  domain: string;
  enabled: boolean;
  is_tier0: boolean;
  properties: Record<string, unknown>;
  linked_asset_id?: string | null;
  cluster: {
    id: string;
    criticalId: string;
    direction: "in" | "out";
    edgeType: string;
    memberKind: AdPrincipalKind;
    memberIds: string[];
    count: number;
    pathStatus: AdPathStatus;
  };
}

export type AdGraphNode = AdPrincipal | AdClusterNode;

export interface AdSubgraphEdge extends AdRelation {
  key: string;
  status: "EXPLOITED" | "BLOCKED" | "NONE";
  detected: boolean;
}

export interface AdSubgraph {
  nodes: AdGraphNode[];
  edges: AdSubgraphEdge[];
  clusters: AdClusterNode[];
  criticalNodeIds: Set<string>;
  criticalEdgeKeys: Set<string>;
}

export function adEdgeKey(edge: Pick<AdRelation, "source_object_id" | "target_object_id" | "edge_type">): string {
  return `${edge.source_object_id}->${edge.target_object_id}:${edge.edge_type}`;
}

const KIND_PLURAL: Record<AdPrincipalKind, string> = {
  USER: "Users",
  GROUP: "Groups",
  COMPUTER: "Computers",
  GPO: "GPOs",
  OU: "OUs",
  DOMAIN: "Domains",
};

export function clusterLabel(kind: AdPrincipalKind, count: number, edgeType?: string): string {
  const base = `+${count} ${KIND_PLURAL[kind] ?? "Objects"}`;
  return edgeType ? `${base} · ${edgeType}` : base;
}

interface LeafGroup {
  anchorId: string;
  anchorPriority: number;
  direction: "in" | "out";
  edgeType: string;
  memberKind: AdPrincipalKind;
  pathStatus: AdPathStatus;
  members: AdPrincipal[];
  edges: AdRelation[];
}

export function buildAdSubgraph(
  graph: AdGraph,
  paths: AdAttackPath[],
  chokePoints: AdChokePoint[],
  expandedClusters: Set<string> = new Set(),
): AdSubgraph {
  const nodeById = new Map(graph.nodes.map((node) => [node.object_id, node]));
  const edgeByKey = new Map(graph.edges.map((edge) => [adEdgeKey(edge), edge]));
  const criticalNodeIds = new Set<string>();
  const criticalEdgeKeys = new Set<string>();
  const edgeStatus = new Map<string, "EXPLOITED" | "BLOCKED">();
  const edgeDetected = new Map<string, boolean>();
  const nodePathStatus = new Map<string, AdPathStatus>();

  for (const path of paths) {
    for (const nodeId of path.nodes) {
      if (nodeById.has(nodeId)) criticalNodeIds.add(nodeId);
      if (!nodeById.has(nodeId)) continue;
      if (path.status === "EXPLOITED") nodePathStatus.set(nodeId, "EXPLOITED");
      else if (nodePathStatus.get(nodeId) !== "EXPLOITED") nodePathStatus.set(nodeId, "BLOCKED");
    }
    for (const step of path.steps) {
      const key = adEdgeKey(step);
      if (!edgeByKey.has(key)) continue;
      criticalEdgeKeys.add(key);
      const current = edgeStatus.get(key);
      if (path.status === "EXPLOITED") edgeStatus.set(key, "EXPLOITED");
      else if (current !== "EXPLOITED") edgeStatus.set(key, "BLOCKED");
      if (path.detection_status === "DETECTED") edgeDetected.set(key, true);
    }
  }
  for (const point of chokePoints) {
    if (point.kind === "NODE" && point.object_id && nodeById.has(point.object_id)) {
      criticalNodeIds.add(point.object_id);
    }
    if (point.kind === "EDGE" && point.source_object_id && point.target_object_id && point.edge_type) {
      const key = adEdgeKey({
        source_object_id: point.source_object_id,
        target_object_id: point.target_object_id,
        edge_type: point.edge_type,
      });
      if (edgeByKey.has(key)) {
        criticalEdgeKeys.add(key);
        criticalNodeIds.add(point.source_object_id);
        criticalNodeIds.add(point.target_object_id);
      }
    }
  }

  const criticalDegree = new Map<string, number>();
  for (const key of criticalEdgeKeys) {
    const edge = edgeByKey.get(key);
    if (!edge) continue;
    criticalDegree.set(edge.source_object_id, (criticalDegree.get(edge.source_object_id) ?? 0) + 1);
    criticalDegree.set(edge.target_object_id, (criticalDegree.get(edge.target_object_id) ?? 0) + 1);
  }

  const isContextAnchor = (node: AdPrincipal): boolean =>
    !criticalNodeIds.has(node.object_id) && (node.is_tier0 || node.properties?.high_value === true);

  const criticalEdgeCount = new Map<string, number>();
  const contextEdgeCount = new Map<string, number>();
  for (const edge of graph.edges) {
    const sourceCritical = criticalNodeIds.has(edge.source_object_id);
    const targetCritical = criticalNodeIds.has(edge.target_object_id);
    if (sourceCritical !== targetCritical) {
      const leafId = sourceCritical ? edge.target_object_id : edge.source_object_id;
      criticalEdgeCount.set(leafId, (criticalEdgeCount.get(leafId) ?? 0) + 1);
    } else if (!sourceCritical && !targetCritical) {
      const source = nodeById.get(edge.source_object_id);
      const target = nodeById.get(edge.target_object_id);
      if (source && isContextAnchor(source)) {
        contextEdgeCount.set(edge.target_object_id, (contextEdgeCount.get(edge.target_object_id) ?? 0) + 1);
      }
      if (target && isContextAnchor(target)) {
        contextEdgeCount.set(edge.source_object_id, (contextEdgeCount.get(edge.source_object_id) ?? 0) + 1);
      }
    }
  }

  const candidateByLeaf = new Map<
    string,
    { anchorId: string; anchorPriority: number; direction: "in" | "out"; edge: AdRelation }
  >();
  const considerCandidate = (
    leafId: string,
    anchorId: string,
    anchorPriority: number,
    direction: "in" | "out",
    edge: AdRelation,
  ) => {
    const current = candidateByLeaf.get(leafId);
    if (current && current.anchorPriority <= anchorPriority) return;
    candidateByLeaf.set(leafId, { anchorId, anchorPriority, direction, edge });
  };

  for (const edge of graph.edges) {
    const key = adEdgeKey(edge);
    const sourceCritical = criticalNodeIds.has(edge.source_object_id);
    const targetCritical = criticalNodeIds.has(edge.target_object_id);
    if (criticalEdgeKeys.has(key)) {
      const sourceDegree = criticalDegree.get(edge.source_object_id) ?? 0;
      const targetDegree = criticalDegree.get(edge.target_object_id) ?? 0;
      if (sourceDegree === 1 && targetDegree > 1) {
        considerCandidate(edge.source_object_id, edge.target_object_id, 0, "in", edge);
      } else if (targetDegree === 1 && sourceDegree > 1) {
        considerCandidate(edge.target_object_id, edge.source_object_id, 0, "out", edge);
      }
      continue;
    }
    if (sourceCritical !== targetCritical) {
      const leafId = sourceCritical ? edge.target_object_id : edge.source_object_id;
      if (criticalNodeIds.has(leafId)) continue;
      if ((criticalEdgeCount.get(leafId) ?? 0) !== 1) continue;
      const anchorId = sourceCritical ? edge.source_object_id : edge.target_object_id;
      considerCandidate(leafId, anchorId, 0, sourceCritical ? "out" : "in", edge);
      continue;
    }
    if (sourceCritical && targetCritical) continue;
    const source = nodeById.get(edge.source_object_id);
    const target = nodeById.get(edge.target_object_id);
    if (!source || !target) continue;
    if (isContextAnchor(source) && (contextEdgeCount.get(target.object_id) ?? 0) === 1) {
      considerCandidate(target.object_id, source.object_id, 1, "out", edge);
    }
    if (isContextAnchor(target) && (contextEdgeCount.get(source.object_id) ?? 0) === 1) {
      considerCandidate(source.object_id, target.object_id, 1, "in", edge);
    }
  }

  const leafGroups = new Map<string, LeafGroup>();
  for (const [leafId, candidate] of [...candidateByLeaf.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const leaf = nodeById.get(leafId);
    if (!leaf) continue;
    const pathStatus = nodePathStatus.get(leafId) ?? "NONE";
    const groupKey = `${candidate.anchorId}|${candidate.direction}|${candidate.edge.edge_type}|${leaf.kind}|${pathStatus}`;
    const group = leafGroups.get(groupKey) ?? {
      anchorId: candidate.anchorId,
      anchorPriority: candidate.anchorPriority,
      direction: candidate.direction,
      edgeType: candidate.edge.edge_type,
      memberKind: leaf.kind,
      pathStatus,
      members: [],
      edges: [],
    };
    group.members.push(leaf);
    group.edges.push(candidate.edge);
    leafGroups.set(groupKey, group);
  }

  const nodes = new Map<string, AdGraphNode>();
  const edges = new Map<string, AdSubgraphEdge>();
  const clusters: AdClusterNode[] = [];
  const addNode = (node: AdGraphNode) => nodes.set(node.object_id, node);
  const addEdge = (
    edge: AdRelation,
    statusOverride?: AdSubgraphEdge["status"],
    detectedOverride?: boolean,
  ) => {
    const key = adEdgeKey(edge);
    if (edges.has(key)) return;
    edges.set(key, {
      ...edge,
      key,
      status: statusOverride ?? edgeStatus.get(key) ?? "NONE",
      detected: detectedOverride ?? edgeDetected.get(key) ?? false,
    });
  };

  const clusteredCriticalIds = new Set<string>();
  const includedContextAnchors = new Set<string>();
  const collapsedGroups: { groupKey: string; group: LeafGroup; members: AdPrincipal[]; clusterId: string }[] = [];
  const individualGroups: { group: LeafGroup; members: AdPrincipal[] }[] = [];

  for (const [groupKey, group] of [...leafGroups.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const members = [...group.members].sort((a, b) => a.object_id.localeCompare(b.object_id));
    const clusterId = `cluster:${groupKey}`;
    if (members.length > 5) {
      if (group.anchorPriority === 1) includedContextAnchors.add(group.anchorId);
      if (expandedClusters.has(clusterId)) {
        individualGroups.push({ group, members });
      } else {
        collapsedGroups.push({ groupKey, group, members, clusterId });
        if (group.anchorPriority === 0) {
          for (const member of members) clusteredCriticalIds.add(member.object_id);
        }
      }
    } else if (group.anchorPriority === 0) {
      individualGroups.push({ group, members });
    }
  }

  for (const nodeId of [...criticalNodeIds].sort()) {
    if (clusteredCriticalIds.has(nodeId)) continue;
    const node = nodeById.get(nodeId);
    if (node) addNode(node);
  }
  for (const anchorId of [...includedContextAnchors].sort()) {
    const node = nodeById.get(anchorId);
    if (node) addNode(node);
  }

  for (const { group, members } of individualGroups) {
    for (const member of members) {
      addNode(member);
      const edge = group.edges.find((item) =>
        group.direction === "out" ? item.target_object_id === member.object_id : item.source_object_id === member.object_id,
      );
      if (edge) addEdge(edge);
    }
  }

  for (const { group, members, clusterId } of collapsedGroups) {
    const cluster: AdClusterNode = {
      object_id: clusterId,
      kind: "CLUSTER",
      name: clusterLabel(group.memberKind, members.length, group.edgeType),
      domain: "",
      enabled: true,
      is_tier0: false,
      properties: {
        cluster: true,
        member_kind: group.memberKind,
        member_ids: members.map((item) => item.object_id),
        count: members.length,
        edge_type: group.edgeType,
        direction: group.direction,
        path_status: group.pathStatus,
      },
      cluster: {
        id: clusterId,
        criticalId: group.anchorId,
        direction: group.direction,
        edgeType: group.edgeType,
        memberKind: group.memberKind,
        memberIds: members.map((item) => item.object_id),
        count: members.length,
        pathStatus: group.pathStatus,
      },
    };
    addNode(cluster);
    clusters.push(cluster);
    const memberEdgeStatuses = group.edges.map((edge) => edgeStatus.get(adEdgeKey(edge)) ?? "NONE");
    const clusterStatus = memberEdgeStatuses.includes("EXPLOITED")
      ? "EXPLOITED"
      : memberEdgeStatuses.includes("BLOCKED")
        ? "BLOCKED"
        : "NONE";
    const clusterDetected = group.edges.some((edge) => edgeDetected.get(adEdgeKey(edge)) === true);
    addEdge(
      {
        source_object_id: group.direction === "out" ? group.anchorId : clusterId,
        target_object_id: group.direction === "out" ? clusterId : group.anchorId,
        edge_type: group.edgeType,
        is_acl: group.edges[0]?.is_acl ?? false,
        properties: { cluster: true, member_ids: members.map((item) => item.object_id) },
      },
      clusterStatus,
      clusterDetected,
    );
  }

  for (const key of [...criticalEdgeKeys].sort()) {
    const edge = edgeByKey.get(key);
    if (!edge) continue;
    if (nodes.has(edge.source_object_id) && nodes.has(edge.target_object_id)) addEdge(edge);
  }
  for (const edge of graph.edges) {
    if (!nodes.has(edge.source_object_id) || !nodes.has(edge.target_object_id)) continue;
    const source = nodeById.get(edge.source_object_id);
    const target = nodeById.get(edge.target_object_id);
    if (!source || !target) continue;
    const anchorEndpoint =
      criticalNodeIds.has(source.object_id) ||
      criticalNodeIds.has(target.object_id) ||
      isContextAnchor(source) ||
      isContextAnchor(target);
    if (anchorEndpoint) addEdge(edge);
  }

  clusters.sort((a, b) => a.cluster.count - b.cluster.count || a.object_id.localeCompare(b.object_id));

  return {
    nodes: [...nodes.values()].sort((a, b) => a.object_id.localeCompare(b.object_id)),
    edges: [...edges.values()].sort((a, b) => a.key.localeCompare(b.key)),
    clusters,
    criticalNodeIds,
    criticalEdgeKeys,
  };
}

export function adNodeLayer(node: AdGraphNode, nodeById: Map<string, AdGraphNode>): number {
  if (node.kind === "CLUSTER") {
    const critical = nodeById.get(node.cluster.criticalId);
    const base = critical ? adNodeLayer(critical, nodeById) : 1;
    if (node.cluster.direction === "out") return Math.min(2, base + 1);
    return Math.max(0, base - 1);
  }
  if (node.is_tier0 || node.kind === "DOMAIN") return 2;
  if (node.kind === "USER") {
    if (node.properties?.lateral === true) return 1;
    return 0;
  }
  return 1;
}
