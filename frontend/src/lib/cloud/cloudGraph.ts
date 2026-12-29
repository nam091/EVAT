import type {
  CloudAttackPath,
  CloudChokePoint,
  CloudGraph,
  CloudRelation,
  CloudResource,
} from "./types";

export type CloudPathStatus = "EXPLOITED" | "BLOCKED" | "NONE";

export interface CloudClusterInfo {
  id: string;
  anchorId: string;
  direction: "in" | "out";
  edgeType: string;
  memberCategory: string;
  memberIds: string[];
  count: number;
  pathStatus: CloudPathStatus;
}

export interface CloudGraphNode {
  address: string;
  kind: string;
  name: string;
  provider: string;
  resource_type: string;
  category: string;
  is_public: boolean;
  is_crown_jewel: boolean;
  properties: Record<string, unknown>;
  linked_asset_id?: string | null;
  cluster?: CloudClusterInfo;
}

export interface CloudSubgraphEdge extends CloudRelation {
  key: string;
  status: "EXPLOITED" | "BLOCKED" | "NONE";
  detected: boolean;
}

export interface CloudSubgraph {
  nodes: CloudGraphNode[];
  edges: CloudSubgraphEdge[];
  clusters: CloudGraphNode[];
  criticalNodeIds: Set<string>;
  criticalEdgeKeys: Set<string>;
}

export function cloudEdgeKey(edge: Pick<CloudRelation, "source_address" | "target_address" | "edge_type">): string {
  return `${edge.source_address}->${edge.target_address}:${edge.edge_type}`;
}

const CATEGORY_PLURAL: Record<string, string> = {
  COMPUTE: "Compute",
  STORAGE: "Storage",
  DATABASE: "Databases",
  NETWORK: "Network",
  SECURITY: "Security",
  IAM: "IAM",
  LOGGING: "Logging",
  CONTAINER: "Containers",
  SERVERLESS: "Serverless",
  SECRET: "Secrets",
  KEY: "Keys",
  OTHER: "Resources",
  CLUSTER: "Clusters",
};

export function cloudClusterLabel(category: string, count: number, edgeType?: string): string {
  const base = `+${count} ${CATEGORY_PLURAL[category] ?? "Resources"}`;
  return edgeType ? `${base} · ${edgeType}` : base;
}

function toGraphNode(resource: CloudResource): CloudGraphNode {
  return {
    address: resource.address,
    kind: resource.category,
    name: resource.name,
    provider: resource.provider,
    resource_type: resource.resource_type,
    category: resource.category,
    is_public: resource.is_public,
    is_crown_jewel: resource.is_crown_jewel,
    properties: resource.properties ?? {},
    linked_asset_id: resource.linked_asset_id ?? null,
  };
}

interface MemberGroup {
  anchorId: string;
  anchorPriority: number;
  anchorDegree: number;
  direction: "in" | "out";
  edgeType: string;
  memberCategory: string;
  pathStatus: CloudPathStatus;
  members: CloudGraphNode[];
  edges: CloudRelation[];
}

export function buildCloudSubgraph(
  graph: CloudGraph,
  paths: CloudAttackPath[],
  chokePoints: CloudChokePoint[],
  expandedClusters: Set<string> = new Set(),
): CloudSubgraph {
  const nodeByAddress = new Map(graph.nodes.map((node) => [node.address, toGraphNode(node)]));
  const edgeByKey = new Map(graph.edges.map((edge) => [cloudEdgeKey(edge), edge]));
  const criticalNodeIds = new Set<string>();
  const criticalEdgeKeys = new Set<string>();
  const edgeStatus = new Map<string, "EXPLOITED" | "BLOCKED">();
  const edgeDetected = new Map<string, boolean>();
  const nodePathStatus = new Map<string, CloudPathStatus>();

  for (const path of paths) {
    for (const address of path.nodes) {
      if (!nodeByAddress.has(address)) continue;
      criticalNodeIds.add(address);
      if (path.status === "EXPLOITED") nodePathStatus.set(address, "EXPLOITED");
      else if (nodePathStatus.get(address) !== "EXPLOITED") nodePathStatus.set(address, "BLOCKED");
    }
    for (const step of path.steps) {
      const key = cloudEdgeKey(step);
      if (!edgeByKey.has(key)) continue;
      criticalEdgeKeys.add(key);
      const current = edgeStatus.get(key);
      if (path.status === "EXPLOITED") edgeStatus.set(key, "EXPLOITED");
      else if (current !== "EXPLOITED") edgeStatus.set(key, "BLOCKED");
      if (path.detection_status === "DETECTED") edgeDetected.set(key, true);
    }
  }
  for (const point of chokePoints) {
    if (point.kind === "NODE" && point.address && nodeByAddress.has(point.address)) {
      criticalNodeIds.add(point.address);
    }
    if (point.kind === "EDGE" && point.source_address && point.target_address && point.edge_type) {
      const key = cloudEdgeKey({
        source_address: point.source_address,
        target_address: point.target_address,
        edge_type: point.edge_type,
      });
      if (edgeByKey.has(key)) {
        criticalEdgeKeys.add(key);
        criticalNodeIds.add(point.source_address);
        criticalNodeIds.add(point.target_address);
      }
    }
  }

  const degree = new Map<string, number>();
  for (const edge of graph.edges) {
    degree.set(edge.source_address, (degree.get(edge.source_address) ?? 0) + 1);
    degree.set(edge.target_address, (degree.get(edge.target_address) ?? 0) + 1);
  }
  const isAnchor = (node: CloudGraphNode): boolean =>
    criticalNodeIds.has(node.address) || (degree.get(node.address) ?? 0) >= 6;
  const isEligibleMember = (node: CloudGraphNode): boolean =>
    !criticalNodeIds.has(node.address) &&
    !isAnchor(node) &&
    node.address !== "INTERNET" &&
    node.properties?._synthetic !== true;

  const candidateByMember = new Map<
    string,
    { anchorId: string; anchorPriority: number; anchorDegree: number; direction: "in" | "out"; edge: CloudRelation }
  >();
  const considerCandidate = (
    memberId: string,
    anchorId: string,
    anchorPriority: number,
    anchorDegree: number,
    direction: "in" | "out",
    edge: CloudRelation,
  ) => {
    const current = candidateByMember.get(memberId);
    if (current) {
      if (current.anchorPriority < anchorPriority) return;
      if (current.anchorPriority === anchorPriority && current.anchorDegree > anchorDegree) return;
      if (
        current.anchorPriority === anchorPriority &&
        current.anchorDegree === anchorDegree &&
        current.anchorId.localeCompare(anchorId) <= 0
      ) {
        return;
      }
    }
    candidateByMember.set(memberId, { anchorId, anchorPriority, anchorDegree, direction, edge });
  };

  for (const edge of graph.edges) {
    const source = nodeByAddress.get(edge.source_address);
    const target = nodeByAddress.get(edge.target_address);
    if (!source || !target) continue;
    if (isAnchor(source) && isEligibleMember(target)) {
      considerCandidate(
        target.address,
        source.address,
        criticalNodeIds.has(source.address) ? 0 : 1,
        degree.get(source.address) ?? 0,
        "out",
        edge,
      );
    }
    if (isAnchor(target) && isEligibleMember(source)) {
      considerCandidate(
        source.address,
        target.address,
        criticalNodeIds.has(target.address) ? 0 : 1,
        degree.get(target.address) ?? 0,
        "in",
        edge,
      );
    }
  }

  const groups = new Map<string, MemberGroup>();
  for (const [memberId, candidate] of [...candidateByMember.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const member = nodeByAddress.get(memberId);
    if (!member) continue;
    const pathStatus = nodePathStatus.get(memberId) ?? "NONE";
    const groupKey = `${candidate.anchorId}|${candidate.direction}|${candidate.edge.edge_type}|${member.category}|${pathStatus}`;
    const group = groups.get(groupKey) ?? {
      anchorId: candidate.anchorId,
      anchorPriority: candidate.anchorPriority,
      anchorDegree: candidate.anchorDegree,
      direction: candidate.direction,
      edgeType: candidate.edge.edge_type,
      memberCategory: member.category,
      pathStatus,
      members: [],
      edges: [],
    };
    group.members.push(member);
    group.edges.push(candidate.edge);
    groups.set(groupKey, group);
  }

  const nodes = new Map<string, CloudGraphNode>();
  const edges = new Map<string, CloudSubgraphEdge>();
  const clusters: CloudGraphNode[] = [];
  const addNode = (node: CloudGraphNode) => nodes.set(node.address, node);
  const addEdge = (
    edge: CloudRelation,
    statusOverride?: CloudSubgraphEdge["status"],
    detectedOverride?: boolean,
  ) => {
    const key = cloudEdgeKey(edge);
    if (edges.has(key)) return;
    edges.set(key, {
      ...edge,
      key,
      status: statusOverride ?? edgeStatus.get(key) ?? "NONE",
      detected: detectedOverride ?? edgeDetected.get(key) ?? false,
    });
  };

  const includedAnchors = new Set<string>();
  const individualGroups: { group: MemberGroup; members: CloudGraphNode[] }[] = [];
  const collapsedGroups: { groupKey: string; group: MemberGroup; members: CloudGraphNode[]; clusterId: string }[] = [];

  for (const [groupKey, group] of [...groups.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const members = [...group.members].sort((a, b) => a.address.localeCompare(b.address));
    const clusterId = `cluster:${groupKey}`;
    if (members.length > 5) {
      includedAnchors.add(group.anchorId);
      if (expandedClusters.has(clusterId)) {
        individualGroups.push({ group, members });
      } else {
        collapsedGroups.push({ groupKey, group, members, clusterId });
      }
    }
  }

  for (const address of [...criticalNodeIds].sort()) {
    const node = nodeByAddress.get(address);
    if (node) addNode(node);
  }
  for (const address of [...includedAnchors].sort()) {
    const node = nodeByAddress.get(address);
    if (node) addNode(node);
  }

  for (const { group, members } of individualGroups) {
    for (const member of members) {
      addNode(member);
      const edge = group.edges.find((item) =>
        group.direction === "out" ? item.target_address === member.address : item.source_address === member.address,
      );
      if (edge) addEdge(edge);
    }
  }

  for (const { group, members, clusterId } of collapsedGroups) {
    const cluster: CloudGraphNode = {
      address: clusterId,
      kind: "CLUSTER",
      name: cloudClusterLabel(group.memberCategory, members.length, group.edgeType),
      provider: "",
      resource_type: "cluster",
      category: "CLUSTER",
      is_public: false,
      is_crown_jewel: false,
      properties: {
        cluster: true,
        member_category: group.memberCategory,
        member_ids: members.map((item) => item.address),
        count: members.length,
        edge_type: group.edgeType,
        direction: group.direction,
        path_status: group.pathStatus,
      },
      linked_asset_id: null,
      cluster: {
        id: clusterId,
        anchorId: group.anchorId,
        direction: group.direction,
        edgeType: group.edgeType,
        memberCategory: group.memberCategory,
        memberIds: members.map((item) => item.address),
        count: members.length,
        pathStatus: group.pathStatus,
      },
    };
    addNode(cluster);
    clusters.push(cluster);
    const memberEdgeStatuses = group.edges.map((edge) => edgeStatus.get(cloudEdgeKey(edge)) ?? "NONE");
    const clusterStatus = memberEdgeStatuses.includes("EXPLOITED")
      ? "EXPLOITED"
      : memberEdgeStatuses.includes("BLOCKED")
        ? "BLOCKED"
        : "NONE";
    const clusterDetected = group.edges.some((edge) => edgeDetected.get(cloudEdgeKey(edge)) === true);
    addEdge(
      {
        source_address: group.direction === "out" ? group.anchorId : clusterId,
        target_address: group.direction === "out" ? clusterId : group.anchorId,
        edge_type: group.edgeType,
        properties: { cluster: true, member_ids: members.map((item) => item.address) },
      },
      clusterStatus,
      clusterDetected,
    );
  }

  for (const key of [...criticalEdgeKeys].sort()) {
    const edge = edgeByKey.get(key);
    if (!edge) continue;
    if (nodes.has(edge.source_address) && nodes.has(edge.target_address)) addEdge(edge);
  }
  for (const edge of graph.edges) {
    if (!nodes.has(edge.source_address) || !nodes.has(edge.target_address)) continue;
    const source = nodeByAddress.get(edge.source_address);
    const target = nodeByAddress.get(edge.target_address);
    if (!source || !target) continue;
    if (isAnchor(source) || isAnchor(target)) addEdge(edge);
  }

  clusters.sort((a, b) => (a.cluster?.count ?? 0) - (b.cluster?.count ?? 0) || a.address.localeCompare(b.address));

  return {
    nodes: [...nodes.values()].sort((a, b) => a.address.localeCompare(b.address)),
    edges: [...edges.values()].sort((a, b) => a.key.localeCompare(b.key)),
    clusters,
    criticalNodeIds,
    criticalEdgeKeys,
  };
}

export function cloudNodeLayer(node: CloudGraphNode, nodeByAddress: Map<string, CloudGraphNode>): number {
  if (node.kind === "CLUSTER" && node.cluster) {
    const anchor = nodeByAddress.get(node.cluster.anchorId);
    const base = anchor ? cloudNodeLayer(anchor, nodeByAddress) : 1;
    if (node.cluster.direction === "out") return Math.min(2, base + 1);
    return Math.max(0, base - 1);
  }
  if (node.address === "INTERNET" || node.properties?._synthetic === true) return 0;
  if (["DATABASE", "STORAGE", "KEY", "SECRET"].includes(node.category)) return 2;
  if (node.is_public) return 1;
  return 1;
}
