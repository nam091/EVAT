import type {
  NetworkAttackPath,
  NetworkChokePoint,
  NetworkGraph,
  NetworkLink,
  NetworkNode,
} from "./types";

export type NetworkPathStatus = "EXPLOITED" | "BLOCKED" | "NONE";

export interface NetworkClusterInfo {
  id: string;
  anchorId: string;
  direction: "in" | "out";
  edgeType: string;
  memberNodeType: string;
  memberIds: string[];
  count: number;
  pathStatus: NetworkPathStatus;
}

export interface NetworkGraphNode {
  node_key: string;
  kind: string;
  name: string;
  vendor: string;
  node_type: string;
  zone_tier: string;
  cidr?: string | null;
  vlan_id?: number | null;
  is_entry: boolean;
  is_crown_jewel: boolean;
  properties: Record<string, unknown>;
  linked_asset_id?: string | null;
  cluster?: NetworkClusterInfo;
}

export interface NetworkSubgraphEdge extends NetworkLink {
  key: string;
  status: "EXPLOITED" | "BLOCKED" | "NONE";
  detected: boolean;
}

export interface NetworkSubgraph {
  nodes: NetworkGraphNode[];
  edges: NetworkSubgraphEdge[];
  clusters: NetworkGraphNode[];
  criticalNodeIds: Set<string>;
  criticalEdgeKeys: Set<string>;
}

export function networkEdgeKey(edge: Pick<NetworkLink, "source_key" | "target_key" | "edge_type">): string {
  return `${edge.source_key}->${edge.target_key}:${edge.edge_type}`;
}

const NODE_TYPE_PLURAL: Record<string, string> = {
  WAN_INTERNET: "WAN",
  FIREWALL: "Firewalls",
  ROUTER: "Routers",
  CORE_SWITCH: "Core Switches",
  ACCESS_SWITCH: "Access Switches",
  VPN_GATEWAY: "VPN Gateways",
  VLAN_SEGMENT: "VLANs",
  SUBNET: "Subnets",
  MGMT_ZONE: "MGMT Zones",
  SERVER_ZONE: "Server Zones",
  USER_ZONE: "User Zones",
  DMZ_ZONE: "DMZ Zones",
  CLUSTER: "Clusters",
};

export function networkClusterLabel(nodeType: string, count: number, edgeType?: string): string {
  const base = `+${count} ${NODE_TYPE_PLURAL[nodeType] ?? "Nodes"}`;
  return edgeType ? `${base} · ${edgeType}` : base;
}

function hasLegacy(props: Record<string, unknown>): boolean {
  const legacy = props.legacy_mgmt;
  if (Array.isArray(legacy) && legacy.length > 0) return true;
  if (typeof legacy === "string" && legacy.trim()) return true;
  if (legacy === true) return true;
  const protocols = props.management_protocols;
  return (
    Array.isArray(protocols) &&
    protocols.some((item) => ["telnet", "http", "snmp"].includes(String(item).toLowerCase()))
  );
}

function toGraphNode(node: NetworkNode, graph: NetworkGraph): NetworkGraphNode {
  const props: Record<string, unknown> = { ...(node.properties ?? {}) };
  const incident = graph.links.filter((edge) => edge.source_key === node.node_key || edge.target_key === node.node_key);
  const anyAny = incident.some((edge) => {
    if (edge.edge_type !== "PERMITS_TRAFFIC") return false;
    const edgeProps = edge.properties ?? {};
    if (edgeProps.any_source === true && edgeProps.any_destination === true) return true;
    const rules = edgeProps.rules;
    return (
      Array.isArray(rules) &&
      rules.some(
        (rule) =>
          typeof rule === "object" &&
          rule !== null &&
          (rule as Record<string, unknown>).any_source === true &&
          (rule as Record<string, unknown>).any_destination === true,
      )
    );
  });
  const weakVpn =
    props.weak_vpn === true ||
    (node.node_type === "VPN_GATEWAY" &&
      incident.some((edge) => edge.edge_type === "VPN_TUNNEL" && edge.properties?.weak_vpn === true));
  if (anyAny) props._any_any = true;
  if (weakVpn) props._weak_vpn = true;
  if (hasLegacy(props)) props._legacy = true;
  return {
    node_key: node.node_key,
    kind: node.node_type,
    name: node.name,
    vendor: node.vendor,
    node_type: node.node_type,
    zone_tier: node.zone_tier,
    cidr: node.cidr ?? null,
    vlan_id: node.vlan_id ?? null,
    is_entry: node.is_entry,
    is_crown_jewel: node.is_crown_jewel,
    properties: props,
    linked_asset_id: node.linked_asset_id ?? null,
  };
}

interface MemberGroup {
  anchorId: string;
  anchorPriority: number;
  anchorDegree: number;
  direction: "in" | "out";
  edgeType: string;
  memberNodeType: string;
  pathStatus: NetworkPathStatus;
  members: NetworkGraphNode[];
  edges: NetworkLink[];
}

export function buildNetworkSubgraph(
  graph: NetworkGraph,
  paths: NetworkAttackPath[],
  chokePoints: NetworkChokePoint[],
  expandedClusters: Set<string> = new Set(),
): NetworkSubgraph {
  const nodeByKey = new Map(graph.nodes.map((node) => [node.node_key, toGraphNode(node, graph)]));
  const edgeByKey = new Map(graph.links.map((edge) => [networkEdgeKey(edge), edge]));
  const criticalNodeIds = new Set<string>();
  const criticalEdgeKeys = new Set<string>();
  const edgeStatus = new Map<string, "EXPLOITED" | "BLOCKED">();
  const edgeDetected = new Map<string, boolean>();
  const nodePathStatus = new Map<string, NetworkPathStatus>();

  for (const path of paths) {
    for (const key of path.nodes) {
      if (!nodeByKey.has(key)) continue;
      criticalNodeIds.add(key);
      if (path.status === "EXPLOITED") nodePathStatus.set(key, "EXPLOITED");
      else if (nodePathStatus.get(key) !== "EXPLOITED") nodePathStatus.set(key, "BLOCKED");
    }
    for (const step of path.steps) {
      const key = networkEdgeKey(step);
      if (!edgeByKey.has(key)) continue;
      criticalEdgeKeys.add(key);
      const current = edgeStatus.get(key);
      if (path.status === "EXPLOITED") edgeStatus.set(key, "EXPLOITED");
      else if (current !== "EXPLOITED") edgeStatus.set(key, "BLOCKED");
      if (path.detection_status === "DETECTED") edgeDetected.set(key, true);
    }
  }
  for (const point of chokePoints) {
    if (point.kind === "NODE" && point.node_key && nodeByKey.has(point.node_key)) {
      criticalNodeIds.add(point.node_key);
    }
    if (point.kind === "EDGE" && point.source_key && point.target_key && point.edge_type) {
      const key = networkEdgeKey({
        source_key: point.source_key,
        target_key: point.target_key,
        edge_type: point.edge_type,
      });
      if (edgeByKey.has(key)) {
        criticalEdgeKeys.add(key);
        criticalNodeIds.add(point.source_key);
        criticalNodeIds.add(point.target_key);
      }
    }
  }

  const degree = new Map<string, number>();
  for (const edge of graph.links) {
    degree.set(edge.source_key, (degree.get(edge.source_key) ?? 0) + 1);
    degree.set(edge.target_key, (degree.get(edge.target_key) ?? 0) + 1);
  }
  const isAnchor = (node: NetworkGraphNode): boolean =>
    criticalNodeIds.has(node.node_key) || (degree.get(node.node_key) ?? 0) >= 6;
  const isEligibleMember = (node: NetworkGraphNode): boolean =>
    !criticalNodeIds.has(node.node_key) &&
    !isAnchor(node) &&
    node.node_type !== "WAN_INTERNET" &&
    node.node_type !== "CLUSTER";

  const candidateByMember = new Map<
    string,
    { anchorId: string; anchorPriority: number; anchorDegree: number; direction: "in" | "out"; edge: NetworkLink }
  >();
  const considerCandidate = (
    memberId: string,
    anchorId: string,
    anchorPriority: number,
    anchorDegree: number,
    direction: "in" | "out",
    edge: NetworkLink,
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

  for (const edge of graph.links) {
    const source = nodeByKey.get(edge.source_key);
    const target = nodeByKey.get(edge.target_key);
    if (!source || !target) continue;
    if (isAnchor(source) && isEligibleMember(target)) {
      considerCandidate(
        target.node_key,
        source.node_key,
        criticalNodeIds.has(source.node_key) ? 0 : 1,
        degree.get(source.node_key) ?? 0,
        "out",
        edge,
      );
    }
    if (isAnchor(target) && isEligibleMember(source)) {
      considerCandidate(
        source.node_key,
        target.node_key,
        criticalNodeIds.has(target.node_key) ? 0 : 1,
        degree.get(target.node_key) ?? 0,
        "in",
        edge,
      );
    }
  }

  const groups = new Map<string, MemberGroup>();
  for (const [memberId, candidate] of [...candidateByMember.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const member = nodeByKey.get(memberId);
    if (!member) continue;
    const pathStatus = nodePathStatus.get(memberId) ?? "NONE";
    const groupKey = `${candidate.anchorId}|${candidate.direction}|${candidate.edge.edge_type}|${member.node_type}|${pathStatus}`;
    const group = groups.get(groupKey) ?? {
      anchorId: candidate.anchorId,
      anchorPriority: candidate.anchorPriority,
      anchorDegree: candidate.anchorDegree,
      direction: candidate.direction,
      edgeType: candidate.edge.edge_type,
      memberNodeType: member.node_type,
      pathStatus,
      members: [],
      edges: [],
    };
    group.members.push(member);
    group.edges.push(candidate.edge);
    groups.set(groupKey, group);
  }

  const nodes = new Map<string, NetworkGraphNode>();
  const edges = new Map<string, NetworkSubgraphEdge>();
  const clusters: NetworkGraphNode[] = [];
  const addNode = (node: NetworkGraphNode) => nodes.set(node.node_key, node);
  const addEdge = (
    edge: NetworkLink,
    statusOverride?: NetworkSubgraphEdge["status"],
    detectedOverride?: boolean,
  ) => {
    const key = networkEdgeKey(edge);
    if (edges.has(key)) return;
    edges.set(key, {
      ...edge,
      key,
      status: statusOverride ?? edgeStatus.get(key) ?? "NONE",
      detected: detectedOverride ?? edgeDetected.get(key) ?? false,
    });
  };

  const includedAnchors = new Set<string>();
  const individualGroups: { group: MemberGroup; members: NetworkGraphNode[] }[] = [];
  const collapsedGroups: { groupKey: string; group: MemberGroup; members: NetworkGraphNode[]; clusterId: string }[] = [];

  for (const [groupKey, group] of [...groups.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const members = [...group.members].sort((a, b) => a.node_key.localeCompare(b.node_key));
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

  for (const key of [...criticalNodeIds].sort()) {
    const node = nodeByKey.get(key);
    if (node) addNode(node);
  }
  for (const key of [...includedAnchors].sort()) {
    const node = nodeByKey.get(key);
    if (node) addNode(node);
  }

  for (const { group, members } of individualGroups) {
    for (const member of members) {
      addNode(member);
      const edge = group.edges.find((item) =>
        group.direction === "out" ? item.target_key === member.node_key : item.source_key === member.node_key,
      );
      if (edge) addEdge(edge);
    }
  }

  for (const { group, members, clusterId } of collapsedGroups) {
    const cluster: NetworkGraphNode = {
      node_key: clusterId,
      kind: "CLUSTER",
      name: networkClusterLabel(group.memberNodeType, members.length, group.edgeType),
      vendor: "",
      node_type: "CLUSTER",
      zone_tier: "",
      cidr: null,
      vlan_id: null,
      is_entry: false,
      is_crown_jewel: false,
      properties: {
        cluster: true,
        member_node_type: group.memberNodeType,
        member_ids: members.map((item) => item.node_key),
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
        memberNodeType: group.memberNodeType,
        memberIds: members.map((item) => item.node_key),
        count: members.length,
        pathStatus: group.pathStatus,
      },
    };
    addNode(cluster);
    clusters.push(cluster);
    const memberEdgeStatuses = group.edges.map((edge) => edgeStatus.get(networkEdgeKey(edge)) ?? "NONE");
    const clusterStatus = memberEdgeStatuses.includes("EXPLOITED")
      ? "EXPLOITED"
      : memberEdgeStatuses.includes("BLOCKED")
        ? "BLOCKED"
        : "NONE";
    const clusterDetected = group.edges.some((edge) => edgeDetected.get(networkEdgeKey(edge)) === true);
    addEdge(
      {
        source_key: group.direction === "out" ? group.anchorId : clusterId,
        target_key: group.direction === "out" ? clusterId : group.anchorId,
        edge_type: group.edgeType,
        properties: { cluster: true, member_ids: members.map((item) => item.node_key) },
      },
      clusterStatus,
      clusterDetected,
    );
  }

  for (const key of [...criticalEdgeKeys].sort()) {
    const edge = edgeByKey.get(key);
    if (!edge) continue;
    if (nodes.has(edge.source_key) && nodes.has(edge.target_key)) addEdge(edge);
  }
  for (const edge of graph.links) {
    if (!nodes.has(edge.source_key) || !nodes.has(edge.target_key)) continue;
    const source = nodeByKey.get(edge.source_key);
    const target = nodeByKey.get(edge.target_key);
    if (!source || !target) continue;
    if (isAnchor(source) || isAnchor(target)) addEdge(edge);
  }

  clusters.sort((a, b) => (a.cluster?.count ?? 0) - (b.cluster?.count ?? 0) || a.node_key.localeCompare(b.node_key));

  return {
    nodes: [...nodes.values()].sort((a, b) => a.node_key.localeCompare(b.node_key)),
    edges: [...edges.values()].sort((a, b) => a.key.localeCompare(b.key)),
    clusters,
    criticalNodeIds,
    criticalEdgeKeys,
  };
}

export function networkNodeLayer(node: NetworkGraphNode, nodeByKey: Map<string, NetworkGraphNode>): number {
  if (node.kind === "CLUSTER" && node.cluster) {
    const anchor = nodeByKey.get(node.cluster.anchorId);
    const base = anchor ? networkNodeLayer(anchor, nodeByKey) : 1;
    if (node.cluster.direction === "out") return Math.min(2, base + 1);
    return Math.max(0, base - 1);
  }
  if (node.node_type === "WAN_INTERNET" || node.zone_tier === "WAN") return 0;
  if (["SERVER_ZONE", "MGMT_ZONE"].includes(node.node_type) || ["SERVER_LAN", "MGMT_OOB"].includes(node.zone_tier)) return 2;
  return 1;
}
