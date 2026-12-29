export interface NetworkNode {
  node_key: string;
  vendor: string;
  node_type: string;
  zone_tier: string;
  name: string;
  cidr?: string | null;
  vlan_id?: number | null;
  is_entry: boolean;
  is_crown_jewel: boolean;
  properties: Record<string, unknown>;
  linked_asset_id?: string | null;
}

export interface NetworkLink {
  source_key: string;
  target_key: string;
  edge_type: string;
  properties?: Record<string, unknown>;
}

export interface NetworkGraph {
  nodes: NetworkNode[];
  links: NetworkLink[];
}

export interface NetworkAuditFinding {
  finding_id: string;
  rule_id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  node_key: string | null;
  node_name: string | null;
  node_type: string | null;
  zone_tier: string | null;
  vendor: string | null;
  source_key: string | null;
  target_key: string | null;
  edge_type: string | null;
  evidence: Record<string, unknown>;
  recommendation: string;
  source: string;
}

export interface NetworkPathStep {
  index: number;
  source_key: string;
  target_key: string;
  edge_type: string;
  status: "EXPLOITED" | "BLOCKED" | "NOT_REACHED";
  blocked_by: string[];
  detected_by: string[];
}

export interface NetworkAttackPath {
  id: string;
  entry_key: string;
  entry_name: string;
  target_key: string;
  target_name: string;
  length: number;
  nodes: string[];
  steps: NetworkPathStep[];
  status: "EXPLOITED" | "BLOCKED";
  blocked: boolean;
  blocked_at_step: number | null;
  blocked_by: string[];
  detection_status: "NONE" | "DETECTED";
  detected_by: string[];
  alerted: boolean;
}

export interface NetworkChokePoint {
  kind: "NODE" | "EDGE";
  node_key?: string;
  name?: string;
  node_type?: string;
  zone_tier?: string;
  vendor?: string;
  is_crown_jewel?: boolean;
  is_entry?: boolean;
  source_key?: string;
  target_key?: string;
  edge_type?: string;
  source_name?: string;
  target_name?: string;
  path_count: number;
  path_ids: string[];
}

export interface NetworkSummary {
  project_id: string;
  nodes: {
    total: number;
    by_vendor: Record<string, number>;
    by_type: Record<string, number>;
    by_zone_tier: Record<string, number>;
    entry_points: number;
    crown_jewels: number;
    linked_assets: number;
  };
  links: {
    total: number;
    by_type: Record<string, number>;
  };
  audit_findings: {
    total: number;
    by_severity: Record<string, number>;
    by_rule: Record<string, number>;
    items: NetworkAuditFinding[];
  };
  attack_paths: {
    total: number;
    entry_points: number;
    crown_jewel_targets: number;
    shortest_length: number | null;
  };
  choke_points: NetworkChokePoint[];
  graph?: NetworkGraph;
}

export interface NetworkSimulationResult {
  project_id: string;
  entry_keys: string[];
  ignored_entry_keys: string[];
  controls: Record<string, boolean>;
  paths: NetworkAttackPath[];
  attack_paths: NetworkAttackPath[];
  choke_points: NetworkChokePoint[];
  audit_findings: NetworkAuditFinding[];
  summary: {
    paths_total: number;
    exploited: number;
    blocked: number;
    detected: number;
    blocked_by_control: Record<string, number>;
    audit_findings_total: number;
    crown_jewel_targets: number;
    entry_points: number;
    shortest_length: number | null;
  };
}

export interface NetworkIngestResult {
  files: number;
  file_names: string[];
  records: number;
  formats: Record<string, number>;
  nodes: { created: number; updated: number; unchanged: number; total: number };
  links: { created: number; updated: number; unchanged: number; total: number };
  skipped_links: number;
  secret_fields: number;
  linked_assets: number;
  by_vendor: Record<string, number>;
  by_type: Record<string, number>;
  by_zone_tier: Record<string, number>;
  entry_points: number;
  crown_jewels: number;
}

export const NETWORK_CONTROLS = [
  { key: "BLOCK_ANY_ANY_RULES", label: "Block Any-Any Rules" },
  { key: "RESTRICT_WAN_MGMT_PORTS", label: "Restrict WAN Mgmt Ports" },
  { key: "ENFORCE_INTER_VLAN_SEGMENTATION", label: "Enforce Inter-VLAN Segmentation" },
  { key: "ISOLATE_MGMT_OOB_VLAN", label: "Isolate MGMT OOB VLAN" },
  { key: "DISABLE_LEGACY_MGMT_PROTO", label: "Disable Legacy Mgmt Proto" },
  { key: "ENFORCE_VPN_IKEV2_MFA", label: "Enforce VPN IKEv2 + MFA" },
  { key: "NETFLOW_SIEM", label: "NetFlow SIEM" },
] as const;

export type NetworkControlKey = (typeof NETWORK_CONTROLS)[number]["key"];
