export interface CloudResource {
  address: string;
  provider: string;
  resource_type: string;
  name: string;
  category: string;
  is_public: boolean;
  is_crown_jewel: boolean;
  properties: Record<string, unknown>;
  linked_asset_id?: string | null;
}

export interface CloudRelation {
  source_address: string;
  target_address: string;
  edge_type: string;
  properties?: Record<string, unknown>;
}

export interface CloudGraph {
  nodes: CloudResource[];
  edges: CloudRelation[];
}

export interface CloudPostureFinding {
  finding_id: string;
  rule_id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  resource_address: string | null;
  resource_name: string | null;
  resource_category: string | null;
  provider: string | null;
  target_address: string | null;
  target_name: string | null;
  evidence: Record<string, unknown>;
  recommendation: string;
  source: string;
}

export interface CloudPathStep {
  index: number;
  source_address: string;
  target_address: string;
  edge_type: string;
  status: "EXPLOITED" | "BLOCKED" | "NOT_REACHED";
  blocked_by: string[];
  detected_by: string[];
}

export interface CloudAttackPath {
  id: string;
  entry_address: string;
  entry_name: string;
  target_address: string;
  target_name: string;
  length: number;
  nodes: string[];
  steps: CloudPathStep[];
  status: "EXPLOITED" | "BLOCKED";
  blocked: boolean;
  blocked_at_step: number | null;
  blocked_by: string[];
  detection_status: "NONE" | "DETECTED";
  alerted: boolean;
}

export interface CloudChokePoint {
  kind: "NODE" | "EDGE";
  address?: string;
  name?: string;
  resource_category?: string;
  provider?: string;
  is_crown_jewel?: boolean;
  is_public?: boolean;
  source_address?: string;
  target_address?: string;
  edge_type?: string;
  source_name?: string;
  target_name?: string;
  path_count: number;
  path_ids: string[];
}

export interface CloudSummary {
  project_id: string;
  resources: {
    total: number;
    by_provider: Record<string, number>;
    by_category: Record<string, number>;
    public: number;
    crown_jewels: number;
    linked_assets: number;
    synthetic: number;
  };
  relations: {
    total: number;
    by_type: Record<string, number>;
  };
  posture_findings: {
    total: number;
    by_severity: Record<string, number>;
    by_rule: Record<string, number>;
    items: CloudPostureFinding[];
  };
  attack_paths: {
    total: number;
    entry_points: number;
    crown_jewel_targets: number;
    shortest_length: number | null;
  };
  choke_points: CloudChokePoint[];
  graph?: CloudGraph;
}

export interface CloudSimulationResult {
  project_id: string;
  entry_addresses: string[];
  ignored_entry_addresses: string[];
  controls: Record<string, boolean>;
  paths: CloudAttackPath[];
  attack_paths: CloudAttackPath[];
  choke_points: CloudChokePoint[];
  posture_findings: CloudPostureFinding[];
  summary: {
    paths_total: number;
    exploited: number;
    blocked: number;
    detected: number;
    blocked_by_control: Record<string, number>;
    posture_findings_total: number;
  };
}

export interface CloudIngestResult {
  files: number;
  file_names: string[];
  records: number;
  resources: { created: number; updated: number; unchanged: number; total: number };
  relations: { created: number; updated: number; unchanged: number; total: number };
  skipped_relations: number;
  merged_companions: number;
  secret_fields: number;
  linked_assets: number;
  by_provider: Record<string, number>;
  by_category: Record<string, number>;
  public: number;
  crown_jewels: number;
}

export const CLOUD_CONTROLS = [
  { key: "RESTRICT_PUBLIC_INGRESS", label: "Restrict Public Ingress" },
  { key: "BLOCK_PUBLIC_STORAGE", label: "Block Public Storage" },
  { key: "LEAST_PRIVILEGE_IAM", label: "Least-Privilege IAM" },
  { key: "ENFORCE_IMDSV2", label: "Enforce IMDSv2" },
  { key: "PRIVATE_SUBNET_ISOLATION", label: "Private Subnet Isolation" },
  { key: "ENFORCE_ENCRYPTION", label: "Enforce Encryption" },
  { key: "CLOUD_SIEM_GUARDDUTY", label: "GuardDuty SIEM" },
] as const;

export type CloudControlKey = (typeof CLOUD_CONTROLS)[number]["key"];
