export type AdPrincipalKind = "USER" | "GROUP" | "COMPUTER" | "GPO" | "OU" | "DOMAIN";
export type AdGraphNodeKind = AdPrincipalKind | "CLUSTER";

export interface AdPrincipal {
  object_id: string;
  kind: AdPrincipalKind;
  name: string;
  domain: string;
  enabled: boolean;
  is_tier0: boolean;
  properties: Record<string, unknown>;
  linked_asset_id?: string | null;
}

export interface AdRelation {
  source_object_id: string;
  target_object_id: string;
  edge_type: string;
  is_acl: boolean;
  properties?: Record<string, unknown>;
}

export interface AdGraph {
  nodes: AdPrincipal[];
  edges: AdRelation[];
}

export interface AdHygieneFinding {
  finding_id: string;
  rule_id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  principal_object_id: string | null;
  principal_name: string | null;
  target_object_id: string | null;
  target_name: string | null;
  evidence: Record<string, unknown>;
  recommendation: string;
  source: string;
}

export interface AdPathStep {
  index: number;
  source_object_id: string;
  target_object_id: string;
  edge_type: string;
  is_acl: boolean;
  status: "EXPLOITED" | "BLOCKED" | "NOT_REACHED";
  blocked_by: string[];
  detected_by: string[];
}

export interface AdAttackPath {
  id: string;
  entry_object_id: string;
  entry_name: string;
  target_object_id: string;
  target_name: string;
  length: number;
  nodes: string[];
  steps: AdPathStep[];
  status: "EXPLOITED" | "BLOCKED";
  blocked: boolean;
  blocked_at_step: number | null;
  blocked_by: string[];
  detection_status: "NONE" | "DETECTED";
  alerted: boolean;
}

export interface AdChokePoint {
  kind: "NODE" | "EDGE";
  object_id?: string;
  name?: string;
  principal_kind?: string;
  is_tier0?: boolean;
  source_object_id?: string;
  target_object_id?: string;
  edge_type?: string;
  source_name?: string;
  target_name?: string;
  path_count: number;
  path_ids: string[];
}

export interface AdSummary {
  project_id: string;
  principals: {
    total: number;
    by_kind: Record<string, number>;
    enabled: number;
    disabled: number;
    tier0: number;
    linked_assets: number;
  };
  relations: {
    total: number;
    by_type: Record<string, number>;
    acl: number;
  };
  hygiene_findings: {
    total: number;
    by_severity: Record<string, number>;
    by_rule: Record<string, number>;
    items: AdHygieneFinding[];
  };
  attack_paths: {
    total: number;
    entry_points: number;
    tier0_targets: number;
    shortest_length: number | null;
  };
  choke_points: AdChokePoint[];
  graph?: AdGraph;
}

export interface AdSimulationResult {
  project_id: string;
  entry_object_ids: string[];
  ignored_entry_object_ids: string[];
  controls: Record<string, boolean>;
  paths: AdAttackPath[];
  attack_paths: AdAttackPath[];
  choke_points: AdChokePoint[];
  hygiene_findings: AdHygieneFinding[];
  summary: {
    paths_total: number;
    exploited: number;
    blocked: number;
    detected: number;
    blocked_by_control: Record<string, number>;
    hygiene_findings_total: number;
  };
}

export interface AdIngestResult {
  files: number;
  file_names: string[];
  records: number;
  principals: { created: number; updated: number; unchanged: number; total: number };
  relations: { created: number; updated: number; unchanged: number; total: number };
  skipped_relations: number;
  linked_assets: number;
  by_kind: Record<string, number>;
  tier0: number;
}

export const AD_CONTROLS = [
  { key: "LAPS", label: "LAPS" },
  { key: "PAM_TIERING", label: "PAM / Tiering" },
  { key: "MFA", label: "MFA" },
  { key: "EDR", label: "EDR" },
  { key: "PROTECTED_USERS", label: "Protected Users" },
  { key: "REVOKE_RISKY_ACL", label: "Gỡ ACL/DCSync" },
  { key: "SIEM", label: "SIEM" },
] as const;

export type AdControlKey = (typeof AD_CONTROLS)[number]["key"];
