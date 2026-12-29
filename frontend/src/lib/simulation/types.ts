export type PrivilegeTier = "ANONYMOUS" | "STANDARD_USER" | "OPERATOR" | "PRIVILEGED_ADMIN";

export interface RiskConditionLeaf {
  type: "exposure_flag" | "flow_attr" | "finding_match" | "control" | "actor_mode" | "cvss_match";
  flag?: string;
  value?: unknown;
  field?: string;
  op?: string;
  jira_tag?: string;
  severities?: string[];
  control?: string;
  attack_vector?: string | string[];
  privileges_required?: string | string[];
  min_cvss3_score?: number;
  exploit_available?: boolean;
  cisa_known_exploited?: boolean;
  zones?: string[];
  privilege_tiers?: string[];
}

export interface RiskConditionGroup {
  op: "AND" | "OR";
  children: RiskConditionTree[];
}

export type RiskConditionTree = RiskConditionLeaf | RiskConditionGroup;

export interface DiagramRisk {
  risk_id: string;
  project_id: string;
  target_type: "NODE" | "FLOW";
  asset_id: string | null;
  flow_id: string | null;
  asset_key: string | null;
  flow_key: string | null;
  rule_id: string;
  source_origin: string;
  sources: string[];
  mitre_tactic: string | null;
  mitre_technique: string | null;
  title: string;
  severity: string;
  confidence: string;
  review_status: "PENDING" | "CONFIRMED" | "MITIGATED" | "DISMISSED";
  required_privilege: PrivilegeTier;
  granted_privilege: PrivilegeTier;
  condition_tree: RiskConditionTree;
  compensating_control: string | null;
  exploit_action_template: string;
  created_at: string;
  updated_at: string;
}

export interface RiskAutoGenerateResponse {
  created: number;
  updated: number;
  preserved: number;
  skipped: number;
  total: number;
  risks: DiagramRisk[];
}

export interface AiEnrichResponse {
  created: number;
  skipped: number;
  dropped: number;
  risks: DiagramRisk[];
}

export interface AttackScenario {
  scenario_id: string;
  project_id: string;
  name: string;
  entry_asset_id: string;
  entry_asset_key: string | null;
  target_asset_id: string | null;
  target_asset_key: string | null;
  actor_mode: string | null;
  description: string | null;
  created_by: string;
}

export interface SimulationStep {
  step_no: number;
  phase: "ENTRY" | "NODE_EXPLOIT" | "FLOW_TRAVERSE" | "PRIVILEGE_ESCALATION" | "BLOCKED" | string;
  asset_id: string | null;
  asset_key: string | null;
  flow_id: string | null;
  flow_key: string | null;
  risk_id: string | null;
  mitre_technique: string | null;
  status: "EXPLOITED" | "BLOCKED" | "CONDITIONAL" | string;
  privilege_before: PrivilegeTier;
  privilege_after: PrivilegeTier;
  condition_trace: string[];
  log_message: string;
}

export interface SimulationSummary {
  total_steps: number;
  exploited_nodes: number;
  blocked_nodes: number;
  conditional_nodes: number;
  peak_privilege: PrivilegeTier;
  affected_crown_jewels: string[];
  target_reached: boolean;
}

export interface SimulationResult {
  entry_asset_id: string;
  entry_asset_key: string;
  target_asset_id: string | null;
  target_asset_key: string | null;
  actor_mode: string | null;
  initial_privilege: PrivilegeTier;
  steps: SimulationStep[];
  summary: SimulationSummary;
}

export interface WhatIfOverrides {
  exposure_flags?: Record<string, Record<string, boolean>>;
  controls?: Record<string, boolean>;
  patched_finding_ids?: string[];
  mitigated_risk_ids?: string[];
}

export interface SimulationRunRequest {
  entry_asset_id: string;
  target_asset_id?: string | null;
  actor_mode?: string | null;
  initial_privilege?: PrivilegeTier | null;
  what_if_overrides?: WhatIfOverrides | null;
}

export interface KillChainEntry {
  scenario_id: string | null;
  scenario_name: string;
  entry_asset_key: string | null;
  target_asset_key: string | null;
  actor_mode: string | null;
  summary: SimulationSummary;
  steps: SimulationStep[];
}

export interface PostureConfidenceComponent {
  verified?: number;
  total?: number;
  confirmed?: number;
  count?: number;
  penalty?: number;
  flows?: number;
  isolated?: number;
  total_assets?: number;
}

export interface PostureConfidence {
  score: number;
  reasons: string[];
  drift_warnings: string[];
  components: Record<string, PostureConfidenceComponent>;
}

export interface PostureReplayParams {
  entry_asset_id: string;
  target_asset_id?: string | null;
  actor_mode?: string | null;
}

export interface PostureCheck {
  id: string;
  group: string;
  title: string;
  status: "PASS" | "FAIL" | "NEEDS_CHECK" | string;
  detail: string;
  evidence: Record<string, unknown>;
  replay_params: PostureReplayParams | null;
}

export interface PostureBlastRadius {
  asset_id?: string | null;
  asset_key: string;
  zone: string;
  reached_assets: number;
  total_assets: number;
  percent: number;
  crown_jewels_reached: number;
  crown_jewel_keys: string[];
}

export interface PostureChokePoint {
  asset_id?: string | null;
  asset_key: string;
  path_count: number;
  cut_count: number;
  recommendation: string;
}

export interface PostureSummary {
  total_checks: number;
  passed: number;
  failed: number;
  needs_check: number;
}

export interface PostureCheckResponse {
  generated_at?: string | null;
  confidence: PostureConfidence;
  toxic_combinations: PostureCheck[];
  dynamic_playbooks: PostureCheck[];
  blast_radius: PostureBlastRadius[];
  blast_radius_total: number;
  choke_points: PostureChokePoint[];
  summary: PostureSummary;
}
