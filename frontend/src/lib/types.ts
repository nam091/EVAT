export type Role = "PLATFORM_ADMIN" | "VA_LEAD" | "VA_ENGINEER" | "DEV_INFRA";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type ResidualSeverity = "NONE" | Severity;
export type VerificationStatus = "UNVERIFIED" | "CONFIRMED" | "MITIGATED_BY_CONTROL" | "FALSE_POSITIVE" | "NOT_APPLICABLE";
export type CompensatingControl =
  | "SEGMENTATION"
  | "K8S_NETWORK_POLICY"
  | "PERIMETER_FIREWALL"
  | "WAF"
  | "MTLS_AUTH"
  | "INTERNAL_ONLY"
  | "OTHER";
export type EffectiveExposure = "PUBLIC" | "FILTERED_INTERNAL" | "ISOLATED" | "NOT_APPLICABLE";
export type StrideCategory = "S" | "T" | "R" | "I" | "D" | "E";
export type ProjectStatus = "DRAFT" | "ACTIVE" | "TEST" | "FINALIZED";
export type SourceDomain = "VA" | "K8S" | "NETWORK" | "AD" | "FLOW" | "HOST_AUDIT";
export type Layer = "NETWORK" | "APP_K8S" | "AD";

export interface User {
  id: string;
  username: string;
  display_name: string;
  email: string;
  role: Role;
  tenant_id: string;
  tenant_name?: string;
}

export interface Flags {
  enable_cloud_iac: boolean;
  enable_ai_advisory: boolean;
  ai_endpoint_configured?: boolean;
}

export interface AiSettings {
  provider: string;
  endpoint: string;
  model: string;
  api_key_configured: boolean;
  timeout_seconds: number;
  temperature: number;
  max_tokens: number;
  system_prompt: string;
  default_system_prompt: string;
  enable_ai_advisory: boolean;
  ai_endpoint_configured: boolean;
  can_edit: boolean;
  providers: string[];
  updated_at: string | null;
  updated_by: string | null;
}

export interface AiSettingsUpdate {
  provider?: string;
  endpoint?: string;
  model?: string;
  api_key?: string;
  clear_api_key?: boolean;
  timeout_seconds?: number;
  temperature?: number;
  max_tokens?: number;
  system_prompt?: string;
  reset_prompt?: boolean;
  enable_ai_advisory?: boolean;
}

export interface DemoAccount {
  username: string;
  password: string;
  role: Role;
  display_name: string;
}

export interface Project {
  id: string;
  name: string;
  code: string;
  description: string;
  status: ProjectStatus;
  crown_jewel_roles: string[];
  created_at: string | null;
  updated_at: string | null;
  finalized_at: string | null;
  node_count?: number;
  edge_count?: number;
  finding_count?: number;
  high_critical_count?: number;
  batch_count?: number;
}

export interface IngestWarning {
  code: string;
  message: string;
}

export interface IngestSummary {
  batch_id: string;
  source_kind: string;
  source_mode: string;
  filename: string;
  stats: Record<string, number | string | string[] | undefined>;
  warnings: IngestWarning[];
  created_at?: string | null;
}

export interface IngestBatch {
  id: string;
  source_kind: string;
  filename: string;
  source_mode: string;
  stats: Record<string, number | string | string[] | undefined>;
  warnings: IngestWarning[];
  created_at: string | null;
}

export interface GraphNode {
  id: string;
  key: string;
  cluster_id?: string;
  label: string;
  name: string;
  display_name?: string;
  kind: string;
  layer: Layer;
  layers?: Layer[];
  role_tech: string;
  trust_boundary: string;
  zone?: string;
  machine_segregation: string;
  member_count: number;
  member_keys: string[];
  members?: { node_key: string; name: string; kind: string; severity: ResidualSeverity; outlier: boolean }[];
  severity: ResidualSeverity;
  residual_max_severity: ResidualSeverity;
  original_max_severity: Severity;
  finding_count: number;
  flags: string[];
  outlier: boolean;
  outlier_reasons: string[];
  is_crown_jewel: boolean;
  on_attack_path: boolean;
  is_cluster: boolean;
  manual_overrides?: string[];
  merged_from_keys?: string[];
  is_external?: boolean;
  is_complex?: boolean;
  has_subdiagram?: boolean;
  subdiagram_kind?: string | null;
  child_cluster_count?: number;
  cluster_ids?: string[];
  attack_path_count?: number;
  risk_profile_hash?: string;
  attributes?: {
    namespace?: string;
    ips?: string[];
    exposed_ports?: number[];
    complex_process?: boolean;
    child_cluster_ids?: string[];
    [key: string]: unknown;
  };
}

export interface GraphEdge {
  id: string;
  key: string;
  edge_key: string;
  source: string;
  target: string;
  source_key: string;
  target_key: string;
  kind: string;
  layer: Layer;
  label: string;
  protocol: string | null;
  port: number | null;
  provenance: "OBSERVED" | "INFERRED" | "MANUAL_VERIFIED";
  status: "ACTIVE" | "CONFIRMED" | "DISMISSED";
  is_boundary_crossing: boolean;
  has_tls: boolean;
  has_auth: boolean;
  count: number;
  raw_edge_ids: string[];
  raw_edge_keys: string[];
  raw_source_keys?: string[];
  raw_target_keys?: string[];
  can_confirm?: boolean;
  can_dismiss?: boolean;
  attack_path_count?: number;
  on_attack_path?: boolean;
  cluster_edge_ids?: string[];
  attributes?: Record<string, unknown>;
}

export interface Boundary {
  name: string;
  trust_boundary: string;
  cluster_ids: string[];
  layers: Layer[];
  cluster_count: number;
  member_count: number;
}

export interface LintIssue {
  code: string;
  severity: "WARNING" | "INFO";
  message: string;
  target_key: string;
  target_label: string;
}

export interface AttackFinding {
  finding_ref_id: string;
  title: string;
  vuln_id: string;
  cve: string | null;
  source_domain: string;
  asset_key: string;
  asset_name: string;
  severity: Severity;
  residual_severity: ResidualSeverity;
  cost: number;
}

export interface AttackPath {
  hash: string;
  canonical_path_hash: string;
  node_keys: string[];
  node_labels: string[];
  cluster_keys: string[];
  cluster_labels: string[];
  steps: {
    edge_id: string | null;
    edge_key: string;
    edge_keys?: string[];
    kind: string;
    label: string;
    provenance: string;
    weight: number;
    boundary: boolean;
    from_key: string;
    to_key: string;
    from_exploitable_count?: number;
    to_exploitable_count?: number;
    exploitable_count?: number;
  }[];
  cost: number;
  entry_key: string;
  crown_jewel_key: string;
  crown_jewel_label: string;
  layers: string[];
  crosses_domains: boolean;
  findings: AttackFinding[];
  narrative: string;
  display_narrative: string;
  exploitable_counts?: Record<string, number>;
  node_exploitable_counts?: Record<string, number>;
}

export interface ChokePoint {
  type: string;
  key: string;
  label: string;
  kind?: string;
  layer?: string;
  paths_through: number;
  exposure_reduction_pct: number;
}

export interface AttackPathsPayload {
  paths: AttackPath[];
  choke_points: ChokePoint[];
  summary: {
    total_paths: number;
    crown_jewels: { key: string; label: string; layer: string }[];
    entry_points: { key: string; label: string }[];
    max_cost: number;
    crosses_domains: boolean;
    topology_status?: "OK" | "INSUFFICIENT_TOPOLOGY" | string;
    topology_insufficient_reasons?: string[];
    exploitable_nodes?: { key: string; label: string; exploitable_count: number }[];
  };
}

export interface Level0Overview {
  nodes: GraphNode[];
  edges: GraphEdge[];
  boundaries: Boundary[];
  frameless: boolean;
  complex_blocks: {
    id: string;
    label: string;
    trust_boundary: string;
    cluster_ids: string[];
    member_count: number;
    child_cluster_count: number;
    attack_path_count: number;
    severity: ResidualSeverity;
  }[];
  stats: {
    blocks: number;
    complex_blocks: number;
    clusters_collapsed: number;
    edges: number;
    attack_paths: number;
  };
}

export interface GraphPayload {
  project: { id: string; name: string; code: string; status: ProjectStatus; crown_jewel_roles: string[] };
  view: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  boundaries: Boundary[];
  lint: LintIssue[];
  layers: { network: number; app_k8s: number; ad: number };
  level0?: Level0Overview;
  topology_status?: "OK" | "INSUFFICIENT_TOPOLOGY" | string;
  attack_paths: AttackPathsPayload;
  stats: {
    raw_nodes: number;
    raw_edges: number;
    clusters: number;
    edges: number;
    active_findings: number;
    outliers: number;
    crown_jewels: number;
    attack_paths: number;
    level0_blocks?: number;
    complex_blocks?: number;
    topology_status?: string;
  };
}

export interface BoundaryStub {
  node_key: string;
  label: string;
  trust_boundary: string;
  direction: "inbound" | "outbound" | "both" | string;
  directions?: string[];
  edge_label: string;
  edge_kind: string;
  edge_labels?: string[];
  count: number;
}

export interface SubdiagramPayload {
  cluster: GraphNode;
  nodes: GraphNode[];
  edges: GraphEdge[];
  boundary_stubs?: BoundaryStub[];
  attack_paths: AttackPathsPayload;
}

export interface Verification {
  id: string;
  finding_ref_id: string;
  source_domain: SourceDomain;
  status: VerificationStatus;
  evidence_note: string;
  compensating_control_type: CompensatingControl | null;
  original_severity: Severity;
  residual_severity: ResidualSeverity;
  effective_exposure: EffectiveExposure;
  lateral_movement_warning: boolean;
  verified_by: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface FindingView {
  finding_ref_id: string;
  source_domain: SourceDomain;
  asset_key: string;
  asset_name: string;
  vuln_id: string;
  cve: string | null;
  cwe: string[];
  title: string;
  description: string;
  recommendation: string;
  severity: Severity;
  original_severity: Severity;
  residual_severity: ResidualSeverity;
  effective_exposure: EffectiveExposure;
  verification_status: VerificationStatus;
  lateral_movement_warning: boolean;
  stride_labels: StrideCategory[];
  stride_unmapped: boolean;
  structured_flags: Record<string, boolean>;
  evidence: Record<string, unknown>;
  required_evidence_hint: string;
  cvss_score: number | null;
  cvss_vector: string | null;
  port: number | null;
  protocol: string | null;
  is_active: boolean;
  verification: Verification | null;
}

export interface VerificationSummary {
  total_findings: number;
  verified_count: number;
  unverified_count: number;
  coverage_pct: number;
  original_counts: Record<Severity, number>;
  status_counts: Record<VerificationStatus, number>;
  residual_counts: Record<ResidualSeverity, number>;
  exposure_counts: Record<EffectiveExposure, number>;
  risk_score_original: number;
  risk_score_residual: number;
  reduction_pct: number;
  lateral_warning_count: number;
  by_domain: Record<string, { total: number; unverified: number; original_high_critical: number; residual_high_critical: number }>;
}

export interface FindingsResponse {
  findings: FindingView[];
  summary: VerificationSummary;
  total: number;
}

export interface Feedback {
  paths_before: number;
  paths_after: number;
  eliminated_count: number;
  eliminated_path_hashes: string[];
  remaining_path_hashes: string[];
  new_path_hashes: string[];
  bypass_detected: boolean;
  bypass_warning: boolean;
  lateral_movement_warning: boolean;
  message: string;
}

export interface VerificationResponse {
  verification: Verification;
  finding: FindingView;
  feedback: Feedback;
}

export interface StrideCellItem {
  ref_id: string;
  vuln_id: string;
  cve: string | null;
  title: string;
  severity: Severity;
  residual_severity: ResidualSeverity;
  asset_key: string;
  asset_name: string;
  source_domain: string;
  evidence: Record<string, unknown>;
  required_evidence_hint: string;
  kind: string;
}

export interface EvidenceAttachment {
  id: string;
  project_id: string;
  finding_ref_id: string | null;
  stride_assessment_id: string | null;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  uploaded_by: string | null;
  created_at: string | null;
  content_url: string;
}

export interface StrideCell {
  category: StrideCategory;
  auto: StrideCellItem[];
  auto_count: number;
  manual_note: string;
  manual_result: string | null;
  manual_updated_at: string | null;
  assessment_id?: string | null;
  evidences?: EvidenceAttachment[];
  status: "AUTO" | "MANUAL" | "EMPTY";
  guided_prompts: string[];
}

export interface StrideRow {
  target_type: "NODE_CLUSTER" | "FLOW";
  target_key: string;
  label: string;
  sublabel: string;
  kind: string;
  layer: Layer;
  layers?: Layer[];
  trust_boundary: string;
  severity: ResidualSeverity;
  is_crown_jewel: boolean;
  is_outlier: boolean;
  member_count: number;
  cells: Record<StrideCategory, StrideCell>;
}

export interface StrideMatrix {
  project: { id: string; name: string; status: ProjectStatus };
  rows: StrideRow[];
  summary: {
    rows: number;
    node_rows: number;
    flow_rows: number;
    total_cells: number;
    auto_cells: number;
    manual_cells: number;
    empty_cells: number;
    coverage_pct: number;
    findings_mapped: number;
    unmapped_count: number;
  };
  unmapped_findings: {
    finding_ref_id: string;
    vuln_id: string;
    cve: string | null;
    title: string;
    severity: Severity;
    asset_name: string;
    source_domain: string;
  }[];
}

export interface KpiPayload {
  project: { id: string; name: string; code: string; status: ProjectStatus; crown_jewel_roles: string[] };
  summary: VerificationSummary;
  attack: {
    total_paths: number;
    crown_jewels: { key: string; label: string; layer: string }[];
    entry_points: { key: string; label: string }[];
    crosses_domains: boolean;
    top_paths: { hash: string; cost: number; display_narrative: string; cluster_keys: string[]; crosses_domains: boolean; crown_jewel_label: string }[];
    top_choke_points: ChokePoint[];
    topology_status?: string;
    topology_insufficient_reasons?: string[];
  };
  graph: {
    clusters: number;
    raw_nodes: number;
    raw_edges: number;
    layers: { network: number; app_k8s: number; ad: number };
    outliers: number;
    crown_jewels: number;
  };
  tcvn?: TcvnPayload;
  snapshots: {
    count: number;
    latest_baseline: { id: string; label: string; created_at: string | null; summary: { findings?: number; paths?: number; critical_high?: number } } | null;
  };
}

export interface Snapshot {
  id: string;
  label: string;
  kind: "BASELINE" | "RETEST";
  created_at: string | null;
  summary: { findings?: number; paths?: number; critical_high?: number };
}

export interface DiffFinding {
  finding_ref_id: string;
  source_domain: SourceDomain;
  vuln_id: string;
  cve: string | null;
  title: string;
  asset_name: string;
  severity?: Severity;
  residual_severity?: ResidualSeverity;
  baseline_severity?: Severity;
  current_severity?: Severity;
  baseline_residual?: ResidualSeverity;
  current_residual?: ResidualSeverity;
  verification_status?: VerificationStatus;
  severity_changed?: boolean;
}

export interface DiffPath {
  hash: string;
  cost: number;
  narrative: string;
  crown_jewel_key?: string;
  crosses_domains?: boolean;
}

export interface RetestDiff {
  baseline: Snapshot;
  current: {
    label?: string;
    kind?: "BASELINE" | "RETEST" | "LIVE";
    created_at?: string | null;
    live?: boolean;
    summary: { findings: number; paths: number; critical_high: number };
  };
  findings: { fixed: DiffFinding[]; still_open: DiffFinding[]; new: DiffFinding[] };
  paths: { blocked: DiffPath[]; still_open: DiffPath[]; new: DiffPath[] };
  summary: {
    fixed: number;
    still_open: number;
    new: number;
    paths_blocked: number;
    paths_still_open: number;
    paths_new: number;
  };
}

export interface AdminUser {
  id: string;
  username: string;
  display_name: string;
  email: string;
  role: Role;
  is_active: boolean;
  created_at: string | null;
  updated_at: string | null;
}

export interface AuditLog {
  id: string;
  project_id: string | null;
  actor_username: string;
  actor_role: string;
  action: string;
  target_type: string;
  target_id: string;
  detail: Record<string, unknown>;
  created_at: string | null;
}

export interface TcvnGroup {
  id: string;
  name: string;
  requirement: string;
  total: number;
  unresolved: number;
  high_critical: number;
  critical: number;
  high: number;
  medium: number;
  low_info: number;
  residual_risk_score: number;
  status: "COMPLIANT" | "PARTIAL" | "AT_RISK";
  status_label: string;
}

export interface TcvnLevel {
  level: number;
  name: string;
  description: string;
  unresolved: number;
}

export interface TcvnPayload {
  standard: string;
  title: string;
  disclaimer: string;
  groups: TcvnGroup[];
  levels: TcvnLevel[];
  overall: {
    status: "COMPLIANT" | "PARTIAL" | "AT_RISK";
    status_label: string;
    total_findings: number;
    unresolved: number;
    compliant_groups: number;
    total_groups: number;
    unassigned: number;
    highest_level: number;
  };
}

export type WhatIfActionType = "BLOCK_NODE" | "BLOCK_EDGE" | "PATCH_FINDING" | "PATCH_CVE" | "PATCH_NODE_EXPLOITS" | "APPLY_CONTROL";

export interface WhatIfAction {
  type: WhatIfActionType;
  node_key?: string;
  edge_key?: string;
  finding_ref_id?: string;
  cve?: string;
  vuln_id?: string;
  control?: "SEGMENTATION" | "K8S_NETWORK_POLICY";
  finding_ref_ids?: string[];
  from_boundary?: string;
  to_boundary?: string;
}

export interface WhatIfPathSummary {
  hash: string;
  cost: number;
  node_keys: string[];
  cluster_keys: string[];
  cluster_labels: string[];
  display_narrative: string;
  crown_jewel_key: string | null;
  crown_jewel_label: string | null;
  layers: string[];
  steps: {
    edge_key: string | null;
    kind: string | null;
    label: string | null;
    protocol: string | null;
    port: number | null;
    from_key: string | null;
    to_key: string | null;
    edge_reasons: string[];
  }[];
}

export interface WhatIfResult {
  actions: Record<string, unknown>[];
  changed_counts: { blocked_nodes: number; blocked_edges: number; patched_findings: number; controls_applied: number };
  topology_status?: string;
  topology_insufficient_reasons?: string[];
  paths_before: number;
  paths_after: number;
  paths_eliminated: number;
  eliminated_paths: WhatIfPathSummary[];
  remaining_paths: WhatIfPathSummary[];
  new_paths: WhatIfPathSummary[];
  exposure_reduction_pct: number;
  crown_jewels_protected: string[];
  crown_jewels_protected_count: number;
  crown_jewels_still_exposed: string[];
  risk_score_before: number;
  risk_score_after: number;
  risk_score_reduction_pct: number;
  new_top_choke_points: { key: string; label: string; type: string; layer?: string; paths_through: number; exposure_reduction_pct: number; is_new?: boolean }[];
  bypass_detected: boolean;
  bypass_warning: boolean;
  message: string;
}

export type RemediationEffort = "LOW" | "MEDIUM" | "HIGH";

export interface RemediationStep {
  step: number;
  action: WhatIfAction;
  action_type: WhatIfActionType | string;
  title: string;
  description: string;
  effort: RemediationEffort;
  effort_weight: number;
  effort_label: string;
  paths_eliminated: number;
  paths_remaining: number;
  cumulative_paths_eliminated: number;
  cumulative_reduction_pct: number;
  score: number;
  metadata?: Record<string, unknown>;
}

export interface RemediationPlan {
  topology_status: string;
  topology_insufficient_reasons: string[];
  paths_before: number;
  paths_after: number;
  total_paths_eliminated: number;
  exposure_reduction_pct: number;
  steps: RemediationStep[];
  remaining_paths: WhatIfPathSummary[];
  message: string;
  max_steps: number;
}

export interface BulkVerificationPayload {
  finding_ref_ids: string[];
  status: VerificationStatus;
  evidence_note: string;
  compensating_control_type?: CompensatingControl | null;
  evidence_ref?: string | null;
}

export interface BulkVerificationResponse {
  total: number;
  created_count: number;
  updated_count: number;
  finding_ref_ids: string[];
  verifications: Verification[];
  findings: FindingView[];
  feedback: Feedback;
}

export interface KnowledgeOverrideState {
  kind: string;
  present: boolean;
  filename: string | null;
  entry_count: number;
  cwe_count: number;
  updated_at: string | null;
  sample_keys?: string[];
}

export interface KnowledgeState {
  cve_cwe: KnowledgeOverrideState;
}

export interface HealthPayload {
  status: string;
  db: boolean;
  version: string;
  app_name: string;
  rls_enabled_tables: number;
  rls_expected_tables: number;
  rls_forced_all: boolean;
  flags: { enable_cloud_iac: boolean; enable_ai_advisory: boolean };
  error: string | null;
}


export interface BundleImportResponse {
  project: Project;
  imported: {
    nodes: number;
    edges: number;
    findings: number;
    verifications: number;
    stride_assessments: number;
    snapshots: number;
    evidences: number;
  };
  manifest: {
    schema: string;
    app_version: string;
    exported_at: string;
    files: number;
  };
  source_filename: string;
}

export interface ExcelImportResponse {
  total_rows: number;
  updated_count: number;
  created_count: number;
  changed_existing_count: number;
  unchanged_count: number;
  no_verification_unverified: number;
  empty_rows: number;
  finding_ref_ids: string[];
  feedback: Feedback;
}
