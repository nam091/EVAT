import type { AttackScenario, DiagramRisk, KillChainEntry, PostureCheckResponse } from "./simulation/types";

export * from "./simulation/types";

export interface Asset {
  asset_id: string;
  project_id: string;
  asset_key: string;
  owner_team: string;
  zone: string;
  selectors: Record<string, unknown>;
  exposure_flags: Record<string, boolean>;
  lifecycle_status: string;
  created_at: string;
  updated_at: string;
}

export interface Flow {
  flow_id: string;
  project_id: string;
  flow_key: string;
  source_asset_key: string;
  target_asset_key: string;
  crosses_trust_boundary: boolean;
  data_class: string[];
  auth_mode: string;
  op_type: string;
  has_object_id_param: boolean;
  idempotency_implemented: string;
  object_level_authz_verified: string;
  sensitive_logging_masked: string;
  rate_limit_and_lockout_verified: string;
  webhook_hmac_and_replay_verified: string;
  created_at: string;
  updated_at: string;
}

export interface Finding {
  finding_id: string;
  project_id: string;
  fingerprint: string;
  jira_tag: string;
  owner_type: string;
  owner_team: string;
  severity: string;
  vex_status: string;
  status: string;
  disposition: string;
  risk_acceptance_review_date: string | null;
  external_approver_name?: string | null;
  approval_reference?: string | null;
  jira_issue_key: string | null;
  jira_pushed_at: string | null;
  rule_id: string | null;
  target_key: string | null;
  title: string;
  evidence_summary: string | null;
  recommendation: string | null;
  va_metadata?: Record<string, unknown>;
  affected_asset_keys: string[];
  sac_exploit_notes?: string | null;
  va_raw_evidence?: string | null;
  created_at: string;
  updated_at: string;
}

export interface Question {
  rule_id: string;
  flow_key: string;
  owner_team: string;
  verification_field: string;
  current_state: string;
  question_for_dev: string;
  if_false_severity: string;
}

export interface PassedControl {
  rule_id: string;
  target_key: string;
  flow_key: string | null;
  verification_field: string;
  source: string;
}

export interface UnmappedItem {
  unmapped_id: string;
  project_id: string;
  unmapped_target: string;
  target_kind: string;
  total_findings: number;
  severity_breakdown: Record<string, number>;
  sample_cves: string[];
  status: string;
  bound_asset_key: string | null;
  bound_owner_type: string | null;
  bound_by: string | null;
  bound_at: string | null;
}

export interface Snapshot {
  snapshot_id: string;
  project_id: string;
  approved_by: string;
  recorded_by?: string | null;
  external_approver_name?: string | null;
  approval_reference?: string | null;
  approved_at: string;
  review_date: string;
  frozen_payload_hash: string;
  finding_id: string | null;
}

export interface SnapshotDetail extends Snapshot {
  bundle: Record<string, unknown>;
  hash_verified: boolean;
}

export interface Member {
  project_id: string;
  user_subject: string;
  role: string;
  granted_by: string;
  created_at: string;
}

export interface Diagram {
  diagram_id: string;
  project_id: string;
  version: number;
  uploaded_by: string;
  created_at: string;
}

export interface DiagramDetail extends Diagram {
  dfd_xml: string;
}

export interface LintError {
  code: string;
  message: string;
  cell_id: string | null;
}

export interface LintResult {
  ok: boolean;
  errors: LintError[];
  warnings: string[];
  assets: Record<string, string>;
  flows: Record<string, string>;
}

export interface AuditRecord {
  seq: number;
  prev_hash: string;
  record_hash: string;
  event: {
    event_type: string;
    actor_subject: string;
    actor_role: string;
    tenant_id: string;
    outcome: string;
    project_id: string | null;
    resource_type: string | null;
    resource_id: string | null;
    metadata: Record<string, unknown>;
    occurred_at: string;
  };
}

export interface AiGuardrailViolation {
  rule: string;
  field: string;
  preview: string;
}

export interface AiGuardrailResult {
  ok: boolean;
  checks: string[];
  violations: AiGuardrailViolation[];
}

export interface AiOutboundNode {
  node_id: string;
  role_enum: string;
  zone_enum: string;
  exposure_flags: Record<string, boolean>;
}

export interface AiOutboundFlow {
  flow_id: string;
  source_node: string;
  target_node: string;
  data_class: string[];
  auth_mode: string;
  op_type: string;
  has_object_id_param: boolean;
  crosses_trust_boundary: boolean;
  verification_states: Record<string, string>;
}

export interface AiOutboundPayload {
  schema: string;
  nodes: AiOutboundNode[];
  flows: AiOutboundFlow[];
}

export interface AiPreviewResponse {
  project_id: string;
  ai_policy: string;
  payload: AiOutboundPayload;
  payload_sha256: string;
  confirm_token: string;
  expires_in_seconds: number;
  guardrail: AiGuardrailResult;
  counts: { nodes: number; flows: number };
}

export interface AiProposal {
  proposal_id: string;
  project_id: string;
  target_id: string;
  target_kind: "ASSET" | "FLOW";
  title: string;
  severity: string;
  evidence_flag: string;
  rationale: string;
  recommendation: string;
  status: "PENDING_REVIEW" | "ACCEPTED" | "DISMISSED";
  payload_sha256: string;
  model: string | null;
  created_by: string;
  created_at: string;
  reviewed_by: string | null;
  reviewed_at: string | null;
  dismiss_reason: string | null;
  finding_id: string | null;
}

export interface AiAnalyzeResponse {
  payload_sha256: string;
  model: string;
  proposals: AiProposal[];
  proposed_count: number;
  grounded_count: number;
  dropped_count: number;
  duplicates_skipped: number;
}

export interface AiAcceptedFinding {
  finding_id: string;
  fingerprint: string;
  jira_tag: string;
  rule_id: string;
  target_key: string;
  title: string;
  severity: string;
  status: string;
}

export interface AiAcceptResponse {
  proposal: AiProposal;
  finding: AiAcceptedFinding;
  finding_created: boolean;
}

export interface AiDismissResponse {
  proposal: AiProposal;
}


export interface KpiResponse {
  project_id: string;
  generated_at: string;
  findings: {
    total: number;
    by_severity: Record<string, number>;
    by_jira_tag: Record<string, number>;
    by_owner_type: Record<string, number>;
    by_status: Record<string, number>;
    tm_design: { total: number; by_severity: Record<string, number> };
    va_cve: { total: number; by_severity: Record<string, number> };
    compliance?: { total: number; by_severity: Record<string, number>; needs_check: number };
    vex_suppressed: number;
    pending_decommission: number;
  };
  ai_advisory: {
    has_proposals: boolean;
    total: number;
    pending_review: number;
    accepted: number;
    dismissed: number;
    reviewed: number;
    acceptance_rate: number | null;
    false_positive_rate: number | null;
  };
  governance: {
    assumptions_total: number;
    assumptions_overdue: number;
    risk_acceptance_total: number;
    risk_acceptance_overdue: number;
    risk_acceptance_due_soon: number;
    tier1_total: number;
    tier1_closed: number;
    tier1_closure_rate: number | null;
  };
}

export interface WordPreviewFinding {
  finding_id: string;
  fingerprint: string;
  jira_tag: string;
  owner_type: string;
  owner_team: string;
  severity: string;
  vex_status: string;
  status: string;
  disposition: string;
  risk_acceptance_review_date: string | null;
  external_approver_name: string | null;
  approval_reference: string | null;
  rule_id: string | null;
  target_key: string | null;
  title: string;
  evidence_summary: string | null;
  recommendation: string | null;
  affected_asset_keys: string[];
  cve_id: string | null;
  original_severity?: string;
  verification_status?: VerificationStatus;
  compensating_control_type?: CompensatingControlType | null;
  residual_severity?: string;
  effective_exposure?: EffectiveExposure | null;
  lateral_movement_warning?: boolean;
  evidence_note?: string;
  evidence_ref?: string | null;
  verified_by?: string | null;
  verified_at?: string | null;
}

export type VerificationSourceDomain = "VA" | "NETWORK" | "AD" | "CLOUD" | "K8S";
export type VerificationStatus =
  | "UNVERIFIED"
  | "CONFIRMED"
  | "MITIGATED_BY_CONTROL"
  | "FALSE_POSITIVE"
  | "NOT_APPLICABLE";
export type CompensatingControlType =
  | "PERIMETER_FIREWALL"
  | "WAF"
  | "K8S_NETWORK_POLICY"
  | "MTLS_AUTH"
  | "INTERNAL_ONLY"
  | "SEGMENTATION"
  | "OTHER";
export type VerificationSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type EffectiveExposure = "PUBLIC" | "FILTERED_INTERNAL" | "INTERNAL" | "ISOLATED" | "NOT_APPLICABLE";

export interface VerificationOut {
  id: string;
  verification_id: string;
  tenant_id: string;
  project_id: string;
  source_domain: VerificationSourceDomain;
  finding_ref_id: string;
  original_severity: VerificationSeverity;
  verification_status: VerificationStatus;
  compensating_control_type: CompensatingControlType | null;
  evidence_note: string;
  evidence_ref: string | null;
  residual_severity: VerificationSeverity;
  effective_exposure: EffectiveExposure;
  lateral_movement_warning: boolean;
  verified_by: string | null;
  verified_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface VerificationSummary {
  total: number;
  by_status: Record<string, number>;
  by_source_domain: Record<string, number>;
  by_residual_severity: Record<string, number>;
  by_effective_exposure: Record<string, number>;
  lateral_movement_warnings: number;
}

export interface VerificationUpsertPayload {
  source_domain: VerificationSourceDomain;
  finding_ref_id: string;
  original_severity: VerificationSeverity;
  verification_status: VerificationStatus;
  compensating_control_type?: CompensatingControlType | null;
  evidence_note: string;
  evidence_ref?: string | null;
  finding_context?: Record<string, unknown>;
}

export interface WordPreviewAsset {
  asset_key: string;
  owner_team: string;
  zone: string;
  lifecycle_status: string;
  exposure_flags: Record<string, boolean>;
}

export interface WordPreviewFlow {
  flow_key: string;
  source_asset_key: string;
  target_asset_key: string;
  data_class: string[];
  auth_mode: string;
  op_type: string;
  crosses_trust_boundary: boolean;
  idempotency_implemented: string;
  object_level_authz_verified: string;
  sensitive_logging_masked: string;
  rate_limit_and_lockout_verified: string;
  webhook_hmac_and_replay_verified: string;
}

export interface WordPreviewAssumption {
  assumption_id: string;
  assumption: string;
  impact_if_wrong: string;
  verifier: string;
  owner: string;
  due_date: string | null;
  status: string;
}

export interface WordPreview {
  project: { project_id?: string; tenant_id?: string; name?: string; ai_policy?: string; glossary_terms?: string[] };
  generated_at: string;
  kpi: KpiResponse;
  assets: WordPreviewAsset[];
  flows: WordPreviewFlow[];
  tm_findings: WordPreviewFinding[];
  va_findings: { APP: WordPreviewFinding[]; INFRA_SIDECAR: WordPreviewFinding[]; SHARED_BASE: WordPreviewFinding[] };
  compliance_findings?: WordPreviewFinding[];
  vex_suppressed: WordPreviewFinding[];
  assumptions: WordPreviewAssumption[];
  snapshots: Snapshot[];
  risks?: DiagramRisk[];
  scenarios?: AttackScenario[];
  kill_chain?: KillChainEntry[];
  posture?: PostureCheckResponse;
  verifications?: VerificationOut[];
  verification_summary?: VerificationSummary;
}

export interface K8sIngestResult {
  workloads: number;
  ingresses: number;
  shared_base_repos: string[];
  rbac_findings: number;
  unmatched_workloads: string[];
  findings: { created: number; updated: number; unchanged: number };
  questions: unknown[];
  passed_controls: unknown[];
  decommission: {
    assets_pending: string[];
    assets_reactivated: string[];
    findings_pending: string[];
    findings_reopened: string[];
  };
}

export interface VaIngestResult {
  records: number;
  correlated: number;
  suppressed: number;
  unmapped_groups: number;
  compliance_failed?: number;
  compliance_warning?: number;
  compliance_passed?: number;
  evidence_flags_updated?: string[];
  findings: { created: number; updated: number; unchanged: number };
}

export type IngestJobStatus = "QUEUED" | "RUNNING" | "CANCELLING" | "CANCELLED" | "COMPLETED" | "FAILED";

export interface IngestJob {
  job_id: string;
  tenant_id: string;
  project_id: string;
  created_by: string;
  job_type: string;
  status: IngestJobStatus;
  files_total: number;
  files_done: number;
  current_file: string | null;
  bytes_total: number;
  records_processed: number;
  findings_created: number;
  findings_updated: number;
  compliance_processed: number;
  unmapped_groups: number;
  error_message: string | null;
  created_at: string;
  updated_at: string;
  finished_at: string | null;
}

export interface ArchitectureYamlImportResult {
  mode: "merge" | "replace";
  assets_created: number;
  assets_updated: number;
  flows_created: number;
  flows_updated: number;
  assets_total: number;
  flows_total: number;
  diagram_xml: string;
  diagram_id?: string;
  diagram_version?: number;
}
