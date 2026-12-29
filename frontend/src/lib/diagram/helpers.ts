import type { Asset, Finding, Flow } from "../types";
import { privilegeTierLabel } from "./catalog";

function truncateText(value: string, max = 34): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

function formatSelectorValue(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return value.map((item) => formatSelectorValue(item)).filter(Boolean).join(", ");
  if (typeof value === "object") return `(${Object.keys(value as Record<string, unknown>).length})`;
  return String(value);
}

const SELECTOR_LABELS: Record<string, string> = {
  k8s_workload: "K8s",
  k8s_service: "K8s",
  k8s_name: "K8s",
  workload: "K8s",
  pod: "K8s",
  fqdn: "FQDN",
  fqdns: "FQDN",
  hostname: "FQDN",
  hostnames: "FQDN",
  domain: "FQDN",
  domains: "FQDN",
  ip: "IP",
  ips: "IP",
  ip_address: "IP",
  ip_addresses: "IP",
  ipv4: "IP",
  image: "Image",
  images: "Image",
  image_repo: "Image",
  image_repos: "Image",
  container_image: "Image",
  repo: "Repo",
  repos: "Repo",
  repository: "Repo",
  repositories: "Repo",
  namespace: "NS",
  namespaces: "NS",
  port: "Port",
  ports: "Port",
  k8s_labels: "Labels",
};

export function formatSelectorChips(selectors: Record<string, unknown> | null | undefined): string[] {
  if (!selectors) return [];
  const chips: string[] = [];
  for (const [key, raw] of Object.entries(selectors)) {
    if (key === "component_type" || key === "privilege_tier" || key === "actor_label" || key === "_flag_sources") continue;
    const value = formatSelectorValue(raw);
    if (!value) continue;
    const label = SELECTOR_LABELS[key] ?? key;
    chips.push(truncateText(`${label}: ${value}`));
  }
  return chips;
}

export function peopleActorChips(asset: Asset): string[] {
  if (asset.selectors?.component_type !== "people_actor") return [];
  const chips = [privilegeTierLabel(String(asset.selectors?.privilege_tier ?? "STANDARD_USER"))];
  const label = asset.selectors?.actor_label;
  if (typeof label === "string" && label.trim()) chips.push(label.trim());
  return chips;
}

export interface ExposureChip {
  key: string;
  label: string;
}

const EXPOSURE_LABELS: Record<string, string> = {
  is_public_ingress: "Public Ingress",
  has_overly_permissive_netpol: "NetPol mở",
  runs_as_root_or_privileged: "Root",
  has_custom_nginx_snippet: "NGINX Snippet",
  has_sensitive_plaintext_env: "Plaintext Env",
  has_sensitive_cli_arg: "CLI Arg",
  has_cloud_iam_role: "Cloud IAM",
  mounts_host_path: "Host Path",
  has_mfa: "MFA",
  has_pam_jit: "PAM / JIT",
  endpoint_edr: "EDR / AV",
  has_host_firewall: "Tường lửa host",
  has_weak_tls_or_cleartext: "TLS yếu / Cleartext",
};

export function exposureFlagChips(flags: Record<string, boolean> | null | undefined): ExposureChip[] {
  if (!flags) return [];
  const chips: ExposureChip[] = [];
  for (const [key, value] of Object.entries(flags)) {
    if (key === "has_mfa" || key === "has_pam_jit" || key === "endpoint_edr") {
      if (value === true) chips.push({ key, label: EXPOSURE_LABELS[key] ?? key });
      continue;
    }
    if (key === "has_network_policy_ingress") {
      if (value === false) chips.push({ key, label: "No NetPol" });
      continue;
    }
    if (key === "has_network_policy_egress") {
      if (value === false) chips.push({ key, label: "No Egress NetPol" });
      continue;
    }
    if (value === true) {
      chips.push({ key, label: EXPOSURE_LABELS[key] ?? key });
    }
  }
  return chips;
}

const INACTIVE_STATUSES = new Set(["CLOSED", "OBSOLETE", "SUPPRESSED_BY_VEX"]);
const SEVERITY_RANK: Record<string, number> = { Critical: 4, High: 3, Medium: 2, Low: 1 };

export function findingsForAsset(findings: Finding[], assetKey: string): Finding[] {
  return findings.filter((finding) => {
    if (INACTIVE_STATUSES.has(finding.status)) return false;
    return finding.affected_asset_keys?.includes(assetKey) || finding.target_key === assetKey;
  });
}

export interface FindingSummary {
  severity: string;
  count: number;
  total: number;
}

export function highestFindingSummary(findings: Finding[]): FindingSummary | null {
  if (findings.length === 0) return null;
  const counts = new Map<string, number>();
  for (const finding of findings) {
    counts.set(finding.severity, (counts.get(finding.severity) ?? 0) + 1);
  }
  const sorted = [...counts.entries()].sort((a, b) => (SEVERITY_RANK[b[0]] ?? 0) - (SEVERITY_RANK[a[0]] ?? 0));
  if (sorted.length === 0) return null;
  return { severity: sorted[0][0], count: sorted[0][1], total: findings.length };
}

export function severityTone(severity: string): "critical" | "high" | "medium" | "low" {
  if (severity === "Critical") return "critical";
  if (severity === "High") return "high";
  if (severity === "Medium") return "medium";
  return "low";
}

export function protocolFromFlowKey(flowKey: string): string {
  const index = flowKey.lastIndexOf(":");
  return index >= 0 ? flowKey.slice(index + 1) : flowKey;
}

export function flowEndpoints(flowKey: string): { source: string; target: string } {
  const left = flowKey.split(":")[0] ?? "";
  const [source = "", target = ""] = left.split("->");
  return { source, target };
}

export interface VerificationSummary {
  unknown: number;
  failed: number;
  verified: number;
}

export const AUTH_MODES = ["JWT", "MTLS", "API_KEY", "OAUTH2", "PUBLIC_AUTH_ENDPOINT", "WEBHOOK_SIGNATURE", "NONE"];
export const OP_TYPES = ["MONEY_MUTATION", "PRIVILEGE_CHANGE", "WRITE", "READ_ONLY"];
export const DATA_CLASSES = ["PII", "FINANCIAL_TX", "AUTH_TOKEN", "PUBLIC", "INTERNAL"];
export const VERIFY_FIELDS = [
  "idempotency_implemented",
  "object_level_authz_verified",
  "sensitive_logging_masked",
  "rate_limit_and_lockout_verified",
  "webhook_hmac_and_replay_verified",
] as const;

export const VERIFY_LABELS: Record<string, string> = {
  idempotency_implemented: "Idempotency",
  object_level_authz_verified: "Object-level AuthZ",
  sensitive_logging_masked: "Sensitive logging masked",
  rate_limit_and_lockout_verified: "Rate limit & lockout",
  webhook_hmac_and_replay_verified: "Webhook HMAC & replay",
};

export function verificationSummary(flow: Flow): VerificationSummary {
  let unknown = 0;
  let failed = 0;
  let verified = 0;
  for (const field of VERIFY_FIELDS) {
    const state = flow[field];
    if (state === "VERIFIED_TRUE") verified += 1;
    else if (state === "VERIFIED_FALSE") failed += 1;
    else unknown += 1;
  }
  return { unknown, failed, verified };
}
