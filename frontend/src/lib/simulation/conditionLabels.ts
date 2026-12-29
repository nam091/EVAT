import type { RiskConditionTree } from "./types";
import { privilegeTierLabel } from "../diagram/catalog";

export const REVIEW_STATUS_LABELS: Record<string, string> = {
  PENDING: "Chờ duyệt",
  CONFIRMED: "Đã xác nhận",
  MITIGATED: "Đã có kiểm soát chặn",
  DISMISSED: "Bỏ qua",
};

export const CONFIDENCE_LABELS: Record<string, string> = {
  VERIFIED: "Đã xác minh",
  INFERRED: "Suy luận",
  NEEDS_CHECK: "Cần kiểm tra",
};

export const PHASE_LABELS: Record<string, string> = {
  ENTRY: "Điểm bắt đầu",
  NODE_EXPLOIT: "Khai thác node",
  FLOW_TRAVERSE: "Đi qua luồng",
  PRIVILEGE_ESCALATION: "Leo thang đặc quyền",
  BLOCKED: "Bị chặn",
};

export const STATUS_LABELS: Record<string, string> = {
  EXPLOITED: "Khai thác được",
  BLOCKED: "Bị chặn",
  CONDITIONAL: "Cần xác minh",
};

export const POSTURE_STATUS_LABELS: Record<string, string> = {
  PASS: "Đạt",
  FAIL: "Không đạt",
  NEEDS_CHECK: "Cần xem xét",
};

export const POSTURE_GROUP_LABELS: Record<string, string> = {
  TOXIC_COMBINATIONS: "Tổ hợp độc hại",
  DYNAMIC_PLAYBOOKS: "Kịch bản tấn công động",
};

export const FLAG_LABELS: Record<string, string> = {
  is_public_ingress: "Public Ingress",
  has_network_policy_ingress: "NetworkPolicy Ingress",
  has_network_policy_egress: "NetworkPolicy Egress",
  has_overly_permissive_netpol: "NetPol mở",
  runs_as_root_or_privileged: "Root / Privileged",
  has_custom_nginx_snippet: "Custom NGINX Snippet",
  has_sensitive_plaintext_env: "Plaintext Env",
  has_sensitive_cli_arg: "CLI Arg",
  has_cloud_iam_role: "Cloud IAM Role",
  mounts_host_path: "Host Path",
  has_mfa: "MFA",
  has_pam_jit: "PAM / JIT",
  endpoint_edr: "EDR / AV",
  has_host_firewall: "Tường lửa host",
  has_weak_tls_or_cleartext: "TLS yếu / Cleartext",
};

export const FLOW_FIELD_LABELS: Record<string, string> = {
  auth_mode: "Phương thức xác thực",
  op_type: "Loại thao tác",
  data_class: "Phân loại dữ liệu",
  crosses_trust_boundary: "Cắt ranh giới tin cậy",
  has_object_id_param: "Có tham số object ID",
  idempotency_implemented: "Idempotency",
  object_level_authz_verified: "Object-level AuthZ",
  sensitive_logging_masked: "Che mờ log nhạy cảm",
  rate_limit_and_lockout_verified: "Rate limit & lockout",
  webhook_hmac_and_replay_verified: "Webhook HMAC & replay",
};

export const CONTROL_LABELS: Record<string, string> = {
  waf_blocking: "WAF chặn",
  network_policy: "NetworkPolicy",
  rate_limit: "Rate limit",
  mfa_enforced: "Bắt buộc MFA",
  edr_enforced: "Bắt buộc EDR",
};

export const AUTH_MODE_LABELS: Record<string, string> = {
  JWT: "JWT",
  MTLS: "mTLS",
  API_KEY: "API Key",
  OAUTH2: "OAuth2",
  PUBLIC_AUTH_ENDPOINT: "Public auth endpoint",
  WEBHOOK_SIGNATURE: "Webhook signature",
  NONE: "Không xác thực",
};

export const OP_TYPE_LABELS: Record<string, string> = {
  MONEY_MUTATION: "Thay đổi tiền",
  PRIVILEGE_CHANGE: "Thay đổi quyền",
  WRITE: "Ghi",
  READ_ONLY: "Chỉ đọc",
};

export const DATA_CLASS_LABELS: Record<string, string> = {
  PII: "PII",
  FINANCIAL_TX: "Giao dịch tài chính",
  AUTH_TOKEN: "Token xác thực",
  PUBLIC: "Công khai",
  INTERNAL: "Nội bộ",
};

export const SEVERITY_LABELS: Record<string, string> = {
  Critical: "Nghiêm trọng",
  High: "Cao",
  Medium: "Trung bình",
  Low: "Thấp",
};

export const ACTOR_MODE_LABELS: Record<string, string> = {
  COMPROMISED: "Tài khoản bị chiếm quyền",
  NEGLIGENT: "Bất cẩn",
  MALICIOUS_INSIDER: "Nội bộ độc hại",
};

export function isConditionGroup(node: RiskConditionTree | null | undefined): node is { op: "AND" | "OR"; children: RiskConditionTree[] } {
  return Boolean(node && typeof node === "object" && "children" in node);
}

function leafSummary(leaf: RiskConditionTree): string {
  if (isConditionGroup(leaf)) return conditionSummary(leaf);
  if (leaf.type === "exposure_flag") {
    return `${FLAG_LABELS[leaf.flag ?? ""] ?? "Cờ phơi nhiễm"} = ${leaf.value === true ? "Bật" : "Tắt"}`;
  }
  if (leaf.type === "flow_attr") {
    const field = FLOW_FIELD_LABELS[leaf.field ?? ""] ?? "Thuộc tính luồng";
    const op = leaf.op === "contains_any" ? "chứa" : leaf.op === "in" ? "thuộc" : leaf.op === "ne" ? "khác" : "=";
    let value = String(leaf.value ?? "");
    if (leaf.field === "auth_mode") value = AUTH_MODE_LABELS[value] ?? value;
    else if (leaf.field === "op_type") value = OP_TYPE_LABELS[value] ?? value;
    else if (leaf.field === "data_class") value = Array.isArray(leaf.value) ? leaf.value.map((item) => DATA_CLASS_LABELS[String(item)] ?? String(item)).join(", ") : value;
    else if (typeof leaf.value === "boolean") value = leaf.value ? "Bật" : "Tắt";
    return `${field} ${op} ${value}`;
  }
  if (leaf.type === "finding_match") {
    const sev = (leaf.severities ?? []).map((item) => SEVERITY_LABELS[item] ?? item).join(", ");
    return `Finding ${leaf.jira_tag ?? "bất kỳ"}${sev ? ` mức ${sev}` : ""}`;
  }
  if (leaf.type === "control") {
    return `Kiểm soát ${CONTROL_LABELS[leaf.control ?? ""] ?? "bù trừ"} = ${leaf.value === true ? "Bật" : "Tắt"}`;
  }
  if (leaf.type === "actor_mode") {
    const values = Array.isArray(leaf.value) ? leaf.value : [leaf.value];
    return `Tác nhân = ${values.map((item) => ACTOR_MODE_LABELS[String(item)] ?? String(item)).join(", ")}`;
  }
  if (leaf.type === "cvss_match") {
    const parts: string[] = [];
    if (leaf.attack_vector) parts.push(`AV ${Array.isArray(leaf.attack_vector) ? leaf.attack_vector.join("/") : leaf.attack_vector}`);
    if (leaf.privileges_required) parts.push(`PR ${Array.isArray(leaf.privileges_required) ? leaf.privileges_required.join("/") : leaf.privileges_required}`);
    if (leaf.min_cvss3_score !== undefined) parts.push(`score ≥ ${leaf.min_cvss3_score}`);
    if (leaf.zones?.length) parts.push(`Zone ${leaf.zones.join(", ")}`);
    if (leaf.privilege_tiers?.length) parts.push(`bậc ${leaf.privilege_tiers.join(", ")}`);
    return `CVSS match: ${parts.length > 0 ? parts.join(", ") : "bất kỳ"}`;
  }
  return "Điều kiện";
}

export function conditionSummary(tree: RiskConditionTree | null | undefined): string {
  if (!tree) return "Không có điều kiện";
  if (!isConditionGroup(tree)) return leafSummary(tree);
  const joiner = tree.op === "AND" ? " VÀ " : " HOẶC ";
  const parts = tree.children.map((child) => (isConditionGroup(child) ? `(${conditionSummary(child)})` : leafSummary(child)));
  return parts.length > 0 ? parts.join(joiner) : "Không có điều kiện";
}

export function defaultConditionForTarget(targetType: "NODE" | "FLOW"): RiskConditionTree {
  if (targetType === "FLOW") {
    return {
      op: "AND",
      children: [
        { type: "flow_attr", field: "auth_mode", op: "eq", value: "NONE" },
        { type: "flow_attr", field: "crosses_trust_boundary", op: "eq", value: true },
      ],
    };
  }
  return {
    op: "AND",
    children: [{ type: "exposure_flag", flag: "is_public_ingress", value: true }],
  };
}

export function privilegeLabel(value: string | null | undefined): string {
  return privilegeTierLabel(value);
}
