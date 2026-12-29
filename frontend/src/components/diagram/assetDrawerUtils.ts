export const ZONES = ["EXTERNAL", "DMZ", "APP", "DATA"];
export const LIFECYCLES = ["ACTIVE", "PENDING_DECOMMISSION", "OBSOLETE"];
export const KNOWN_FLAGS: { key: string; label: string }[] = [
  { key: "is_public_ingress", label: "Public Ingress" },
  { key: "has_network_policy_ingress", label: "NetPol Ingress" },
  { key: "has_network_policy_egress", label: "NetPol Egress" },
  { key: "has_overly_permissive_netpol", label: "NetPol mở" },
  { key: "runs_as_root_or_privileged", label: "Root / Privileged" },
  { key: "has_custom_nginx_snippet", label: "Custom NGINX Snippet" },
  { key: "has_sensitive_plaintext_env", label: "Sensitive Plaintext Env" },
  { key: "has_sensitive_cli_arg", label: "Sensitive CLI Arg" },
  { key: "has_cloud_iam_role", label: "Cloud IAM Role" },
  { key: "mounts_host_path", label: "Mounts Host Path" },
  { key: "has_mfa", label: "Đã bật MFA" },
  { key: "has_pam_jit", label: "Quản lý đặc quyền PAM/JIT" },
  { key: "endpoint_edr", label: "Thiết bị có EDR" },
  { key: "has_host_firewall", label: "Tường lửa host" },
  { key: "has_weak_tls_or_cleartext", label: "TLS yếu / Cleartext" },
];

export const IDENTITY_FLAG_KEYS = ["has_mfa", "has_pam_jit", "endpoint_edr"] as const;
export const FLAG_SOURCES_KEY = "_flag_sources";
export const FLAG_SOURCE_LABELS: Record<string, string> = {
  VERIFIED_INGEST: "Đã xác thực",
  MANUAL: "Khai báo tay",
};

export function flagSourceLabel(source: string | undefined): string | null {
  if (!source) return null;
  return FLAG_SOURCE_LABELS[source] ?? null;
}

export function flagSourcesFromSelectors(selectors: Record<string, unknown> | null | undefined): Record<string, string> {
  const raw = selectors?.[FLAG_SOURCES_KEY];
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  return Object.fromEntries(Object.entries(raw as Record<string, unknown>).map(([key, value]) => [key, String(value)]));
}

export interface SelectorRow {
  key: string;
  value: string;
  original?: unknown;
  isNew?: boolean;
}

export function selectorValueToInput(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

export function parseSelectorInput(raw: string, original: unknown, isNew: boolean): unknown {
  if (!isNew && raw === selectorValueToInput(original)) return original;
  const trimmed = raw.trim();
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return raw;
    }
  }
  if (typeof original === "boolean" && (trimmed === "true" || trimmed === "false")) return trimmed === "true";
  if (typeof original === "number" && trimmed !== "" && !Number.isNaN(Number(trimmed))) return Number(trimmed);
  return raw;
}
