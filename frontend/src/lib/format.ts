import type {
  CompensatingControl,
  EffectiveExposure,
  ProjectStatus,
  ResidualSeverity,
  Role,
  Severity,
  VerificationStatus,
} from "./types";

export const ROLE_LABELS: Record<Role, string> = {
  PLATFORM_ADMIN: "Quản trị nền tảng",
  VA_LEAD: "Trưởng nhóm VA",
  VA_ENGINEER: "Kỹ sư VA",
  DEV_INFRA: "Dev / Infra (chỉ đọc)",
};

export const ROLE_SHORT_VI: Record<Role, string> = {
  PLATFORM_ADMIN: "Quản trị",
  VA_LEAD: "Trưởng nhóm",
  VA_ENGINEER: "Kỹ sư VA",
  DEV_INFRA: "Chỉ đọc",
};

export const ROLE_SHORT: Record<Role, string> = {
  PLATFORM_ADMIN: "PLATFORM_ADMIN",
  VA_LEAD: "VA_LEAD",
  VA_ENGINEER: "VA_ENGINEER",
  DEV_INFRA: "DEV_INFRA",
};

export const STATUS_LABELS: Record<ProjectStatus, string> = {
  DRAFT: "Bản nháp",
  ACTIVE: "Đang hoạt động",
  TEST: "Kiểm thử",
  FINALIZED: "Đã chốt",
};

export const SEVERITY_LABELS: Record<ResidualSeverity, string> = {
  CRITICAL: "Nghiêm trọng",
  HIGH: "Cao",
  MEDIUM: "Trung bình",
  LOW: "Thấp",
  INFO: "Thông tin",
  NONE: "Không còn",
};

export const SEVERITY_SHORT: Record<ResidualSeverity, string> = {
  CRITICAL: "CRITICAL",
  HIGH: "HIGH",
  MEDIUM: "MEDIUM",
  LOW: "LOW",
  INFO: "INFO",
  NONE: "NONE",
};

export const VERIFICATION_STATUS_LABELS: Record<VerificationStatus, string> = {
  UNVERIFIED: "Chưa xác minh",
  CONFIRMED: "Đã xác nhận",
  MITIGATED_BY_CONTROL: "Giảm thiểu bằng kiểm soát",
  FALSE_POSITIVE: "Dương tính giả",
  NOT_APPLICABLE: "Không áp dụng",
};

export const CONTROL_LABELS: Record<CompensatingControl, string> = {
  SEGMENTATION: "Phân vùng cách ly (SEGMENTATION)",
  K8S_NETWORK_POLICY: "K8s NetworkPolicy",
  PERIMETER_FIREWALL: "Firewall vành đai",
  WAF: "WAF",
  MTLS_AUTH: "mTLS / Xác thực dịch vụ",
  INTERNAL_ONLY: "Chỉ nội bộ (INTERNAL_ONLY)",
  OTHER: "Khác",
};

export const EXPOSURE_LABELS: Record<EffectiveExposure, string> = {
  PUBLIC: "Công khai",
  FILTERED_INTERNAL: "Nội bộ có lọc",
  ISOLATED: "Cách ly",
  NOT_APPLICABLE: "Không áp dụng",
};

export const DOMAIN_LABELS: Record<string, string> = {
  VA: "Lỗ hổng VA",
  K8S: "Kubernetes",
  NETWORK: "Mạng",
  AD: "Active Directory",
  FLOW: "Luồng dữ liệu",
  HOST_AUDIT: "Kiểm tra cấu hình host",
};

export const LAYER_LABELS: Record<string, string> = {
  NETWORK: "Mạng",
  APP_K8S: "App / K8s",
  AD: "Active Directory",
};

export const SOURCE_LABELS: Record<string, string> = {
  NESSUS: "Nessus",
  K8S: "Kubernetes",
  NETWORK: "Cấu hình mạng",
  AD: "BloodHound AD",
  ARCHITECTURE: "Kiến trúc (YAML/JSON)",
  HOST_AUDIT: "Kiểm tra cấu hình host",
};

export const SOURCE_MODE_LABELS: Record<string, string> = {
  LIVE_SNAPSHOT: "LIVE_SNAPSHOT",
  STATIC_MANIFEST: "STATIC_MANIFEST",
  ARCHITECTURE: "ARCHITECTURE",
  CONFIG: "CONFIG",
  BLOODHOUND: "BLOODHOUND",
  NESSUS: "NESSUS",
  HOST_AUDIT: "HOST_AUDIT",
  AI_EXTRACTED: "Trích xuất từ sơ đồ",
  DIAGRAM_IMPORTED: "Nhập từ sơ đồ",
  MANUAL_VERIFIED: "Xác nhận thủ công",
};

export const OUTLIER_REASON_LABELS: Record<string, string> = {
  CRITICAL_CVE: "CVE nghiêm trọng",
  EXPOSED_ADMIN_PORT: "Mở cổng quản trị",
  PRIVILEGED: "Chạy privileged",
  HOST_NETWORK: "hostNetwork",
  HOST_PATH: "hostPath",
  CROWN_JEWEL: "Crown Jewel / Tier-0",
  ON_ATTACK_PATH: "Nằm trên đường tấn công",
  EXPLOIT_ON_ATTACK_PATH: "Khai thác trên đường tấn công",
};

export const STRIDE_LABELS: Record<string, string> = {
  S: "Spoofing",
  T: "Tampering",
  R: "Repudiation",
  I: "Information Disclosure",
  D: "Denial of Service",
  E: "Elevation of Privilege",
};

export const STRIDE_NAMES_VI: Record<string, string> = {
  S: "Giả mạo",
  T: "Can thiệp dữ liệu",
  R: "Chối bỏ hành vi",
  I: "Lộ thông tin",
  D: "Từ chối dịch vụ",
  E: "Leo thang đặc quyền",
};

export const AUDIT_ACTION_LABELS: Record<string, string> = {
  "auth.login": "Đăng nhập",
  "project.created": "Tạo dự án",
  "project.updated": "Cập nhật dự án",
  "project.status_changed": "Đổi trạng thái dự án",
  "project.finalized": "Chốt dự án",
  "project.deleted": "Xóa dự án",
  "ingest.completed": "Nạp dữ liệu",
  "verification.recorded": "Ghi nhận xác minh",
  "verification.deleted": "Xóa xác minh",
  "verification.bulk_recorded": "Xác minh hàng loạt",
  "flow.provenance_updated": "Cập nhật nguồn gốc luồng",
  "stride.note_saved": "Lưu đánh giá STRIDE",
  "stride.note_cleared": "Xóa đánh giá STRIDE",
  "evidence.uploaded": "Tải bằng chứng đính kèm",
  "evidence.deleted": "Xóa bằng chứng đính kèm",
  "graph.node_overridden": "Manual Override thành phần",
  "graph.nodes_merged": "Gộp thành phần",
  "knowledge.override_updated": "Cập nhật kho tri thức",
  "knowledge.override_deleted": "Khôi phục kho tri thức mặc định",
  "snapshot.created": "Tạo snapshot",
  "ai.advisory_generated": "Gọi AI Advisory",
  "admin.user_created": "Tạo người dùng",
  "admin.user_updated": "Cập nhật người dùng",
};

export const TCVN_DISCLAIMER = "Ánh xạ tham chiếu kỹ thuật (sơ bộ)";

export const TCVN_LEVEL_COLORS: Record<number, string> = {
  1: "#93c5fd",
  2: "#f59e0b",
  3: "#c2410c",
  4: "#8b0000",
  5: "#5b0b0b",
};

function timeParts(date: Date): Record<string, string> {
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Ho_Chi_Minh",
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  }).formatToParts(date);
  const map: Record<string, string> = {};
  for (const part of parts) {
    if (part.type !== "literal") map[part.type] = part.value;
  }
  return map;
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  const p = timeParts(date);
  return `${p.day}/${p.month}/${p.year} ${p.hour}:${p.minute}:${p.second} UTC+7`;
}

export function formatShortDateTime(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  const p = timeParts(date);
  return `${p.day}/${p.month} ${p.hour}:${p.minute} UTC+7`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function severityTone(severity: ResidualSeverity): "critical" | "high" | "medium" | "low" | "pass" | "neutral" {
  switch (severity) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "high";
    case "MEDIUM":
      return "medium";
    case "LOW":
      return "low";
    case "INFO":
      return "pass";
    default:
      return "neutral";
  }
}

export function verificationTone(status: VerificationStatus): "critical" | "high" | "medium" | "low" | "pass" | "primary" | "neutral" {
  switch (status) {
    case "CONFIRMED":
      return "critical";
    case "MITIGATED_BY_CONTROL":
      return "pass";
    case "FALSE_POSITIVE":
    case "NOT_APPLICABLE":
      return "low";
    default:
      return "neutral";
  }
}

export function statusTone(status: ProjectStatus): "primary" | "pass" | "medium" | "low" | "neutral" {
  switch (status) {
    case "ACTIVE":
      return "primary";
    case "FINALIZED":
      return "pass";
    case "TEST":
      return "medium";
    default:
      return "neutral";
  }
}

export function severityLabel(severity: Severity | ResidualSeverity): string {
  return SEVERITY_LABELS[severity] ?? severity;
}
