import type {
  AdminUser,
  AiSettings,
  AiSettingsUpdate,
  AuditLog,
  BulkVerificationPayload,
  BulkVerificationResponse,
  BundleImportResponse,
  CompensatingControl,
  DemoAccount,
  EvidenceAttachment,
  ExcelImportResponse,
  FindingsResponse,
  Flags,
  GraphPayload,
  HealthPayload,
  IngestBatch,
  IngestSummary,
  KnowledgeState,
  KpiPayload,
  Project,
  ProjectStatus,
  RemediationPlan,
  RetestDiff,
  Role,
  Snapshot,
  StrideCell,
  StrideMatrix,
  SubdiagramPayload,
  TcvnPayload,
  User,
  VerificationResponse,
  VerificationStatus,
  VerificationSummary,
  WhatIfAction,
  WhatIfResult,
} from "./types";

const API_BASE = "/api/v1";
const TOKEN_KEY = "evat_token";

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export function getToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string | null): void {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    // ignore storage failures
  }
}

type QueryValue = string | number | boolean | null | undefined;

function buildUrl(path: string, query?: Record<string, QueryValue>): string {
  const params = new URLSearchParams();
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value === undefined || value === null || value === "") continue;
      params.set(key, String(value));
    }
  }
  const qs = params.toString();
  return `${API_BASE}${path}${qs ? `?${qs}` : ""}`;
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  query?: Record<string, QueryValue>;
  formData?: FormData;
  raw?: boolean;
  text?: boolean;
}

async function parseError(response: Response): Promise<ApiError> {
  let code = `HTTP_${response.status}`;
  let message = `Yêu cầu thất bại (HTTP ${response.status}).`;
  try {
    const data = (await response.json()) as { detail?: unknown };
    const detail = data?.detail;
    if (typeof detail === "string") {
      message = detail;
    } else if (detail && typeof detail === "object") {
      const obj = detail as { code?: string; message?: string };
      if (obj.code) code = obj.code;
      if (obj.message) message = obj.message;
    } else if (Array.isArray(detail) && detail.length > 0) {
      const first = detail[0] as { msg?: string; loc?: (string | number)[] };
      code = "VALIDATION_ERROR";
      message = first?.msg ? `Dữ liệu không hợp lệ: ${first.msg}` : "Dữ liệu gửi lên không hợp lệ.";
    }
  } catch {
    // keep default
  }
  return new ApiError(response.status, code, message);
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, query, formData, raw, text } = options;
  const headers: Record<string, string> = {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  let payload: BodyInit | undefined;
  if (formData) {
    payload = formData;
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  let response: Response;
  try {
    response = await fetch(buildUrl(path, query), { method, headers, body: payload });
  } catch {
    throw new ApiError(0, "NETWORK_ERROR", "Không kết nối được tới máy chủ EVAT.");
  }
  if (response.status === 401 && !path.startsWith("/auth/login")) {
    setToken(null);
    window.dispatchEvent(new CustomEvent("evat:unauthorized"));
  }
  if (!response.ok) {
    throw await parseError(response);
  }
  if (raw) {
    return response as unknown as T;
  }
  if (text) return (await response.text()) as T;
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

async function download(path: string, filename: string, query?: Record<string, QueryValue>): Promise<void> {
  const response = await request<Response>(path, { query, raw: true });
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1500);
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface MeResponse {
  user: User;
  flags: Flags;
  version: string;
  app_name: string;
}

export interface StrideNotePayload {
  target_type: "NODE_CLUSTER" | "FLOW";
  target_key: string;
  stride_category: string;
  manual_note: string;
  manual_result?: string | null;
}

export interface VerificationPayload {
  finding_ref_id: string;
  status: VerificationStatus;
  evidence_note: string;
  compensating_control_type?: CompensatingControl | null;
  original_severity?: string | null;
}

export interface PreviewPayload {
  original_severity: string;
  status: VerificationStatus;
  compensating_control_type?: CompensatingControl | null;
  lateral_movement_warning?: boolean;
}

export const api = {
  auth: {
    login: (username: string, password: string) => request<LoginResponse>("/auth/login", { method: "POST", body: { username, password } }),
    me: () => request<MeResponse>("/auth/me"),
    demoAccounts: () => request<{ accounts: DemoAccount[] }>("/auth/demo-accounts"),
    logout: () => request<{ ok: boolean }>("/auth/logout", { method: "POST" }),
  },
  projects: {
    list: () => request<{ projects: Project[] }>("/projects"),
    create: (payload: { name: string; code?: string; description?: string; status?: ProjectStatus; crown_jewel_roles?: string[] }) =>
      request<Project>("/projects", { method: "POST", body: payload }),
    get: (projectId: string) => request<Project>(`/projects/${projectId}`),
    update: (projectId: string, payload: { name?: string; description?: string; crown_jewel_roles?: string[] }) =>
      request<Project>(`/projects/${projectId}`, { method: "PATCH", body: payload }),
    changeStatus: (projectId: string, status: ProjectStatus) =>
      request<Project>(`/projects/${projectId}/status`, { method: "POST", body: { status } }),
    remove: (projectId: string) => request<{ deleted: boolean; remaining_rows: Record<string, number> }>(`/projects/${projectId}`, { method: "DELETE" }),
    exportBundle: (projectId: string, filename: string) => download(`/projects/${projectId}/bundle`, filename),
    importBundle: (file: File) => {
      const form = new FormData();
      form.append("file", file, file.name);
      return request<BundleImportResponse>("/projects/import-bundle", { method: "POST", formData: form });
    },
    batches: (projectId: string) => request<{ batches: IngestBatch[] }>(`/projects/${projectId}/ingest/batches`),
    auditLogs: (projectId: string) => request<{ logs: AuditLog[] }>(`/projects/${projectId}/audit-logs`),
  },
  ingest: {
    upload: (
      projectId: string,
      kind: "nessus" | "k8s" | "network" | "ad" | "architecture" | "host_audit",
      file: File,
      sourceMode?: string,
    ) => {
      const form = new FormData();
      form.append("file", file, file.name);
      if (kind === "k8s" && sourceMode) form.append("source_mode", sourceMode);
      const route = kind === "host_audit" ? "host-audit" : kind;
      return request<IngestSummary>(`/projects/${projectId}/ingest/${route}`, { method: "POST", formData: form });
    },
  },
  graph: {
    get: (projectId: string, params: { layers?: string; view?: string } = {}) =>
      request<GraphPayload>(`/projects/${projectId}/graph`, { query: params }),
    subdiagram: (projectId: string, clusterId: string) =>
      request<SubdiagramPayload>(`/projects/${projectId}/graph/clusters/${encodeURIComponent(clusterId)}`),
    nodeDetail: (projectId: string, key: string) => request<Record<string, unknown>>(`/projects/${projectId}/graph/node`, { query: { key } }),
    provenance: (projectId: string, payload: { edge_ids: string[]; action: "CONFIRM" | "DISMISS" | "REOPEN"; note?: string }) =>
      request<{ updated: number; action: string }>(`/projects/${projectId}/flows/provenance`, { method: "POST", body: payload }),
    overrideNode: (
      projectId: string,
      nodeKey: string,
      payload: { is_crown_jewel?: boolean; crown_jewel_reason?: string; trust_boundary?: string; zone?: string },
    ) => request<Record<string, unknown>>(`/projects/${projectId}/graph/nodes/${encodeURIComponent(nodeKey)}`, { method: "PATCH", body: payload }),
    mergeNodes: (projectId: string, payload: { source_key: string; target_key: string }) =>
      request<{ merged: boolean; moved_edges: number; merged_edges: number; moved_findings: number; merged_from_keys: string[] }>(
        `/projects/${projectId}/graph/merge-nodes`,
        { method: "POST", body: payload },
      ),
  },
  findings: {
    list: (
      projectId: string,
      params: { domain?: string; status?: string; severity?: string; search?: string; include_inactive?: boolean } = {},
    ) => request<FindingsResponse>(`/projects/${projectId}/findings`, { query: params }),
    summary: (projectId: string) => request<{ summary: VerificationSummary; total: number }>(`/projects/${projectId}/verifications/summary`),
    preview: (projectId: string, payload: PreviewPayload) =>
      request<{ residual_severity: string; effective_exposure: string }>(`/projects/${projectId}/verifications/preview`, { method: "POST", body: payload }),
    upsert: (projectId: string, payload: VerificationPayload) =>
      request<VerificationResponse>(`/projects/${projectId}/verifications`, { method: "POST", body: payload }),
    patch: (projectId: string, verificationId: string, payload: Partial<VerificationPayload>) =>
      request<VerificationResponse>(`/projects/${projectId}/verifications/${verificationId}`, { method: "PATCH", body: payload }),
    remove: (projectId: string, verificationId: string) =>
      request<{ deleted: boolean; feedback: VerificationResponse["feedback"] }>(`/projects/${projectId}/verifications/${verificationId}`, {
        method: "DELETE",
      }),
    bulk: (projectId: string, payload: BulkVerificationPayload) =>
      request<BulkVerificationResponse>(`/projects/${projectId}/verifications/bulk`, { method: "POST", body: payload }),
    importExcel: (projectId: string, file: File) => {
      const form = new FormData();
      form.append("file", file, file.name);
      return request<ExcelImportResponse>(`/projects/${projectId}/verifications/import-excel`, { method: "POST", formData: form });
    },
  },
  evidences: {
    list: (projectId: string, params: { finding_ref_id?: string; stride_assessment_id?: string } = {}) =>
      request<{ evidences: EvidenceAttachment[]; total: number }>(`/projects/${projectId}/evidences`, { query: params }),
    upload: (
      projectId: string,
      file: File,
      target: { finding_ref_id?: string; stride_assessment_id?: string },
    ) => {
      const form = new FormData();
      form.append("file", file, file.name);
      if (target.finding_ref_id) form.append("finding_ref_id", target.finding_ref_id);
      if (target.stride_assessment_id) form.append("stride_assessment_id", target.stride_assessment_id);
      return request<EvidenceAttachment>(`/projects/${projectId}/evidences`, { method: "POST", formData: form });
    },
    blob: async (projectId: string, evidenceId: string): Promise<Blob> => {
      const response = await request<Response>(`/projects/${projectId}/evidences/${evidenceId}/content`, { raw: true });
      return response.blob();
    },
    remove: (projectId: string, evidenceId: string) =>
      request<{ deleted: boolean }>(`/projects/${projectId}/evidences/${evidenceId}`, { method: "DELETE" }),
  },
  whatIf: {
    simulate: (projectId: string, actions: WhatIfAction[]) =>
      request<WhatIfResult>(`/projects/${projectId}/simulate/what-if`, { method: "POST", body: { actions } }),
    remediationPlan: (projectId: string) =>
      request<RemediationPlan>(`/projects/${projectId}/simulate/remediation-plan`, { method: "POST" }),
  },
  architecture: {
    sample: () => request<string>("/architecture/sample", { text: true }),
    extractionPrompt: () => request<string>("/architecture/extraction-prompt", { text: true }),
  },
  tcvn: {
    get: (projectId: string) => request<TcvnPayload>(`/projects/${projectId}/tcvn`),
  },
  stride: {
    matrix: (projectId: string) => request<StrideMatrix>(`/projects/${projectId}/stride`),
    saveNote: (projectId: string, payload: StrideNotePayload) =>
      request<{ cell: StrideCell; summary: StrideMatrix["summary"] }>(`/projects/${projectId}/stride/notes`, { method: "PUT", body: payload }),
    advisory: (projectId: string, payload: { target_type: string; target_key: string; stride_category: string; question?: string }) =>
      request<{ advisory: string; verification_status: string; model: string; notice: string }>(`/projects/${projectId}/stride/advisory`, {
        method: "POST",
        body: payload,
      }),
  },
  overview: {
    kpi: (projectId: string) => request<KpiPayload>(`/projects/${projectId}/kpi`),
    snapshots: (projectId: string) => request<{ snapshots: Snapshot[] }>(`/projects/${projectId}/snapshots`),
    createSnapshot: (projectId: string, payload: { label: string; kind: "BASELINE" | "RETEST" }) =>
      request<Snapshot>(`/projects/${projectId}/snapshots`, { method: "POST", body: payload }),
    retestDiff: (projectId: string, baselineId: string, currentId?: string) =>
      request<RetestDiff>(`/projects/${projectId}/retest-diff`, { query: { baseline_id: baselineId, current_id: currentId || undefined } }),
    exportFindingsJson: (projectId: string, filename: string) => download(`/projects/${projectId}/export/findings.json`, filename),
    exportFindingsXlsx: (projectId: string, filename: string) => download(`/projects/${projectId}/export/findings.xlsx`, filename),
    exportRetestDiffXlsx: (projectId: string, filename: string, baselineId: string, currentId?: string) =>
      download(`/projects/${projectId}/export/retest-diff.xlsx`, filename, { baseline_id: baselineId, current_id: currentId || undefined }),
    exportDrawio: (projectId: string, filename: string) => download(`/projects/${projectId}/export/diagram.drawio`, filename),
  },
  settings: {
    getAi: () => request<{ ai: AiSettings }>("/settings/ai"),
    updateAi: (payload: AiSettingsUpdate) => request<{ ai: AiSettings }>("/settings/ai", { method: "PUT", body: payload }),
  },
  admin: {
    users: () => request<{ users: AdminUser[] }>("/admin/users"),
    createUser: (payload: { username: string; password: string; role: Role; display_name?: string; email?: string }) =>
      request<AdminUser>("/admin/users", { method: "POST", body: payload }),
    updateUser: (userId: string, payload: { display_name?: string; email?: string; role?: Role; is_active?: boolean; password?: string }) =>
      request<AdminUser>(`/admin/users/${userId}`, { method: "PATCH", body: payload }),
    settings: () => request<{ flags: Flags; version: string; app_name: string }>("/admin/settings"),
    updateSettings: (payload: { enable_ai_advisory?: boolean; enable_cloud_iac?: boolean }) =>
      request<{ flags: Flags }>("/admin/settings", { method: "PUT", body: payload }),
    auditLogs: (params: { action?: string; limit?: number } = {}) => request<{ logs: AuditLog[] }>("/admin/audit-logs", { query: params }),
    health: () => request<HealthPayload>("/health"),
    knowledge: () => request<KnowledgeState>("/admin/knowledge"),
    uploadCveCwe: (file: File) => {
      const form = new FormData();
      form.append("file", file, file.name);
      return request<KnowledgeState>("/admin/knowledge/cve-cwe", { method: "POST", formData: form });
    },
    resetCveCwe: () => request<{ deleted: boolean; removed: number; cve_cwe: KnowledgeState["cve_cwe"] }>("/admin/knowledge/cve-cwe", { method: "DELETE" }),
  },
};

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "Đã xảy ra lỗi không xác định.";
}

export function errorCode(error: unknown): string {
  if (error instanceof ApiError) return error.code;
  return "UNKNOWN";
}
