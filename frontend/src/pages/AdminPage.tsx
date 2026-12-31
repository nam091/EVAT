import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  Activity,
  BookOpen,
  Bot,
  CheckCircle2,
  Database,
  FileClock,
  FileJson2,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Upload,
  XCircle,
} from "lucide-react";
import { api, errorMessage } from "../lib/api";
import {
  AUDIT_ACTION_LABELS,
  ROLE_LABELS,
  ROLE_SHORT,
  SEVERITY_LABELS,
  SOURCE_LABELS,
  STATUS_LABELS,
  VERIFICATION_STATUS_LABELS,
  formatDateTime,
} from "../lib/format";
import type { AdminUser, AuditLog, Flags, HealthPayload, KnowledgeState, Role } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  ErrorBanner,
  InfoNote,
  LoadingBlock,
  Modal,
  PageHeader,
  SegmentedControl,
  Select,
  cn,
} from "../components/ui";

const ROLES: Role[] = ["PLATFORM_ADMIN", "VA_LEAD", "VA_ENGINEER", "DEV_INFRA"];

const ROLE_DESCRIPTIONS: Record<Role, string> = {
  PLATFORM_ADMIN: "Quản trị nền tảng: quản lý người dùng, cờ tính năng, audit toàn hệ thống. Không được truy cập dữ liệu dự án (403).",
  VA_LEAD: "Trưởng nhóm VA: toàn quyền với dự án trong tenant (tạo/xóa dự án, nạp dữ liệu, xác minh, chốt dự án).",
  VA_ENGINEER: "Kỹ sư VA: đọc/ghi dữ liệu dự án, nạp dữ liệu, xác minh và tạo snapshot.",
  DEV_INFRA: "Dev / Infra: chỉ đọc dữ liệu dự án, không thể nạp hay xác minh.",
};

const UUID_RE = /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g;
const UUID_TEST_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

const TARGET_TYPE_LABELS: Record<string, string> = {
  user: "Người dùng",
  project: "Dự án",
  ingest_batch: "Lượt nạp dữ liệu",
  finding_verification: "Xác minh bằng chứng",
  stride: "Đánh giá STRIDE",
  assessment_snapshot: "Snapshot",
  graph_edge: "Luồng dữ liệu",
  graph_node: "Thành phần đồ thị",
  evidence_attachment: "Bằng chứng đính kèm",
  knowledge_override: "Kho tri thức nội bộ",
};

const PROJECT_FIELD_LABELS: Record<string, string> = {
  name: "Tên dự án",
  description: "Mô tả",
  crown_jewel_roles: "Crown Jewel",
};

const USER_FIELD_LABELS: Record<string, string> = {
  display_name: "Họ tên",
  email: "Email",
  role: "Vai trò",
  is_active: "Trạng thái",
  password: "Mật khẩu",
};

const STRIDE_RESULT_LABELS: Record<string, string> = {
  NEEDS_REVIEW: "Cần kiểm tra thêm",
  MITIGATED: "Đã có kiểm soát",
  ACCEPTED_RISK: "Chấp nhận rủi ro",
  NOT_APPLICABLE: "Không áp dụng",
};

function redactUuids(text: string): string {
  return text.replace(UUID_RE, "••••");
}

function labelOf<K extends string>(map: Record<K, string>, value: unknown): string {
  const key = typeof value === "string" ? value : "";
  if (key && Object.prototype.hasOwnProperty.call(map, key)) return map[key as K];
  return String(value ?? "—");
}

function auditSummary(log: AuditLog): string {
  const d = (log.detail || {}) as Record<string, unknown>;
  const pick = (...keys: string[]) => keys.map((k) => d[k]).filter((v) => v !== undefined && v !== null && v !== "");
  switch (log.action) {
    case "auth.login":
      return `Tài khoản ${pick("username")[0] ?? log.actor_username} đăng nhập hệ thống`;
    case "project.created":
      return `Tạo dự án ${pick("name")[0] ?? ""} (${pick("code")[0] ?? ""})`;
    case "project.updated":
      return `Cập nhật trường: ${Array.isArray(d.fields) ? (d.fields as string[]).map((field) => PROJECT_FIELD_LABELS[field] ?? field).join(", ") : "—"}`;
    case "project.status_changed":
    case "project.finalized":
      return `Chuyển trạng thái sang ${labelOf(STATUS_LABELS, pick("status")[0])}`;
    case "project.deleted":
      return `Xóa dự án ${pick("code")[0] ?? ""}`;
    case "ingest.completed":
      return `Nạp ${labelOf(SOURCE_LABELS, pick("source_kind")[0])} · ${pick("filename")[0] ?? ""}`;
    case "verification.recorded":
      return `Xác minh phát hiện: ${labelOf(VERIFICATION_STATUS_LABELS, pick("status")[0])} → tồn dư ${labelOf(SEVERITY_LABELS, pick("residual_severity")[0])}`;
    case "verification.deleted":
      return `Xóa xác minh (${labelOf(VERIFICATION_STATUS_LABELS, pick("status")[0])})`;
    case "verification.bulk_recorded":
      return `Xác minh hàng loạt ${pick("count")[0] ?? 0} phát hiện · ${labelOf(VERIFICATION_STATUS_LABELS, pick("status")[0])}`;
    case "evidence.uploaded":
      return `Tải bằng chứng ${pick("filename")[0] ?? ""} (${pick("size_bytes")[0] ?? 0} bytes)`;
    case "evidence.deleted":
      return `Xóa bằng chứng ${pick("filename")[0] ?? ""}`;
    case "graph.node_overridden":
      return `Tùy chỉnh thành phần: ${Array.isArray(d.changes) ? (d.changes as string[]).join(", ") : "—"}`;
    case "graph.nodes_merged":
      return `Gộp ${pick("source_key")[0] ?? ""} vào ${pick("target_key")[0] ?? ""}`;
    case "knowledge.override_updated":
      return `Cập nhật kho CVE→CWE từ ${pick("filename")[0] ?? ""} (${pick("entry_count")[0] ?? 0} bản ghi)`;
    case "knowledge.override_deleted":
      return `Khôi phục kho CVE→CWE mặc định (${pick("removed")[0] ?? 0} bản ghi override)`;
    case "flow.provenance_updated": {
      const action = pick("action")[0];
      const actionLabel = action === "CONFIRM" ? "Xác nhận" : action === "DISMISS" ? "Bỏ" : action === "REOPEN" ? "Mở lại" : String(action ?? "Cập nhật");
      return `${actionLabel} luồng dữ liệu${d.note ? ` · ${String(d.note)}` : ""}`;
    }
    case "stride.note_saved":
      return `Lưu đánh giá STRIDE hạng mục ${pick("category")[0] ?? ""}${d.manual_result ? ` · ${labelOf(STRIDE_RESULT_LABELS, d.manual_result)}` : ""}`;
    case "stride.note_cleared":
      return `Xóa đánh giá STRIDE hạng mục ${pick("category")[0] ?? ""}`;
    case "snapshot.created":
      return `Tạo snapshot ${pick("label")[0] ?? ""} (${d.kind === "RETEST" ? "Retest" : "Baseline"})`;
    case "ai.advisory_generated":
      return `Sinh gợi ý AI (${pick("model")[0] ?? "internal"}) · trạng thái UNVERIFIED`;
    case "admin.user_created":
      return `Tạo người dùng ${pick("username")[0] ?? ""} · ${pick("role")[0] ?? ""}`;
    case "admin.user_updated":
      return `Cập nhật ${pick("username")[0] ?? ""}: ${Array.isArray(d.changes) ? (d.changes as string[]).map((field) => USER_FIELD_LABELS[field] ?? field).join(", ") : "—"}`;
    default:
      return Object.keys(d).length > 0 ? "Có chi tiết đính kèm" : "—";
  }
}

function roleTone(role: Role): "critical" | "primary" | "pass" | "neutral" {
  if (role === "PLATFORM_ADMIN") return "critical";
  if (role === "VA_LEAD") return "primary";
  if (role === "VA_ENGINEER") return "pass";
  return "neutral";
}

function Toggle({
  checked,
  onChange,
  disabled,
  label,
  testId,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  label: string;
  testId?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      data-testid={testId}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors",
        checked ? "border-primary bg-primary" : "border-subtle bg-canvas",
        disabled && "cursor-not-allowed opacity-50",
      )}
    >
      <span
        className={cn(
          "inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition-transform",
          checked ? "translate-x-[18px]" : "translate-x-[2px]",
        )}
      />
    </button>
  );
}

function UserModal({
  open,
  editing,
  currentUserId,
  onClose,
  onSaved,
}: {
  open: boolean;
  editing: AdminUser | null;
  currentUserId: string | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("VA_ENGINEER");
  const [password, setPassword] = useState("");
  const [isActive, setIsActive] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setUsername(editing?.username ?? "");
    setDisplayName(editing?.display_name ?? "");
    setEmail(editing?.email ?? "");
    setRole(editing?.role ?? "VA_ENGINEER");
    setPassword("");
    setIsActive(editing?.is_active ?? true);
    setError(null);
  }, [open, editing]);

  const isSelf = Boolean(editing && currentUserId && editing.id === currentUserId);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    if (!editing && !/^[a-zA-Z0-9._-]{3,40}$/.test(username.trim())) {
      setError("Tên đăng nhập 3–40 ký tự, chỉ gồm chữ, số, dấu chấm, gạch dưới, gạch ngang.");
      return;
    }
    if (!editing && password.length < 8) {
      setError("Mật khẩu cần tối thiểu 8 ký tự.");
      return;
    }
    if (editing && password && password.length < 8) {
      setError("Mật khẩu mới cần tối thiểu 8 ký tự.");
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.admin.updateUser(editing.id, {
          display_name: displayName.trim() || editing.username,
          email: email.trim(),
          role: isSelf ? editing.role : role,
          is_active: isSelf ? editing.is_active : isActive,
          password: password ? password : undefined,
        });
        toast.success("Đã cập nhật người dùng", displayName.trim() || editing.username);
      } else {
        await api.admin.createUser({
          username: username.trim(),
          password,
          role,
          display_name: displayName.trim() || username.trim(),
          email: email.trim(),
        });
        toast.success("Đã tạo người dùng", `${username.trim()} · ${ROLE_SHORT[role]}`);
      }
      await onSaved();
      onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={() => (saving ? undefined : onClose())}
      title={editing ? `Sửa người dùng ${editing.username}` : "Thêm người dùng"}
      subtitle={editing ? "Cập nhật thông tin, vai trò, trạng thái hoặc đặt lại mật khẩu." : "Tài khoản mới thuộc tenant hiện tại và nhận vai trò theo RBAC 4 vai trò."}
      closeOnBackdrop={!saving}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={saving}>
            Hủy
          </Button>
          <Button variant="primary" loading={saving} type="submit" form="user-form">
            {editing ? "Lưu thay đổi" : "Tạo người dùng"}
          </Button>
        </>
      }
    >
      <form id="user-form" onSubmit={submit} className="space-y-4" noValidate>
        {error ? <ErrorBanner message={error} /> : null}
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="user-username" className="evat-label">
              Tên đăng nhập <span className="text-danger">*</span>
            </label>
            <input
              id="user-username"
              className="evat-input font-mono"
              data-autofocus={editing ? undefined : true}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              disabled={Boolean(editing)}
              placeholder="vd: engineer2"
              maxLength={40}
            />
          </div>
          <div>
            <label htmlFor="user-display" className="evat-label">
              Tên hiển thị
            </label>
            <input id="user-display" className="evat-input" value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="vd: Kỹ sư VA 2" maxLength={120} />
          </div>
        </div>
        <div>
          <label htmlFor="user-email" className="evat-label">
            Email
          </label>
          <input id="user-email" type="email" className="evat-input" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="user@noibo.local" maxLength={160} />
        </div>
        <div>
          <label htmlFor="user-role" className="evat-label">
            Vai trò
          </label>
          <Select id="user-role" value={role} onChange={(e) => setRole(e.target.value as Role)} disabled={isSelf}>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {ROLE_SHORT[r]} — {ROLE_LABELS[r]}
              </option>
            ))}
          </Select>
          <p className="mt-1.5 text-[11px] leading-relaxed text-muted">{ROLE_DESCRIPTIONS[role]}</p>
          {isSelf ? <p className="mt-1 text-[11px] text-warn">Không thể tự thay đổi vai trò hoặc vô hiệu hóa chính mình.</p> : null}
        </div>
        <div>
          <label htmlFor="user-password" className="evat-label">
            {editing ? "Mật khẩu mới (để trống nếu không đổi)" : "Mật khẩu"}
          </label>
          <input
            id="user-password"
            type="password"
            autoComplete="new-password"
            className="evat-input"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Tối thiểu 8 ký tự"
            maxLength={128}
          />
        </div>
        {editing ? (
          <div className="flex items-center justify-between rounded-lg border border-subtle bg-canvas/50 px-3 py-2.5">
            <div>
              <p className="text-[13px] font-medium text-ink">Kích hoạt tài khoản</p>
              <p className="text-[11px] text-muted">Tài khoản bị vô hiệu hóa sẽ không đăng nhập được.</p>
            </div>
            <Toggle checked={isActive} onChange={setIsActive} disabled={isSelf} label="Kích hoạt tài khoản" />
          </div>
        ) : null}
      </form>
    </Modal>
  );
}

export function AdminPage() {
  const user = useAuthStore((s) => s.user);
  const setFlags = useAuthStore((s) => s.setFlags);
  const [tab, setTab] = useState("users");
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [flags, setLocalFlags] = useState<Flags | null>(null);
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState<string | null>(null);
  const [actionFilter, setActionFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<AdminUser | null>(null);
  const [flagBusy, setFlagBusy] = useState<string | null>(null);
  const [version, setVersion] = useState("");
  const [appName, setAppName] = useState("EVAT");
  const [knowledge, setKnowledge] = useState<KnowledgeState | null>(null);
  const [knowledgeBusy, setKnowledgeBusy] = useState(false);
  const [knowledgeFile, setKnowledgeFile] = useState<File | null>(null);
  const knowledgeInputRef = useRef<HTMLInputElement>(null);

  const loadUsers = useCallback(async () => {
    const res = await api.admin.users();
    setUsers(res.users);
  }, []);

  const loadLogs = useCallback(async (action: string) => {
    setLogsLoading(true);
    setLogsError(null);
    try {
      const res = await api.admin.auditLogs({ action: action || undefined, limit: 200 });
      setLogs(res.logs);
    } catch (err) {
      setLogsError(errorMessage(err));
    } finally {
      setLogsLoading(false);
    }
  }, []);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [usersRes, settingsRes, healthRes, knowledgeRes] = await Promise.all([
        api.admin.users(),
        api.admin.settings(),
        api.admin.health(),
        api.admin.knowledge(),
      ]);
      setUsers(usersRes.users);
      setLocalFlags(settingsRes.flags);
      setVersion(settingsRes.version);
      setAppName(settingsRes.app_name);
      setHealth(healthRes);
      setKnowledge(knowledgeRes);
      setFlags(settingsRes.flags);
      await loadLogs(actionFilter);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loadLogs, setFlags]);

  useEffect(() => {
    void loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const openCreate = () => {
    setEditing(null);
    setModalOpen(true);
  };

  const openEdit = (target: AdminUser) => {
    setEditing(target);
    setModalOpen(true);
  };

  const toggleFlag = async (key: "enable_ai_advisory" | "enable_cloud_iac", next: boolean) => {
    setFlagBusy(key);
    try {
      const res = await api.admin.updateSettings({ [key]: next });
      setLocalFlags(res.flags);
      setFlags(res.flags);
      toast.success("Đã cập nhật cờ tính năng", key === "enable_ai_advisory" ? `AI Advisory: ${res.flags.enable_ai_advisory ? "Bật" : "Tắt"}` : "Cloud/IaC");
    } catch (err) {
      toast.error("Không cập nhật được cờ tính năng", errorMessage(err));
    } finally {
      setFlagBusy(null);
    }
  };

  const uploadKnowledge = async () => {
    if (!knowledgeFile) {
      toast.warning("Chưa chọn tệp JSON", "Chọn tệp cve_cwe.json hợp lệ trước khi tải lên.");
      return;
    }
    setKnowledgeBusy(true);
    try {
      const res = await api.admin.uploadCveCwe(knowledgeFile);
      setKnowledge(res);
      setKnowledgeFile(null);
      if (knowledgeInputRef.current) knowledgeInputRef.current.value = "";
      toast.success("Đã cập nhật kho tri thức CVE→CWE", `${res.cve_cwe.entry_count} bản ghi · ${res.cve_cwe.cwe_count} CWE`);
      await loadLogs(actionFilter);
    } catch (err) {
      toast.error("Không cập nhật được kho tri thức", errorMessage(err));
    } finally {
      setKnowledgeBusy(false);
    }
  };

  const resetKnowledge = async () => {
    setKnowledgeBusy(true);
    try {
      const res = await api.admin.resetCveCwe();
      setKnowledge({ cve_cwe: res.cve_cwe });
      toast.success("Đã khôi phục kho CVE→CWE mặc định", `Đã xóa ${res.removed} bản ghi override`);
      await loadLogs(actionFilter);
    } catch (err) {
      toast.error("Không khôi phục được kho tri thức", errorMessage(err));
    } finally {
      setKnowledgeBusy(false);
    }
  };

  const actionOptions = useMemo(() => {
    const unique = new Set<string>([...Object.keys(AUDIT_ACTION_LABELS), ...logs.map((l) => l.action)]);
    return Array.from(unique).sort();
  }, [logs]);

  return (
    <div>
      <PageHeader
        title="Quản trị nền tảng"
        meta={
          <span className="text-[11px] text-muted">
            {appName} v{version || "2.1"} · Tenant: <strong className="text-ink">{user?.tenant_name || "Nội bộ"}</strong>
          </span>
        }
        actions={
          <Button variant="secondary" size="sm" icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={() => void loadAll()} disabled={loading}>
            Tải lại
          </Button>
        }
      />

      {error ? <ErrorBanner title="Không tải được dữ liệu quản trị" message={error} action={<Button size="sm" onClick={() => void loadAll()}>Thử lại</Button>} /> : null}

      {loading && users.length === 0 ? (
        <LoadingBlock label="Đang tải dữ liệu quản trị…" />
      ) : (
        <div className="space-y-4">
          <SegmentedControl
            variant="tabs"
            items={[
              { id: "users", label: `Người dùng & RBAC (${users.length})`, testId: "admin-tab-users" },
              { id: "audit", label: `Nhật ký kiểm toán (${logs.length})`, testId: "admin-tab-audit" },
              { id: "features", label: "Tính năng & Sức khỏe", testId: "admin-tab-features" },
            ]}
            active={tab}
            onChange={setTab}
            ariaLabel="Khu vực quản trị"
            testId="admin-tabs"
          />

          {tab === "users" ? (
            <>
              <Card>
                <CardHeader
                  title="Người dùng trong tenant"
                  subtitle="Bốn vai trò cố định: PLATFORM_ADMIN, VA_LEAD, VA_ENGINEER, DEV_INFRA"
                  actions={
                    <Button variant="primary" size="sm" icon={<Plus className="h-3.5 w-3.5" />} onClick={openCreate} data-testid="admin-create-user">
                      Thêm người dùng
                    </Button>
                  }
                />
                <div className="overflow-x-auto">
                  <table className="evat-table motion-table" data-testid="admin-users-table">
                    <thead>
                      <tr>
                        <th>Người dùng</th>
                        <th>Email</th>
                        <th>Vai trò</th>
                        <th>Trạng thái</th>
                        <th>Tạo lúc</th>
                        <th className="text-right">Hành động</th>
                      </tr>
                    </thead>
                    <tbody>
                      {users.map((u) => (
                        <tr key={u.id} data-username={u.username}>
                          <td>
                            <p className="font-medium text-ink">{u.display_name || u.username}</p>
                            <p className="mt-0.5 font-mono text-[10px] text-muted">{u.username}</p>
                          </td>
                          <td className="text-xs text-muted">{u.email || "—"}</td>
                          <td>
                            <Badge tone={roleTone(u.role)} title={ROLE_DESCRIPTIONS[u.role]}>
                              {ROLE_SHORT[u.role]}
                            </Badge>
                            <p className="mt-1 text-[10px] text-muted">{ROLE_LABELS[u.role]}</p>
                          </td>
                          <td>
                            {u.is_active ? (
                              <Badge tone="pass">
                                <CheckCircle2 className="h-3 w-3" aria-hidden />
                                Đang hoạt động
                              </Badge>
                            ) : (
                              <Badge tone="low">
                                <XCircle className="h-3 w-3" aria-hidden />
                                Đã vô hiệu hóa
                              </Badge>
                            )}
                          </td>
                          <td className="whitespace-nowrap text-xs text-muted">{formatDateTime(u.created_at)}</td>
                          <td className="text-right">
                            <Button variant="secondary" size="sm" icon={<Pencil className="h-3.5 w-3.5" />} onClick={() => openEdit(u)}>
                              Sửa
                            </Button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>

              <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
                {ROLES.map((r) => (
                  <Card key={r} className="p-3.5">
                    <Badge tone={roleTone(r)}>{ROLE_SHORT[r]}</Badge>
                    <p className="mt-2 text-[12px] font-semibold text-ink">{ROLE_LABELS[r]}</p>
                    <p className="mt-1 text-[11px] leading-relaxed text-muted">{ROLE_DESCRIPTIONS[r]}</p>
                  </Card>
                ))}
              </div>
            </>
          ) : null}

          {tab === "audit" ? (
            <Card>
              <CardHeader
                title="Nhật ký kiểm toán"
                subtitle="Ghi nhận mọi thao tác đăng nhập, dự án, nạp dữ liệu, xác minh, snapshot và quản trị"
                actions={
                  <div className="flex items-center gap-2">
                    <Select
                      aria-label="Lọc theo hành động"
                      className="w-[230px]"
                      value={actionFilter}
                      onChange={(e) => {
                        setActionFilter(e.target.value);
                        void loadLogs(e.target.value);
                      }}
                    >
                      <option value="">Tất cả hành động</option>
                      {actionOptions.map((action) => (
                        <option key={action} value={action}>
                          {AUDIT_ACTION_LABELS[action] ?? action}
                        </option>
                      ))}
                    </Select>
                    <Button variant="ghost" size="sm" icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={() => void loadLogs(actionFilter)}>
                      Làm mới
                    </Button>
                  </div>
                }
              />
              {logsError ? (
                <CardBody>
                  <ErrorBanner message={logsError} />
                </CardBody>
              ) : logsLoading && logs.length === 0 ? (
                <LoadingBlock label="Đang tải nhật ký…" />
              ) : logs.length === 0 ? (
                <CardBody>
                  <EmptyState icon={<FileClock className="h-5 w-5" />} title="Chưa có bản ghi kiểm toán" description="Các thao tác trong hệ thống sẽ được ghi nhận tại đây." />
                </CardBody>
              ) : (
                <div className="overflow-x-auto">
                  <table className="evat-table motion-table" data-testid="admin-audit-table">
                    <thead>
                      <tr>
                        <th>Thời gian</th>
                        <th>Người thực hiện</th>
                        <th>Hành động</th>
                        <th>Diễn giải</th>
                        <th>Đối tượng</th>
                        <th>Chi tiết</th>
                      </tr>
                    </thead>
                    <tbody>
                      {logs.map((log) => {
                        const detailText = redactUuids(JSON.stringify(log.detail || {}, null, 2));
                        return (
                          <tr key={log.id} data-action={log.action}>
                            <td className="whitespace-nowrap text-xs text-muted">{formatDateTime(log.created_at)}</td>
                            <td className="whitespace-nowrap">
                              <p className="text-xs font-medium text-ink">{log.actor_username}</p>
                              <p className="text-[10px] text-muted">{log.actor_role}</p>
                            </td>
                            <td>
                              <Badge tone="neutral">{AUDIT_ACTION_LABELS[log.action] ?? log.action}</Badge>
                            </td>
                            <td className="max-w-[320px] text-xs text-ink/90">{auditSummary(log)}</td>
                            <td className="whitespace-nowrap text-[11px] text-muted">
                              {TARGET_TYPE_LABELS[log.target_type] ?? log.target_type}
                              {log.target_id && !UUID_TEST_RE.test(log.target_id) ? <span className="ml-1 font-mono text-ink">{log.target_id}</span> : null}
                            </td>
                            <td>
                              {Object.keys(log.detail || {}).length > 0 ? (
                                <details className="text-[11px] text-muted">
                                  <summary className="cursor-pointer select-none text-primary hover:underline">Xem</summary>
                                  <pre className="mt-1 max-w-[280px] overflow-x-auto rounded bg-canvas p-2 font-mono text-[10px] text-ink">{detailText}</pre>
                                </details>
                              ) : (
                                <span className="text-[11px] text-muted">—</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          ) : null}

          {tab === "features" ? (
            <div className="grid gap-4 xl:grid-cols-2">
              <Card>
                <CardHeader title="Cờ tính năng" subtitle="Cấu hình theo tenant, lưu trong CSDL và ghi audit" />
                <CardBody className="space-y-3">
                  <div className="flex items-start justify-between gap-3 rounded-lg border border-subtle bg-canvas/40 px-3 py-3">
                    <div className="flex items-start gap-2.5">
                      <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-advisory/10 text-advisory">
                        <Bot className="h-4 w-4" aria-hidden />
                      </span>
                      <div>
                        <p className="text-[13px] font-semibold text-ink">AI Advisory (STRIDE)</p>
                        <p className="mt-0.5 text-[11px] leading-relaxed text-muted">
                          Mặc định tắt. Khi bật, kỹ sư có thể gọi gợi ý câu hỏi từ endpoint LLM nội bộ/ZDR; mọi đầu ra luôn gắn nhãn <strong>UNVERIFIED</strong> và không được coi là kết luận.
                        </p>
                        {flags && !flags.ai_endpoint_configured ? (
                          <p className="mt-1 text-[11px] text-warn">Chưa cấu hình EVAT_AI_ENDPOINT trên máy chủ — gọi gợi ý sẽ trả lỗi 422 AI_NOT_CONFIGURED.</p>
                        ) : null}
                      </div>
                    </div>
                    <Toggle
                      checked={Boolean(flags?.enable_ai_advisory)}
                      onChange={(next) => void toggleFlag("enable_ai_advisory", next)}
                      disabled={flagBusy !== null}
                      label="Bật/tắt AI Advisory"
                      testId="flag-ai-advisory"
                    />
                  </div>

                  <div className="flex items-start justify-between gap-3 rounded-lg border border-subtle bg-canvas/40 px-3 py-3 opacity-80">
                    <div className="flex items-start gap-2.5">
                      <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-canvas text-muted ring-1 ring-subtle">
                        <Lock className="h-4 w-4" aria-hidden />
                      </span>
                      <div>
                        <p className="flex items-center gap-1.5 text-[13px] font-semibold text-ink">
                          Cloud / IaC
                          <Badge tone="low">Đã khóa</Badge>
                        </p>
                        <p className="mt-0.5 text-[11px] leading-relaxed text-muted">
                          Nằm ngoài luồng VA-First ở phiên bản này. Cổng <span className="font-mono">EVAT_ENABLE_CLOUD_IAC</span> bị khóa ở <span className="font-mono">false</span>; bật sẽ bị từ chối 422.
                        </p>
                      </div>
                    </div>
                    <Toggle checked={false} onChange={() => undefined} disabled label="Cloud IaC bị khóa" testId="flag-cloud-iac" />
                  </div>
                </CardBody>
              </Card>

              <Card>
                <CardHeader
                  title="Sức khỏe hệ thống"
                  subtitle="Kiểm tra trực tiếp CSDL, RLS và cấu hình máy chủ"
                  actions={
                    health ? (
                      <Badge tone={health.status === "ok" ? "pass" : "medium"}>
                        {health.status === "ok" ? <CheckCircle2 className="h-3 w-3" aria-hidden /> : <XCircle className="h-3 w-3" aria-hidden />}
                        {health.status === "ok" ? "Ổn định" : "Suy giảm"}
                      </Badge>
                    ) : null
                  }
                />
                <CardBody>
                  {health ? (
                    <div className="space-y-3">
                      <div className="grid grid-cols-2 gap-2">
                        <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
                          <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">CSDL</p>
                          <p className="mt-0.5 flex items-center gap-1.5 text-sm font-semibold text-ink">
                            <Database className="h-3.5 w-3.5 text-muted" aria-hidden />
                            {health.db ? "Kết nối được" : "Không kết nối được"}
                          </p>
                        </div>
                        <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
                          <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Phiên bản</p>
                          <p className="mt-0.5 text-sm font-semibold text-ink">
                            {health.app_name} v{health.version}
                          </p>
                        </div>
                        <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
                          <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">RLS (bật + force)</p>
                          <p className="mt-0.5 flex items-center gap-1.5 text-sm font-semibold text-ink">
                            <ShieldCheck className="h-3.5 w-3.5 text-pass" aria-hidden />
                            {health.rls_enabled_tables}/{health.rls_expected_tables} bảng dữ liệu dự án
                          </p>
                        </div>
                        <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
                          <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Cờ máy chủ</p>
                          <p className="mt-0.5 text-[11px] text-ink">
                            Cloud/IaC: <strong>{health.flags.enable_cloud_iac ? "bật" : "tắt (khóa)"}</strong>
                            <br />
                            AI Advisory: <strong>{health.flags.enable_ai_advisory ? "bật" : "tắt"}</strong>
                          </p>
                        </div>
                      </div>
                      {health.error ? <ErrorBanner message={health.error} /> : null}
                      <InfoNote>
                        <span className="flex items-start gap-1.5">
                          <Activity className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
                          <span>
                            Mọi bảng dữ liệu dự án đều bật Row-Level Security ở chế độ FORCE, cô lập theo tenant và người dùng hiện tại. Kết quả đọc từ <span className="font-mono">GET /api/v1/health</span>.
                          </span>
                        </span>
                      </InfoNote>
                    </div>
                  ) : (
                    <p className="text-xs text-muted">Không có dữ liệu sức khỏe.</p>
                  )}
                </CardBody>
              </Card>

              <Card className="xl:col-span-2" data-testid="knowledge-card">
                <CardHeader
                  title="Kho tri thức nội bộ (CVE → CWE)"
                  subtitle="Cập nhật cục bộ, lưu theo tenant trong knowledge_overrides (RLS FORCE) và ghi audit — không gọi mạng ngoài"
                  actions={
                    <Badge tone={knowledge?.cve_cwe.present ? "primary" : "neutral"}>
                      <BookOpen className="h-3 w-3" aria-hidden />
                      {knowledge?.cve_cwe.present ? "Đang dùng bản override" : "Bản mặc định đóng gói"}
                    </Badge>
                  }
                />
                <CardBody className="space-y-3">
                  <div className="grid gap-2 sm:grid-cols-3">
                    <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Bản ghi CVE</p>
                      <p className="mt-0.5 text-[18px] font-semibold tabular-nums text-ink">{knowledge?.cve_cwe.entry_count ?? 0}</p>
                    </div>
                    <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Mã CWE</p>
                      <p className="mt-0.5 text-[18px] font-semibold tabular-nums text-ink">{knowledge?.cve_cwe.cwe_count ?? 0}</p>
                    </div>
                    <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Cập nhật gần nhất</p>
                      <p className="mt-1 text-[11px] font-medium text-ink">
                        {knowledge?.cve_cwe.present ? formatDateTime(knowledge.cve_cwe.updated_at) : "Chưa có override"}
                      </p>
                      {knowledge?.cve_cwe.filename ? <p className="truncate text-[10px] text-muted">{knowledge.cve_cwe.filename}</p> : null}
                    </div>
                  </div>
                  <div className="rounded-lg border border-subtle bg-canvas/40 px-3 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        ref={knowledgeInputRef}
                        type="file"
                        accept=".json,application/json"
                        data-testid="knowledge-file-input"
                        className="sr-only"
                        onChange={(event) => setKnowledgeFile(event.target.files?.[0] ?? null)}
                      />
                      <Button
                        variant="secondary"
                        size="sm"
                        icon={<FileJson2 className="h-3.5 w-3.5" />}
                        onClick={() => knowledgeInputRef.current?.click()}
                        disabled={knowledgeBusy}
                      >
                        Chọn tệp JSON
                      </Button>
                      <span className="min-w-0 flex-1 truncate text-[11px] text-muted">
                        {knowledgeFile ? knowledgeFile.name : "Schema: đối tượng JSON ánh xạ \"CVE-YYYY-NNNN\" → [\"CWE-...\", ...], tối đa 2 MB / 5000 bản ghi"}
                      </span>
                      <Button
                        variant="primary"
                        size="sm"
                        icon={<Upload className="h-3.5 w-3.5" />}
                        loading={knowledgeBusy}
                        disabled={!knowledgeFile}
                        onClick={() => void uploadKnowledge()}
                        data-testid="knowledge-upload-button"
                      >
                        Tải lên kho tri thức
                      </Button>
                      <Button
                        variant="secondary"
                        size="sm"
                        icon={<RotateCcw className="h-3.5 w-3.5" />}
                        loading={knowledgeBusy}
                        disabled={!knowledge?.cve_cwe.present}
                        onClick={() => void resetKnowledge()}
                        data-testid="knowledge-reset-button"
                      >
                        Khôi phục mặc định
                      </Button>
                    </div>
                    <p className="mt-2 text-[10px] leading-relaxed text-muted">
                      Override chỉ áp dụng cho tenant hiện tại và được nạp ưu tiên khi ánh xạ CVE→CWE→STRIDE; tệp sai schema bị từ chối 422 và không làm thay đổi dữ liệu hiện có.
                    </p>
                  </div>
                </CardBody>
              </Card>
            </div>
          ) : null}
        </div>
      )}

      <UserModal
        open={modalOpen}
        editing={editing}
        currentUserId={user?.id ?? null}
        onClose={() => setModalOpen(false)}
        onSaved={async () => {
          await loadUsers();
          await loadLogs(actionFilter);
        }}
      />
    </div>
  );
}
