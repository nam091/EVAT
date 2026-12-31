import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  CheckCircle2,
  Database,
  FilePlus2,
  FolderKanban,
  FolderOpen,
  Layers,
  Lock,
  Package,
  PackageOpen,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Upload,
  Waypoints,
} from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { STATUS_LABELS, formatDateTime } from "../lib/format";
import { navigate } from "../lib/router";
import type { Project, ProjectStatus } from "../lib/types";
import { canWriteProject, useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";
import {
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Modal,
  MoreMenu,
  PageHeader,
  Select,
  StatusBadge,
  type MenuItem,
} from "../components/ui";

interface ProjectFormState {
  name: string;
  code: string;
  description: string;
  status: ProjectStatus;
  crownJewelRoles: string;
}

const emptyForm: ProjectFormState = {
  name: "",
  code: "",
  description: "",
  status: "DRAFT",
  crownJewelRoles: "Database",
};

function StatTile({ label, value, tone }: { label: string; value: number; tone?: "danger" | "default" }) {
  return (
    <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
      <p className="min-h-[26px] text-[10px] font-semibold uppercase leading-tight tracking-wider text-muted">{label}</p>
      <p className={`mt-0.5 text-lg font-semibold tabular-nums ${tone === "danger" && value > 0 ? "text-danger" : "text-ink"}`}>{value}</p>
    </div>
  );
}

export function ProjectsPage() {
  const user = useAuthStore((s) => s.user);
  const canWrite = canWriteProject(user);
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [editing, setEditing] = useState<Project | null>(null);
  const [form, setForm] = useState<ProjectFormState>(emptyForm);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [confirmState, setConfirmState] = useState<{
    kind: "delete" | "status";
    project: Project;
    targetStatus?: ProjectStatus;
  } | null>(null);
  const [busyAction, setBusyAction] = useState(false);
  const [importing, setImporting] = useState(false);
  const importInputRef = useRef<HTMLInputElement>(null);

  const loadProjects = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.projects.list();
      setProjects(res.projects);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadProjects();
  }, [loadProjects]);

  const openCreate = () => {
    setEditing(null);
    setForm(emptyForm);
    setFormError(null);
    setCreateOpen(true);
  };

  const openEdit = (project: Project) => {
    setEditing(project);
    setForm({
      name: project.name,
      code: project.code,
      description: project.description ?? "",
      status: project.status,
      crownJewelRoles: (project.crown_jewel_roles ?? ["Database"]).join(", "),
    });
    setFormError(null);
    setCreateOpen(true);
  };

  const submitForm = async (event: FormEvent) => {
    event.preventDefault();
    const name = form.name.trim();
    if (name.length < 2) {
      setFormError("Tên dự án cần tối thiểu 2 ký tự.");
      return;
    }
    const roles = form.crownJewelRoles
      .split(",")
      .map((r) => r.trim())
      .filter(Boolean);
    if (roles.length === 0) {
      setFormError("Cần ít nhất một vai trò Crown Jewel (mặc định: Database).");
      return;
    }
    setSaving(true);
    setFormError(null);
    try {
      if (editing) {
        await api.projects.update(editing.id, {
          name,
          description: form.description.trim(),
          crown_jewel_roles: roles,
        });
        toast.success("Đã cập nhật dự án", name);
        setCreateOpen(false);
        await loadProjects();
      } else {
        const created = await api.projects.create({
          name,
          code: form.code.trim() || undefined,
          description: form.description.trim(),
          status: form.status,
          crown_jewel_roles: roles,
        });
        toast.success("Đã tạo dự án", `${created.name} · ${created.code}`);
        setCreateOpen(false);
        navigate(`/projects/${created.id}/ingest`);
      }
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const runStatusChange = async (project: Project, status: ProjectStatus) => {
    setBusyAction(true);
    try {
      const updated = await api.projects.changeStatus(project.id, status);
      toast.success("Đã cập nhật trạng thái dự án", `${updated.name}: ${STATUS_LABELS[updated.status]}`);
      setConfirmState(null);
      window.dispatchEvent(new CustomEvent("evat:projects-changed"));
      await loadProjects();
    } catch (err) {
      toast.error("Không đổi được trạng thái", errorMessage(err));
    } finally {
      setBusyAction(false);
    }
  };

  const exportBundle = async (project: Project) => {
    const filename = `evat-${project.code}-bundle.evat.zip`;
    try {
      await api.projects.exportBundle(project.id, filename);
      toast.success("Đã xuất bundle", filename);
    } catch (err) {
      toast.error("Không xuất được bundle", errorMessage(err));
    }
  };

  const importBundle = async (file: File) => {
    setImporting(true);
    try {
      const res = await api.projects.importBundle(file);
      toast.success(
        "Đã nhập bundle",
        `${res.project.name} · ${res.project.code} — ${res.imported.findings} phát hiện, ${res.imported.evidences} bằng chứng`,
      );
      window.dispatchEvent(new CustomEvent("evat:projects-changed"));
      await loadProjects();
    } catch (err) {
      toast.error("Không nhập được bundle", errorMessage(err));
    } finally {
      setImporting(false);
      if (importInputRef.current) importInputRef.current.value = "";
    }
  };

  const runDelete = async (project: Project) => {
    setBusyAction(true);
    try {
      const res = await api.projects.remove(project.id);
      const remaining = Object.values(res.remaining_rows ?? {}).reduce((sum, n) => sum + Number(n || 0), 0);
      toast.success("Đã xóa dự án", `Còn ${remaining} bản ghi liên quan trong CSDL.`);
      setConfirmState(null);
      window.dispatchEvent(new CustomEvent("evat:projects-changed"));
      await loadProjects();
    } catch (err) {
      toast.error("Không xóa được dự án", errorMessage(err));
      setConfirmState(null);
    } finally {
      setBusyAction(false);
    }
  };

  const menuFor = (project: Project): MenuItem[] => {
    const items: MenuItem[] = [
      { label: "Nạp dữ liệu", icon: <Upload className="h-3.5 w-3.5" />, onClick: () => navigate(`/projects/${project.id}/ingest`) },
      { label: "Mở sơ đồ DFD", icon: <Waypoints className="h-3.5 w-3.5" />, onClick: () => navigate(`/projects/${project.id}/diagram`) },
      {
        label: "Xuất bundle (.evat.zip)",
        icon: <Package className="h-3.5 w-3.5" />,
        hint: "Mang dữ liệu sang môi trường air-gapped khác",
        onClick: () => void exportBundle(project),
        testId: `project-export-bundle-${project.code}`,
      },
    ];
    if (!canWrite) return items;
    if (project.status !== "FINALIZED") {
      items.push({ label: "Chỉnh sửa thông tin", icon: <Pencil className="h-3.5 w-3.5" />, onClick: () => openEdit(project) });
    }
    if (project.status === "DRAFT" || project.status === "TEST") {
      items.push({
        label: "Kích hoạt dự án",
        icon: <CheckCircle2 className="h-3.5 w-3.5" />,
        onClick: () => runStatusChange(project, "ACTIVE"),
        dividerBefore: true,
      });
    }
    if (project.status === "ACTIVE") {
      items.push({
        label: "Chuyển sang kiểm thử",
        icon: <RefreshCw className="h-3.5 w-3.5" />,
        onClick: () => runStatusChange(project, "TEST"),
        dividerBefore: true,
      });
    }
    if (project.status === "TEST") {
      items.push({
        label: "Chuyển về bản nháp",
        icon: <RefreshCw className="h-3.5 w-3.5" />,
        onClick: () => runStatusChange(project, "DRAFT"),
        dividerBefore: true,
      });
    }
    if (project.status !== "FINALIZED") {
      items.push({
        label: "Chốt dự án (FINALIZED)",
        icon: <Lock className="h-3.5 w-3.5" />,
        hint: "Khóa append-only, không sửa/xóa được nữa",
        onClick: () => setConfirmState({ kind: "status", project, targetStatus: "FINALIZED" }),
      });
    }
    if (project.status === "DRAFT" || project.status === "TEST") {
      items.push({
        label: "Xóa dự án",
        icon: <Trash2 className="h-3.5 w-3.5" />,
        danger: true,
        dividerBefore: true,
        onClick: () => setConfirmState({ kind: "delete", project }),
      });
    }
    return items;
  };

  return (
    <div>
      <PageHeader
        title="Dự án &amp; Nạp dữ liệu"
        actions={
          <>
            <input
              ref={importInputRef}
              type="file"
              accept=".zip,.evat.zip"
              className="hidden"
              data-testid="bundle-import-input"
              onChange={(event) => {
                const file = event.target.files?.[0];
                if (file) void importBundle(file);
              }}
            />
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw className="h-3.5 w-3.5" />}
              onClick={() => void loadProjects()}
              aria-label="Tải lại danh sách dự án"
            >
              Tải lại
            </Button>
            {canWrite ? (
              <>
                <MoreMenu
                  items={[
                    {
                      label: "Nhập bundle (.evat.zip)",
                      icon: <PackageOpen className="h-3.5 w-3.5" />,
                      hint: "Tạo dự án mới DRAFT, không ghi đè dữ liệu hiện có",
                      onClick: () => importInputRef.current?.click(),
                      disabled: importing,
                      testId: "bundle-import-menu-item",
                    },
                  ]}
                  testId="projects-more-menu"
                  buttonClassName="!h-[32px] !w-[32px]"
                />
                <Button variant="primary" size="sm" icon={<Plus className="h-4 w-4" />} onClick={openCreate} data-testid="create-project-button">
                  Tạo dự án
                </Button>
              </>
            ) : null}
          </>
        }
      />

      {!canWrite ? (
        <div className="mb-4 rounded-lg border border-subtle bg-surface px-3.5 py-2.5 text-xs text-muted">
          Bạn đang đăng nhập với vai trò <strong className="text-ink">DEV_INFRA</strong> — chỉ được xem dữ liệu dự án, không thể tạo, nạp hay xác minh.
        </div>
      ) : null}

      {error ? <ErrorBanner title="Không tải được danh sách dự án" message={error} action={<Button size="sm" onClick={() => void loadProjects()}>Thử lại</Button>} /> : null}

      {loading && projects.length === 0 ? (
        <LoadingBlock label="Đang tải danh sách dự án…" />
      ) : projects.length === 0 && !error ? (
        <EmptyState
          icon={<FolderKanban className="h-5 w-5" />}
          title="Chưa có dự án đánh giá nào"
          description={
            canWrite
              ? "Tạo dự án đầu tiên, sau đó nạp các tệp dữ liệu mẫu hoặc dữ liệu thật để EVAT dựng đồ thị và mô phỏng đường tấn công."
              : "Quản trị viên hoặc kỹ sư VA chưa tạo dự án nào để bạn xem."
          }
          action={
            canWrite ? (
              <Button variant="primary" icon={<Plus className="h-4 w-4" />} onClick={openCreate}>
                Tạo dự án đầu tiên
              </Button>
            ) : undefined
          }
        />
      ) : (
        <div className="motion-stagger grid gap-4" data-testid="project-list">
          {projects.map((project) => (
            <Card key={project.id} className="evat-card-lift flex h-full flex-col" data-testid="project-card">
              <div className="flex items-start justify-between gap-3 px-5 pt-4">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => navigate(`/projects/${project.id}/ingest`)}
                      className="truncate text-left text-[15px] font-semibold text-ink hover:text-primary"
                    >
                      {project.name}
                    </button>
                    <StatusBadge status={project.status} />
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-muted">
                    <span className="rounded bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-muted">{project.code}</span>
                    <span>Tạo lúc {formatDateTime(project.created_at)}</span>
                  </div>
                  {project.description ? <p className="mt-2 line-clamp-2 max-w-4xl text-xs leading-relaxed text-muted">{project.description}</p> : null}
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  <MoreMenu items={menuFor(project)} testId={`project-menu-${project.code}`} />
                </div>
              </div>

              <div className="mt-4 grid grid-cols-2 gap-2 px-5 sm:grid-cols-5">
                <StatTile label="Thành phần" value={project.node_count ?? 0} />
                <StatTile label="Luồng" value={project.edge_count ?? 0} />
                <StatTile label="Phát hiện" value={project.finding_count ?? 0} />
                <StatTile label="Cao/Nghiêm trọng" value={project.high_critical_count ?? 0} tone="danger" />
                <StatTile label="Lượt nạp" value={project.batch_count ?? 0} />
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-subtle px-5 py-3">
                <Button variant="primary" size="sm" icon={<Upload className="h-3.5 w-3.5" />} onClick={() => navigate(`/projects/${project.id}/ingest`)}>
                  Nạp dữ liệu
                </Button>
                <Button variant="secondary" size="sm" icon={<Waypoints className="h-3.5 w-3.5" />} onClick={() => navigate(`/projects/${project.id}/diagram`)}>
                  Sơ đồ DFD
                </Button>
                <Button variant="ghost" size="sm" icon={<ShieldAlert className="h-3.5 w-3.5" />} onClick={() => navigate(`/projects/${project.id}/stride`)}>
                  STRIDE
                </Button>
                <Button variant="ghost" size="sm" icon={<Layers className="h-3.5 w-3.5" />} onClick={() => navigate(`/projects/${project.id}/verifications`)}>
                  Xác minh
                </Button>
                <Button variant="ghost" size="sm" icon={<FolderOpen className="h-3.5 w-3.5" />} onClick={() => navigate(`/projects/${project.id}/overview`)}>
                  Tổng quan
                </Button>
                <span className="ml-auto hidden items-center gap-1 text-[10px] text-muted sm:inline-flex" title="Vai trò Crown Jewel">
                  <Database className="h-3 w-3" aria-hidden />
                  {(project.crown_jewel_roles ?? ["Database"]).join(", ")}
                </span>
              </div>
            </Card>
          ))}
        </div>
      )}

      <Modal
        open={createOpen}
        onClose={() => (saving ? undefined : setCreateOpen(false))}
        title={editing ? "Chỉnh sửa dự án" : "Tạo dự án đánh giá"}
        subtitle={editing ? "Cập nhật tên, mô tả và vai trò Crown Jewel." : "Dự án mới bắt đầu ở trạng thái Bản nháp hoặc Kiểm thử."}
        closeOnBackdrop={!saving}
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreateOpen(false)} disabled={saving}>
              Hủy
            </Button>
            <Button variant="primary" loading={saving} icon={<FilePlus2 className="h-4 w-4" />} type="submit" form="project-form">
              {editing ? "Lưu thay đổi" : "Tạo dự án"}
            </Button>
          </>
        }
      >
        <form id="project-form" onSubmit={submitForm} className="space-y-4" noValidate>
          {formError ? <ErrorBanner message={formError} /> : null}
          <div>
            <label htmlFor="project-name" className="evat-label">
              Tên dự án <span className="text-danger">*</span>
            </label>
            <input
              id="project-name"
              className="evat-input"
              data-autofocus
              placeholder="vd: Đánh giá hệ thống thanh toán Q4"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              maxLength={200}
            />
          </div>
          {!editing ? (
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="project-code" className="evat-label">
                  Mã dự án (tùy chọn)
                </label>
                <input
                  id="project-code"
                  className="evat-input font-mono uppercase"
                  placeholder="Tự sinh nếu để trống"
                  value={form.code}
                  onChange={(e) => setForm({ ...form, code: e.target.value.toUpperCase() })}
                  maxLength={40}
                />
              </div>
              <div>
                <label htmlFor="project-status" className="evat-label">
                  Trạng thái ban đầu
                </label>
                <Select id="project-status" value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value as ProjectStatus })}>
                  <option value="DRAFT">Bản nháp (DRAFT)</option>
                  <option value="TEST">Kiểm thử (TEST)</option>
                </Select>
              </div>
            </div>
          ) : null}
          <div>
            <label htmlFor="project-desc" className="evat-label">
              Mô tả
            </label>
            <textarea
              id="project-desc"
              className="evat-input min-h-[76px] resize-y"
              placeholder="Phạm vi, mục tiêu và ghi chú đánh giá…"
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
              maxLength={2000}
            />
          </div>
          <div>
            <label htmlFor="project-roles" className="evat-label">
              Vai trò Crown Jewel
            </label>
            <input
              id="project-roles"
              className="evat-input"
              placeholder="Database"
              value={form.crownJewelRoles}
              onChange={(e) => setForm({ ...form, crownJewelRoles: e.target.value })}
            />
            <p className="mt-1 text-[11px] text-muted">
              Danh sách cách nhau bởi dấu phẩy. Thành phần có <span className="font-mono">role_tech</span> khớp sẽ được coi là Crown Jewel. Mặc định: Database.
            </p>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(confirmState && confirmState.kind === "delete")}
        onClose={() => (busyAction ? undefined : setConfirmState(null))}
        onConfirm={() => {
          if (confirmState) void runDelete(confirmState.project);
        }}
        title="Xóa dự án?"
        message={
          <>
            <p>
              Dự án <strong>{confirmState?.project.name}</strong> ({confirmState?.project.code}) sẽ bị xóa vĩnh viễn cùng toàn bộ dữ liệu đồ thị, phát hiện, xác minh và snapshot.
            </p>
            <p className="mt-2 text-xs text-muted">Chỉ dự án ở trạng thái Bản nháp hoặc Kiểm thử mới được phép xóa. Dự án đã chốt (FINALIZED) được bảo vệ append-only.</p>
          </>
        }
        confirmLabel="Xóa vĩnh viễn"
        danger
        busy={busyAction}
      />

      <ConfirmDialog
        open={Boolean(confirmState && confirmState.kind === "status")}
        onClose={() => (busyAction ? undefined : setConfirmState(null))}
        onConfirm={() => {
          if (confirmState?.targetStatus) void runStatusChange(confirmState.project, confirmState.targetStatus);
        }}
        title="Chốt dự án (FINALIZED)?"
        message={
          <>
            <p>
              Sau khi chốt, dự án <strong>{confirmState?.project.name}</strong> chuyển sang chế độ append-only: không thể nạp thêm dữ liệu, sửa xác minh hay xóa dự án.
            </p>
            <p className="mt-2 text-xs text-muted">Hãy hoàn tất xác minh và xuất báo cáo trước khi chốt.</p>
          </>
        }
        confirmLabel="Chốt dự án"
        busy={busyAction}
      />
    </div>
  );
}
