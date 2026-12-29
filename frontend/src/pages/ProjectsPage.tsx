import { useEffect, useState } from "react";
import { FolderPlus, Pencil, Plus, RefreshCw, Settings } from "lucide-react";

import { Badge, Button, Card, CardBody, DataTable, Modal, MoreMenu, Select, type Column } from "../components/ui";
import { errorMessage } from "../lib/api";
import { formatDateTime, shortHash } from "../lib/format";
import { navigate } from "../lib/router";
import type { Project } from "../stores/project";
import { useAuthStore } from "../stores/auth";
import { useProjectStore } from "../stores/project";
import { toast } from "../stores/toast";

export function ProjectsPage() {
  const me = useAuthStore((state) => state.me);
  const projects = useProjectStore((state) => state.projects);
  const loading = useProjectStore((state) => state.loading);
  const error = useProjectStore((state) => state.error);
  const loadProjects = useProjectStore((state) => state.loadProjects);
  const selectProject = useProjectStore((state) => state.selectProject);
  const createProject = useProjectStore((state) => state.createProject);
  const updateProject = useProjectStore((state) => state.updateProject);
  const [modalOpen, setModalOpen] = useState(false);
  const [name, setName] = useState("");
  const [aiPolicy, setAiPolicy] = useState("DISABLED");
  const [saving, setSaving] = useState(false);
  const [renameTarget, setRenameTarget] = useState<Project | null>(null);
  const [renameName, setRenameName] = useState("");
  const [renaming, setRenaming] = useState(false);

  useEffect(() => {
    void loadProjects();
  }, [loadProjects]);

  const canCreate = me?.permissions.write_project_data === true;
  const isLead = me?.role === "VA_LEAD";

  const openProject = (project: Project) => {
    selectProject(project.project_id);
    navigate(`/projects/${project.project_id}/diagram`);
  };

  const handleCreate = async () => {
    if (!name.trim()) {
      toast("error", "Thiếu tên dự án", "Nhập tên dự án trước khi tạo.");
      return;
    }
    setSaving(true);
    try {
      const project = await createProject(name.trim(), isLead ? aiPolicy : "DISABLED");
      toast("success", "Đã tạo dự án", `${project.name} — bạn được thêm làm thành viên dự án.`);
      setModalOpen(false);
      setName("");
      setAiPolicy("DISABLED");
      navigate(`/projects/${project.project_id}/diagram`);
    } catch (err) {
      toast("error", "Không tạo được dự án", errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleRename = async () => {
    if (!renameTarget) return;
    if (!renameName.trim()) {
      toast("error", "Thiếu tên dự án", "Nhập tên dự án trước khi lưu.");
      return;
    }
    setRenaming(true);
    try {
      const updated = await updateProject(renameTarget.project_id, { name: renameName.trim() });
      toast("success", "Đã đổi tên dự án", updated.name);
      setRenameTarget(null);
    } catch (err) {
      toast("error", "Không đổi tên được dự án", errorMessage(err));
    } finally {
      setRenaming(false);
    }
  };

  const columns: Column<Project>[] = [
    { key: "name", header: "Tên dự án", render: (row) => <span className="font-medium">{row.name}</span> },
    {
      key: "project_id",
      header: "Mã dự án",
      className: "whitespace-nowrap",
      render: (row) => (
        <span className="whitespace-nowrap font-mono text-[12px]" title={row.project_id}>
          {shortHash(row.project_id, 8)}
        </span>
      ),
    },
    {
      key: "ai_policy",
      header: "Chính sách AI",
      className: "whitespace-nowrap",
      render: (row) => <Badge tone={row.ai_policy === "CLOUD_ZDR" ? "primary" : "neutral"}>{row.ai_policy}</Badge>,
    },
    {
      key: "created_at",
      header: "Ngày tạo",
      render: (row) => <span className="whitespace-nowrap tabular-nums">{formatDateTime(row.created_at)}</span>,
    },
    {
      key: "actions",
      header: "",
      className: "whitespace-nowrap",
      render: (row) => {
        const short = shortHash(row.project_id, 8);
        return (
          <MoreMenu
            testId={`project-row-more-${short}`}
            panelTestId={`project-row-more-panel-${short}`}
            items={[
              {
                key: "settings",
                label: "Cài đặt dự án",
                icon: <Settings size={14} strokeWidth={1.75} />,
                testId: `project-open-settings-${short}`,
                onClick: () => {
                  selectProject(row.project_id);
                  navigate(`/projects/${row.project_id}/settings`);
                },
              },
              ...(isLead
                ? [
                    {
                      key: "rename",
                      label: "Đổi tên dự án",
                      icon: <Pencil size={14} strokeWidth={1.75} />,
                      testId: `project-rename-${short}`,
                      onClick: () => {
                        setRenameTarget(row);
                        setRenameName(row.name);
                      },
                    },
                  ]
                : []),
            ]}
          />
        );
      },
    },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[22px] font-semibold">Dự án</h1>
        <div className="flex items-center gap-2">
          {canCreate ? (
            <Button
              variant="primary"
              icon={<Plus size={15} strokeWidth={1.75} />}
              onClick={() => setModalOpen(true)}
            >
              Tạo dự án
            </Button>
          ) : null}
          <MoreMenu
            testId="projects-more-menu"
            panelTestId="projects-more-panel"
            items={[
              {
                key: "refresh",
                label: "Làm mới",
                icon: <RefreshCw size={14} strokeWidth={1.75} />,
                testId: "projects-refresh",
                loading: loading,
                onClick: () => void loadProjects(),
              },
            ]}
          />
        </div>
      </div>

      {error ? (
        <p className="rounded-md border border-danger bg-danger-tint px-3 py-2 text-body text-danger" role="alert">
          {error}
        </p>
      ) : null}

      <Card>
        <CardBody className="p-0">
          <DataTable
            columns={columns}
            rows={projects}
            rowKey={(row) => row.project_id}
            loading={loading}
            onRowClick={openProject}
            empty={
              <span className="inline-flex items-center gap-1.5">
                <FolderPlus size={15} strokeWidth={1.75} /> Chưa có dự án nào được phân quyền
              </span>
            }
          />
        </CardBody>
      </Card>

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title="Tạo dự án mới"
        footer={
          <>
            <Button onClick={() => setModalOpen(false)}>Hủy</Button>
            <Button variant="primary" loading={saving} onClick={() => void handleCreate()}>
              Tạo dự án
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <label className="flex flex-col gap-1 text-body">
            <span className="text-badge font-semibold uppercase tracking-wide text-muted">Tên dự án</span>
            <input
              value={name}
              onChange={(event) => setName(event.target.value)}
              placeholder="VD: Payments Pilot"
              data-testid="project-name-input"
              className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            />
          </label>
          {isLead ? (
            <Select
              label="Chính sách AI"
              value={aiPolicy}
              onChange={(event) => setAiPolicy(event.target.value)}
              options={[
                { value: "DISABLED", label: "DISABLED — khóa AI cho dự án" },
                { value: "CLOUD_ZDR", label: "CLOUD_ZDR — cho phép AI Advisory" },
              ]}
            />
          ) : null}
        </div>
      </Modal>

      <Modal
        open={renameTarget !== null}
        onClose={() => setRenameTarget(null)}
        title="Đổi tên dự án"
        footer={
          <>
            <Button onClick={() => setRenameTarget(null)}>Hủy</Button>
            <Button variant="primary" loading={renaming} onClick={() => void handleRename()}>
              Lưu tên mới
            </Button>
          </>
        }
      >
        <label className="flex flex-col gap-1 text-body">
          <span className="text-badge font-semibold uppercase tracking-wide text-muted">Tên dự án</span>
          <input
            value={renameName}
            onChange={(event) => setRenameName(event.target.value)}
            data-testid="project-rename-input"
            className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          />
        </label>
      </Modal>
    </div>
  );
}
