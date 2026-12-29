import { useCallback, useEffect, useState } from "react";
import { RefreshCw, Save, UserPlus, UserX } from "lucide-react";

import { Badge, Button, Card, CardBody, DataTable, Modal, MoreMenu, Select, Tabs, type Column } from "../components/ui";
import { apiFetch, errorMessage } from "../lib/api";
import { formatDateTime } from "../lib/format";
import type { Member } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useProjectStore } from "../stores/project";
import { toast } from "../stores/toast";

const MEMBER_ROLES = ["VA_LEAD", "VA_ENGINEER", "DEV_INFRA"];

type SettingsTab = "members" | "policy";

export function ProjectSettings({
  projectId,
  initialTab = "members",
}: {
  projectId: string;
  initialTab?: SettingsTab;
}) {
  const me = useAuthStore((state) => state.me);
  const isLead = me?.role === "VA_LEAD";
  const projects = useProjectStore((state) => state.projects);
  const updateProject = useProjectStore((state) => state.updateProject);
  const project = projects.find((item) => item.project_id === projectId);

  const [tab, setTab] = useState<SettingsTab>(initialTab);
  const [members, setMembers] = useState<Member[]>([]);
  const [loading, setLoading] = useState(true);
  const [subject, setSubject] = useState("");
  const [role, setRole] = useState("DEV_INFRA");
  const [saving, setSaving] = useState(false);
  const [removeTarget, setRemoveTarget] = useState<Member | null>(null);
  const [removing, setRemoving] = useState(false);
  const [policy, setPolicy] = useState("DISABLED");
  const [glossary, setGlossary] = useState("");
  const [policySaving, setPolicySaving] = useState(false);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (!project) return;
    setPolicy(project.ai_policy);
    setGlossary((project.glossary_terms ?? []).map((term) => String(term)).join(", "));
  }, [project]);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setMembers(await apiFetch<Member[]>(`/projects/${projectId}/members`));
    } catch (err) {
      toast("error", "Không tải được thành viên", errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleAdd = async () => {
    if (!subject.trim()) {
      toast("error", "Thiếu người dùng", "Nhập subject (sub claim) của người dùng Keycloak.");
      return;
    }
    setSaving(true);
    try {
      await apiFetch(`/projects/${projectId}/members`, {
        method: "POST",
        body: JSON.stringify({ user_subject: subject.trim(), role }),
      });
      toast("success", "Đã thêm thành viên", `${subject.trim()} → ${role}`);
      setSubject("");
      await load();
    } catch (err) {
      toast("error", "Không thêm được thành viên", errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleRemove = async () => {
    if (!removeTarget) return;
    setRemoving(true);
    try {
      await apiFetch(`/projects/${projectId}/members/${encodeURIComponent(removeTarget.user_subject)}`, { method: "DELETE" });
      toast("success", "Đã xóa thành viên", removeTarget.user_subject);
      setRemoveTarget(null);
      await load();
    } catch (err) {
      toast("error", "Không xóa được thành viên", errorMessage(err));
    } finally {
      setRemoving(false);
    }
  };

  const handleSavePolicy = async () => {
    setPolicySaving(true);
    try {
      const terms = glossary
        .split(",")
        .map((term) => term.trim())
        .filter(Boolean);
      const updated = await updateProject(projectId, { ai_policy: policy, glossary_terms: terms });
      toast("success", "Đã lưu chính sách dự án", `${updated.name} · ${updated.ai_policy}`);
    } catch (err) {
      toast("error", "Không lưu được chính sách", errorMessage(err));
    } finally {
      setPolicySaving(false);
    }
  };

  const columns: Column<Member>[] = [
    {
      key: "user_subject",
      header: "Người dùng",
      render: (row) => <span className="font-mono text-[12px]">{row.user_subject}</span>,
    },
    { key: "role", header: "Vai trò", className: "whitespace-nowrap", render: (row) => <Badge tone="primary">{row.role}</Badge> },
    {
      key: "granted_by",
      header: "Cấp bởi",
      render: (row) => <span className="font-mono text-[12px]">{row.granted_by}</span>,
    },
    { key: "created_at", header: "Thời gian", render: (row) => <span className="whitespace-nowrap tabular-nums">{formatDateTime(row.created_at)}</span> },
    ...(isLead
      ? [
          {
            key: "actions",
            header: "",
            className: "whitespace-nowrap",
            render: (row: Member) => (
              <MoreMenu
                testId={`member-row-more-${row.user_subject}`}
                panelTestId={`member-row-more-panel-${row.user_subject}`}
                items={[
                  {
                    key: "remove",
                    label: "Xóa thành viên",
                    icon: <UserX size={14} strokeWidth={1.75} />,
                    testId: "member-remove",
                    danger: true,
                    onClick: () => setRemoveTarget(row),
                  },
                ]}
              />
            ),
          } as Column<Member>,
        ]
      : []),
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <h1 className="text-[22px] font-semibold">Cài đặt dự án</h1>
          {!isLead ? (
            <span data-testid="settings-readonly" title={`Vai trò ${me?.role ?? ""} chỉ xem`}>
              <Badge tone="neutral">Chỉ xem</Badge>
            </span>
          ) : null}
        </div>
        <MoreMenu
          testId="settings-more-menu"
          panelTestId="settings-more-panel"
          items={[
            {
              key: "refresh",
              label: "Làm mới",
              icon: <RefreshCw size={14} strokeWidth={1.75} />,
              testId: "settings-refresh",
              loading: loading,
              onClick: () => void load(),
            },
          ]}
        />
      </div>

      <Tabs
        items={[
          { value: "members", label: "Thành viên", badge: members.length },
          { value: "policy", label: "Chính sách AI & Từ điển" },
        ]}
        value={tab}
        onChange={(value) => setTab(value as SettingsTab)}
      />

      {tab === "members" ? (
        <div className="space-y-4">
          {isLead ? (
            <Card>
              <CardBody className="flex flex-wrap items-end gap-3">
                <label className="flex min-w-[220px] flex-1 flex-col gap-1 text-body">
                  <span className="text-badge font-semibold uppercase tracking-wide text-muted">Người dùng (Keycloak subject)</span>
                  <input
                    value={subject}
                    onChange={(event) => setSubject(event.target.value)}
                    placeholder="VD: dev-infra"
                    data-testid="member-subject-input"
                    className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 font-mono text-[12px] text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                  />
                </label>
                <Select
                  label="Vai trò"
                  value={role}
                  onChange={(event) => setRole(event.target.value)}
                  options={MEMBER_ROLES.map((item) => ({ value: item, label: item }))}
                />
                <Button variant="primary" loading={saving} icon={<UserPlus size={15} strokeWidth={1.75} />} onClick={() => void handleAdd()}>
                  Thêm thành viên
                </Button>
              </CardBody>
            </Card>
          ) : null}
          <Card>
            <CardBody className="p-0">
              <DataTable
                columns={columns}
                rows={members}
                rowKey={(row) => row.user_subject}
                loading={loading}
                empty="Chưa có thành viên"
              />
            </CardBody>
          </Card>
        </div>
      ) : (
        <Card>
          <CardBody className="max-w-2xl space-y-3">
            <Select
              label="Chính sách AI"
              data-testid="project-policy-select"
              value={policy}
              disabled={!isLead}
              onChange={(event) => setPolicy(event.target.value)}
              options={[
                { value: "DISABLED", label: "DISABLED — khóa AI cho dự án" },
                { value: "CLOUD_ZDR", label: "CLOUD_ZDR — cho phép AI Advisory" },
              ]}
            />
            <label className="flex flex-col gap-1 text-body">
              <span className="text-badge font-semibold uppercase tracking-wide text-muted">Từ điển thuật ngữ (phân tách bằng dấu phẩy)</span>
              <input
                value={glossary}
                onChange={(event) => setGlossary(event.target.value)}
                disabled={!isLead}
                placeholder="VD: PAY-GW, CARD-VAULT"
                data-testid="project-glossary-input"
                className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              />
            </label>
            {isLead ? (
              <div className="flex justify-end">
                <Button
                  variant="primary"
                  loading={policySaving}
                  data-testid="project-policy-save"
                  icon={<Save size={15} strokeWidth={1.75} />}
                  onClick={() => void handleSavePolicy()}
                >
                  Lưu chính sách
                </Button>
              </div>
            ) : null}
          </CardBody>
        </Card>
      )}

      <Modal
        open={removeTarget !== null}
        onClose={() => setRemoveTarget(null)}
        title="Xóa thành viên"
        size="sm"
        footer={
          <>
            <Button onClick={() => setRemoveTarget(null)}>Hủy</Button>
            <Button variant="danger" loading={removing} onClick={() => void handleRemove()}>
              Xóa
            </Button>
          </>
        }
      >
        <p className="text-body">
          Xóa <span className="font-mono">{removeTarget?.user_subject}</span> khỏi dự án? Người dùng sẽ mất quyền truy cập ngay ở request kế tiếp.
        </p>
      </Modal>
    </div>
  );
}
