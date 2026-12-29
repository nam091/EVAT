import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw, Send } from "lucide-react";

import { MaskedTabs, type MaskedTabItem } from "../components/MaskedTabs";
import { OwnerTypeBadge } from "../components/OwnerTypeBadge";
import { SeverityBadge } from "../components/SeverityBadge";
import { StatusBadge, statusLabel } from "../components/StatusBadge";
import {
  Badge,
  Button,
  Card,
  CardBody,
  DataTable,
  Drawer,
  MoreMenu,
  Select,
  Tabs,
  type Column,
} from "../components/ui";
import { useIngestJobs } from "../contexts/IngestJobContext";
import { apiFetch, errorMessage } from "../lib/api";
import { formatDateTime } from "../lib/format";
import { useHashRoute } from "../lib/router";
import type { Finding } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";

const ALL_STATUSES = ["OPEN", "IN_PROGRESS", "READY_FOR_RETEST", "NEEDS_CHECK", "CLOSED", "SUPPRESSED_BY_VEX", "PENDING_DECOMMISSION", "OBSOLETE"];
const DEV_STATUSES = ["OPEN", "IN_PROGRESS", "READY_FOR_RETEST"];
const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const OWNER_TYPES = ["APP", "INFRA_SIDECAR", "SHARED_BASE"];

export function FindingsBoard({ projectId }: { projectId: string }) {
  const me = useAuthStore((state) => state.me);
  const route = useHashRoute();
  const assetQuery = route.query.get("asset") ?? "";
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState("tm");
  const [severityFilter, setSeverityFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [ownerFilter, setOwnerFilter] = useState("");
  const [search, setSearch] = useState(assetQuery);

  useEffect(() => {
    if (assetQuery) setSearch(assetQuery);
  }, [assetQuery]);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [detailTab, setDetailTab] = useState("overview");
  const [notesDraft, setNotesDraft] = useState({ sac_exploit_notes: "", va_raw_evidence: "" });
  const [busy, setBusy] = useState<string | null>(null);

  const ingestVersion = useIngestJobs().refreshVersion[projectId] ?? 0;
  const role = me?.role ?? "";
  const isSac = me?.permissions.write_project_data === true;
  const isDev = role === "DEV_INFRA";

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const list = await apiFetch<Finding[]>(`/projects/${projectId}/findings`);
      setFindings(list);
      setSelected((current) => (current ? list.find((f) => f.finding_id === current.finding_id) ?? null : null));
    } catch (err) {
      toast("error", "Không tải được findings", errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void load();
  }, [load, ingestVersion]);

  const tmFindings = useMemo(() => findings.filter((f) => f.jira_tag === "TM-Design" && f.status !== "SUPPRESSED_BY_VEX"), [findings]);
  const vaFindings = useMemo(() => findings.filter((f) => f.jira_tag === "VA-CVE" && f.status !== "SUPPRESSED_BY_VEX"), [findings]);
  const complianceFindings = useMemo(
    () => findings.filter((f) => f.jira_tag === "COMPLIANCE" && f.status !== "SUPPRESSED_BY_VEX"),
    [findings],
  );
  const vexFindings = useMemo(() => findings.filter((f) => f.status === "SUPPRESSED_BY_VEX"), [findings]);

  const visible = useMemo(() => {
    const base =
      activeTab === "tm"
        ? tmFindings
        : activeTab === "va"
          ? vaFindings
          : activeTab === "compliance"
            ? complianceFindings
            : vexFindings;
    const term = search.trim().toLowerCase();
    return base.filter((f) => {
      if (severityFilter && f.severity !== severityFilter) return false;
      if (statusFilter && f.status !== statusFilter) return false;
      if (ownerFilter && f.owner_type !== ownerFilter) return false;
      if (term) {
        const haystack = `${f.title} ${f.rule_id ?? ""} ${f.target_key ?? ""} ${f.fingerprint} ${f.owner_team} ${f.affected_asset_keys.join(" ")}`.toLowerCase();
        if (!haystack.includes(term)) return false;
      }
      return true;
    });
  }, [activeTab, tmFindings, vaFindings, complianceFindings, vexFindings, severityFilter, statusFilter, ownerFilter, search]);

  const openFinding = (finding: Finding) => {
    setSelected(finding);
    setDetailTab("overview");
    setNotesDraft({
      sac_exploit_notes: finding.sac_exploit_notes ?? "",
      va_raw_evidence: finding.va_raw_evidence ?? "",
    });
  };

  const handleStatusChange = async (finding: Finding, status: string) => {
    setBusy("status");
    try {
      const updated = await apiFetch<Finding>(`/projects/${projectId}/findings/${finding.finding_id}/status`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      });
      toast("success", "Đã cập nhật trạng thái", `${finding.title} → ${statusLabel(updated.status)}`);
      await load();
    } catch (err) {
      toast("error", "Không cập nhật được trạng thái", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleSaveNotes = async (field: "sac_exploit_notes" | "va_raw_evidence") => {
    if (!selected) return;
    setBusy(field);
    try {
      const updated = await apiFetch<Finding>(`/projects/${projectId}/findings/${selected.finding_id}/sac-notes`, {
        method: "PATCH",
        body: JSON.stringify({ [field]: notesDraft[field] }),
      });
      toast("success", field === "sac_exploit_notes" ? "Đã lưu SAC Exploit Notes" : "Đã lưu VA Raw Evidence");
      setFindings((list) => list.map((f) => (f.finding_id === updated.finding_id ? updated : f)));
      setSelected(updated);
    } catch (err) {
      toast("error", "Không lưu được ghi chú SAC", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleSyncJira = async () => {
    setBusy("jira");
    try {
      const result = await apiFetch<{ pushed: number; issues: { issue_key: string }[] }>(`/projects/${projectId}/jira/sync`, {
        method: "POST",
      });
      toast("success", "Đã đồng bộ Jira", `${result.pushed} issue mới`);
      await load();
    } catch (err) {
      toast("error", "Đồng bộ Jira thất bại", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const hasJiraIssue = visible.some((row) => Boolean(row.jira_issue_key));
  const columns: Column<Finding>[] = [
    { key: "severity", header: "Mức độ", className: "whitespace-nowrap", render: (row) => <SeverityBadge severity={row.severity} /> },
    {
      key: "title",
      header: "Finding",
      render: (row) => (
        <div className="min-w-56">
          <p className="font-medium">{row.title}</p>
          <p className="mt-0.5 font-mono text-[11px] text-muted">
            {row.rule_id ?? "—"} · {row.target_key ?? "—"}
          </p>
        </div>
      ),
    },
    {
      key: "owner",
      header: "Đội ngũ",
      className: "whitespace-nowrap",
      render: (row) => <span className="whitespace-nowrap">{row.owner_team}</span>,
    },
    {
      key: "affected_asset_keys",
      header: "Tài sản ảnh hưởng",
      className: "whitespace-nowrap",
      render: (row) => (
        <div className="flex flex-nowrap items-center gap-1">
          {row.affected_asset_keys.length === 0 ? <span className="text-muted">—</span> : null}
          {row.affected_asset_keys.map((key) => (
            <span key={key} className="whitespace-nowrap rounded bg-canvas px-1.5 py-0.5 font-mono text-[11px]">
              {key}
            </span>
          ))}
        </div>
      ),
    },
    { key: "status", header: "Trạng thái", className: "whitespace-nowrap", render: (row) => <StatusBadge status={row.status} /> },
    ...(hasJiraIssue
      ? [{ key: "jira_issue_key", header: "Jira", mono: true, className: "whitespace-nowrap", render: (row: Finding) => row.jira_issue_key ?? "—" }]
      : []),
  ];

  const detailTabs: MaskedTabItem[] = [
    { value: "overview", label: "Tổng quan" },
    { value: "sac-notes", label: "SAC Exploit Notes", requires: "view_exploit_notes" },
    { value: "va-evidence", label: "VA Raw Evidence", requires: "view_exploit_notes" },
  ];
  const visibleDetailTabs = detailTabs.filter((tab) => !tab.requires || me?.permissions[tab.requires] === true);
  const effectiveDetailTab = visibleDetailTabs.some((tab) => tab.value === detailTab) ? detailTab : "overview";

  const statusOptions = isSac ? ALL_STATUSES : isDev ? DEV_STATUSES : [];
  const frozenAccepted = selected?.disposition === "ACCEPT" && role !== "VA_LEAD";
  const notesEditable = isSac && !frozenAccepted;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[22px] font-semibold">Findings</h1>
        <MoreMenu
          testId="findings-more-menu"
          panelTestId="findings-more-panel"
          items={[
            {
              key: "refresh",
              label: "Làm mới",
              icon: <RefreshCw size={14} strokeWidth={1.75} />,
              testId: "findings-refresh",
              loading: loading,
              onClick: () => void load(),
            },
            ...(isSac
              ? [
                  {
                    key: "jira",
                    label: "Đồng bộ Jira",
                    icon: <Send size={14} strokeWidth={1.75} />,
                    testId: "findings-sync-jira",
                    loading: busy === "jira",
                    onClick: () => void handleSyncJira(),
                  },
                ]
              : []),
          ]}
        />
      </div>

      <Card>
        <Tabs
          value={activeTab}
          onChange={setActiveTab}
          className="px-3"
          items={[
            { value: "tm", label: "TM-Design", badge: tmFindings.length },
            { value: "va", label: "VA-CVE", badge: vaFindings.length },
            { value: "compliance", label: "Compliance", badge: complianceFindings.length },
            { value: "vex", label: "VEX đã lọc", badge: vexFindings.length },
          ]}
        />
        <div
          data-testid="findings-filter-bar"
          className="flex h-10 flex-nowrap items-center gap-2 overflow-x-auto border-b border-subtle px-3"
        >
          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Tìm kiếm: tiêu đề, rule, fingerprint…"
            aria-label="Tìm kiếm findings"
            className="h-8 min-w-[180px] flex-1 rounded-md border border-subtle bg-surface px-2.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          />
          <Select
            inline
            label="Mức độ"
            value={severityFilter}
            onChange={(event) => setSeverityFilter(event.target.value)}
            options={[{ value: "", label: "Tất cả" }, ...SEVERITIES.map((s) => ({ value: s, label: s }))]}
          />
          <Select
            inline
            label="Trạng thái"
            value={statusFilter}
            onChange={(event) => setStatusFilter(event.target.value)}
            options={[{ value: "", label: "Tất cả" }, ...ALL_STATUSES.map((s) => ({ value: s, label: statusLabel(s) }))]}
          />
          <Select
            inline
            label="Đội ngũ"
            value={ownerFilter}
            onChange={(event) => setOwnerFilter(event.target.value)}
            options={[{ value: "", label: "Tất cả" }, ...OWNER_TYPES.map((o) => ({ value: o, label: o }))]}
          />
        </div>
        <CardBody className="p-0">
          <div key={activeTab} className="tab-panel-enter">
            <DataTable
              columns={columns}
              rows={visible}
              rowKey={(row) => row.finding_id}
              loading={loading}
              onRowClick={openFinding}
              empty={
                activeTab === "vex"
                  ? "Không có finding nào bị VEX lọc"
                  : activeTab === "compliance"
                    ? "Không có finding Compliance phù hợp bộ lọc"
                    : "Không có finding phù hợp bộ lọc"
              }
            />
          </div>
        </CardBody>
      </Card>

      <Drawer
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={selected ? selected.title : "Finding"}
        width="xl"
        footer={
          selected ? (
            <>
              {isSac && selected.status !== "CLOSED" && !frozenAccepted ? (
                <Button variant="danger" loading={busy === "status"} onClick={() => void handleStatusChange(selected, "CLOSED")}>
                  Đóng finding
                </Button>
              ) : null}
              <Button onClick={() => setSelected(null)}>Đóng</Button>
            </>
          ) : null
        }
      >
        {selected ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selected.severity} />
              <StatusBadge status={selected.status} />
              <OwnerTypeBadge ownerType={selected.owner_type} />
              <Badge tone={selected.jira_tag === "VA-CVE" ? "vex" : selected.jira_tag === "COMPLIANCE" ? "medium" : "primary"}>
                {selected.jira_tag}
              </Badge>
              <Badge tone="neutral">disposition: {selected.disposition}</Badge>
              {selected.jira_issue_key ? <Badge tone="neutral">Jira: {selected.jira_issue_key}</Badge> : null}
            </div>

            <MaskedTabs
              tabs={detailTabs}
              permissions={me?.permissions ?? {}}
              value={effectiveDetailTab}
              onChange={setDetailTab}
            />

            {effectiveDetailTab === "overview" ? (
              <div className="space-y-3">
                <dl className="grid grid-cols-1 gap-2 text-body sm:grid-cols-2">
                  <div>
                    <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Fingerprint (SHA-256)</dt>
                    <dd className="font-mono text-[11px] break-all">{selected.fingerprint}</dd>
                  </div>
                  <div>
                    <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Rule / CVE</dt>
                    <dd className="font-mono text-[12px]">{selected.rule_id ?? "—"}</dd>
                  </div>
                  <div>
                    <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Target key</dt>
                    <dd className="font-mono text-[12px] break-all">{selected.target_key ?? "—"}</dd>
                  </div>
                  <div>
                    <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Owner team</dt>
                    <dd>{selected.owner_team}</dd>
                  </div>
                  <div>
                    <dt className="text-badge font-semibold uppercase tracking-wide text-muted">VEX status</dt>
                    <dd className="font-mono text-[12px]">{selected.vex_status}</dd>
                  </div>
                  <div>
                    <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Ngày rà soát lại</dt>
                    <dd>{selected.risk_acceptance_review_date ?? "—"}</dd>
                  </div>
                  <div>
                    <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Người phê duyệt</dt>
                    <dd>{selected.external_approver_name ?? "—"}</dd>
                  </div>
                  <div>
                    <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Chứng từ</dt>
                    <dd className="break-all">{selected.approval_reference ?? "—"}</dd>
                  </div>
                </dl>

                <div>
                  <p className="text-badge font-semibold uppercase tracking-wide text-muted">Tài sản ảnh hưởng</p>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {selected.affected_asset_keys.length === 0 ? <span className="text-muted">—</span> : null}
                    {selected.affected_asset_keys.map((key) => (
                      <span key={key} className="rounded bg-canvas px-1.5 py-0.5 font-mono text-[11px]">
                        {key}
                      </span>
                    ))}
                  </div>
                </div>

                {selected.va_metadata && Object.keys(selected.va_metadata).length > 0 ? (
                  <div data-testid="finding-va-metadata">
                    <p className="text-badge font-semibold uppercase tracking-wide text-muted">Metadata VA / Compliance</p>
                    <dl className="mt-1 grid grid-cols-1 gap-1.5 rounded-md border border-subtle bg-canvas p-2 text-body sm:grid-cols-2">
                      {[
                        ["Compliance result", selected.va_metadata.compliance_result],
                        ["Attack vector", selected.va_metadata.attack_vector],
                        ["Privileges required", selected.va_metadata.privileges_required],
                        ["CVSS3 base score", selected.va_metadata.cvss3_base_score],
                        ["Exploit available", selected.va_metadata.exploit_available],
                        ["CISA KEV", selected.va_metadata.cisa_known_exploited],
                        ["CVSS3 vector", selected.va_metadata.cvss3_vector],
                        ["Check ID", selected.va_metadata.compliance_check_id],
                      ]
                        .filter(([, value]) => value !== null && value !== undefined && value !== "")
                        .map(([label, value]) => (
                          <div key={String(label)} className="min-w-0">
                            <dt className="text-[10.5px] font-semibold uppercase tracking-wide text-muted">{String(label)}</dt>
                            <dd className="break-all font-mono text-[11.5px] text-ink">{String(value)}</dd>
                          </div>
                        ))}
                    </dl>
                  </div>
                ) : null}

                <div>
                  <p className="text-badge font-semibold uppercase tracking-wide text-muted">Tóm tắt bằng chứng</p>
                  <p className="mt-1 whitespace-pre-wrap rounded-md border border-subtle bg-canvas p-2 text-body">
                    {selected.evidence_summary ?? "—"}
                  </p>
                </div>
                <div>
                  <p className="text-badge font-semibold uppercase tracking-wide text-muted">Khuyến nghị</p>
                  <p className="mt-1 whitespace-pre-wrap rounded-md border border-subtle bg-canvas p-2 text-body">
                    {selected.recommendation ?? "—"}
                  </p>
                </div>

                {frozenAccepted ? (
                  <p className="rounded-md border border-subtle bg-canvas px-3 py-2 text-badge text-muted">
                    Finding đã được <span className="font-mono">VA_LEAD</span> phê duyệt Risk Acceptance — chỉ VA_LEAD được cập nhật trạng thái/ghi chú.
                  </p>
                ) : statusOptions.length > 0 ? (
                  <div className="flex flex-wrap items-end gap-2 rounded-card border border-subtle p-3">
                    <Select
                      label={isDev ? "Cập nhật trạng thái (tối đa Chờ kiểm tra lại)" : "Cập nhật trạng thái"}
                      value={selected.status}
                      disabled={busy === "status"}
                      onChange={(event) => void handleStatusChange(selected, event.target.value)}
                      options={statusOptions.map((status) => ({ value: status, label: statusLabel(status) }))}
                    />
                    {isDev ? (
                      <p className="text-badge text-muted">
                        DEV_INFRA chỉ được chuyển tới Chờ kiểm tra lại; VA_LEAD/VA_ENGINEER đóng finding sau retest.
                      </p>
                    ) : null}
                  </div>
                ) : (
                  <p className="text-badge text-muted">Vai trò {role} chỉ đọc finding.</p>
                )}
              </div>
            ) : null}

            {effectiveDetailTab === "sac-notes" ? (
              <div className="space-y-2">
                <p className="text-body text-muted">Ghi chú khai thác nội bộ SAC — chỉ VA_LEAD/VA_ENGINEER thấy.</p>
                <textarea
                  value={notesDraft.sac_exploit_notes}
                  onChange={(event) => setNotesDraft((prev) => ({ ...prev, sac_exploit_notes: event.target.value }))}
                  rows={10}
                  disabled={!notesEditable}
                  data-testid="sac-notes-textarea"
                  className="w-full rounded-md border border-subtle bg-canvas p-2 font-mono text-[12px] text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:opacity-70"
                />
                {notesEditable ? (
                  <Button variant="primary" loading={busy === "sac_exploit_notes"} onClick={() => void handleSaveNotes("sac_exploit_notes")}>
                    Lưu SAC Exploit Notes
                  </Button>
                ) : null}
              </div>
            ) : null}

            {effectiveDetailTab === "va-evidence" ? (
              <div className="space-y-2">
                <p className="text-body text-muted">Bằng chứng VA thô — chỉ VA_LEAD/VA_ENGINEER thấy; không gửi Cloud AI hay Jira.</p>
                <textarea
                  value={notesDraft.va_raw_evidence}
                  onChange={(event) => setNotesDraft((prev) => ({ ...prev, va_raw_evidence: event.target.value }))}
                  rows={10}
                  disabled={!notesEditable}
                  data-testid="va-evidence-textarea"
                  className="w-full rounded-md border border-subtle bg-canvas p-2 font-mono text-[12px] text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:opacity-70"
                />
                {notesEditable ? (
                  <Button variant="primary" loading={busy === "va_raw_evidence"} onClick={() => void handleSaveNotes("va_raw_evidence")}>
                    Lưu VA Raw Evidence
                  </Button>
                ) : null}
              </div>
            ) : null}

            <p className="text-badge text-muted">Cập nhật lần cuối: {formatDateTime(selected.updated_at)}</p>
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
