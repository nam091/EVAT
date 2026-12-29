import { useCallback, useEffect, useState } from "react";
import { Download, RefreshCw } from "lucide-react";

import { JsonBlock } from "../components/JsonBlock";
import { Badge, Button, Card, CardBody, DataTable, Drawer, MoreMenu, Select, type Column } from "../components/ui";
import { apiFetch, errorMessage } from "../lib/api";
import { downloadBlob, formatDateTime, shortHash, truncate } from "../lib/format";
import type { AuditRecord } from "../lib/types";
import { toast } from "../stores/toast";

function actorLabel(subject: string): string {
  return subject.length > 12 ? shortHash(subject, 8) : subject;
}

export function AuditLogPage() {
  const [records, setRecords] = useState<AuditRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<AuditRecord | null>(null);
  const [search, setSearch] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await apiFetch<{ count: number; events: AuditRecord[] }>("/audit/events?limit=150");
      setRecords(data.events);
    } catch (err) {
      toast("error", "Không tải được Audit Log", errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const columns: Column<AuditRecord>[] = [
    {
      key: "event_type",
      header: "Sự kiện",
      className: "whitespace-nowrap",
      render: (row) => <span className="whitespace-nowrap font-mono text-[12px]">{row.event.event_type}</span>,
    },
    {
      key: "actor",
      header: "Actor",
      className: "whitespace-nowrap",
      render: (row) => (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap" title={row.event.actor_subject}>
          <span className="font-mono text-[12px]">{actorLabel(row.event.actor_subject)}</span>
          <Badge tone="neutral">{row.event.actor_role}</Badge>
        </span>
      ),
    },
    {
      key: "outcome",
      header: "Kết quả",
      className: "whitespace-nowrap",
      render: (row) => (
        <span className="whitespace-nowrap">
          <Badge tone={row.event.outcome === "SUCCESS" ? "pass" : row.event.outcome === "DENIED" ? "high" : "neutral"}>
            {row.event.outcome}
          </Badge>
        </span>
      ),
    },
    {
      key: "occurred_at",
      header: "Thời gian",
      className: "whitespace-nowrap",
      render: (row) => <span className="whitespace-nowrap tabular-nums">{formatDateTime(row.event.occurred_at)}</span>,
    },
    {
      key: "metadata",
      header: "Chi tiết",
      render: (row) => {
        const text = JSON.stringify(row.event.metadata);
        return (
          <span className="block max-w-[280px] truncate font-mono text-[11px] text-muted" title={text}>
            {truncate(text, 80)}
          </span>
        );
      },
    },
  ];

  const event = selected?.event;
  const visibleRecords = records.filter((row) => {
    if (outcomeFilter && row.event.outcome !== outcomeFilter) return false;
    const term = search.trim().toLowerCase();
    if (!term) return true;
    const haystack = `${row.event.event_type} ${row.event.actor_subject} ${row.event.actor_role} ${row.event.outcome} ${JSON.stringify(row.event.metadata)}`.toLowerCase();
    return haystack.includes(term);
  });

  const handleExport = () => {
    try {
      const blob = new Blob([JSON.stringify(records, null, 2)], { type: "application/json" });
      downloadBlob(blob, "audit-log.json");
      toast("success", "Đã xuất Audit Log", `${records.length} sự kiện`);
    } catch (err) {
      toast("error", "Không xuất được Audit Log", errorMessage(err));
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[22px] font-semibold">Audit Log</h1>
        <MoreMenu
          testId="audit-more-menu"
          panelTestId="audit-more-panel"
          items={[
            {
              key: "refresh",
              label: "Làm mới",
              icon: <RefreshCw size={14} strokeWidth={1.75} />,
              testId: "audit-refresh",
              loading: loading,
              onClick: () => void load(),
            },
            {
              key: "export",
              label: "Xuất log (JSON)",
              icon: <Download size={14} strokeWidth={1.75} />,
              testId: "audit-export",
              disabled: records.length === 0,
              onClick: handleExport,
            },
          ]}
        />
      </div>

      <Card>
        <div
          data-testid="audit-filter-bar"
          className="flex h-10 flex-nowrap items-center gap-2 overflow-x-auto border-b border-subtle px-3"
        >
          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Tìm kiếm: sự kiện, actor, metadata…"
            aria-label="Tìm kiếm audit log"
            className="h-8 min-w-[180px] flex-1 rounded-md border border-subtle bg-surface px-2.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          />
          <Select
            inline
            label="Kết quả"
            value={outcomeFilter}
            onChange={(event) => setOutcomeFilter(event.target.value)}
            options={[
              { value: "", label: "Tất cả" },
              { value: "SUCCESS", label: "SUCCESS" },
              { value: "DENIED", label: "DENIED" },
              { value: "FAILURE", label: "FAILURE" },
            ]}
          />
        </div>
        <CardBody className="p-0">
          <DataTable
            columns={columns}
            rows={visibleRecords}
            rowKey={(row) => String(row.seq)}
            loading={loading}
            onRowClick={setSelected}
            empty="Chưa có sự kiện audit"
          />
        </CardBody>
      </Card>

      <Drawer
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={selected ? `Sự kiện #${selected.seq}` : "Sự kiện"}
        width="lg"
        footer={<Button onClick={() => setSelected(null)}>Đóng</Button>}
      >
        {selected && event ? (
          <div className="space-y-4" data-testid="audit-drawer">
            <dl className="grid grid-cols-1 gap-2 text-body sm:grid-cols-2">
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Sự kiện</dt>
                <dd className="font-mono text-[12px]">{event.event_type}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Kết quả</dt>
                <dd>
                  <Badge tone={event.outcome === "SUCCESS" ? "pass" : event.outcome === "DENIED" ? "high" : "neutral"}>
                    {event.outcome}
                  </Badge>
                </dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Actor</dt>
                <dd className="break-all font-mono text-[12px]">{event.actor_subject}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Vai trò</dt>
                <dd>{event.actor_role}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Thời gian</dt>
                <dd>{formatDateTime(event.occurred_at)}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Dự án</dt>
                <dd className="break-all font-mono text-[12px]">{event.project_id ?? "—"}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Tài nguyên</dt>
                <dd className="break-all font-mono text-[12px]">
                  {event.resource_type ?? "—"}
                  {event.resource_id ? `:${event.resource_id}` : ""}
                </dd>
              </div>
            </dl>
            <div>
              <p className="mb-1 text-badge font-semibold uppercase tracking-wide text-muted">Metadata</p>
              <JsonBlock value={event.metadata} />
            </div>
            <details className="text-body">
              <summary className="cursor-pointer font-semibold">Toàn bộ bản ghi</summary>
              <div className="mt-2">
                <JsonBlock value={selected} />
              </div>
            </details>
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
