import { forwardRef, useCallback, useEffect, useImperativeHandle, useState } from "react";
import { Inbox, Link2 } from "lucide-react";

import { SeverityBadge } from "../components/SeverityBadge";
import { Badge, Button, Card, CardBody, DataTable, Select, type Column } from "../components/ui";
import { apiFetch, errorMessage } from "../lib/api";
import { formatDateTime } from "../lib/format";
import type { Asset, UnmappedItem } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";

const OWNER_TYPES = ["APP", "INFRA_SIDECAR", "SHARED_BASE"];

export interface UnmappedQueuePanelHandle {
  reload: () => Promise<void>;
}

export const UnmappedQueuePanel = forwardRef<
  UnmappedQueuePanelHandle,
  { projectId: string; onCounts?: (count: number) => void }
>(function UnmappedQueuePanel({ projectId, onCounts }, ref) {
  const me = useAuthStore((state) => state.me);
  const canWrite = me?.permissions.write_project_data === true;
  const [items, setItems] = useState<UnmappedItem[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [assetKey, setAssetKey] = useState("");
  const [ownerType, setOwnerType] = useState("APP");
  const [loading, setLoading] = useState(true);
  const [binding, setBinding] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [unmapped, assetList] = await Promise.all([
        apiFetch<UnmappedItem[]>(`/projects/${projectId}/unmapped`),
        apiFetch<Asset[]>(`/projects/${projectId}/assets`),
      ]);
      setItems(unmapped);
      setAssets(assetList);
      setAssetKey((current) => current || assetList[0]?.asset_key || "");
      setSelected((current) => new Set([...current].filter((id) => unmapped.some((u) => u.unmapped_id === id && u.status === "OPEN"))));
      onCounts?.(unmapped.filter((item) => item.status === "OPEN").length);
    } catch (err) {
      toast("error", "Không tải được hàng đợi VA", errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [projectId, onCounts]);

  useEffect(() => {
    void load();
  }, [load]);

  useImperativeHandle(ref, () => ({ reload: load }), [load]);

  const toggleRow = (key: string) => {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const handleBulkBind = async () => {
    if (selected.size === 0) {
      toast("error", "Chưa chọn nhóm nào", "Tick ít nhất một nhóm để gán.");
      return;
    }
    if (!assetKey) {
      toast("error", "Chưa chọn asset", "Chọn asset đích.");
      return;
    }
    setBinding(true);
    try {
      const result = await apiFetch<{ bound: number; findings: { created: number; updated: number } }>(
        `/projects/${projectId}/unmapped/bulk-bind`,
        {
          method: "POST",
          body: JSON.stringify({ unmapped_ids: [...selected], asset_key: assetKey, owner_type: ownerType }),
        },
      );
      toast(
        "success",
        "Đã gán hàng loạt",
        `${result.bound} nhóm → ${assetKey} · +${result.findings.created} finding, ${result.findings.updated} cập nhật`,
      );
      setSelected(new Set());
      await load();
    } catch (err) {
      toast("error", "Gán hàng loạt thất bại", errorMessage(err));
    } finally {
      setBinding(false);
    }
  };

  const columns: Column<UnmappedItem>[] = [
    { key: "unmapped_target", header: "Image / Host", mono: true },
    {
      key: "target_kind",
      header: "Loại",
      className: "whitespace-nowrap",
      render: (row) => <Badge tone={row.target_kind === "IMAGE" ? "primary" : "medium"}>{row.target_kind}</Badge>,
    },
    { key: "total_findings", header: "Số finding", numeric: true, className: "whitespace-nowrap" },
    {
      key: "severity_breakdown",
      header: "Mức độ",
      render: (row) => (
        <div className="flex flex-wrap gap-1">
          {Object.entries(row.severity_breakdown).map(([severity, count]) => (
            <span key={severity} className="inline-flex items-center gap-1">
              <SeverityBadge severity={severity} />
              <span className="tabular-nums text-badge">×{count}</span>
            </span>
          ))}
        </div>
      ),
    },
    {
      key: "status",
      header: "Trạng thái",
      className: "whitespace-nowrap",
      render: (row) => (
        <Badge tone={row.status === "OPEN" ? "medium" : row.status === "BOUND" ? "pass" : "neutral"}>{row.status}</Badge>
      ),
    },
    {
      key: "bound_asset_key",
      header: "Đã gán",
      mono: true,
      render: (row) =>
        row.bound_asset_key ? (
          <div>
            <p>{row.bound_asset_key}</p>
            <p className="text-[11px] text-muted">
              {row.bound_owner_type} · {formatDateTime(row.bound_at)}
            </p>
          </div>
        ) : (
          "—"
        ),
    },
  ];

  return (
    <div className="space-y-4">
      {canWrite ? (
        <div
          data-testid="unmapped-filter-bar"
          className="flex h-10 flex-nowrap items-center gap-2 overflow-x-auto rounded-card border border-subtle bg-surface px-3"
        >
          <Select
            inline
            label="Asset đích"
            value={assetKey}
            onChange={(event) => setAssetKey(event.target.value)}
            options={assets.length > 0 ? assets.map((a) => ({ value: a.asset_key, label: `${a.asset_key} — ${a.owner_team}` })) : [{ value: "", label: "Chưa có asset" }]}
          />
          <Select
            inline
            label="Owner"
            value={ownerType}
            onChange={(event) => setOwnerType(event.target.value)}
            options={OWNER_TYPES.map((type) => ({ value: type, label: type }))}
          />
          <Button
            variant="primary"
            size="sm"
            data-testid="unmapped-bulk-bind"
            loading={binding}
            disabled={selected.size === 0}
            icon={<Link2 size={14} strokeWidth={1.75} />}
            onClick={() => void handleBulkBind()}
          >
            Gán hàng loạt ({selected.size})
          </Button>
        </div>
      ) : null}

      <Card>
        <CardBody className="p-0">
          <DataTable
            columns={columns}
            rows={items}
            rowKey={(row) => row.unmapped_id}
            loading={loading}
            empty={
              <span className="inline-flex items-center gap-1.5">
                <Inbox size={15} strokeWidth={1.75} /> Không còn nguồn VA nào chưa khớp
              </span>
            }
            selectedKeys={canWrite ? selected : undefined}
            onToggleRow={
              canWrite
                ? (key) => {
                    const item = items.find((row) => row.unmapped_id === key);
                    if (item?.status === "OPEN") toggleRow(key);
                  }
                : undefined
            }
            rowClassName={(row) => (row.status !== "OPEN" ? "opacity-60" : undefined)}
          />
        </CardBody>
      </Card>
    </div>
  );
});
