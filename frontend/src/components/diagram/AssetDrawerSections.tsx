import type { Dispatch, SetStateAction } from "react";
import { Plus, Trash2 } from "lucide-react";

import { Badge, Button } from "../ui";
import { protocolFromFlowKey, severityTone } from "../../lib/diagram";
import type { Finding, Flow } from "../../lib/types";
import { KNOWN_FLAGS, flagSourceLabel, type SelectorRow } from "./assetDrawerUtils";

export function AssetFindingsSection({ findings }: { findings: Finding[] }) {
  return (
    <section className="space-y-2">
      <h3 className="text-card-title font-semibold">Findings đang mở ({findings.length})</h3>
      {findings.length === 0 ? (
        <p className="border-y border-subtle py-2 text-body text-muted">Không có finding đang mở cho asset này.</p>
      ) : (
        <div className="divide-y divide-subtle border-y border-subtle">
          {findings.map((finding) => (
            <div key={finding.finding_id} data-testid={`asset-finding-${finding.finding_id}`} className="flex items-start gap-2 py-2 text-body">
              <Badge tone={severityTone(finding.severity)} className="mt-0.5 shrink-0">
                {finding.severity}
              </Badge>
              <div className="min-w-0 flex-1">
                <p className="font-medium text-ink">{finding.title}</p>
                <p className="mt-0.5 truncate font-mono text-[10.5px] text-muted">
                  {finding.rule_id ?? "—"} · {finding.status}
                </p>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

export interface AssetSelectorsSectionProps {
  rows: SelectorRow[];
  canWrite: boolean;
  setRows: Dispatch<SetStateAction<SelectorRow[]>>;
}

export function AssetSelectorsSection({ rows, canWrite, setRows }: AssetSelectorsSectionProps) {
  return (
    <section className="min-w-0 space-y-2">
      <div className="flex min-w-0 items-center justify-between gap-2">
        <h3 className="text-card-title font-semibold">Bộ chọn</h3>
        {canWrite ? (
          <Button
            size="sm"
            variant="secondary"
            data-testid="asset-selector-add"
            icon={<Plus size={14} strokeWidth={1.75} />}
            onClick={() => setRows((current) => [...current, { key: "", value: "", isNew: true }])}
          >
            Thêm bộ chọn
          </Button>
        ) : null}
      </div>
      {rows.length === 0 ? (
        <p className="border-y border-subtle py-2 text-body text-muted">Chưa có bộ chọn.</p>
      ) : (
        <div className="border-y border-subtle">
          <table className="w-full table-fixed border-collapse text-body">
            <thead>
              <tr className="text-left text-badge uppercase tracking-wide text-muted">
                <th className="py-1.5 pr-2 font-semibold">Key</th>
                <th className="py-1.5 pr-2 font-semibold">Value</th>
                {canWrite ? <th className="w-8 py-1.5" /> : null}
              </tr>
            </thead>
            <tbody className="divide-y divide-subtle">
              {rows.map((row, index) => (
                <tr key={index}>
                  <td className="py-1.5 pr-2 align-top">
                    <input
                      value={row.key}
                      disabled={!canWrite}
                      data-testid={`asset-selector-key-${index}`}
                      onChange={(event) =>
                        setRows((current) => current.map((item, i) => (i === index ? { ...item, key: event.target.value } : item)))
                      }
                      className="min-w-0 w-full rounded border border-subtle bg-surface px-1.5 py-1 font-mono text-[12px] text-ink disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                    />
                  </td>
                  <td className="py-1.5 pr-2 align-top">
                    <input
                      value={row.value}
                      disabled={!canWrite}
                      data-testid={`asset-selector-value-${index}`}
                      onChange={(event) =>
                        setRows((current) => current.map((item, i) => (i === index ? { ...item, value: event.target.value } : item)))
                      }
                      className="min-w-0 w-full rounded border border-subtle bg-surface px-1.5 py-1 font-mono text-[12px] text-ink disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                    />
                  </td>
                  {canWrite ? (
                    <td className="py-1.5 align-top">
                      <button
                        type="button"
                        aria-label={`Xóa bộ chọn ${row.key || index}`}
                        data-testid={`asset-selector-remove-${index}`}
                        onClick={() => setRows((current) => current.filter((_, i) => i !== index))}
                        className="rounded p-1 text-muted hover:bg-canvas hover:text-danger focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                      >
                        <Trash2 size={14} strokeWidth={1.75} />
                      </button>
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export interface AssetFlagsSectionProps {
  flagKeys: string[];
  flags: Record<string, boolean>;
  flagSources?: Record<string, string>;
  canWrite: boolean;
  onToggle: (key: string, checked: boolean) => void;
}

export function AssetFlagsSection({ flagKeys, flags, flagSources = {}, canWrite, onToggle }: AssetFlagsSectionProps) {
  return (
    <section className="min-w-0 space-y-2">
      <h3 className="text-card-title font-semibold">Cờ phơi nhiễm</h3>
      <div className="grid min-w-0 grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-2">
        {flagKeys.map((key) => {
          const known = KNOWN_FLAGS.find((item) => item.key === key);
          const checked = flags[key] === true;
          const label = known?.label ?? key.replace(/_/g, " ");
          const sourceLabel = flagSourceLabel(flagSources[key]);
          return (
            <label
              key={key}
              className={`flex min-w-0 items-center gap-2 rounded px-1.5 py-1 text-body hover:bg-canvas ${checked ? "bg-primary-soft/10" : ""}`}
            >
              <input
                type="checkbox"
                checked={checked}
                disabled={!canWrite}
                data-testid={`asset-flag-${key}`}
                onChange={(event) => onToggle(key, event.target.checked)}
                className="h-3.5 w-3.5 shrink-0 accent-[color:var(--primary)]"
              />
              <span className="min-w-0 flex-1 truncate font-medium text-ink" title={label}>
                {label}
              </span>
              {sourceLabel ? (
                <span
                  data-testid={`asset-flag-source-${key}`}
                  className={`shrink-0 whitespace-nowrap rounded px-1 py-0 text-[9.5px] font-semibold ${flagSources[key] === "VERIFIED_INGEST" ? "bg-pass-tint text-pass" : "bg-canvas text-muted"}`}
                >
                  {sourceLabel}
                </span>
              ) : null}
            </label>
          );
        })}
      </div>
    </section>
  );
}

export function AssetLinkedFlowsSection({ flows, onOpenFlow }: { flows: Flow[]; onOpenFlow?: (flow: Flow) => void }) {
  return (
    <section className="space-y-2">
      <h3 className="text-card-title font-semibold">Flows liên kết ({flows.length})</h3>
      {flows.length === 0 ? (
        <p className="border-y border-subtle py-2 text-body text-muted">Chưa có flow liên kết.</p>
      ) : (
        <div className="divide-y divide-subtle border-y border-subtle">
          {flows.map((flow) => (
            <button
              key={flow.flow_id}
              type="button"
              data-testid={`asset-flow-${flow.flow_key}`}
              onClick={() => onOpenFlow?.(flow)}
              className="flex w-full items-center gap-2 py-2 text-left text-body hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] font-medium">
                {flow.source_asset_key} → {flow.target_asset_key}
              </span>
              <span className="w-20 shrink-0 text-right font-mono text-[10.5px] font-medium text-primary">
                {protocolFromFlowKey(flow.flow_key)}
              </span>
              <span className="w-16 shrink-0 text-right font-mono text-[10.5px] text-muted">{flow.auth_mode}</span>
              <span className="w-14 shrink-0 text-right text-[10.5px] font-medium text-muted">
                {flow.crosses_trust_boundary ? "Cross-TB" : ""}
              </span>
            </button>
          ))}
        </div>
      )}
    </section>
  );
}
