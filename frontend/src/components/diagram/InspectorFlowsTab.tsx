import { useMemo, useState } from "react";
import { Check, Copy, Plus, Search, ShieldAlert } from "lucide-react";

import { useCopy } from "./useCopy";
import { Button } from "../ui";
import { protocolFromFlowKey, verificationSummary } from "../../lib/diagram";
import type { Flow } from "../../lib/types";

export interface InspectorFlowsTabProps {
  flows: Flow[];
  loading: boolean;
  canWrite: boolean;
  onOpenFlow: (flow: Flow) => void;
  onAddFlow: () => void;
}

export function InspectorFlowsTab({ flows, loading, canWrite, onOpenFlow, onAddFlow }: InspectorFlowsTabProps) {
  const [flowSearch, setFlowSearch] = useState("");
  const { copiedKey, copy } = useCopy();

  const filteredFlows = useMemo(() => {
    const term = flowSearch.trim().toLowerCase();
    if (!term) return flows;
    return flows.filter((flow) => {
      const haystack = [
        flow.flow_key,
        flow.source_asset_key,
        flow.target_asset_key,
        flow.auth_mode,
        flow.op_type,
        flow.data_class.join(" "),
        protocolFromFlowKey(flow.flow_key),
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(term);
    });
  }, [flows, flowSearch]);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="shrink-0 border-b border-subtle px-3 py-2.5">
        <div className="flex items-center gap-2">
          <div className="relative min-w-0 flex-1">
            <Search size={14} strokeWidth={1.75} className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-muted" />
            <input
              value={flowSearch}
              onChange={(event) => setFlowSearch(event.target.value)}
              data-testid="inspector-flow-search"
              placeholder="Tìm flow, protocol, auth…"
              aria-label="Tìm flow"
              className="w-full rounded-md border border-subtle bg-canvas py-1.5 pl-7 pr-2 text-body text-ink placeholder:text-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            />
          </div>
          {canWrite ? (
            <Button
              size="sm"
              variant="secondary"
              data-testid="inspector-add-flow"
              icon={<Plus size={14} strokeWidth={1.75} />}
              onClick={onAddFlow}
            >
              Thêm
            </Button>
          ) : null}
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-3 py-2.5">
        {loading ? (
          <p className="py-6 text-center text-body text-muted">Đang tải registry…</p>
        ) : filteredFlows.length === 0 ? (
          <p className="py-6 text-center text-body text-muted">Không tìm thấy flow phù hợp.</p>
        ) : (
          <div className="divide-y divide-subtle border-t border-subtle">
            {filteredFlows.map((flow) => {
              const protocol = protocolFromFlowKey(flow.flow_key);
              const verification = verificationSummary(flow);
              const copied = copiedKey === `flow:${flow.flow_key}`;
              return (
                <div
                  key={flow.flow_id}
                  role="button"
                  tabIndex={0}
                  data-testid={`flow-card-${flow.flow_key}`}
                  onClick={() => onOpenFlow(flow)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") {
                      event.preventDefault();
                      onOpenFlow(flow);
                    }
                  }}
                  className="group flex w-full cursor-pointer items-start gap-2 px-1 py-2.5 text-left hover:bg-[#f8fafc] dark:hover:bg-[#1e293b] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] font-medium text-ink" title={flow.flow_key}>
                        {flow.source_asset_key} → {flow.target_asset_key}
                      </span>
                      <span className="shrink-0 font-mono text-[10.5px] font-medium text-primary">{protocol}</span>
                      {flow.crosses_trust_boundary ? (
                        <span title="Cắt ranh giới tin cậy" className="shrink-0 text-muted">
                          <ShieldAlert size={13} strokeWidth={1.75} aria-hidden="true" />
                        </span>
                      ) : null}
                      <button
                        type="button"
                        data-testid={`copy-flow-${flow.flow_key}`}
                        data-copied={copied ? "true" : "false"}
                        aria-label={`Sao chép flow_key ${flow.flow_key}`}
                        title={copied ? "Đã sao chép" : "Sao chép flow_key"}
                        onClick={(event) => {
                          event.stopPropagation();
                          copy(`flow:${flow.flow_key}`, flow.flow_key);
                        }}
                        className="shrink-0 rounded p-0.5 text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                      >
                        {copied ? (
                          <Check size={13} strokeWidth={1.75} className="text-pass" />
                        ) : (
                          <Copy size={13} strokeWidth={1.75} />
                        )}
                      </button>
                    </div>
                    <div className="mt-0.5 flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[11px] text-muted">
                      <span className="font-mono">{flow.auth_mode}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono">{flow.op_type}</span>
                      {flow.data_class.map((dc) => (
                        <span key={dc}>
                          <span aria-hidden="true">· </span>
                          <span className="font-mono">{dc}</span>
                        </span>
                      ))}
                      <span aria-hidden="true">·</span>
                      {verification.failed > 0 ? (
                        <span data-testid={`flow-verify-${flow.flow_key}`} className="font-semibold text-danger">
                          {verification.failed} chưa đạt
                        </span>
                      ) : verification.unknown > 0 ? (
                        <span data-testid={`flow-verify-${flow.flow_key}`} className="font-medium text-muted">
                          {verification.unknown} chờ xác minh
                        </span>
                      ) : (
                        <span data-testid={`flow-verify-${flow.flow_key}`} className="font-medium text-pass">
                          Đã xác minh
                        </span>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
