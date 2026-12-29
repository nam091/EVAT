import { X } from "lucide-react";

import { Button } from "../ui";
import { portForProtocol, protocolFromFlowKey, risksForFlow, summarizeRisks } from "../../lib/diagram";
import type { FlowBundle } from "../../lib/diagram";
import type { DiagramRisk, Flow } from "../../lib/types";

export interface FlowDetailsProps {
  bundle: FlowBundle;
  risks: DiagramRisk[];
  onClose: () => void;
  onOpenFlow: (flow: Flow) => void;
}

export function FlowDetails({ bundle, risks, onClose, onOpenFlow }: FlowDetailsProps) {
  const forward = bundle.sourceKey <= bundle.targetKey;
  return (
    <div
      data-testid="topology-flow-details"
      data-bundle-key={bundle.key}
      className="absolute right-3 top-12 z-40 flex max-h-[calc(100%-72px)] w-[360px] max-w-[calc(100%-24px)] flex-col overflow-hidden rounded-card border border-subtle bg-surface shadow-lg"
      onPointerDown={(event) => event.stopPropagation()}
      onClick={(event) => event.stopPropagation()}
    >
      <div className="flex items-start justify-between gap-2 border-b border-subtle px-3 py-2">
        <div className="min-w-0">
          <p className="text-card-title font-semibold text-ink">FlowDetails</p>
          <p className="truncate font-mono text-[11px] text-muted" title={`${bundle.sourceKey} ↔ ${bundle.targetKey}`}>
            {bundle.sourceKey} {bundle.bidirectional ? "↔" : forward ? "→" : "←"} {bundle.targetKey}
          </p>
          <p className="text-badge text-muted">{bundle.flows.length} luồng con · {bundle.label}</p>
        </div>
        <button
          type="button"
          aria-label="Đóng FlowDetails"
          data-testid="topology-flow-details-close"
          onClick={onClose}
          className="rounded p-1 text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          <X size={14} strokeWidth={1.75} />
        </button>
      </div>
      <div className="min-h-0 flex-1 space-y-2 overflow-y-auto p-2">
        {bundle.flows.map((flow) => {
          const protocol = protocolFromFlowKey(flow.flow_key);
          const port = portForProtocol(protocol);
          const flowRisks = risksForFlow(risks, flow.flow_key);
          const riskSummary = summarizeRisks(flowRisks);
          const direction = flow.source_asset_key === bundle.sourceKey && flow.target_asset_key === bundle.targetKey ? "→" : "←";
          return (
            <div
              key={flow.flow_key}
              data-testid={`topology-flow-detail-${flow.flow_key}`}
              className="rounded-md border border-subtle bg-canvas/60 p-2"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="flex items-center gap-1.5 text-body font-semibold text-ink">
                    <span className="font-mono text-primary">{direction}</span>
                    <span className="truncate">{flow.source_asset_key} → {flow.target_asset_key}</span>
                  </p>
                  <p className="break-all font-mono text-[10.5px] text-muted">{flow.flow_key}</p>
                </div>
                <Button size="sm" variant="secondary" onClick={() => onOpenFlow(flow)}>
                  Mở flow
                </Button>
              </div>
              <dl className="mt-1.5 grid grid-cols-2 gap-x-3 gap-y-1 text-[11px]">
                <div className="flex gap-1"><dt className="text-muted">protocol:</dt><dd className="font-medium text-ink">{protocol}</dd></div>
                <div className="flex gap-1"><dt className="text-muted">port:</dt><dd className="font-medium text-ink">{port ?? "—"}</dd></div>
                <div className="flex gap-1"><dt className="text-muted">auth_mode:</dt><dd className="font-medium text-ink">{flow.auth_mode}</dd></div>
                <div className="flex gap-1">
                  <dt className="text-muted">risks:</dt>
                  <dd className="font-medium text-ink">
                    {riskSummary ? `${riskSummary.count} (${riskSummary.severity})` : "Không có"}
                  </dd>
                </div>
              </dl>
              {flowRisks.length > 0 ? (
                <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[10.5px] text-muted">
                  {flowRisks.map((risk) => (
                    <li key={risk.risk_id}>{risk.title} · {risk.severity}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          );
        })}
      </div>
    </div>
  );
}
