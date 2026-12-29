import { RotateCcw } from "lucide-react";

import { Button } from "../../ui";
import { CLOUD_CONTROLS, type CloudControlKey } from "../../../lib/cloud/types";

export interface CloudControlsProps {
  controls: Record<string, boolean>;
  onToggle: (key: CloudControlKey) => void;
  onReset: () => void;
  simulating: boolean;
  pathsTotal: number;
  exploited: number;
  blocked: number;
  detected: number;
  findingsTotal: number;
  expandedClusters: number;
  onCollapseClusters: () => void;
}

export function CloudControls({
  controls,
  onToggle,
  onReset,
  simulating,
  pathsTotal,
  exploited,
  blocked,
  detected,
  findingsTotal,
  expandedClusters,
  onCollapseClusters,
}: CloudControlsProps) {
  return (
    <div
      data-testid="cloud-controls"
      data-simulating={simulating ? "true" : "false"}
      className="flex shrink-0 flex-wrap items-center gap-2 border-b border-subtle bg-surface px-3 py-2"
    >
      <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="What-if Cloud Controls">
        <span className="text-badge font-semibold text-muted">What-if Cloud Controls</span>
        {CLOUD_CONTROLS.map((control) => {
          const active = controls[control.key] === true;
          return (
            <label
              key={control.key}
              className={`inline-flex cursor-pointer items-center gap-1 rounded-md border px-2 py-1 text-badge font-medium transition-colors ${
                active ? "border-primary bg-primary/10 text-primary" : "border-subtle bg-canvas text-muted hover:text-ink"
              }`}
            >
              <input
                type="checkbox"
                data-testid={`cloud-whatif-${control.key}`}
                checked={active}
                onChange={() => onToggle(control.key)}
                className="h-3 w-3 accent-[var(--primary)]"
              />
              {control.label}
            </label>
          );
        })}
        <Button
          size="sm"
          variant="secondary"
          data-testid="cloud-controls-reset"
          onClick={onReset}
          icon={<RotateCcw size={12} strokeWidth={1.75} />}
        >
          Reset
        </Button>
        {expandedClusters > 0 ? (
          <Button size="sm" variant="secondary" data-testid="cloud-collapse-clusters" onClick={onCollapseClusters}>
            Thu gọn cụm ({expandedClusters})
          </Button>
        ) : null}
      </div>
      <div className="ml-auto flex flex-wrap items-center gap-1.5 text-badge">
        <span data-testid="cloud-summary-paths" className="rounded-md border border-subtle bg-canvas px-2 py-1 tabular-nums">
          {pathsTotal} đường
        </span>
        <span data-testid="cloud-summary-exploited" className="rounded-md border border-[#fda4af] bg-[#fff1f2] px-2 py-1 font-semibold tabular-nums text-[#be123c]">
          {exploited} EXPLOITED
        </span>
        <span data-testid="cloud-summary-blocked" className="rounded-md border border-[#86efac] bg-[#f0fdf4] px-2 py-1 font-semibold tabular-nums text-[#15803d]">
          {blocked} BLOCKED
        </span>
        <span data-testid="cloud-summary-detected" className="rounded-md border border-[#fcd34d] bg-[#fffbeb] px-2 py-1 font-semibold tabular-nums text-[#b45309]">
          {detected} DETECTED
        </span>
        <span data-testid="cloud-summary-findings" className="rounded-md border border-subtle bg-canvas px-2 py-1 tabular-nums">
          {findingsTotal} Cloud posture
        </span>
      </div>
    </div>
  );
}
