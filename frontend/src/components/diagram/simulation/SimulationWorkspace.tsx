import { useEffect, useState } from "react";

import { ExploitationLogPanel } from "./ExploitationLogPanel";
import { PostureSuiteDrawer } from "./PostureSuiteDrawer";
import { SimulationToolbar } from "./SimulationToolbar";
import { TopologyView } from "../TopologyView";
import { WhatIfDrawer } from "./WhatIfDrawer";
import type { SimulationController } from "../../../hooks/useSimulation";
import type { Asset, Finding, Flow } from "../../../lib/types";

export interface SimulationWorkspaceProps {
  controller: SimulationController;
  assets: Asset[];
  flows: Flow[];
  findings: Finding[];
  selectedAssetKey: string | null;
  onSelectAsset: (asset: Asset) => void;
  onSelectFlow?: (flow: Flow) => void;
  canWrite: boolean;
  focusMode?: boolean;
  inspectorOpen?: boolean;
  onToggleInspector?: () => void;
  onExitFocus?: () => void;
}

export function SimulationWorkspace({
  controller,
  assets,
  flows,
  findings,
  selectedAssetKey,
  onSelectAsset,
  onSelectFlow,
  canWrite,
  focusMode = false,
  inspectorOpen = false,
  onToggleInspector,
  onExitFocus,
}: SimulationWorkspaceProps) {
  const [logCollapsed, setLogCollapsed] = useState(focusMode);
  const isWhatIf = controller.whatIfResult !== null && controller.result === controller.whatIfResult;

  useEffect(() => {
    setLogCollapsed(focusMode);
  }, [focusMode]);

  return (
    <div
      className={`relative flex h-full min-h-0 flex-col overflow-hidden bg-surface ${
        focusMode ? "rounded-none border-0" : "rounded-card border border-subtle"
      }`}
      data-testid="simulation-workspace"
      data-focus-mode={focusMode ? "true" : "false"}
    >
      <SimulationToolbar
        controller={controller}
        assets={assets}
        canWrite={canWrite}
        focusMode={focusMode}
        inspectorOpen={inspectorOpen}
        onToggleInspector={onToggleInspector}
        onExitFocus={onExitFocus}
      />
      <div className="min-h-0 min-w-0 flex-1">
        <TopologyView
          assets={assets}
          flows={flows}
          findings={findings}
          risks={controller.risks}
          selectedAssetKey={selectedAssetKey}
          onSelectAsset={onSelectAsset}
          onSelectFlow={onSelectFlow}
          compact
          showAttackPathToggle={false}
          simulation={{
            result: controller.result,
            currentStepIndex: controller.currentStepIndex,
            highlightStepNo: controller.highlightStepNo,
            whatIf: isWhatIf,
          }}
        />
      </div>
      <div
        data-testid="exploitation-log-wrapper"
        className={`shrink-0 border-t border-subtle transition-[height] duration-200 ${logCollapsed ? "h-[36px]" : "h-[210px]"}`}
      >
        <ExploitationLogPanel
          steps={controller.result?.steps ?? []}
          currentStepIndex={controller.currentStepIndex}
          onSelectStep={controller.selectStep}
          summary={controller.result?.summary ?? null}
          whatIf={isWhatIf}
          collapsible
          collapsed={logCollapsed}
          onToggleCollapsed={() => setLogCollapsed((value) => !value)}
        />
      </div>
      <WhatIfDrawer
        open={controller.whatIfOpen}
        onClose={() => controller.setWhatIfOpen(false)}
        controller={controller}
        assets={assets}
        findings={findings}
      />
      <PostureSuiteDrawer
        open={controller.postureOpen}
        onClose={() => controller.setPostureOpen(false)}
        controller={controller}
      />
    </div>
  );
}
