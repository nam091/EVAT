import { useCallback, useEffect, useRef, useState } from "react";

import { DrawioEmbed } from "../components/DrawioEmbed";
import { AssetDrawer } from "../components/diagram/AssetDrawer";
import { DiagramInspector } from "../components/diagram/DiagramInspector";
import { AddAssetModal, AddFlowModal, XmlLoadModal } from "../components/diagram/DiagramModals";
import { DiagramStudioHeader } from "../components/diagram/DiagramStudioHeader";
import { CloudGraphView } from "../components/diagram/CloudGraphView";
import { NetworkGraphView } from "../components/diagram/NetworkGraphView";
import { IdentityGraphView } from "../components/diagram/IdentityGraphView";
import { FlowDrawer } from "../components/diagram/FlowDrawer";
import { FocusModePill } from "../components/diagram/FocusModePill";
import { LintErrorBar } from "../components/diagram/LintErrorBar";
import { SimulationWorkspace } from "../components/diagram/simulation/SimulationWorkspace";
import { TopologyView } from "../components/diagram/TopologyView";
import { YamlImportModal, type ArchitectureYamlMode } from "../components/diagram/YamlImportModal";
import { useFocusMode } from "../contexts/FocusModeContext";
import { useDiagramCanvas } from "../hooks/useDiagramCanvas";
import { useDiagramRegistry } from "../hooks/useDiagramRegistry";
import { useSimulation } from "../hooks/useSimulation";
import type { AssetFormValues, FlowFormValues } from "../lib/diagram";
import type { Asset, Flow } from "../lib/types";
import { useAuthStore } from "../stores/auth";

const INSPECTOR_STORAGE_KEY = "vaa.diagramInspector";

export function DiagramStudio({ projectId }: { projectId: string }) {
  const me = useAuthStore((state) => state.me);
  const canWrite = me?.permissions.write_project_data === true;
  const enableCloudIac = me?.features?.enable_cloud_iac === true;
  const rootRef = useRef<HTMLDivElement>(null);

  const registry = useDiagramRegistry(projectId);
  const simulation = useSimulation({
    projectId,
    assets: registry.assets,
    canWrite,
  });
  const canvas = useDiagramCanvas({
    projectId,
    assets: registry.assets,
    flows: registry.flows,
    findings: registry.findings,
    diagrams: registry.diagrams,
    loading: registry.loading,
    loadDiagrams: registry.loadDiagrams,
    loadRegistry: registry.loadRegistry,
  });
  const busy = registry.busy ?? canvas.busy;

  const { setFocusMode } = useFocusMode();
  const inspectorBeforeFocusRef = useRef<boolean | null>(null);
  const [activeTab, setActiveTab] = useState("assets");
  const [fullscreen, setFullscreen] = useState(false);
  const [attackPathEnabled, setAttackPathEnabled] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(() => {
    try {
      return window.localStorage.getItem(INSPECTOR_STORAGE_KEY) !== "0";
    } catch {
      return true;
    }
  });
  const [selectedAsset, setSelectedAsset] = useState<Asset | null>(null);
  const [assetDrawerOpen, setAssetDrawerOpen] = useState(false);
  const [selectedAssetKey, setSelectedAssetKey] = useState<string | null>(null);
  const [selectedFlow, setSelectedFlow] = useState<Flow | null>(null);
  const [flowDrawerOpen, setFlowDrawerOpen] = useState(false);
  const [xmlModalOpen, setXmlModalOpen] = useState(false);
  const [yamlModalOpen, setYamlModalOpen] = useState(false);
  const [assetModalOpen, setAssetModalOpen] = useState(false);
  const [flowModalOpen, setFlowModalOpen] = useState(false);

  useEffect(() => {
    setSelectedAsset(null);
    setSelectedFlow(null);
    setAssetDrawerOpen(false);
    setFlowDrawerOpen(false);
    setSelectedAssetKey(null);
  }, [projectId]);

  const exitFocusMode = useCallback(() => {
    setFullscreen(false);
    setFocusMode(false);
    if (inspectorBeforeFocusRef.current !== null) {
      setInspectorOpen(inspectorBeforeFocusRef.current);
      inspectorBeforeFocusRef.current = null;
    }
    if (document.fullscreenElement) {
      try {
        void document.exitFullscreen?.().catch(() => undefined);
      } catch {
        // ignore
      }
    }
  }, [setFocusMode]);

  const enterFocusMode = useCallback(() => {
    inspectorBeforeFocusRef.current = inspectorOpen;
    setInspectorOpen(false);
    setFullscreen(true);
    setFocusMode(true);
    try {
      void rootRef.current?.requestFullscreen?.().catch(() => undefined);
    } catch {
      // fallback CSS fullscreen still applies
    }
  }, [inspectorOpen, setFocusMode]);

  const toggleFullscreen = useCallback(() => {
    if (fullscreen) exitFocusMode();
    else enterFocusMode();
  }, [fullscreen, enterFocusMode, exitFocusMode]);

  useEffect(() => {
    const onFullscreenChange = () => {
      if (!document.fullscreenElement && fullscreen) exitFocusMode();
    };
    document.addEventListener("fullscreenchange", onFullscreenChange);
    return () => document.removeEventListener("fullscreenchange", onFullscreenChange);
  }, [fullscreen, exitFocusMode]);

  useEffect(() => {
    if (!fullscreen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      if (document.querySelector('[role="dialog"]')) return;
      event.preventDefault();
      exitFocusMode();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [fullscreen, exitFocusMode]);

  useEffect(() => () => setFocusMode(false), [setFocusMode]);

  const openAsset = (asset: Asset) => {
    setSelectedAsset(asset);
    setSelectedAssetKey(asset.asset_key);
    setAssetDrawerOpen(true);
  };

  const openFlow = (flow: Flow) => {
    setSelectedFlow(flow);
    setFlowDrawerOpen(true);
  };

  const handleModeChange = (next: "draw" | "visual" | "simulate" | "identity" | "cloud" | "network") => {
    if (next === "cloud" && !enableCloudIac) {
      canvas.setMode("draw");
      return;
    }
    canvas.setMode(next);
    if (next === "simulate" && !fullscreen) setInspectorOpen(false);
  };

  useEffect(() => {
    if (!enableCloudIac && canvas.mode === "cloud") {
      canvas.setMode("draw");
    }
  }, [enableCloudIac, canvas.mode, canvas.setMode]);

  const toggleInspector = () => {
    setInspectorOpen((prev) => {
      const next = !prev;
      if (!fullscreen) {
        try {
          window.localStorage.setItem(INSPECTOR_STORAGE_KEY, next ? "1" : "0");
        } catch {
          // ignore storage failures
        }
      }
      return next;
    });
  };

  const handleAddAsset = async (values: AssetFormValues): Promise<boolean> => {
    const ok = await registry.addAsset(values);
    if (ok) setAssetModalOpen(false);
    return ok;
  };

  const handleAddFlow = async (values: FlowFormValues): Promise<boolean> => {
    const ok = await registry.addFlow(values);
    if (ok) setFlowModalOpen(false);
    return ok;
  };

  return (
    <div
      ref={rootRef}
      data-testid="diagram-studio"
      data-focus-mode={fullscreen ? "true" : "false"}
      className={`flex flex-col overflow-hidden bg-canvas ${
        fullscreen ? "fixed inset-0 z-40 h-screen w-screen" : "-m-5 h-[calc(100vh-56px)]"
      }`}
    >
      {!fullscreen ? (
        <DiagramStudioHeader
        canWrite={canWrite}
        role={me?.role}
        mode={canvas.mode}
        enableCloudIac={enableCloudIac}
        onModeChange={handleModeChange}
        diagrams={registry.diagrams}
        latestVersion={canvas.latestVersion}
        onReloadCanvas={canvas.handleReloadCanvas}
        onRefreshVersions={() => void Promise.all([registry.loadRegistry(), registry.loadDiagrams()])}
        onLoadVersion={(diagram) => void canvas.handleLoadVersion(diagram)}
        lintResult={canvas.lintResult}
        onToggleLintBar={() => canvas.setLintBarOpen((open) => !open)}
        riskOverlay={canvas.riskOverlay}
        onToggleRiskOverlay={() => void canvas.handleToggleRiskOverlay()}
        attackPathEnabled={attackPathEnabled}
        onToggleAttackPath={() => setAttackPathEnabled((value) => !value)}
        inspectorOpen={inspectorOpen}
        onToggleInspector={toggleInspector}
        fullscreen={fullscreen}
        onToggleFullscreen={toggleFullscreen}
        busy={busy}
        onDraft={canvas.handleDraft}
        onLint={() => void canvas.handleLint()}
        onOpenXmlModal={() => setXmlModalOpen(true)}
        onImportYaml={() => setYamlModalOpen(true)}
        onExportYaml={() => void canvas.handleExportYaml()}
        onDownloadTemplate={() => void canvas.handleTemplateYaml()}
        onExport={(format) => void canvas.handleExport(format)}
        onSave={() => void canvas.handleSave()}
        />
      ) : null}

      {fullscreen && (canvas.mode === "draw" || canvas.mode === "identity" || canvas.mode === "cloud" || canvas.mode === "network") ? (
        <FocusModePill
          mode={canvas.mode}
          enableCloudIac={enableCloudIac}
          onModeChange={handleModeChange}
          canWrite={canWrite}
          busy={busy}
          dirty={canvas.dirty}
          onSave={() => void canvas.handleSave()}
          inspectorOpen={inspectorOpen}
          onToggleInspector={toggleInspector}
          onDraft={canvas.handleDraft}
          onLint={() => void canvas.handleLint()}
          onOpenXmlModal={() => setXmlModalOpen(true)}
          onImportYaml={() => setYamlModalOpen(true)}
          onExportYaml={() => void canvas.handleExportYaml()}
          onDownloadTemplate={() => void canvas.handleTemplateYaml()}
          onReload={canvas.handleReloadCanvas}
          onExport={(format) => void canvas.handleExport(format)}
          riskOverlay={canvas.riskOverlay}
          onToggleRiskOverlay={() => void canvas.handleToggleRiskOverlay()}
          onExit={exitFocusMode}
        />
      ) : null}

      {!fullscreen && canvas.lintResult && !canvas.lintResult.ok && canvas.lintBarOpen ? (
        <LintErrorBar result={canvas.lintResult} onClose={() => canvas.setLintBarOpen(false)} />
      ) : null}

      <div className="relative flex min-h-0 flex-1">
        <div className={`relative min-h-0 min-w-0 flex-1 ${fullscreen ? "p-0" : "p-3"}`}>
          <div className={canvas.mode === "draw" ? "h-full w-full" : "hidden"}>
            <DrawioEmbed
              key={projectId}
              ref={canvas.drawioRef}
              initialXml={canvas.currentXml || null}
              onXmlChange={canvas.handleXmlChange}
              onReady={canvas.onDrawioReady}
            />
          </div>
          {canvas.mode === "visual" ? (
            fullscreen ? (
              <div className="h-full w-full">
                <SimulationWorkspace
                  controller={simulation}
                  assets={registry.assets}
                  flows={registry.flows}
                  findings={registry.findings}
                  selectedAssetKey={selectedAssetKey}
                  onSelectAsset={openAsset}
                  onSelectFlow={openFlow}
                  canWrite={canWrite}
                  focusMode
                  inspectorOpen={inspectorOpen}
                  onToggleInspector={toggleInspector}
                  onExitFocus={exitFocusMode}
                />
              </div>
            ) : (
              <div className="h-full w-full">
                <TopologyView
                  assets={registry.assets}
                  flows={registry.flows}
                  findings={registry.findings}
                  risks={simulation.risks}
                  selectedAssetKey={selectedAssetKey}
                  onSelectAsset={openAsset}
                  onSelectFlow={openFlow}
                  attackPathEnabled={attackPathEnabled}
                  onAttackPathChange={setAttackPathEnabled}
                  showAttackPathToggle={false}
                />
              </div>
            )
          ) : null}
          {canvas.mode === "simulate" ? (
            <div className="h-full w-full">
              <SimulationWorkspace
                controller={simulation}
                assets={registry.assets}
                flows={registry.flows}
                findings={registry.findings}
                selectedAssetKey={selectedAssetKey}
                onSelectAsset={openAsset}
                onSelectFlow={openFlow}
                canWrite={canWrite}
                focusMode={fullscreen}
                inspectorOpen={inspectorOpen}
                onToggleInspector={toggleInspector}
                onExitFocus={exitFocusMode}
              />
            </div>
          ) : null}
          {canvas.mode === "identity" ? (
            <div className="h-full w-full">
              <IdentityGraphView projectId={projectId} refreshKey={registry.adIngestVersion} />
            </div>
          ) : null}
          {canvas.mode === "cloud" ? (
            <div className="h-full w-full">
              <CloudGraphView projectId={projectId} refreshKey={registry.cloudIngestVersion} />
            </div>
          ) : null}
          {canvas.mode === "network" ? (
            <div className="h-full w-full">
              <NetworkGraphView projectId={projectId} refreshKey={registry.networkIngestVersion} />
            </div>
          ) : null}
        </div>

        <div
          data-testid="inspector-wrapper"
          className={
            fullscreen
              ? `absolute right-0 top-0 z-30 h-full overflow-hidden bg-surface transition-[width] duration-200 ease-out ${
                  inspectorOpen ? "w-[360px] border-l border-subtle shadow-xl" : "w-0"
                }`
              : `shrink-0 overflow-hidden bg-surface transition-[width] duration-200 ease-out ${
                  inspectorOpen ? "w-[360px] border-l border-subtle" : "w-0"
                }`
          }
        >
          <div className="h-full w-[360px]">
            <DiagramInspector
              assets={registry.assets}
              flows={registry.flows}
              findings={registry.findings}
              loading={registry.loading}
              canWrite={canWrite}
              enableCloudIac={enableCloudIac}
              activeTab={activeTab}
              onTabChange={setActiveTab}
              onOpenAsset={openAsset}
              onOpenFlow={openFlow}
              onAddAsset={() => setAssetModalOpen(true)}
              onAddFlow={() => setFlowModalOpen(true)}
              k8sFiles={registry.k8sFiles}
              onK8sFilesChange={registry.setK8sFiles}
              vaFiles={registry.vaFiles}
              onVaFilesChange={registry.setVaFiles}
              vaJob={registry.vaJob}
              vaUploadProgress={registry.vaUploadProgress}
              vaPhase={registry.vaPhase}
              onIngestK8s={() => void registry.ingestK8s()}
              onIngestVa={() => void registry.ingestVa()}
              onImportYaml={() => setYamlModalOpen(true)}
              onExportYaml={() => void canvas.handleExportYaml()}
              onDownloadTemplate={() => void canvas.handleTemplateYaml()}
              busy={busy}
              k8sSummary={registry.k8sSummary}
              adFiles={registry.adFiles}
              onAdFilesChange={registry.setAdFiles}
              onIngestAd={() => void registry.ingestAd()}
              adSummary={registry.adSummary}
              cloudFiles={registry.cloudFiles}
              onCloudFilesChange={registry.setCloudFiles}
              onIngestCloud={() => void registry.ingestCloud()}
              cloudSummary={registry.cloudSummary}
              networkFiles={registry.networkFiles}
              onNetworkFilesChange={registry.setNetworkFiles}
              onIngestNetwork={() => void registry.ingestNetwork()}
              networkSummary={registry.networkSummary}
            />
          </div>
        </div>
      </div>

      <YamlImportModal
        open={yamlModalOpen}
        onClose={() => setYamlModalOpen(false)}
        busy={busy === "yaml-import"}
        onImport={async (file: File, mode: ArchitectureYamlMode) => {
          const ok = await canvas.handleImportYaml(file, mode);
          if (ok) setYamlModalOpen(false);
          return ok;
        }}
      />
      <XmlLoadModal
        open={xmlModalOpen}
        onClose={() => setXmlModalOpen(false)}
        onLoad={(xml) => {
          if (!xml.trim()) {
            canvas.handleLoadXml(xml);
            return;
          }
          canvas.handleLoadXml(xml);
          setXmlModalOpen(false);
        }}
      />
      <AddAssetModal
        open={assetModalOpen}
        onClose={() => setAssetModalOpen(false)}
        busy={registry.busy === "asset"}
        onSave={handleAddAsset}
      />
      <AddFlowModal
        open={flowModalOpen}
        onClose={() => setFlowModalOpen(false)}
        busy={registry.busy === "flow"}
        onSave={handleAddFlow}
      />

      <AssetDrawer
        asset={selectedAsset}
        open={assetDrawerOpen}
        onClose={() => setAssetDrawerOpen(false)}
        projectId={projectId}
        findings={registry.findings}
        flows={registry.flows}
        canWrite={canWrite}
        onSaved={registry.loadRegistry}
        risks={simulation.risks}
        aiPolicy={simulation.aiPolicy}
        role={me?.role}
        onRisksChanged={simulation.loadRisks}
        onOpenFlow={(flow) => {
          setAssetDrawerOpen(false);
          openFlow(flow);
        }}
      />

      <FlowDrawer
        flow={selectedFlow}
        open={flowDrawerOpen}
        onClose={() => setFlowDrawerOpen(false)}
        projectId={projectId}
        canWrite={canWrite}
        onSaved={registry.loadRegistry}
        risks={simulation.risks}
        aiPolicy={simulation.aiPolicy}
        role={me?.role}
        onRisksChanged={simulation.loadRisks}
      />
    </div>
  );
}
