import { Tabs } from "../ui";
import { InspectorAssetsTab } from "./InspectorAssetsTab";
import { InspectorFlowsTab } from "./InspectorFlowsTab";
import { InspectorIngestTab } from "./InspectorIngestTab";
import type { IngestPhase } from "../../contexts/IngestJobContext";
import type { AdIngestResult } from "../../lib/ad/types";
import type { CloudIngestResult } from "../../lib/cloud/types";
import type { NetworkIngestResult } from "../../lib/network/types";
import type { Asset, Finding, Flow, IngestJob, K8sIngestResult } from "../../lib/types";

export interface DiagramInspectorProps {
  assets: Asset[];
  flows: Flow[];
  findings: Finding[];
  loading: boolean;
  canWrite: boolean;
  enableCloudIac?: boolean;
  activeTab: string;
  onTabChange: (tab: string) => void;
  onOpenAsset: (asset: Asset) => void;
  onOpenFlow: (flow: Flow) => void;
  onAddAsset: () => void;
  onAddFlow: () => void;
  k8sFiles: { sanitized: File | null; crb: File | null; roles: File | null };
  onK8sFilesChange: (files: { sanitized: File | null; crb: File | null; roles: File | null }) => void;
  vaFiles: File[];
  onVaFilesChange: (files: File[]) => void;
  vaJob: IngestJob | null;
  vaUploadProgress: number | null;
  vaPhase: IngestPhase;
  onIngestK8s: () => void;
  onIngestVa: () => void;
  onImportYaml: () => void;
  onExportYaml: () => void;
  onDownloadTemplate: () => void;
  busy: string | null;
  k8sSummary: K8sIngestResult | null;
  adFiles?: File[];
  onAdFilesChange?: (files: File[]) => void;
  onIngestAd?: () => void;
  adSummary?: AdIngestResult | null;
  cloudFiles?: File[];
  onCloudFilesChange?: (files: File[]) => void;
  onIngestCloud?: () => void;
  cloudSummary?: CloudIngestResult | null;
  networkFiles?: File[];
  onNetworkFilesChange?: (files: File[]) => void;
  onIngestNetwork?: () => void;
  networkSummary?: NetworkIngestResult | null;
}

export function DiagramInspector({
  assets,
  flows,
  findings,
  loading,
  canWrite,
  enableCloudIac = false,
  activeTab,
  onTabChange,
  onOpenAsset,
  onOpenFlow,
  onAddAsset,
  onAddFlow,
  k8sFiles,
  onK8sFilesChange,
  vaFiles,
  onVaFilesChange,
  vaJob,
  vaUploadProgress,
  vaPhase,
  onIngestK8s,
  onIngestVa,
  onImportYaml,
  onExportYaml,
  onDownloadTemplate,
  busy,
  k8sSummary,
  adFiles = [],
  onAdFilesChange = () => undefined,
  onIngestAd = () => undefined,
  adSummary = null,
  cloudFiles = [],
  onCloudFilesChange = () => undefined,
  onIngestCloud = () => undefined,
  cloudSummary = null,
  networkFiles = [],
  onNetworkFilesChange = () => undefined,
  onIngestNetwork = () => undefined,
  networkSummary = null,
}: DiagramInspectorProps) {
  const tabs = [
    { value: "assets", label: "Assets", badge: assets.length, testId: "inspector-tab-assets" },
    { value: "flows", label: "Flows", badge: flows.length, testId: "inspector-tab-flows" },
    ...(canWrite ? [{ value: "ingest", label: "Nạp K8s / VA", testId: "inspector-tab-ingest" }] : []),
  ];

  return (
    <div data-testid="inspector-panel" className="flex h-full min-h-0 w-[360px] flex-col bg-surface">
      <Tabs items={tabs} value={activeTab} onChange={onTabChange} className="shrink-0 px-2" />
      {activeTab === "assets" ? (
        <InspectorAssetsTab
          assets={assets}
          findings={findings}
          loading={loading}
          canWrite={canWrite}
          onOpenAsset={onOpenAsset}
          onAddAsset={onAddAsset}
        />
      ) : null}
      {activeTab === "flows" ? (
        <InspectorFlowsTab
          flows={flows}
          loading={loading}
          canWrite={canWrite}
          onOpenFlow={onOpenFlow}
          onAddFlow={onAddFlow}
        />
      ) : null}
      {activeTab === "ingest" && canWrite ? (
        <InspectorIngestTab
          canWrite={canWrite}
          k8sFiles={k8sFiles}
          onK8sFilesChange={onK8sFilesChange}
          vaFiles={vaFiles}
          onVaFilesChange={onVaFilesChange}
          vaJob={vaJob}
          vaUploadProgress={vaUploadProgress}
          vaPhase={vaPhase}
          onIngestK8s={onIngestK8s}
          onIngestVa={onIngestVa}
          onImportYaml={onImportYaml}
          onExportYaml={onExportYaml}
          onDownloadTemplate={onDownloadTemplate}
          busy={busy}
          k8sSummary={k8sSummary}
          adFiles={adFiles}
          onAdFilesChange={onAdFilesChange}
          onIngestAd={onIngestAd}
          adSummary={adSummary}
          cloudFiles={cloudFiles}
          onCloudFilesChange={onCloudFilesChange}
          onIngestCloud={onIngestCloud}
          cloudSummary={cloudSummary}
          enableCloudIac={enableCloudIac}
          networkFiles={networkFiles}
          onNetworkFilesChange={onNetworkFilesChange}
          onIngestNetwork={onIngestNetwork}
          networkSummary={networkSummary}
        />
      ) : null}
    </div>
  );
}
