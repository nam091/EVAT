import {
  CheckCircle2,
  Cloud,
  Eye,
  Maximize2,
  Network,
  PanelRightClose,
  PanelRightOpen,
  Play,
  Save,
  ShieldAlert,
  Users,
  Workflow,
} from "lucide-react";

import { StudioMoreMenu } from "./StudioMoreMenu";
import { VersionHistoryPopover } from "./VersionHistoryPopover";
import { Badge, Button } from "../ui";
import type { Diagram, LintResult } from "../../lib/types";

export interface DiagramStudioHeaderProps {
  canWrite: boolean;
  role?: string;
  mode: "draw" | "visual" | "simulate" | "identity" | "cloud" | "network";
  enableCloudIac?: boolean;
  onModeChange: (mode: "draw" | "visual" | "simulate" | "identity" | "cloud" | "network") => void;
  diagrams: Diagram[];
  latestVersion: number;
  onReloadCanvas: () => void;
  onRefreshVersions: () => void;
  onLoadVersion: (diagram: Diagram) => void;
  lintResult: LintResult | null;
  onToggleLintBar: () => void;
  riskOverlay: boolean;
  onToggleRiskOverlay: () => void;
  attackPathEnabled: boolean;
  onToggleAttackPath: () => void;
  inspectorOpen: boolean;
  onToggleInspector: () => void;
  fullscreen: boolean;
  onToggleFullscreen: () => void;
  busy: string | null;
  onDraft: () => void;
  onLint: () => void;
  onOpenXmlModal: () => void;
  onImportYaml: () => void;
  onExportYaml: () => void;
  onDownloadTemplate: () => void;
  onExport: (format: "png" | "svg") => void;
  onSave: () => void;
}

export function DiagramStudioHeader({
  canWrite,
  role,
  mode,
  enableCloudIac = false,
  onModeChange,
  diagrams,
  latestVersion,
  onReloadCanvas,
  onRefreshVersions,
  onLoadVersion,
  lintResult,
  onToggleLintBar,
  riskOverlay,
  onToggleRiskOverlay,
  attackPathEnabled,
  onToggleAttackPath,
  inspectorOpen,
  onToggleInspector,
  fullscreen,
  onToggleFullscreen,
  busy,
  onDraft,
  onLint,
  onOpenXmlModal,
  onImportYaml,
  onExportYaml,
  onDownloadTemplate,
  onExport,
  onSave,
}: DiagramStudioHeaderProps) {
  return (
    <header data-testid="diagram-header" className="flex shrink-0 items-center justify-between gap-2 border-b border-subtle bg-surface px-3 py-2">
      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
        <h1 className="whitespace-nowrap text-card-title font-semibold">Sơ đồ &amp; Đầu vào</h1>
        {!canWrite ? (
          <span data-testid="diagram-readonly" title={`Vai trò ${role ?? ""} chỉ xem`}>
            <Badge tone="neutral">Chỉ xem</Badge>
          </span>
        ) : null}

        <div className="inline-flex rounded-md border border-subtle bg-canvas p-0.5" role="group" aria-label="Chế độ xem sơ đồ">
          <button
            type="button"
            data-testid="mode-draw"
            aria-pressed={mode === "draw"}
            onClick={() => onModeChange("draw")}
            className={`inline-flex items-center gap-1 rounded px-2 py-1 text-badge font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
              mode === "draw" ? "bg-surface text-primary shadow-sm" : "text-muted hover:text-ink"
            }`}
          >
            <Workflow size={13} strokeWidth={1.75} /> Vẽ sơ đồ
          </button>
          <button
            type="button"
            data-testid="mode-visual"
            aria-pressed={mode === "visual"}
            onClick={() => onModeChange("visual")}
            className={`inline-flex items-center gap-1 rounded px-2 py-1 text-badge font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
              mode === "visual" ? "bg-surface text-primary shadow-sm" : "text-muted hover:text-ink"
            }`}
          >
            <Eye size={13} strokeWidth={1.75} /> Xem trực quan
          </button>
          <button
            type="button"
            data-testid="mode-simulate"
            aria-pressed={mode === "simulate"}
            onClick={() => onModeChange("simulate")}
            className={`inline-flex items-center gap-1 rounded px-2 py-1 text-badge font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
              mode === "simulate" ? "bg-surface text-primary shadow-sm" : "text-muted hover:text-ink"
            }`}
          >
            <Play size={13} strokeWidth={1.75} /> Mô phỏng
          </button>
          <button
            type="button"
            data-testid="mode-identity"
            aria-pressed={mode === "identity"}
            onClick={() => onModeChange("identity")}
            className={`inline-flex items-center gap-1 rounded px-2 py-1 text-badge font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
              mode === "identity" ? "bg-surface text-primary shadow-sm" : "text-muted hover:text-ink"
            }`}
          >
            <Users size={13} strokeWidth={1.75} /> Identity / AD
          </button>
          {enableCloudIac ? (
            <button
              type="button"
              data-testid="mode-cloud"
              aria-pressed={mode === "cloud"}
              onClick={() => onModeChange("cloud")}
              className={`inline-flex items-center gap-1 rounded px-2 py-1 text-badge font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
                mode === "cloud" ? "bg-surface text-primary shadow-sm" : "text-muted hover:text-ink"
              }`}
            >
              <Cloud size={13} strokeWidth={1.75} /> Cloud / IaC
            </button>
          ) : null}
          <button
            type="button"
            data-testid="mode-network"
            aria-pressed={mode === "network"}
            onClick={() => onModeChange("network")}
            className={`inline-flex items-center gap-1 rounded px-2 py-1 text-badge font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
              mode === "network" ? "bg-surface text-primary shadow-sm" : "text-muted hover:text-ink"
            }`}
          >
            <Network size={13} strokeWidth={1.75} /> Network / LAN-WAN
          </button>
        </div>

        {mode === "draw" ? (
          <VersionHistoryPopover
            diagrams={diagrams}
            latestVersion={latestVersion}
            onReloadCanvas={onReloadCanvas}
            onRefresh={onRefreshVersions}
            onLoadVersion={onLoadVersion}
          />
        ) : null}

        {mode === "draw" && lintResult ? (
          <button
            type="button"
            data-testid="lint-badge"
            title={lintResult.ok ? "Lint đạt" : "Bấm để xem chi tiết lỗi Lint"}
            onClick={() => {
              if (!lintResult.ok) onToggleLintBar();
            }}
            className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-badge font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
              lintResult.ok ? "border-pass bg-pass-tint text-pass" : "border-danger bg-danger-tint text-danger"
            }`}
          >
            {lintResult.ok ? (
              <CheckCircle2 size={13} strokeWidth={1.75} />
            ) : (
              <ShieldAlert size={13} strokeWidth={1.75} />
            )}
            {lintResult.ok
              ? `Lint OK · ${Object.keys(lintResult.assets).length} assets, ${Object.keys(lintResult.flows).length} flows`
              : `${lintResult.errors.length} lỗi Lint`}
          </button>
        ) : null}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        {mode === "visual" ? (
          <Button
            size="sm"
            variant={attackPathEnabled ? "primary" : "secondary"}
            data-testid="attack-path-toggle"
            aria-pressed={attackPathEnabled}
            icon={<ShieldAlert size={14} strokeWidth={1.75} />}
            onClick={onToggleAttackPath}
          >
            Đường tấn công
          </Button>
        ) : null}
        <Button
          size="sm"
          variant="secondary"
          data-testid="inspector-toggle"
          aria-pressed={inspectorOpen}
          aria-label={inspectorOpen ? "Thu gọn Inspector" : "Mở Inspector"}
          title={inspectorOpen ? "Thu gọn Inspector" : "Mở Inspector"}
          icon={inspectorOpen ? <PanelRightClose size={14} strokeWidth={1.75} /> : <PanelRightOpen size={14} strokeWidth={1.75} />}
          onClick={onToggleInspector}
        />
        <StudioMoreMenu
          mode={mode}
          canWrite={canWrite}
          riskOverlay={riskOverlay}
          fullscreen={fullscreen}
          busy={busy}
          onDraft={onDraft}
          onLint={onLint}
          onOpenLoad={onOpenXmlModal}
          onImportYaml={onImportYaml}
          onExportYaml={onExportYaml}
          onDownloadTemplate={onDownloadTemplate}
          onReload={onReloadCanvas}
          onExport={onExport}
          onToggleRiskOverlay={onToggleRiskOverlay}
          onToggleFullscreen={onToggleFullscreen}
        />
        <Button
          size="sm"
          variant="secondary"
          data-testid="diagram-focus-quick"
          aria-label="Toàn màn hình"
          title="Toàn màn hình"
          icon={<Maximize2 size={14} strokeWidth={1.75} />}
          onClick={onToggleFullscreen}
        />
        {mode === "draw" && canWrite ? (
          <Button
            size="sm"
            variant="primary"
            data-testid="diagram-save"
            onClick={onSave}
            loading={busy === "save"}
            icon={<Save size={14} strokeWidth={1.75} />}
          >
            Lưu phiên bản
          </Button>
        ) : null}
      </div>
    </header>
  );
}
