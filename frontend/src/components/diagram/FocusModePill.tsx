import { PanelRightClose, PanelRightOpen, Save, X } from "lucide-react";

import { StudioMoreMenu } from "./StudioMoreMenu";
import { Button } from "../ui";

export interface FocusModePillProps {
  mode: "draw" | "visual" | "simulate" | "identity" | "cloud" | "network";
  enableCloudIac?: boolean;
  onModeChange: (mode: "draw" | "visual" | "simulate" | "identity" | "cloud" | "network") => void;
  canWrite: boolean;
  busy: string | null;
  dirty: boolean;
  onSave: () => void;
  inspectorOpen: boolean;
  onToggleInspector: () => void;
  onDraft: () => void;
  onLint: () => void;
  onOpenXmlModal: () => void;
  onImportYaml: () => void;
  onExportYaml: () => void;
  onDownloadTemplate: () => void;
  onReload: () => void;
  onExport: (format: "png" | "svg") => void;
  riskOverlay: boolean;
  onToggleRiskOverlay: () => void;
  onExit: () => void;
}

const PILL_ICON_BUTTON =
  "inline-flex h-7 w-7 items-center justify-center rounded-md text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary";

export function FocusModePill({
  mode,
  enableCloudIac = false,
  onModeChange,
  canWrite,
  busy,
  dirty,
  onSave,
  inspectorOpen,
  onToggleInspector,
  onDraft,
  onLint,
  onOpenXmlModal,
  onImportYaml,
  onExportYaml,
  onDownloadTemplate,
  onReload,
  onExport,
  riskOverlay,
  onToggleRiskOverlay,
  onExit,
}: FocusModePillProps) {
  return (
    <div
      data-testid="focus-pill"
      className="absolute right-3 top-3 z-50 flex items-center gap-1 rounded-full border border-slate-200 bg-white px-1.5 py-1 text-slate-900 shadow-lg"
    >
      <select
        aria-label="Chế độ xem"
        data-testid="focus-mode-select"
        value={mode}
        onChange={(event) => onModeChange(event.target.value as "draw" | "visual" | "simulate" | "identity" | "cloud" | "network")}
        className="h-7 rounded-full border border-slate-200 bg-white px-2 text-[11.5px] font-medium text-slate-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      >
        <option value="draw">Vẽ</option>
        <option value="visual">Xem</option>
        <option value="simulate">Mô phỏng</option>
        <option value="identity">Identity / AD</option>
        {enableCloudIac ? <option value="cloud">Cloud / IaC</option> : null}
        <option value="network">Network / LAN-WAN</option>
      </select>

      {canWrite ? (
        <Button
          size="sm"
          variant="primary"
          data-testid="focus-save"
          loading={busy === "save"}
          onClick={onSave}
          icon={<Save size={13} strokeWidth={1.75} />}
          className="h-7 rounded-full px-2.5"
        >
          Lưu
          {dirty ? <span data-testid="focus-save-dirty" className="ml-0.5 h-1.5 w-1.5 rounded-full bg-white" aria-label="Có thay đổi chưa lưu" /> : null}
        </Button>
      ) : null}

      <button
        type="button"
        data-testid="focus-inspector-toggle"
        aria-label={inspectorOpen ? "Đóng Inspector" : "Mở Inspector"}
        title={inspectorOpen ? "Đóng Inspector" : "Mở Inspector"}
        aria-pressed={inspectorOpen}
        onClick={onToggleInspector}
        className={PILL_ICON_BUTTON}
      >
        {inspectorOpen ? <PanelRightClose size={15} strokeWidth={1.75} /> : <PanelRightOpen size={15} strokeWidth={1.75} />}
      </button>

      <StudioMoreMenu
        mode={mode}
        canWrite={canWrite}
        riskOverlay={riskOverlay}
        fullscreen
        busy={busy}
        hideFullscreen
        onDraft={onDraft}
        onLint={onLint}
        onOpenLoad={onOpenXmlModal}
        onImportYaml={onImportYaml}
        onExportYaml={onExportYaml}
        onDownloadTemplate={onDownloadTemplate}
        onReload={onReload}
        onExport={onExport}
        onToggleRiskOverlay={onToggleRiskOverlay}
        onToggleFullscreen={onExit}
      />

      <button
        type="button"
        data-testid="focus-exit"
        aria-label="Thoát toàn màn hình (Esc)"
        title="Thoát · Esc"
        onClick={onExit}
        className={PILL_ICON_BUTTON}
      >
        <X size={15} strokeWidth={1.75} />
      </button>
    </div>
  );
}
