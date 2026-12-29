import { useEffect, useRef, useState } from "react";
import {
  Check,
  Download,
  FileImage,
  FileText,
  Maximize2,
  Minimize2,
  MoreHorizontal,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Upload,
} from "lucide-react";

import { Button } from "../ui";
import { useAnimatedPresence } from "../../hooks/useAnimatedPresence";

export interface StudioMoreMenuProps {
  mode: "draw" | "visual" | "simulate" | "identity" | "cloud" | "network";
  canWrite: boolean;
  riskOverlay: boolean;
  fullscreen: boolean;
  hideFullscreen?: boolean;
  busy: string | null;
  onDraft: () => void;
  onLint: () => void;
  onOpenLoad: () => void;
  onImportYaml: () => void;
  onExportYaml: () => void;
  onDownloadTemplate: () => void;
  onReload: () => void;
  onExport: (format: "png" | "svg") => void;
  onToggleRiskOverlay: () => void;
  onToggleFullscreen: () => void;
}

const ITEM_CLASS =
  "flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary";

export function StudioMoreMenu({
  mode,
  canWrite,
  riskOverlay,
  fullscreen,
  hideFullscreen = false,
  busy,
  onDraft,
  onLint,
  onOpenLoad,
  onImportYaml,
  onExportYaml,
  onDownloadTemplate,
  onReload,
  onExport,
  onToggleRiskOverlay,
  onToggleFullscreen,
}: StudioMoreMenuProps) {
  const [open, setOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const presence = useAnimatedPresence(open, { duration: 140, exitDuration: 140 });

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) setOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  useEffect(() => {
    setOpen(false);
  }, [mode]);

  const run = (action: () => void) => {
    setOpen(false);
    action();
  };

  return (
    <div className="relative" ref={menuRef}>
      <Button
        size="sm"
        variant="secondary"
        data-testid="studio-more-menu"
        aria-label="Tùy chọn khác"
        title="Tùy chọn khác"
        aria-haspopup="menu"
        aria-expanded={open}
        icon={<MoreHorizontal size={15} strokeWidth={1.75} />}
        onClick={() => setOpen((value) => !value)}
      />
      {open || presence.mounted ? (
        <div
          role="menu"
          data-testid="studio-more-panel"
          data-state={presence.visible ? "open" : "closed"}
          className="dropdown-panel absolute right-0 top-full z-50 mt-1 w-60 rounded-md border border-subtle bg-surface p-1 shadow-lg"
        >
          {mode === "draw" && canWrite ? (
            <>
              <button type="button" role="menuitem" data-testid="studio-more-draft" onClick={() => run(onDraft)} className={ITEM_CLASS}>
                <Sparkles size={14} strokeWidth={1.75} /> Tự dựng nháp DFD
              </button>
              <button
                type="button"
                role="menuitem"
                data-testid="studio-more-lint"
                disabled={busy === "lint"}
                onClick={() => run(onLint)}
                className={ITEM_CLASS}
              >
                <ShieldAlert size={14} strokeWidth={1.75} /> Kiểm tra lỗi XML
              </button>
              <button type="button" role="menuitem" data-testid="studio-more-load" onClick={() => run(onOpenLoad)} className={ITEM_CLASS}>
                <Upload size={14} strokeWidth={1.75} /> Nạp file XML
              </button>
            </>
          ) : null}
          {mode === "draw" ? (
            <button type="button" role="menuitem" data-testid="studio-more-reload" onClick={() => run(onReload)} className={ITEM_CLASS}>
              <RotateCcw size={14} strokeWidth={1.75} /> Tải lại canvas
            </button>
          ) : null}
          {canWrite ? (
            <>
              <div className="my-1 border-t border-subtle" />
              <button
                type="button"
                role="menuitem"
                data-testid="studio-more-import-yaml"
                disabled={busy === "yaml-import"}
                onClick={() => run(onImportYaml)}
                className={ITEM_CLASS}
              >
                <FileText size={14} strokeWidth={1.75} /> Nạp Architecture YAML
              </button>
              <button
                type="button"
                role="menuitem"
                data-testid="studio-more-export-yaml"
                disabled={busy === "yaml-export"}
                onClick={() => run(onExportYaml)}
                className={ITEM_CLASS}
              >
                <Download size={14} strokeWidth={1.75} /> Xuất Architecture YAML
              </button>
              <button
                type="button"
                role="menuitem"
                data-testid="studio-more-template-yaml"
                disabled={busy === "yaml-template"}
                onClick={() => run(onDownloadTemplate)}
                className={ITEM_CLASS}
              >
                <FileText size={14} strokeWidth={1.75} /> Tải mẫu YAML
              </button>
            </>
          ) : null}
          {mode === "draw" && canWrite ? (
            <>
              <div className="my-1 border-t border-subtle" />
              <button
                type="button"
                role="menuitem"
                data-testid="studio-more-export-png"
                disabled={busy === "export-png"}
                onClick={() => run(() => onExport("png"))}
                className={ITEM_CLASS}
              >
                <FileImage size={14} strokeWidth={1.75} /> Xuất PNG
              </button>
              <button
                type="button"
                role="menuitem"
                data-testid="studio-more-export-svg"
                disabled={busy === "export-svg"}
                onClick={() => run(() => onExport("svg"))}
                className={ITEM_CLASS}
              >
                <Download size={14} strokeWidth={1.75} /> Xuất SVG
              </button>
            </>
          ) : null}
          {mode !== "simulate" && mode !== "identity" && mode !== "cloud" && mode !== "network" && canWrite ? (
            <>
              <div className="my-1 border-t border-subtle" />
              <button
                type="button"
                role="menuitem"
                data-testid="studio-more-risk-overlay"
                aria-pressed={riskOverlay}
                data-active={riskOverlay ? "true" : "false"}
                onClick={() => run(onToggleRiskOverlay)}
                className={ITEM_CLASS}
              >
                <ShieldAlert size={14} strokeWidth={1.75} /> Lớp rủi ro
                {riskOverlay ? <Check size={13} strokeWidth={1.75} className="ml-auto text-primary" /> : null}
              </button>
            </>
          ) : null}
          {!hideFullscreen ? (
            <>
              <div className="my-1 border-t border-subtle" />
              <button
                type="button"
                role="menuitem"
                data-testid="studio-more-fullscreen"
                aria-pressed={fullscreen}
                onClick={() => run(onToggleFullscreen)}
                className={ITEM_CLASS}
              >
                {fullscreen ? <Minimize2 size={14} strokeWidth={1.75} /> : <Maximize2 size={14} strokeWidth={1.75} />}
                {fullscreen ? "Thoát toàn màn hình" : "Toàn màn hình"}
              </button>
            </>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
