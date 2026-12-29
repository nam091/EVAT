import { useEffect, useRef, useState } from "react";
import { ChevronDown, Download, FileCode2, FileImage, RotateCcw, ShieldAlert, Sparkles, Upload } from "lucide-react";

import { Button } from "../ui";
import { useAnimatedPresence } from "../../hooks/useAnimatedPresence";

export interface XmlMenuProps {
  busy: string | null;
  onDraft: () => void;
  onLint: () => void;
  onOpenLoad: () => void;
  onReload: () => void;
  onExport: (format: "png" | "svg") => void;
}

export function XmlMenu({ busy, onDraft, onLint, onOpenLoad, onReload, onExport }: XmlMenuProps) {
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

  const run = (action: () => void) => {
    setOpen(false);
    action();
  };

  return (
    <div className="relative" ref={menuRef}>
      <Button
        size="sm"
        variant="secondary"
        data-testid="xml-menu"
        aria-haspopup="menu"
        aria-expanded={open}
        icon={<FileCode2 size={14} strokeWidth={1.75} />}
        onClick={() => setOpen((value) => !value)}
      >
        XML <ChevronDown size={13} strokeWidth={1.75} />
      </Button>
      {open || presence.mounted ? (
        <div
          role="menu"
          data-testid="xml-menu-panel"
          data-state={presence.visible ? "open" : "closed"}
          className="dropdown-panel absolute right-0 top-full z-50 mt-1 w-56 rounded-md border border-subtle bg-surface p-1 shadow-lg"
        >
          <button
            type="button"
            role="menuitem"
            data-testid="xml-menu-draft"
            onClick={() => run(onDraft)}
            className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <Sparkles size={14} strokeWidth={1.75} /> Tự dựng nháp DFD
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="xml-menu-lint"
            disabled={busy === "lint"}
            onClick={() => run(onLint)}
            className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <ShieldAlert size={14} strokeWidth={1.75} /> Kiểm tra lỗi XML
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="xml-menu-load"
            onClick={() => run(onOpenLoad)}
            className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <Upload size={14} strokeWidth={1.75} /> Nạp file XML
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="xml-menu-reload"
            onClick={() => run(onReload)}
            className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <RotateCcw size={14} strokeWidth={1.75} /> Tải lại canvas
          </button>
          <div className="my-1 border-t border-subtle" />
          <button
            type="button"
            role="menuitem"
            data-testid="xml-menu-export-png"
            disabled={busy === "export-png"}
            onClick={() => run(() => onExport("png"))}
            className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <FileImage size={14} strokeWidth={1.75} /> Xuất PNG
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="xml-menu-export-svg"
            disabled={busy === "export-svg"}
            onClick={() => run(() => onExport("svg"))}
            className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <Download size={14} strokeWidth={1.75} /> Xuất SVG
          </button>
        </div>
      ) : null}
    </div>
  );
}
