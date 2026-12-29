import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, History, RefreshCw, RotateCcw } from "lucide-react";

import { useAnimatedPresence } from "../../hooks/useAnimatedPresence";
import { formatDateTime, shortHash } from "../../lib/format";
import type { Diagram } from "../../lib/types";

export interface VersionHistoryPopoverProps {
  diagrams: Diagram[];
  latestVersion: number;
  onReloadCanvas: () => void;
  onRefresh: () => void;
  onLoadVersion: (diagram: Diagram) => void;
}

export function VersionHistoryPopover({
  diagrams,
  latestVersion,
  onReloadCanvas,
  onRefresh,
  onLoadVersion,
}: VersionHistoryPopoverProps) {
  const [open, setOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const presence = useAnimatedPresence(open, { duration: 140, exitDuration: 140 });
  const sortedDiagrams = useMemo(() => [...diagrams].sort((a, b) => b.version - a.version), [diagrams]);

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

  return (
    <div className="relative" ref={menuRef}>
      <button
        type="button"
        data-testid="version-pill"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
        className="inline-flex items-center gap-1 rounded-md border border-subtle bg-surface px-2 py-1 font-mono text-badge font-semibold text-ink hover:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      >
        v{latestVersion} <ChevronDown size={12} strokeWidth={1.75} />
      </button>
      {open || presence.mounted ? (
        <div
          role="menu"
          data-testid="version-menu"
          data-state={presence.visible ? "open" : "closed"}
          className="dropdown-panel absolute left-0 top-full z-50 mt-1 w-80 rounded-md border border-subtle bg-surface p-1 shadow-lg"
        >
          <div className="flex items-center justify-between gap-2 px-2 py-1.5">
            <span className="inline-flex items-center gap-1.5 text-badge font-semibold uppercase tracking-wide text-muted">
              <History size={13} strokeWidth={1.75} /> Lịch sử phiên bản
            </span>
            <div className="flex items-center gap-1">
              <button
                type="button"
                data-testid="version-refresh"
                title="Làm mới dữ liệu"
                aria-label="Làm mới dữ liệu"
                onClick={() => {
                  setOpen(false);
                  onRefresh();
                }}
                className="rounded p-1 text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                <RefreshCw size={13} strokeWidth={1.75} />
              </button>
              <button
                type="button"
                data-testid="version-reload"
                onClick={() => {
                  setOpen(false);
                  onReloadCanvas();
                }}
                className="inline-flex items-center gap-1 rounded px-1.5 py-1 text-badge font-medium text-primary hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                <RotateCcw size={12} strokeWidth={1.75} /> Tải lại canvas
              </button>
            </div>
          </div>
          {sortedDiagrams.length === 0 ? (
            <p className="px-2 py-2 text-body text-muted">Chưa có phiên bản nào được lưu.</p>
          ) : (
            <div className="max-h-64 overflow-y-auto">
              {sortedDiagrams.map((diagram) => (
                <button
                  key={diagram.diagram_id}
                  type="button"
                  role="menuitem"
                  data-testid={`version-item-${diagram.version}`}
                  onClick={() => {
                    setOpen(false);
                    onLoadVersion(diagram);
                  }}
                  className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                >
                  <span className="rounded bg-primary-soft/15 px-1.5 py-0.5 font-mono text-badge font-semibold text-primary">
                    v{diagram.version}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-badge text-ink">{formatDateTime(diagram.created_at)}</span>
                    <span className="block truncate font-mono text-[10.5px] text-muted">
                      {diagram.uploaded_by} · {shortHash(diagram.diagram_id, 8)}
                    </span>
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      ) : null}
    </div>
  );
}
