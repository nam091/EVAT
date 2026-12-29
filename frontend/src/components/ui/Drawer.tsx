import { useEffect, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";

import { useAnimatedPresence } from "../../hooks/useAnimatedPresence";
import { cn } from "./cn";

const WIDTHS = {
  md: "max-w-lg",
  lg: "max-w-2xl",
  xl: "max-w-4xl",
} as const;

export interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title: string;
  children: ReactNode;
  footer?: ReactNode;
  width?: keyof typeof WIDTHS;
}

export function Drawer({ open, onClose, title, children, footer, width = "lg" }: DrawerProps) {
  const panelRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const presence = useAnimatedPresence(open, { duration: 220, exitDuration: 220 });

  useEffect(() => {
    if (!open) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onCloseRef.current();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    const timer = window.setTimeout(() => panelRef.current?.focus(), 0);
    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener("keydown", onKeyDown);
      window.clearTimeout(timer);
    };
  }, [open]);

  if (!presence.mounted) return null;

  const state = presence.visible ? "open" : "closed";

  return createPortal(
    <div className="fixed inset-0 z-50 flex justify-end" role="presentation">
      <div className="drawer-backdrop absolute inset-0 bg-black/50" data-state={state} onClick={onClose} aria-hidden="true" />
      <aside
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
        data-state={state}
        className={cn(
          "drawer-panel relative z-10 flex h-full min-w-0 w-full flex-col border-l border-subtle bg-surface shadow-2xl outline-none",
          WIDTHS[width],
        )}
      >
        <header className="flex items-center justify-between gap-3 border-b border-subtle px-4 py-3">
          <h2 className="text-card-title font-semibold">{title}</h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Đóng"
            className="rounded-md p-1 text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <X size={16} strokeWidth={1.75} />
          </button>
        </header>
        <div className="min-w-0 flex-1 overflow-x-hidden overflow-y-auto px-4 py-4">{children}</div>
        {footer ? <footer className="flex justify-end gap-2 border-t border-subtle px-4 py-3">{footer}</footer> : null}
      </aside>
    </div>,
    document.body,
  );
}
