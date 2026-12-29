import { useEffect, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";

import { useAnimatedPresence } from "../../hooks/useAnimatedPresence";
import { cn } from "./cn";

const SIZES = {
  sm: "max-w-md",
  md: "max-w-xl",
  lg: "max-w-3xl",
  xl: "max-w-5xl",
} as const;

export interface ModalProps {
  open: boolean;
  onClose: () => void;
  title: string;
  children: ReactNode;
  footer?: ReactNode;
  size?: keyof typeof SIZES;
  paper?: boolean;
}

export function Modal({ open, onClose, title, children, footer, size = "md", paper = false }: ModalProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const presence = useAnimatedPresence(open, { duration: 180, exitDuration: 180 });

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
    const timer = window.setTimeout(() => dialogRef.current?.focus(), 0);
    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener("keydown", onKeyDown);
      window.clearTimeout(timer);
    };
  }, [open]);

  if (!presence.mounted) return null;

  const state = presence.visible ? "open" : "closed";

  return createPortal(
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="presentation">
      <div className="modal-backdrop absolute inset-0 bg-black/50" data-state={state} onClick={onClose} aria-hidden="true" />
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
        data-state={state}
        data-paper={paper ? "true" : undefined}
        className={cn(
          "modal-panel relative z-10 flex max-h-[90vh] w-full flex-col rounded-card border border-subtle shadow-xl outline-none",
          paper ? "bg-white text-[#111827]" : "bg-surface",
          SIZES[size],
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
        <div className="overflow-y-auto px-4 py-4">{children}</div>
        {footer ? <footer className="flex justify-end gap-2 border-t border-subtle px-4 py-3">{footer}</footer> : null}
      </div>
    </div>,
    document.body,
  );
}
