import { useEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { cn } from "./cn";
import { isTopOverlay, pushOverlayToken, removeOverlayToken, trapTabKey } from "./Modal";

interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  widthClass?: string;
  testId?: string;
}

export function Drawer({ open, onClose, title, subtitle, children, footer, widthClass = "w-full max-w-[480px]", testId }: DrawerProps) {
  const panelRef = useRef<HTMLDivElement>(null);
  const [state, setState] = useState<"closed" | "open">("closed");
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    const token = Symbol("drawer");
    pushOverlayToken(token);
    const previous = document.activeElement as HTMLElement | null;
    const frame = window.requestAnimationFrame(() => setState("open"));
    const originalOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const panel = panelRef.current;
    (panel?.querySelector<HTMLElement>(FOCUSABLE_SELECTOR) || panel)?.focus({ preventScroll: true });
    const onKey = (event: KeyboardEvent) => {
      if (!isTopOverlay(token)) return;
      if (event.key === "Escape") {
        event.stopPropagation();
        onCloseRef.current();
      } else if (event.key === "Tab") {
        trapTabKey(event, panelRef.current);
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => {
      removeOverlayToken(token);
      window.cancelAnimationFrame(frame);
      document.removeEventListener("keydown", onKey, true);
      document.body.style.overflow = originalOverflow;
      setState("closed");
      previous?.focus?.();
    };
  }, [open]);

  if (!open) return null;

  return createPortal(
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="drawer-backdrop absolute inset-0 bg-slate-950/40" data-state={state} onClick={onClose} aria-hidden />
      <aside
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={typeof title === "string" ? title : undefined}
        data-state={state}
        data-testid={testId}
        tabIndex={-1}
        className={cn(
          "drawer-panel relative flex h-full flex-col border-l border-subtle bg-surface shadow-2xl outline-none",
          widthClass,
        )}
      >
        <div className="flex items-start justify-between gap-3 border-b border-subtle px-5 py-4">
          <div className="min-w-0">
            <h2 className="text-card-title font-semibold text-ink">{title}</h2>
            {subtitle ? <div className="mt-0.5 text-xs text-muted">{subtitle}</div> : null}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-muted transition-colors hover:bg-primary/5 hover:text-ink"
            aria-label="Đóng bảng chi tiết"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer ? <div className="border-t border-subtle bg-canvas/50 px-5 py-3">{footer}</div> : null}
      </aside>
    </div>,
    document.body,
  );
}

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';
