import { useEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { cn } from "./cn";

const FOCUSABLE =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

const overlayStack: symbol[] = [];

export function removeOverlayToken(token: symbol): void {
  const index = overlayStack.indexOf(token);
  if (index >= 0) overlayStack.splice(index, 1);
}

export function isTopOverlay(token: symbol): boolean {
  return overlayStack[overlayStack.length - 1] === token;
}

export function pushOverlayToken(token: symbol): void {
  overlayStack.push(token);
}

export function trapTabKey(event: KeyboardEvent | React.KeyboardEvent, container: HTMLElement | null): void {
  if (event.key !== "Tab" || !container) return;
  const nodes = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE)).filter((el) => el.offsetParent !== null);
  if (nodes.length === 0) {
    event.preventDefault();
    return;
  }
  const first = nodes[0];
  const last = nodes[nodes.length - 1];
  const active = document.activeElement as HTMLElement | null;
  if (event.shiftKey) {
    if (active === first || !container.contains(active)) {
      event.preventDefault();
      last.focus();
    }
  } else if (active === last || !container.contains(active)) {
    event.preventDefault();
    first.focus();
  }
}

const sizeClasses = {
  sm: "max-w-md",
  md: "max-w-xl",
  lg: "max-w-3xl",
  xl: "max-w-5xl",
};

interface ModalProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  size?: keyof typeof sizeClasses;
  closeOnBackdrop?: boolean;
  testId?: string;
}

export function Modal({ open, onClose, title, subtitle, children, footer, size = "md", closeOnBackdrop = true, testId }: ModalProps) {
  const panelRef = useRef<HTMLDivElement>(null);
  const [state, setState] = useState<"closed" | "open">("closed");
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    const token = Symbol("modal");
    pushOverlayToken(token);
    const previous = document.activeElement as HTMLElement | null;
    const frame = window.requestAnimationFrame(() => setState("open"));
    const originalOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const panel = panelRef.current;
    const focusTarget = panel?.querySelector<HTMLElement>("[data-autofocus]") || panel?.querySelector<HTMLElement>(FOCUSABLE) || panel;
    focusTarget?.focus({ preventScroll: true });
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
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div
        className="modal-backdrop absolute inset-0 bg-slate-950/45 backdrop-blur-[1px]"
        data-state={state}
        onClick={closeOnBackdrop ? onClose : undefined}
        aria-hidden
      />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={typeof title === "string" ? title : undefined}
        data-state={state}
        data-testid={testId}
        tabIndex={-1}
        className={cn(
          "modal-panel relative flex max-h-[90vh] w-full flex-col overflow-hidden rounded-xl border border-subtle bg-surface shadow-2xl outline-none",
          sizeClasses[size],
        )}
      >
        <div className="flex items-start justify-between gap-4 border-b border-subtle px-5 py-4">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-ink">{title}</h2>
            {subtitle ? <p className="mt-0.5 text-xs text-muted">{subtitle}</p> : null}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-muted transition-colors hover:bg-primary/5 hover:text-ink"
            aria-label="Đóng"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer ? <div className="flex flex-wrap items-center justify-end gap-2 border-t border-subtle bg-canvas/50 px-5 py-3">{footer}</div> : null}
      </div>
    </div>,
    document.body,
  );
}

export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  message,
  confirmLabel = "Xác nhận",
  cancelLabel = "Hủy",
  danger = false,
  busy = false,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  message: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
}) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      size="sm"
      closeOnBackdrop={!busy}
      footer={
        <>
          <button
            type="button"
            onClick={onClose}
            disabled={busy}
            className="h-9 rounded-lg border border-subtle bg-surface px-3.5 text-[13px] font-medium text-ink transition-colors hover:bg-primary/5 disabled:opacity-50"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            data-autofocus
            onClick={onConfirm}
            disabled={busy}
            className={cn(
              "h-9 rounded-lg px-3.5 text-[13px] font-semibold text-white shadow-sm transition-colors disabled:opacity-50",
              danger ? "bg-danger hover:bg-danger/90" : "bg-primary hover:bg-primary-hover",
            )}
          >
            {busy ? "Đang xử lý…" : confirmLabel}
          </button>
        </>
      }
    >
      <div className="text-sm text-ink/90">{message}</div>
    </Modal>
  );
}
