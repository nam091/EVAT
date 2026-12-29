import { useCallback, useEffect, useRef, useState } from "react";
import { X } from "lucide-react";

import { TOAST_TTL_MS, useToastStore, type ToastItem } from "../../stores/toast";
import { cn } from "./cn";

const TOAST_EXIT_MS = 160;

function ToastCard({ item, onDismiss }: { item: ToastItem; onDismiss: (id: number) => void }) {
  const [closing, setClosing] = useState(false);
  const closingRef = useRef(false);
  const removeTimer = useRef<number | null>(null);

  const beginClose = useCallback(() => {
    if (closingRef.current) return;
    closingRef.current = true;
    setClosing(true);
    removeTimer.current = window.setTimeout(() => onDismiss(item.id), TOAST_EXIT_MS);
  }, [item.id, onDismiss]);

  useEffect(() => {
    const ttlTimer = window.setTimeout(beginClose, Math.max(0, TOAST_TTL_MS - TOAST_EXIT_MS));
    return () => {
      window.clearTimeout(ttlTimer);
      if (removeTimer.current) window.clearTimeout(removeTimer.current);
    };
  }, [beginClose]);

  return (
    <div
      role="status"
      data-testid="toast"
      data-closing={closing ? "true" : "false"}
      className={cn(
        "toast-item pointer-events-auto flex items-center gap-2 rounded-card border bg-surface px-3 py-1.5 text-[12.5px] shadow-lg",
        item.kind === "success" && "border-pass",
        item.kind === "error" && "border-danger",
        item.kind === "info" && "border-subtle",
      )}
    >
      <p className="min-w-0 flex-1 truncate">
        <span className="font-semibold">{item.title}</span>
        {item.message ? <span className="text-muted"> — {item.message}</span> : null}
      </p>
      <button
        type="button"
        onClick={beginClose}
        aria-label="Đóng thông báo"
        className="shrink-0 text-muted hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      >
        <X size={14} strokeWidth={1.75} />
      </button>
    </div>
  );
}

export function ToastViewport() {
  const toasts = useToastStore((state) => state.toasts);
  const dismiss = useToastStore((state) => state.dismiss);

  return (
    <div
      data-testid="toast-viewport"
      className="pointer-events-none fixed top-2 left-1/2 z-[60] flex w-full max-w-sm -translate-x-1/2 flex-col items-center gap-1.5"
      aria-live="polite"
    >
      {toasts.map((item) => (
        <ToastCard key={item.id} item={item} onDismiss={dismiss} />
      ))}
    </div>
  );
}
