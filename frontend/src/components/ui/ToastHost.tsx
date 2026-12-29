import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import { useToastStore, type ToastKind } from "../../stores/toast";
import { cn } from "./cn";

const kindStyles: Record<ToastKind, { icon: typeof Info; className: string }> = {
  success: { icon: CheckCircle2, className: "text-pass" },
  error: { icon: AlertCircle, className: "text-danger" },
  info: { icon: Info, className: "text-primary" },
  warning: { icon: AlertTriangle, className: "text-warn" },
};

export function ToastHost() {
  const toasts = useToastStore((s) => s.toasts);
  const dismiss = useToastStore((s) => s.dismiss);

  return (
    <div
      className="pointer-events-none fixed bottom-5 right-5 z-[80] flex w-[min(380px,calc(100vw-2.5rem))] flex-col gap-2"
      aria-live="polite"
      data-testid="evat-toast-host"
    >
      {toasts.map((item) => {
        const config = kindStyles[item.kind];
        const Icon = config.icon;
        return (
          <div
            key={item.id}
            role={item.kind === "error" ? "alert" : "status"}
            data-closing={item.closing ? "true" : "false"}
            data-testid="evat-toast"
            className="toast-item pointer-events-auto flex items-start gap-2.5 rounded-lg border border-subtle bg-surface px-3.5 py-3 shadow-xl"
          >
            <Icon className={cn("mt-0.5 h-4 w-4 shrink-0", config.className)} aria-hidden />
            <div className="min-w-0 flex-1">
              <p className="text-[13px] font-semibold text-ink">{item.title}</p>
              {item.message ? <p className="mt-0.5 text-xs leading-relaxed text-muted break-words">{item.message}</p> : null}
            </div>
            <button
              type="button"
              aria-label="Đóng thông báo"
              onClick={() => dismiss(item.id)}
              className="rounded p-0.5 text-muted transition-colors hover:bg-primary/5 hover:text-ink"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
