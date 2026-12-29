import type { ReactNode } from "react";
import { AlertTriangle, Inbox, Loader2 } from "lucide-react";
import { cn } from "./cn";

export function LoadingBlock({ label = "Đang tải dữ liệu…", className }: { label?: string; className?: string }) {
  return (
    <div className={cn("flex items-center justify-center gap-2 py-12 text-sm text-muted", className)} role="status">
      <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
      {label}
    </div>
  );
}

export function ErrorBanner({ title, message, action }: { title?: string; message: string; action?: ReactNode }) {
  return (
    <div className="flex items-start gap-3 rounded-lg border border-danger/30 bg-danger/5 px-3.5 py-3 text-sm" role="alert">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-danger" aria-hidden />
      <div className="min-w-0 flex-1">
        {title ? <p className="font-semibold text-ink">{title}</p> : null}
        <p className={cn("text-ink/80", title && "mt-0.5 text-xs")}>{message}</p>
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  icon,
  action,
  className,
}: {
  title: string;
  description?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-col items-center justify-center rounded-lg border border-dashed border-subtle px-6 py-10 text-center", className)}>
      <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-full bg-canvas text-muted">
        {icon ?? <Inbox className="h-5 w-5" aria-hidden />}
      </div>
      <p className="text-sm font-semibold text-ink">{title}</p>
      {description ? <p className="mt-1 max-w-md text-xs leading-relaxed text-muted">{description}</p> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function InfoNote({ children, tone = "neutral", className }: { children: ReactNode; tone?: "neutral" | "warning" | "primary" | "danger"; className?: string }) {
  const toneClass = {
    neutral: "border-subtle bg-canvas/70 text-muted",
    warning: "border-warn/30 bg-warn/5 text-ink/85",
    primary: "border-primary/25 bg-primary/5 text-ink/85",
    danger: "border-danger/30 bg-danger/5 text-ink/85",
  }[tone];
  return <div className={cn("rounded-lg border px-3 py-2 text-xs leading-relaxed", toneClass, className)}>{children}</div>;
}
