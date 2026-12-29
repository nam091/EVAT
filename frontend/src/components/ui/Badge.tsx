import type { ReactNode } from "react";
import type { ProjectStatus, ResidualSeverity, VerificationStatus } from "../../lib/types";
import { STATUS_LABELS, VERIFICATION_STATUS_LABELS, severityLabel, statusTone, verificationTone } from "../../lib/format";
import { cn } from "./cn";

type Tone = "critical" | "high" | "medium" | "low" | "pass" | "neutral" | "primary" | "vex";

const toneClass: Record<Tone, string> = {
  critical: "sev-critical",
  high: "sev-high",
  medium: "sev-medium",
  low: "sev-low",
  pass: "sev-pass",
  neutral: "sev-none",
  primary: "bg-primary/10 text-primary border border-primary/30",
  vex: "sev-vex",
};

export function Badge({
  tone = "neutral",
  children,
  className,
  title,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-badge font-semibold leading-none whitespace-nowrap",
        toneClass[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

export function SeverityBadge({ severity, className }: { severity: ResidualSeverity; className?: string }) {
  const tone: Tone =
    severity === "CRITICAL"
      ? "critical"
      : severity === "HIGH"
        ? "high"
        : severity === "MEDIUM"
          ? "medium"
          : severity === "LOW"
            ? "low"
            : severity === "INFO"
              ? "pass"
              : "neutral";
  return (
    <Badge tone={tone} className={className}>
      {severity === "NONE" ? "Đã xử lý" : severityLabel(severity)}
    </Badge>
  );
}

export function StatusBadge({ status }: { status: ProjectStatus }) {
  const tone: Tone = statusTone(status);
  return (
    <Badge tone={tone}>
      <span
        className={cn(
          "h-1.5 w-1.5 rounded-full",
          status === "ACTIVE" && "bg-primary",
          status === "FINALIZED" && "bg-pass",
          status === "TEST" && "bg-warn",
          status === "DRAFT" && "bg-muted",
        )}
      />
      {STATUS_LABELS[status]}
    </Badge>
  );
}

export function VerificationBadge({ status }: { status: VerificationStatus }) {
  const tone: Tone = verificationTone(status);
  return (
    <Badge tone={tone}>
      {status === "UNVERIFIED" && <span className="h-1.5 w-1.5 rounded-full bg-muted" />}
      {VERIFICATION_STATUS_LABELS[status]}
    </Badge>
  );
}

export function RiskBadge({ severity, label }: { severity: ResidualSeverity; label: string }) {
  const tone: Tone =
    severity === "CRITICAL" ? "critical" : severity === "HIGH" ? "high" : severity === "MEDIUM" ? "medium" : "low";
  return (
    <Badge tone={tone} className="uppercase tracking-wide">
      {label}
    </Badge>
  );
}
