import type { ReactNode } from "react";

import { cn } from "./cn";

export type BadgeTone = "neutral" | "primary" | "critical" | "high" | "medium" | "pass" | "vex" | "advisory" | "low";

const TONE_CLASS: Record<BadgeTone, string> = {
  neutral: "border border-subtle bg-canvas text-muted",
  primary: "border border-transparent bg-primary-soft/15 text-primary",
  critical: "sev-critical",
  high: "sev-high",
  medium: "sev-medium",
  pass: "sev-pass",
  vex: "sev-vex",
  advisory: "sev-vex",
  low: "sev-low",
};

export function Badge({
  tone = "neutral",
  className,
  title,
  children,
}: {
  tone?: BadgeTone;
  className?: string;
  title?: string;
  children: ReactNode;
}) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex items-center gap-1 whitespace-nowrap rounded-md px-1.5 py-0.5 text-badge font-semibold",
        TONE_CLASS[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}
