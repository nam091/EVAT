import { Badge, type BadgeTone } from "./ui";

const SEVERITY_TONE: Record<string, BadgeTone> = {
  Critical: "critical",
  High: "high",
  Medium: "medium",
  Low: "low",
};

export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge tone={SEVERITY_TONE[severity] ?? "neutral"}>{severity}</Badge>;
}
