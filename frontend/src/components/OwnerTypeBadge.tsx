import { Badge, type BadgeTone } from "./ui";

const OWNER_TONE: Record<string, BadgeTone> = {
  APP: "primary",
  INFRA_SIDECAR: "medium",
  SHARED_BASE: "vex",
};

export function OwnerTypeBadge({ ownerType }: { ownerType: string }) {
  return <Badge tone={OWNER_TONE[ownerType] ?? "neutral"}>{ownerType}</Badge>;
}
