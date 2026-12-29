import type { DiagramRisk } from "../simulation/types";

export {
  ACTOR_MODE_LABELS,
  AUTH_MODE_LABELS,
  CONFIDENCE_LABELS,
  CONTROL_LABELS,
  DATA_CLASS_LABELS,
  FLAG_LABELS,
  FLOW_FIELD_LABELS,
  OP_TYPE_LABELS,
  PHASE_LABELS,
  POSTURE_GROUP_LABELS,
  POSTURE_STATUS_LABELS,
  REVIEW_STATUS_LABELS,
  SEVERITY_LABELS,
  STATUS_LABELS,
  conditionSummary,
  defaultConditionForTarget,
  isConditionGroup,
  privilegeLabel,
} from "../simulation/conditionLabels";

export const SEVERITY_RANK: Record<string, number> = { Critical: 4, High: 3, Medium: 2, Low: 1 };

export interface RiskSummary {
  count: number;
  severity: string;
  highestRank: number;
}

export function summarizeRisks(risks: DiagramRisk[]): RiskSummary | null {
  const active = risks.filter((risk) => risk.review_status !== "DISMISSED");
  if (active.length === 0) return null;
  let severity = "Low";
  let highestRank = 0;
  for (const risk of active) {
    const rank = SEVERITY_RANK[risk.severity] ?? 0;
    if (rank > highestRank) {
      highestRank = rank;
      severity = risk.severity;
    }
  }
  return { count: active.length, severity, highestRank };
}

export function risksForAsset(risks: DiagramRisk[], assetKey: string): DiagramRisk[] {
  return risks.filter((risk) => risk.target_type === "NODE" && risk.asset_key === assetKey);
}

export function risksForFlow(risks: DiagramRisk[], flowKey: string): DiagramRisk[] {
  return risks.filter((risk) => risk.target_type === "FLOW" && risk.flow_key === flowKey);
}
