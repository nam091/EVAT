import type { Asset, DiagramRisk, Finding } from "../types";
import { componentTypeForAsset, componentTypeMeta, type ComponentTypeMeta } from "./catalog";
import { findingsForAsset, highestFindingSummary } from "./helpers";
import { nodeNameLines } from "./nodeText";
import { risksForAsset, summarizeRisks } from "./riskUtils";

export function dangerousFlagLabels(asset: Asset): string[] {
  const flags = asset.exposure_flags ?? {};
  const labels: string[] = [];
  if (flags.is_public_ingress === true) labels.push("Public");
  if (flags.has_network_policy_ingress === false) labels.push("No NetPol");
  if (flags.runs_as_root_or_privileged === true) labels.push("Root");
  if (flags.has_mfa === false) labels.push("No MFA");
  return labels;
}

export function lifecycleBadge(asset: Asset): string | null {
  const status = (asset.lifecycle_status || "").toUpperCase();
  if (status === "PENDING_DECOMMISSION") return "Sắp ngừng dùng";
  if (status === "OBSOLETE" || status === "LEGACY") return "Legacy";
  return null;
}

export function topologyBadgeCount(asset: Asset, findings: Finding[], riskCount: number): number {
  const componentType = componentTypeForAsset(asset);
  const summary = highestFindingSummary(findingsForAsset(findings, asset.asset_key));
  let count = 0;
  if (summary) count += 1;
  if (riskCount > 0) count += 1;
  count += dangerousFlagLabels(asset).length;
  if (lifecycleBadge(asset)) count += 1;
  if (componentType === "people_actor") count += 1;
  return count;
}

export function topologyNodeHeight(meta: ComponentTypeMeta, badgeCount: number): number {
  if (meta.shapeKind === "cylinder") {
    if (badgeCount <= 0) return 68;
    return badgeCount >= 4 ? 82 : 74;
  }
  if (meta.value === "people_actor") {
    if (badgeCount <= 1) return 64;
    return badgeCount >= 4 ? 82 : 76;
  }
  if (badgeCount <= 0) return 56;
  return badgeCount >= 4 ? 78 : 72;
}

export function topologyNodeHeights(assets: Asset[], findings: Finding[], risks: DiagramRisk[]): Map<string, number> {
  const heights = new Map<string, number>();
  for (const asset of assets) {
    const meta = componentTypeMeta(componentTypeForAsset(asset));
    const riskSummary = summarizeRisks(risksForAsset(risks, asset.asset_key));
    const base = topologyNodeHeight(meta, topologyBadgeCount(asset, findings, riskSummary?.count ?? 0));
    const wrapped = nodeNameLines(asset).length > 1;
    const extra = wrapped ? (meta.value === "people_actor" ? 16 : 12) : 0;
    heights.set(asset.asset_key, base + extra);
  }
  return heights;
}
