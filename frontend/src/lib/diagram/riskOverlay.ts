import type { Asset, Finding, Flow } from "../types";
import { findingsForAsset, highestFindingSummary } from "./helpers";

const RISK_COLORS: Record<string, string> = {
  Critical: "#881337",
  High: "#e11d48",
  Medium: "#d97706",
};

export function applyRiskOverlay(xml: string, findings: Finding[]): string {
  if (!xml.trim() || typeof DOMParser === "undefined") return xml;
  try {
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    if (doc.getElementsByTagName("parsererror").length > 0) return xml;
    const elements = Array.from(doc.getElementsByTagName("*"));
    for (const element of elements) {
      const assetKey = element.getAttribute("asset_key");
      if (!assetKey) continue;
      const assetFindings = findingsForAsset(findings, assetKey);
      if (assetFindings.length === 0) continue;
      const summary = highestFindingSummary(assetFindings);
      if (!summary) continue;
      const color = RISK_COLORS[summary.severity];
      if (!color) continue;
      const cell = element.tagName === "mxCell" ? element : element.getElementsByTagName("mxCell")[0];
      if (!cell) continue;
      const style = cell.getAttribute("style") ?? "";
      cell.setAttribute("style", `${style}strokeColor=${color};strokeWidth=3;sacRiskOverlay=1;`);
      const label = element.getAttribute("label") ?? element.getAttribute("value") ?? "";
      const suffix = ` · ${summary.total} findings`;
      if (element.tagName === "mxCell") element.setAttribute("value", `${label}${suffix}`);
      else element.setAttribute("label", `${label}${suffix}`);
    }
    return new XMLSerializer().serializeToString(doc);
  } catch {
    return xml;
  }
}

export interface AttackPath {
  nodes: Set<string>;
  edges: Set<string>;
}

export function computeAttackPath(assets: Asset[], flows: Flow[], findings: Finding[]): AttackPath {
  const nodes = new Set<string>();
  const edges = new Set<string>();
  const starts = assets.filter(
    (asset) => (asset.zone || "").toUpperCase() === "EXTERNAL" || asset.exposure_flags?.is_public_ingress === true,
  );
  const targets = new Set<string>();
  for (const asset of assets) {
    const assetFindings = findingsForAsset(findings, asset.asset_key);
    if (assetFindings.some((finding) => finding.severity === "Critical" || finding.severity === "High")) {
      targets.add(asset.asset_key);
    }
  }
  if (starts.length === 0 || targets.size === 0) return { nodes, edges };

  const adjacency = new Map<string, { to: string; flowKey: string }[]>();
  for (const flow of flows) {
    const list = adjacency.get(flow.source_asset_key) ?? [];
    list.push({ to: flow.target_asset_key, flowKey: flow.flow_key });
    adjacency.set(flow.source_asset_key, list);
  }

  for (const start of starts) {
    const parent = new Map<string, { from: string; flowKey: string } | null>();
    const queue = [start.asset_key];
    parent.set(start.asset_key, null);
    while (queue.length > 0) {
      const current = queue.shift() as string;
      for (const edge of adjacency.get(current) ?? []) {
        if (parent.has(edge.to)) continue;
        parent.set(edge.to, { from: current, flowKey: edge.flowKey });
        queue.push(edge.to);
      }
    }
    for (const target of targets) {
      if (!parent.has(target)) continue;
      let cursor: string | null = target;
      nodes.add(target);
      while (cursor) {
        const step: { from: string; flowKey: string } | null | undefined = parent.get(cursor);
        if (!step) break;
        nodes.add(step.from);
        edges.add(step.flowKey);
        cursor = step.from;
      }
    }
  }
  return { nodes, edges };
}
