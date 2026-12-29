import type { Asset, DiagramRisk, Flow } from "../types";
import { protocolFromFlowKey } from "./helpers";
import { risksForFlow, summarizeRisks, type RiskSummary } from "./riskUtils";

export type FlowFilterMode = "risk" | "all" | "cross" | "attack";

export interface FlowFilterOption {
  value: FlowFilterMode;
  label: string;
}

export const FLOW_FILTER_OPTIONS: FlowFilterOption[] = [
  { value: "risk", label: "Cắt Zone & Rủi ro" },
  { value: "all", label: "Tất cả" },
  { value: "cross", label: "Cắt Zone" },
  { value: "attack", label: "Đường tấn công" },
];

export const FLOW_FILTER_LABELS: Record<FlowFilterMode, string> = {
  risk: "Cắt Zone & Rủi ro",
  all: "Tất cả",
  cross: "Cắt Zone",
  attack: "Đường tấn công",
};

export function defaultFlowFilterMode(totalFlows: number): FlowFilterMode {
  return totalFlows > 25 ? "risk" : "all";
}

const CLEARTEXT_PROTOCOLS = new Set(["http", "ldap", "ftp", "telnet", "smb", "tcp", "udp", "redis", "amqp"]);
const PROTOCOL_PORTS: Record<string, number> = {
  https: 443,
  http: 80,
  grpc: 443,
  "postgres-tls": 5432,
  postgres: 5432,
  mysql: 3306,
  amqp: 5672,
  "redis-tls": 6379,
  redis: 6379,
  ssh: 22,
  nfs: 2049,
  oidc: 443,
  ldap: 389,
  smb: 445,
  ftp: 21,
  telnet: 23,
};

export function portForProtocol(protocol: string): number | null {
  return PROTOCOL_PORTS[protocol.toLowerCase()] ?? null;
}

export function isCleartextProtocol(protocol: string): boolean {
  return CLEARTEXT_PROTOCOLS.has(protocol.toLowerCase());
}

export function isWeakAuthFlow(flow: Flow): boolean {
  const protocol = protocolFromFlowKey(flow.flow_key);
  return flow.auth_mode === "NONE" || !flow.auth_mode || isCleartextProtocol(protocol);
}

export interface FlowBundle {
  key: string;
  sourceKey: string;
  targetKey: string;
  flows: Flow[];
  forwardFlows: Flow[];
  reverseFlows: Flow[];
  bidirectional: boolean;
  label: string;
  protocol: string;
  authMode: string;
  crossesTrustBoundary: boolean;
  sameZone: boolean;
  internalSafe: boolean;
  hasRiskOrWeak: boolean;
  attack: boolean;
  riskCount: number;
  riskSeverity?: string;
  highestRank: number;
  primaryFlow: Flow;
  flowKeys: string[];
}

function zoneOf(assetByKey: Map<string, Asset>, key: string): string {
  return (assetByKey.get(key)?.zone || "APP").toUpperCase();
}

function bundleLabel(flows: Flow[]): { label: string; protocol: string; authMode: string } {
  const protocols = [...new Set(flows.map((flow) => protocolFromFlowKey(flow.flow_key)))].sort();
  const auths = [...new Set(flows.map((flow) => flow.auth_mode || "NONE"))].sort();
  const protocol = protocols[0] ?? "flow";
  const authMode = auths[0] ?? "NONE";
  const protocolText = protocols.length <= 1 ? protocol : `${protocol}+${protocols.length - 1}`;
  const authText = auths.length <= 1 ? authMode : `${authMode}+${auths.length - 1}`;
  const suffix = flows.length >= 2 ? ` · ×${flows.length}` : "";
  return { label: `${protocolText} · ${authText}${suffix}`, protocol, authMode };
}

export function bundleFlows(
  flows: Flow[],
  assets: Asset[],
  risks: DiagramRisk[] = [],
  attackEdges: Set<string> = new Set(),
): FlowBundle[] {
  const assetByKey = new Map(assets.map((asset) => [asset.asset_key, asset]));
  const groups = new Map<string, Flow[]>();
  for (const flow of flows) {
    if (!assetByKey.has(flow.source_asset_key) || !assetByKey.has(flow.target_asset_key)) continue;
    const pair = [flow.source_asset_key, flow.target_asset_key].sort((a, b) => a.localeCompare(b));
    const pairKey = `${pair[0]}<->${pair[1]}`;
    const list = groups.get(pairKey) ?? [];
    list.push(flow);
    groups.set(pairKey, list);
  }

  const bundles: FlowBundle[] = [];
  for (const [pairKey, groupFlows] of groups) {
    const sortedFlows = [...groupFlows].sort((a, b) => a.flow_key.localeCompare(b.flow_key));
    const first = sortedFlows[0];
    const keys = [first.source_asset_key, first.target_asset_key].sort((a, b) => a.localeCompare(b));
    const sameZone = zoneOf(assetByKey, keys[0]) === zoneOf(assetByKey, keys[1]);
    let sourceKey = keys[0];
    let targetKey = keys[1];
    if (!sameZone) {
      const zoneA = zoneOf(assetByKey, keys[0]);
      const zoneB = zoneOf(assetByKey, keys[1]);
      const order = ["EXTERNAL", "DMZ", "APP", "DATA"];
      const rankA = order.indexOf(zoneA) >= 0 ? order.indexOf(zoneA) : 99;
      const rankB = order.indexOf(zoneB) >= 0 ? order.indexOf(zoneB) : 99;
      if (rankB < rankA) {
        sourceKey = keys[1];
        targetKey = keys[0];
      }
    }
    const forwardFlows = sortedFlows.filter(
      (flow) => flow.source_asset_key === sourceKey && flow.target_asset_key === targetKey,
    );
    const reverseFlows = sortedFlows.filter(
      (flow) => flow.source_asset_key === targetKey && flow.target_asset_key === sourceKey,
    );
    const bundleRisks = sortedFlows.flatMap((flow) => risksForFlow(risks, flow.flow_key));
    const riskSummary: RiskSummary | null = summarizeRisks(bundleRisks);
    const attack = sortedFlows.some((flow) => attackEdges.has(flow.flow_key));
    const crossesTrustBoundary = sortedFlows.some((flow) => flow.crosses_trust_boundary) || !sameZone;
    const hasRiskOrWeak = (riskSummary?.count ?? 0) > 0 || sortedFlows.some(isWeakAuthFlow);
    const internalSafe = sameZone && !sortedFlows.some((flow) => flow.crosses_trust_boundary) && !hasRiskOrWeak && !attack;
    const { label, protocol, authMode } = bundleLabel(sortedFlows);
    bundles.push({
      key: sortedFlows.length === 1 ? first.flow_key : `bundle:${pairKey}`,
      sourceKey,
      targetKey,
      flows: sortedFlows,
      forwardFlows,
      reverseFlows,
      bidirectional: forwardFlows.length > 0 && reverseFlows.length > 0,
      label,
      protocol,
      authMode,
      crossesTrustBoundary,
      sameZone,
      internalSafe,
      hasRiskOrWeak,
      attack,
      riskCount: riskSummary?.count ?? 0,
      riskSeverity: riskSummary?.severity,
      highestRank: riskSummary?.highestRank ?? 0,
      primaryFlow: sortedFlows[0],
      flowKeys: sortedFlows.map((flow) => flow.flow_key),
    });
  }
  return bundles.sort((a, b) => a.key.localeCompare(b.key));
}

export function bundleVisibleInMode(bundle: FlowBundle, mode: FlowFilterMode): boolean {
  if (mode === "all") return true;
  if (mode === "attack") return bundle.attack;
  if (mode === "cross") return bundle.crossesTrustBoundary || !bundle.sameZone;
  return bundle.crossesTrustBoundary || !bundle.sameZone || bundle.hasRiskOrWeak || bundle.attack;
}

export function filterBundles(bundles: FlowBundle[], mode: FlowFilterMode): FlowBundle[] {
  return bundles.filter((bundle) => bundleVisibleInMode(bundle, mode));
}

export interface HiddenInternalCount {
  count: number;
  incoming: number;
  outgoing: number;
}

export function hiddenInternalCounts(
  bundles: FlowBundle[],
  mode: FlowFilterMode,
): Map<string, HiddenInternalCount> {
  const counts = new Map<string, HiddenInternalCount>();
  const add = (key: string, incoming: number, outgoing: number) => {
    const current = counts.get(key) ?? { count: 0, incoming: 0, outgoing: 0 };
    current.count += incoming + outgoing;
    current.incoming += incoming;
    current.outgoing += outgoing;
    counts.set(key, current);
  };
  for (const bundle of bundles) {
    if (bundleVisibleInMode(bundle, mode)) continue;
    for (const flow of bundle.flows) {
      if (flow.source_asset_key === flow.target_asset_key) continue;
      if (!bundle.sameZone) continue;
      add(flow.source_asset_key, 0, 1);
      add(flow.target_asset_key, 1, 0);
    }
  }
  return counts;
}
