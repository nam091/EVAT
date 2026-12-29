import { protocolFromFlowKey } from "./helpers";
import type { DiagramLayout, DiagramNodeBox, DiagramZoneBox } from "./layout";
import type { EdgeKind, RoutedEdge } from "./routing";
import { DIAGRAM_COLORS, DIAGRAM_METRICS, MIN_TOPOLOGY_LABEL_WIDTH, estimateLabelWidth, type DiagramMetrics } from "./themeTokens";
import type { FlowBundle } from "./topologyFlows";

export interface RoutedBus {
  id: string;
  direction: "fanout" | "fanin";
  busClass: "normal" | "risk";
  trunkX: number;
  y1: number;
  y2: number;
  sourceKey: string;
  targetGroupKey: string;
  branchKeys: string[];
  representativeKey: string;
  junctionPoints: [number, number][];
  attack: boolean;
  crossTB: boolean;
  risk: boolean;
  stroke: string;
  strokeWidth: number;
  gapLeft: number;
  gapRight: number;
  trunkPoints?: [number, number][];
  trunkPath?: string;
}

export interface TopologyRouteOptions {
  attackEdges?: Set<string>;
}

export interface RoutedTopologyDiagram {
  edges: RoutedEdge[];
  buses: RoutedBus[];
}

interface RouteItem {
  bundle: FlowBundle;
  index: number;
  source: DiagramNodeBox;
  target: DiagramNodeBox;
  sourceColumn: number;
  targetColumn: number;
  sourceSubColumn: number;
  targetSubColumn: number;
  kind: EdgeKind;
  sourceSide: "left" | "right";
  targetSide: "left" | "right";
  hasForward: boolean;
  hasReverse: boolean;
  gapLeft?: number;
  gapRight?: number;
  subColumnGap?: boolean;
  sameBypass?: boolean;
}

interface BusPlan {
  id: string;
  key: string;
  direction: "fanout" | "fanin";
  busClass: "normal" | "risk";
  items: RouteItem[];
  sourceKey: string;
  targetGroupKey: string;
  gapLeft: number;
  gapRight: number;
  trunkX: number;
  isSubColumn: boolean;
  attack: boolean;
  crossTB: boolean;
  risk: boolean;
  stroke: string;
  strokeWidth: number;
  sharedY: number;
  y1: number;
  y2: number;
  junctionPoints: [number, number][];
  branchKeys: string[];
  representativeKey: string;
  bypass: boolean;
  sourceSideX: number;
  targetSideX: number;
  topLaneY: number;
  trunkPoints: [number, number][];
  trunkPath: string;
}

interface PortRequest {
  id: string;
  role: "exit" | "entry";
  otherCenterY: number;
  index: number;
}

function fmt(value: number): string {
  return String(Math.round(value * 100) / 100);
}

function distance(a: [number, number], b: [number, number]): number {
  return Math.hypot(a[0] - b[0], a[1] - b[1]);
}

function cleanPoints(points: [number, number][]): [number, number][] {
  const deduped: [number, number][] = [];
  for (const point of points) {
    const last = deduped[deduped.length - 1];
    if (last && distance(last, point) < 0.01) continue;
    deduped.push(point);
  }
  if (deduped.length <= 2) return deduped;
  const cleaned: [number, number][] = [deduped[0]];
  for (let index = 1; index < deduped.length - 1; index += 1) {
    const prev = cleaned[cleaned.length - 1];
    const current = deduped[index];
    const next = deduped[index + 1];
    const sameX = Math.abs(prev[0] - current[0]) < 0.01 && Math.abs(current[0] - next[0]) < 0.01;
    const sameY = Math.abs(prev[1] - current[1]) < 0.01 && Math.abs(current[1] - next[1]) < 0.01;
    if (sameX || sameY) continue;
    cleaned.push(current);
  }
  cleaned.push(deduped[deduped.length - 1]);
  return cleaned;
}

function uniquePoints(points: [number, number][]): [number, number][] {
  const seen = new Set<string>();
  const result: [number, number][] = [];
  for (const [x, y] of points) {
    const key = `${Math.round(x * 100) / 100}:${Math.round(y * 100) / 100}`;
    if (seen.has(key)) continue;
    seen.add(key);
    result.push([x, y]);
  }
  return result;
}

export function roundedOrthogonalPath(points: [number, number][], radius: number = DIAGRAM_METRICS.CORNER_RADIUS): string {
  const cleaned = cleanPoints(points);
  if (cleaned.length === 0) return "";
  if (cleaned.length === 1) return `M ${fmt(cleaned[0][0])} ${fmt(cleaned[0][1])}`;
  if (cleaned.length === 2) {
    return `M ${fmt(cleaned[0][0])} ${fmt(cleaned[0][1])} L ${fmt(cleaned[1][0])} ${fmt(cleaned[1][1])}`;
  }
  let path = `M ${fmt(cleaned[0][0])} ${fmt(cleaned[0][1])}`;
  for (let index = 1; index < cleaned.length - 1; index += 1) {
    const prev = cleaned[index - 1];
    const current = cleaned[index];
    const next = cleaned[index + 1];
    const segLenA = distance(prev, current);
    const segLenB = distance(current, next);
    const r = Math.min(radius, segLenA / 2, segLenB / 2);
    if (r < 0.5) {
      path += ` L ${fmt(current[0])} ${fmt(current[1])}`;
      continue;
    }
    const inX = current[0] + ((prev[0] - current[0]) * r) / segLenA;
    const inY = current[1] + ((prev[1] - current[1]) * r) / segLenA;
    const outX = current[0] + ((next[0] - current[0]) * r) / segLenB;
    const outY = current[1] + ((next[1] - current[1]) * r) / segLenB;
    path += ` L ${fmt(inX)} ${fmt(inY)} Q ${fmt(current[0])} ${fmt(current[1])} ${fmt(outX)} ${fmt(outY)}`;
  }
  const last = cleaned[cleaned.length - 1];
  path += ` L ${fmt(last[0])} ${fmt(last[1])}`;
  return path;
}

function centerY(node: DiagramNodeBox): number {
  return node.y + node.height / 2;
}

function portFractions(count: number, height: number, portMinGap: number): number[] {
  if (count <= 1) return [0.5];
  const span = Math.min(0.84, Math.max(0.36, ((count - 1) * portMinGap) / height));
  return Array.from({ length: count }, (_, index) => 0.5 - span / 2 + (span * index) / (count - 1));
}

function busClassFor(bundle: FlowBundle): "normal" | "risk" {
  return bundle.attack || bundle.riskCount > 0 || bundle.hasRiskOrWeak ? "risk" : "normal";
}

function baseStrokeWidth(bundle: FlowBundle): number {
  if (bundle.attack) return 2.2;
  if (bundle.crossesTrustBoundary) return 2.0;
  if (bundle.hasRiskOrWeak) return 1.9;
  if (bundle.internalSafe) return 1.5;
  return 1.6;
}

function baseStroke(bundle: FlowBundle): string {
  if (bundle.attack) return DIAGRAM_COLORS.edgeAttack;
  return bundle.crossesTrustBoundary ? DIAGRAM_COLORS.edgeCross : DIAGRAM_COLORS.edgeInternal;
}

function zoneBoxFor(layout: DiagramLayout, zone: string): DiagramZoneBox | undefined {
  return layout.zoneBoxes.find((box) => box.zone === zone);
}

function gapForItem(layout: DiagramLayout, item: RouteItem): { gapLeft: number; gapRight: number } {
  if (item.kind === "subcolumn") {
    const zoneSub = layout.zoneSubColumns.get(item.source.zone);
    const sourceCol = zoneSub?.columns[item.sourceSubColumn];
    const targetCol = zoneSub?.columns[item.targetSubColumn];
    if (sourceCol && targetCol) {
      return { gapLeft: sourceCol.x + sourceCol.width, gapRight: targetCol.x };
    }
    return { gapLeft: item.source.x + item.source.width, gapRight: item.target.x };
  }
  const sourceZone = zoneBoxFor(layout, item.source.zone);
  const targetZone = zoneBoxFor(layout, item.target.zone);
  if (sourceZone && targetZone) {
    return { gapLeft: sourceZone.x + sourceZone.width, gapRight: targetZone.x };
  }
  return { gapLeft: item.source.x + item.source.width, gapRight: item.target.x };
}

export function routeTopologyDiagram(
  layout: DiagramLayout,
  bundles: FlowBundle[],
  metrics: DiagramMetrics = DIAGRAM_METRICS,
): RoutedTopologyDiagram {
  const {
    COL_W,
    ZONE_GAP,
    SAME_LANE_OFFSET,
    SAME_LANE_STEP,
    MAX_SAME_LANES_PER_SIDE,
    CROSS_LANE_OFFSET,
    TOP_CORRIDOR_BASE,
    TOP_CORRIDOR_STEP,
    LABEL_HEIGHT,
    LABEL_MARGIN,
    LABEL_GAP_MARGIN,
    PORT_MIN_GAP,
    RISK_BADGE_WIDTH,
    RISK_BADGE_GAP,
  } = metrics;
  const badgeReserve = RISK_BADGE_WIDTH + RISK_BADGE_GAP;

  const items: RouteItem[] = [];
  for (const [index, bundle] of bundles.entries()) {
    let source = layout.positions.get(bundle.sourceKey);
    let target = layout.positions.get(bundle.targetKey);
    if (!source || !target) continue;
    let sourceColumn = layout.zoneColumn.get(source.zone) ?? 0;
    let targetColumn = layout.zoneColumn.get(target.zone) ?? 0;
    let sourceSubColumn = source.subColumn;
    let targetSubColumn = target.subColumn;
    let hasForward = bundle.forwardFlows.length > 0;
    let hasReverse = bundle.reverseFlows.length > 0;
    const shouldSwap =
      targetColumn < sourceColumn ||
      (targetColumn === sourceColumn && targetSubColumn < sourceSubColumn) ||
      (targetColumn === sourceColumn && targetSubColumn === sourceSubColumn && target.assetKey.localeCompare(source.assetKey) < 0);
    if (shouldSwap) {
      const temp = source;
      source = target;
      target = temp;
      const tempColumn = sourceColumn;
      sourceColumn = targetColumn;
      targetColumn = tempColumn;
      const tempSub = sourceSubColumn;
      sourceSubColumn = targetSubColumn;
      targetSubColumn = tempSub;
      const tempForward = hasForward;
      hasForward = hasReverse;
      hasReverse = tempForward;
    }
    let kind: EdgeKind;
    if (targetColumn === sourceColumn + 1) kind = "forward";
    else if (targetColumn === sourceColumn) {
      kind = Math.abs(sourceSubColumn - targetSubColumn) === 1 ? "subcolumn" : "same";
    } else kind = "corridor";
    const sameBypass = kind === "same" && Math.abs(sourceSubColumn - targetSubColumn) > 1;
    const sourceSide: "left" | "right" = "right";
    const targetSide: "left" | "right" = kind === "forward" || kind === "subcolumn" || sameBypass ? "left" : "right";
    const item: RouteItem = {
      bundle,
      index,
      source,
      target,
      sourceColumn,
      targetColumn,
      sourceSubColumn,
      targetSubColumn,
      kind,
      sourceSide,
      targetSide,
      hasForward,
      hasReverse,
      subColumnGap: kind === "subcolumn",
      sameBypass,
    };
    if (kind === "forward" || kind === "subcolumn") {
      const gap = gapForItem(layout, item);
      item.gapLeft = gap.gapLeft;
      item.gapRight = gap.gapRight;
    }
    items.push(item);
  }

  const sameLanePlan = new Map<number, { side: "left" | "right"; laneX: number; laneIndex: number; gapLeft?: number; gapRight?: number; suppressed?: boolean }>();
  const sameBandByGap = new Map<string, { left: boolean; right: boolean }>();
  const forwardLabelYsByGap = new Map<number, number[]>();
  for (const item of items) {
    if (item.kind !== "forward") continue;
    const labelY = (centerY(item.source) + centerY(item.target)) / 2;
    const list = forwardLabelYsByGap.get(item.sourceColumn) ?? [];
    list.push(labelY);
    forwardLabelYsByGap.set(item.sourceColumn, list);
  }
  const sameLabelsByGap = new Map<number, number[]>();
  const sameByColumn = new Map<number, RouteItem[]>();
  for (const item of items) {
    if (item.kind !== "same" || item.sameBypass) continue;
    const list = sameByColumn.get(item.sourceColumn) ?? [];
    list.push(item);
    sameByColumn.set(item.sourceColumn, list);
  }
  for (const [columnIndex, columnFlows] of sameByColumn) {
    const zone = layout.activeZones[columnIndex];
    const zoneBox = zone ? zoneBoxFor(layout, zone) : undefined;
    const frameX = zoneBox?.x ?? 0;
    const frameWidth = zoneBox?.width ?? COL_W;
    const zoneSub = zone ? layout.zoneSubColumns.get(zone) : undefined;
    const sorted = [...columnFlows].sort((a, b) => {
      const distanceA = Math.abs(centerY(a.source) - centerY(a.target));
      const distanceB = Math.abs(centerY(b.source) - centerY(b.target));
      return distanceA - distanceB || a.index - b.index;
    });
    const sideCounts = { left: 0, right: 0 };
    for (const item of sorted) {
      const labelY = (centerY(item.source) + centerY(item.target)) / 2;
      if (zoneSub && zoneSub.count > 1) {
        const sub = item.sourceSubColumn;
        const side: "left" | "right" = sub === zoneSub.count - 1 ? "left" : "right";
        const laneIndex = sideCounts[side] % MAX_SAME_LANES_PER_SIDE;
        sideCounts[side] += 1;
        const leftCol = side === "right" ? zoneSub.columns[sub] : zoneSub.columns[sub - 1];
        const rightCol = side === "right" ? zoneSub.columns[sub + 1] : zoneSub.columns[sub];
        const gapLeft = leftCol.x + leftCol.width;
        const gapRight = rightCol.x;
        const laneX = side === "right" ? gapLeft + 4 + laneIndex * 4 : gapRight - 4 - laneIndex * 4;
        const bandKey = `${gapLeft.toFixed(2)}:${gapRight.toFixed(2)}`;
        const band = sameBandByGap.get(bandKey) ?? { left: false, right: false };
        if (side === "right") band.left = true;
        else band.right = true;
        sameBandByGap.set(bandKey, band);
        sameLanePlan.set(item.index, { side, laneX, laneIndex, gapLeft, gapRight, suppressed: true });
        item.sourceSide = side;
        item.targetSide = side;
        continue;
      }
      const candidates: ("left" | "right")[] = ["right", "left"];
      const sideScore = (side: "left" | "right") => {
        const gapIndex = side === "right" ? columnIndex : columnIndex - 1;
        const cross = forwardLabelYsByGap.get(gapIndex) ?? [];
        const same = sameLabelsByGap.get(gapIndex) ?? [];
        const crossCollisions = cross.filter((y) => Math.abs(y - labelY) < 28).length;
        const sameCollisions = same.filter((y) => Math.abs(y - labelY) < 28).length;
        return crossCollisions * 100 + sameCollisions * 10 + sideCounts[side] + (side === "right" ? 0 : 0.5);
      };
      const available = candidates.filter((side) => sideCounts[side] < MAX_SAME_LANES_PER_SIDE);
      const pool = available.length > 0 ? available : candidates;
      const side = [...pool].sort((a, b) => sideScore(a) - sideScore(b))[0];
      const laneIndex = sideCounts[side] % MAX_SAME_LANES_PER_SIDE;
      sideCounts[side] += 1;
      const laneX =
        side === "right"
          ? frameX + frameWidth + SAME_LANE_OFFSET + laneIndex * SAME_LANE_STEP
          : frameX - SAME_LANE_OFFSET - laneIndex * SAME_LANE_STEP;
      sameLanePlan.set(item.index, { side, laneX, laneIndex });
      item.sourceSide = side;
      item.targetSide = side;
      const gapIndex = side === "right" ? columnIndex : columnIndex - 1;
      const list = sameLabelsByGap.get(gapIndex) ?? [];
      list.push(labelY);
      sameLabelsByGap.set(gapIndex, list);
    }
  }

  const fanoutGroups = new Map<string, RouteItem[]>();
  const faninGroups = new Map<string, RouteItem[]>();
  for (const item of items) {
    if (item.kind !== "forward" && item.kind !== "subcolumn") continue;
    const fanoutKey = `fanout|${item.source.assetKey}|${item.sourceSide}|${item.targetColumn}|${item.targetSubColumn}`;
    const faninKey = `fanin|${item.target.assetKey}|${item.targetSide}|${item.sourceColumn}|${item.sourceSubColumn}`;
    const fanoutList = fanoutGroups.get(fanoutKey) ?? [];
    fanoutList.push(item);
    fanoutGroups.set(fanoutKey, fanoutList);
    const faninList = faninGroups.get(faninKey) ?? [];
    faninList.push(item);
    faninGroups.set(faninKey, faninList);
  }
  const candidateGroups: { key: string; direction: "fanout" | "fanin"; items: RouteItem[] }[] = [];
  for (const [key, list] of fanoutGroups) {
    if (list.length >= 2) candidateGroups.push({ key, direction: "fanout", items: list });
  }
  for (const [key, list] of faninGroups) {
    if (list.length >= 2) candidateGroups.push({ key, direction: "fanin", items: list });
  }
  candidateGroups.sort((a, b) => b.items.length - a.items.length || a.key.localeCompare(b.key));
  const assignedBus = new Map<number, BusPlan>();
  const busPlans: BusPlan[] = [];
  for (const group of candidateGroups) {
    const remaining = group.items.filter((item) => !assignedBus.has(item.index));
    if (remaining.length < 2) continue;
    const byClass = new Map<"normal" | "risk", RouteItem[]>();
    for (const item of remaining) {
      const cls = busClassFor(item.bundle);
      const list = byClass.get(cls) ?? [];
      list.push(item);
      byClass.set(cls, list);
    }
    for (const cls of ["normal", "risk"] as const) {
      const classItems = byClass.get(cls);
      if (!classItems || classItems.length === 0) continue;
      const first = classItems[0];
      const gap = { gapLeft: first.gapLeft ?? 0, gapRight: first.gapRight ?? 0 };
      const attack = classItems.some((item) => item.bundle.attack);
      const crossTB = classItems.some((item) => item.bundle.crossesTrustBoundary);
      const risk = classItems.some((item) => item.bundle.hasRiskOrWeak || item.bundle.riskCount > 0);
      const stroke = attack ? DIAGRAM_COLORS.edgeAttack : crossTB || risk ? DIAGRAM_COLORS.edgeCross : DIAGRAM_COLORS.edgeInternal;
      const strokeWidth = attack ? 2.2 : crossTB || risk ? 2.0 : 1.6;
      const sourceNeedsBypass = first.source.subColumn < first.source.subColumnCount - 1;
      const targetNeedsBypass = first.target.subColumn > 0;
      const plan: BusPlan = {
        id: "",
        key: `${group.key}|${cls}`,
        direction: group.direction,
        busClass: cls,
        items: classItems,
        sourceKey: group.direction === "fanout" ? first.source.assetKey : first.target.assetKey,
        targetGroupKey: group.direction === "fanout" ? `${first.targetColumn}:${first.targetSubColumn}` : `${first.sourceColumn}:${first.sourceSubColumn}`,
        gapLeft: gap.gapLeft,
        gapRight: gap.gapRight,
        trunkX: 0,
        isSubColumn: first.kind === "subcolumn",
        attack,
        crossTB,
        risk,
        stroke,
        strokeWidth,
        sharedY: 0,
        y1: 0,
        y2: 0,
        junctionPoints: [],
        branchKeys: classItems.map((item) => item.bundle.key).sort((a, b) => a.localeCompare(b)),
        representativeKey: classItems.map((item) => item.bundle.key).sort((a, b) => a.localeCompare(b))[0],
        bypass: first.kind === "forward" && (sourceNeedsBypass || targetNeedsBypass || first.target.subColumnCount > 1),
        sourceSideX: 0,
        targetSideX: 0,
        topLaneY: 0,
        trunkPoints: [],
        trunkPath: "",
      };
      busPlans.push(plan);
      for (const item of classItems) assignedBus.set(item.index, plan);
    }
  }
  busPlans.sort((a, b) => a.key.localeCompare(b.key));
  busPlans.forEach((plan, index) => {
    plan.id = `bus-${index}`;
  });

  const gapRequests = new Map<string, { kind: "bus" | "single"; id: string; gapLeft: number; gapRight: number; index: number; sortY: number }[]>();
  const addGapRequest = (request: { kind: "bus" | "single"; id: string; gapLeft: number; gapRight: number; index: number; sortY: number }) => {
    const key = `${request.gapLeft.toFixed(2)}:${request.gapRight.toFixed(2)}`;
    const list = gapRequests.get(key) ?? [];
    list.push(request);
    gapRequests.set(key, list);
  };
  for (const plan of busPlans) {
    const sortY = plan.items.reduce((sum, item) => sum + (centerY(item.source) + centerY(item.target)) / 2, 0) / plan.items.length;
    addGapRequest({ kind: "bus", id: plan.id, gapLeft: plan.gapLeft, gapRight: plan.gapRight, index: 0, sortY });
  }
  for (const item of items) {
    if (assignedBus.has(item.index)) continue;
    if (item.kind !== "forward" && item.kind !== "subcolumn") continue;
    const gapLeft = item.gapLeft ?? 0;
    const gapRight = item.gapRight ?? 0;
    addGapRequest({ kind: "single", id: `item-${item.index}`, gapLeft, gapRight, index: item.index, sortY: (centerY(item.source) + centerY(item.target)) / 2 });
  }
  const laneXByBus = new Map<string, number>();
  const laneXByItem = new Map<number, number>();
  for (const [gapKey, requests] of gapRequests) {
    const sorted = [...requests].sort((a, b) => a.sortY - b.sortY || a.kind.localeCompare(b.kind) || a.id.localeCompare(b.id) || a.index - b.index);
    const band = sameBandByGap.get(gapKey);
    const minX = sorted[0].gapLeft + (band?.left ? 22 : 8);
    const maxX = sorted[0].gapRight - (band?.right ? 22 : 8);
    const center = (minX + maxX) / 2;
    const spacing = sorted.length > 1 ? Math.min(14, (maxX - minX) / (sorted.length - 1)) : 0;
    sorted.forEach((request, index) => {
      const raw = center + (index - (sorted.length - 1) / 2) * spacing;
      const chosen = Math.min(maxX, Math.max(minX, raw));
      if (request.kind === "bus") laneXByBus.set(request.id, chosen);
      else laneXByItem.set(Number(request.id.replace("item-", "")), chosen);
    });
  }
  for (const plan of busPlans) plan.trunkX = laneXByBus.get(plan.id) ?? plan.gapLeft + (plan.gapRight - plan.gapLeft) * 0.35;

  const topLaneRequests = new Map<string, { kind: "bus" | "single"; id: string; index: number; sortY: number; zoneY: number; targetX: number }[]>();
  const addTopLaneRequest = (request: { kind: "bus" | "single"; id: string; index: number; sortY: number; zoneY: number; targetX: number }) => {
    const list = topLaneRequests.get("top") ?? [];
    list.push(request);
    topLaneRequests.set("top", list);
  };
  for (const plan of busPlans) {
    if (!plan.bypass) continue;
    const first = plan.items[0];
    const sourceZone = zoneBoxFor(layout, first.source.zone);
    const targetZone = zoneBoxFor(layout, first.target.zone);
    const zoneY = Math.min(sourceZone?.y ?? 0, targetZone?.y ?? 0);
    const sortY = plan.items.reduce((sum, item) => sum + (centerY(item.source) + centerY(item.target)) / 2, 0) / plan.items.length;
    addTopLaneRequest({ kind: "bus", id: plan.id, index: 0, sortY, zoneY, targetX: first.target.x });
  }
  for (const item of items) {
    if (assignedBus.has(item.index)) continue;
    if (item.kind !== "forward") continue;
    const sourceNeedsBypass = item.source.subColumn < item.source.subColumnCount - 1;
    const targetNeedsBypass = item.target.subColumn > 0;
    if (!sourceNeedsBypass && !targetNeedsBypass && item.target.subColumnCount <= 1) continue;
    const sourceZone = zoneBoxFor(layout, item.source.zone);
    const targetZone = zoneBoxFor(layout, item.target.zone);
    const zoneY = Math.min(sourceZone?.y ?? 0, targetZone?.y ?? 0);
    addTopLaneRequest({
      kind: "single",
      id: `item-${item.index}`,
      index: item.index,
      sortY: (centerY(item.source) + centerY(item.target)) / 2,
      zoneY,
      targetX: item.target.x,
    });
  }
  const topLaneByBus = new Map<string, number>();
  const topLaneByItem = new Map<number, number>();
  for (const requests of topLaneRequests.values()) {
    const sorted = [...requests].sort((a, b) => a.targetX - b.targetX || a.sortY - b.sortY || a.kind.localeCompare(b.kind) || a.id.localeCompare(b.id) || a.index - b.index);
    sorted.forEach((request, index) => {
      const laneY = Math.max(4, request.zoneY - 8 - index * 10);
      if (request.kind === "bus") topLaneByBus.set(request.id, laneY);
      else topLaneByItem.set(Number(request.id.replace("item-", "")), laneY);
    });
  }

  const bottomLaneRequests = new Map<string, { index: number; sortY: number; zoneBottom: number; targetX: number }[]>();
  for (const item of items) {
    if (!item.sameBypass) continue;
    const zone = zoneBoxFor(layout, item.source.zone);
    if (!zone) continue;
    const list = bottomLaneRequests.get(item.source.zone) ?? [];
    list.push({
      index: item.index,
      sortY: (centerY(item.source) + centerY(item.target)) / 2,
      zoneBottom: zone.y + zone.height,
      targetX: item.target.x,
    });
    bottomLaneRequests.set(item.source.zone, list);
  }
  const bottomLaneByItem = new Map<number, number>();
  for (const requests of bottomLaneRequests.values()) {
    const sorted = [...requests].sort((a, b) => a.targetX - b.targetX || a.sortY - b.sortY || a.index - b.index);
    sorted.forEach((request, index) => {
      const laneY = Math.min(layout.height - 4, request.zoneBottom + 8 + index * 10);
      bottomLaneByItem.set(request.index, laneY);
    });
  }

  const portRequests = new Map<string, PortRequest[]>();
  const addPortRequest = (assetKey: string, side: "left" | "right", request: PortRequest) => {
    const key = `${assetKey}:${side}`;
    const list = portRequests.get(key) ?? [];
    list.push(request);
    portRequests.set(key, list);
  };
  for (const plan of busPlans) {
    if (plan.direction === "fanout") {
      const source = plan.items[0].source;
      const avgTargetY = plan.items.reduce((sum, item) => sum + centerY(item.target), 0) / plan.items.length;
      addPortRequest(source.assetKey, "right", {
        id: `bus:${plan.id}:source`,
        role: "exit",
        otherCenterY: avgTargetY,
        index: plan.items[0].index,
      });
      for (const item of plan.items) {
        addPortRequest(item.target.assetKey, "left", {
          id: `edge:${item.index}:entry`,
          role: "entry",
          otherCenterY: centerY(item.source),
          index: item.index,
        });
      }
    } else {
      const target = plan.items[0].target;
      const avgSourceY = plan.items.reduce((sum, item) => sum + centerY(item.source), 0) / plan.items.length;
      addPortRequest(target.assetKey, "left", {
        id: `bus:${plan.id}:target`,
        role: "entry",
        otherCenterY: avgSourceY,
        index: plan.items[0].index,
      });
      for (const item of plan.items) {
        addPortRequest(item.source.assetKey, "right", {
          id: `edge:${item.index}:exit`,
          role: "exit",
          otherCenterY: centerY(item.target),
          index: item.index,
        });
      }
    }
  }
  for (const item of items) {
    if (assignedBus.has(item.index)) continue;
    addPortRequest(item.source.assetKey, item.sourceSide, {
      id: `edge:${item.index}:exit`,
      role: "exit",
      otherCenterY: centerY(item.target),
      index: item.index,
    });
    addPortRequest(item.target.assetKey, item.targetSide, {
      id: `edge:${item.index}:entry`,
      role: "entry",
      otherCenterY: centerY(item.source),
      index: item.index,
    });
  }
  const exitFractions = new Map<number, number>();
  const entryFractions = new Map<number, number>();
  const busSourceFractions = new Map<string, number>();
  const busTargetFractions = new Map<string, number>();
  for (const [key, requests] of portRequests) {
    const [assetKey] = key.split(":");
    const node = layout.positions.get(assetKey);
    if (!node) continue;
    const sorted = [...requests].sort(
      (a, b) => a.otherCenterY - b.otherCenterY || a.index - b.index || a.role.localeCompare(b.role),
    );
    const fractions = portFractions(sorted.length, node.height, PORT_MIN_GAP);
    sorted.forEach((request, index) => {
      const fraction = fractions[index];
      if (request.id.startsWith("bus:")) {
        const [, busId, role] = request.id.split(":");
        if (role === "source") busSourceFractions.set(busId, fraction);
        else busTargetFractions.set(busId, fraction);
        return;
      }
      const match = /^edge:(\d+):(exit|entry)$/.exec(request.id);
      if (!match) return;
      const itemIndex = Number(match[1]);
      if (match[2] === "exit") exitFractions.set(itemIndex, fraction);
      else entryFractions.set(itemIndex, fraction);
    });
  }

  for (const plan of busPlans) {
    const first = plan.items[0];
    const source = first.source;
    const target = first.target;
    const bypass = plan.bypass;
    const sourceSideX = bypass ? source.x + source.width + 1.5 : plan.trunkX;
    const targetSideX = bypass ? target.x - 1.5 : plan.trunkX;
    const topLaneY = bypass
      ? topLaneByBus.get(plan.id) ?? Math.max(4, Math.min(zoneBoxFor(layout, source.zone)?.y ?? 0, zoneBoxFor(layout, target.zone)?.y ?? 0) - 8)
      : 0;
    plan.sourceSideX = sourceSideX;
    plan.targetSideX = targetSideX;
    plan.topLaneY = topLaneY;
    if (plan.direction === "fanout") {
      const sharedFraction = busSourceFractions.get(plan.id) ?? 0.5;
      plan.sharedY = source.y + source.height * sharedFraction;
      const branchYs: number[] = [];
      for (const item of plan.items) {
        const entryFraction = entryFractions.get(item.index) ?? 0.5;
        branchYs.push(item.target.y + item.target.height * entryFraction);
      }
      if (bypass) {
        const trunkPoints = cleanPoints([
          [source.x + source.width, plan.sharedY],
          [sourceSideX, plan.sharedY],
          [sourceSideX, topLaneY],
          [targetSideX, topLaneY],
          [targetSideX, Math.max(...branchYs)],
        ]);
        plan.trunkPoints = trunkPoints;
        plan.trunkPath = roundedOrthogonalPath(trunkPoints, metrics.CORNER_RADIUS);
        plan.y1 = Math.min(...trunkPoints.map((point) => point[1]));
        plan.y2 = Math.max(...trunkPoints.map((point) => point[1]));
        plan.junctionPoints = uniquePoints([
          [sourceSideX, plan.sharedY],
          [sourceSideX, topLaneY],
          [targetSideX, topLaneY],
          ...branchYs.map((y) => [targetSideX, y] as [number, number]),
        ]);
      } else {
        const ys = [plan.sharedY, ...branchYs];
        plan.y1 = Math.min(...ys);
        plan.y2 = Math.max(...ys);
        const junctionYs = [...new Set(ys.map((value) => Math.round(value * 100) / 100))].sort((a, b) => a - b);
        plan.junctionPoints = junctionYs.map((y) => [plan.trunkX, y] as [number, number]);
        plan.trunkPoints = [
          [plan.trunkX, plan.y1],
          [plan.trunkX, plan.y2],
        ];
        plan.trunkPath = roundedOrthogonalPath(plan.trunkPoints, metrics.CORNER_RADIUS);
      }
    } else {
      const sharedFraction = busTargetFractions.get(plan.id) ?? 0.5;
      plan.sharedY = target.y + target.height * sharedFraction;
      const branchYs: number[] = [];
      for (const item of plan.items) {
        const exitFraction = exitFractions.get(item.index) ?? 0.5;
        branchYs.push(item.source.y + item.source.height * exitFraction);
      }
      if (bypass) {
        const trunkPoints = cleanPoints([
          [sourceSideX, Math.min(...branchYs)],
          [sourceSideX, topLaneY],
          [targetSideX, topLaneY],
          [targetSideX, plan.sharedY],
          [target.x, plan.sharedY],
        ]);
        plan.trunkPoints = trunkPoints;
        plan.trunkPath = roundedOrthogonalPath(trunkPoints, metrics.CORNER_RADIUS);
        plan.y1 = Math.min(...trunkPoints.map((point) => point[1]));
        plan.y2 = Math.max(...trunkPoints.map((point) => point[1]));
        plan.junctionPoints = uniquePoints([
          ...branchYs.map((y) => [sourceSideX, y] as [number, number]),
          [sourceSideX, topLaneY],
          [targetSideX, topLaneY],
          [targetSideX, plan.sharedY],
        ]);
      } else {
        const ys = [plan.sharedY, ...branchYs];
        plan.y1 = Math.min(...ys);
        plan.y2 = Math.max(...ys);
        const junctionYs = [...new Set(ys.map((value) => Math.round(value * 100) / 100))].sort((a, b) => a - b);
        plan.junctionPoints = junctionYs.map((y) => [plan.trunkX, y] as [number, number]);
        plan.trunkPoints = [
          [plan.trunkX, plan.y1],
          [plan.trunkX, plan.y2],
        ];
        plan.trunkPath = roundedOrthogonalPath(plan.trunkPoints, metrics.CORNER_RADIUS);
      }
    }
  }

  const plans: RoutedEdge[] = [];
  for (const item of items) {
    const { bundle, index, source, target, sourceColumn, targetColumn, kind } = item;
    const protocol = protocolFromFlowKey(bundle.primaryFlow.flow_key);
    const label = bundle.label || `${protocol} · ${bundle.authMode}`;
    const bus = assignedBus.get(index);
    let exitFraction = exitFractions.get(index) ?? 0.5;
    let entryFraction = entryFractions.get(index) ?? 0.5;
    let exitX = item.sourceSide === "right" ? 1 : 0;
    let entryX = item.targetSide === "right" ? 1 : 0;
    let points: [number, number][] = [];
    let labelX = 0;
    let labelY = 0;
    let labelWidth = 0;
    let labelMaxWidth = 0;
    let labelMinY = 0;
    let labelMaxY = 0;
    let labelFraction = 0;
    let pathH1 = 0;
    let pathTotal = 0;
    let pathStartY = 0;
    let laneX: number | undefined;
    let side: "left" | "right" | undefined;
    let trunkX: number | undefined;
    let labelSuppressed = false;
    let labelPlacement: RoutedEdge["labelPlacement"] = "gap";
    let markerEnd = item.hasForward;
    let markerStart = item.hasReverse;
    let busRole: RoutedEdge["busRole"] = "single";
    let busDirection: RoutedEdge["busDirection"];
    let busClass: RoutedEdge["busClass"];
    let busId: string | undefined;
    let busTrunkY1: number | undefined;
    let busTrunkY2: number | undefined;
    let junctionPoints: [number, number][] | undefined;
    let busClusterSize: number | undefined;

    if (bus) {
      busRole = "branch";
      busId = bus.id;
      busDirection = bus.direction;
      busClass = bus.busClass;
      trunkX = bus.trunkX;
      busTrunkY1 = bus.y1;
      busTrunkY2 = bus.y2;
      junctionPoints = bus.junctionPoints;
      busClusterSize = bus.items.length;
      if (bus.direction === "fanout") {
        exitFraction = busSourceFractions.get(bus.id) ?? 0.5;
        entryFraction = entryFractions.get(index) ?? 0.5;
        const sy = source.y + source.height * exitFraction;
        const ty = target.y + target.height * entryFraction;
        if (bus.bypass) {
          const sourceRight = source.x + source.width;
          points = [
            [sourceRight, sy],
            [bus.sourceSideX, sy],
            [bus.sourceSideX, bus.topLaneY],
            [bus.targetSideX, bus.topLaneY],
            [bus.targetSideX, ty],
            [target.x, ty],
          ];
          const branchLength = target.x - bus.targetSideX;
          const desired = estimateLabelWidth(label);
          labelX = (bus.targetSideX + target.x) / 2;
          labelY = ty;
          labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, branchLength - 8 - badgeReserve);
          labelWidth = Math.min(desired, labelMaxWidth);
          labelSuppressed = true;
          labelPlacement = "suppressed";
          labelMinY = ty;
          labelMaxY = ty;
          markerEnd = item.hasForward;
          markerStart = item.hasReverse;
          pathH1 = Math.abs(bus.sourceSideX - sourceRight);
          pathTotal =
            pathH1 +
            Math.abs(bus.topLaneY - sy) +
            Math.abs(bus.targetSideX - bus.sourceSideX) +
            Math.abs(ty - bus.topLaneY) +
            Math.abs(target.x - bus.targetSideX);
          pathStartY = sy;
          labelFraction = 0.5;
        } else {
          points = [
            [source.x + source.width, sy],
            [bus.trunkX, sy],
            [bus.trunkX, ty],
            [target.x, ty],
          ];
          const branchLength = target.x - bus.trunkX;
          const desired = estimateLabelWidth(label);
          labelX = (bus.trunkX + target.x) / 2;
          labelY = ty;
          labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, branchLength - 8 - badgeReserve);
          labelWidth = Math.min(desired, labelMaxWidth);
          labelSuppressed = branchLength < Math.max(80, desired + 16);
          labelPlacement = labelSuppressed ? "suppressed" : "branch";
          labelMinY = ty;
          labelMaxY = ty;
          markerEnd = item.hasForward;
          markerStart = item.hasReverse;
          pathH1 = Math.abs(bus.trunkX - (source.x + source.width));
          pathTotal = pathH1 + Math.abs(ty - sy) + Math.abs(target.x - bus.trunkX);
          pathStartY = sy;
          labelFraction = 0.5;
        }
      } else {
        exitFraction = exitFractions.get(index) ?? 0.5;
        entryFraction = busTargetFractions.get(bus.id) ?? 0.5;
        const sy = source.y + source.height * exitFraction;
        const ty = target.y + target.height * entryFraction;
        if (bus.bypass) {
          const sourceRight = source.x + source.width;
          points = [
            [sourceRight, sy],
            [bus.sourceSideX, sy],
            [bus.sourceSideX, bus.topLaneY],
            [bus.targetSideX, bus.topLaneY],
            [bus.targetSideX, ty],
            [target.x, ty],
          ];
          const branchLength = bus.sourceSideX - sourceRight;
          const desired = estimateLabelWidth(label);
          labelX = (sourceRight + bus.sourceSideX) / 2;
          labelY = sy;
          labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, branchLength - 8 - badgeReserve);
          labelWidth = Math.min(desired, labelMaxWidth);
          labelSuppressed = true;
          labelPlacement = "suppressed";
          labelMinY = sy;
          labelMaxY = sy;
          markerEnd = item.hasForward && bundle.key === bus.representativeKey;
          markerStart = item.hasReverse;
          pathH1 = Math.abs(bus.sourceSideX - sourceRight);
          pathTotal =
            pathH1 +
            Math.abs(bus.topLaneY - sy) +
            Math.abs(bus.targetSideX - bus.sourceSideX) +
            Math.abs(ty - bus.topLaneY) +
            Math.abs(target.x - bus.targetSideX);
          pathStartY = sy;
          labelFraction = 0.5;
        } else {
          points = [
            [source.x + source.width, sy],
            [bus.trunkX, sy],
            [bus.trunkX, ty],
            [target.x, ty],
          ];
          const branchLength = bus.trunkX - (source.x + source.width);
          const desired = estimateLabelWidth(label);
          labelX = (source.x + source.width + bus.trunkX) / 2;
          labelY = sy;
          labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, branchLength - 8 - badgeReserve);
          labelWidth = Math.min(desired, labelMaxWidth);
          labelSuppressed = branchLength < Math.max(80, desired + 16);
          labelPlacement = labelSuppressed ? "suppressed" : "branch";
          labelMinY = sy;
          labelMaxY = sy;
          markerEnd = item.hasForward && bundle.key === bus.representativeKey;
          markerStart = item.hasReverse;
          pathH1 = Math.abs(bus.trunkX - (source.x + source.width));
          pathTotal = pathH1 + Math.abs(ty - sy) + Math.abs(target.x - bus.trunkX);
          pathStartY = sy;
          labelFraction = 0.5;
        }
      }
    } else if (kind === "forward") {
      const gapLeft = item.gapLeft ?? 0;
      const gapRight = item.gapRight ?? 0;
      const gapWidth = gapRight - gapLeft;
      laneX = laneXByItem.get(index) ?? (gapLeft + gapRight) / 2;
      const sy = source.y + source.height * exitFraction;
      const ty = target.y + target.height * entryFraction;
      const sourceNeedsBypass = source.subColumn < source.subColumnCount - 1;
      const targetNeedsBypass = target.subColumn > 0;
      const bypass = sourceNeedsBypass || targetNeedsBypass || target.subColumnCount > 1;
      if (bypass) {
        const sourceSideX = source.x + source.width + 1.5;
        const targetSideX = target.x - 1.5;
        const topLaneY = topLaneByItem.get(index) ?? Math.max(4, Math.min(zoneBoxFor(layout, source.zone)?.y ?? 0, zoneBoxFor(layout, target.zone)?.y ?? 0) - 8);
        const sourceRight = source.x + source.width;
        points = [
          [sourceRight, sy],
          [sourceSideX, sy],
          [sourceSideX, topLaneY],
          [targetSideX, topLaneY],
          [targetSideX, ty],
          [target.x, ty],
        ];
        const branchLength = targetNeedsBypass ? target.x - targetSideX : sourceSideX - sourceRight;
        const desired = estimateLabelWidth(label);
        labelX = targetNeedsBypass ? (targetSideX + target.x) / 2 : (sourceRight + sourceSideX) / 2;
        labelY = targetNeedsBypass ? ty : sy;
        labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, branchLength - 8 - badgeReserve);
        labelWidth = Math.min(desired, labelMaxWidth);
        labelSuppressed = true;
        labelPlacement = "suppressed";
        labelMinY = labelY;
        labelMaxY = labelY;
        pathH1 = Math.abs(sourceSideX - sourceRight);
        pathTotal =
          pathH1 +
          Math.abs(topLaneY - sy) +
          Math.abs(targetSideX - sourceSideX) +
          Math.abs(ty - topLaneY) +
          Math.abs(target.x - targetSideX);
        pathStartY = sy;
        labelFraction = 0.5;
      } else {
        points = [
          [source.x + source.width, sy],
          [laneX, sy],
          [laneX, ty],
          [target.x, ty],
        ];
        labelX = laneX;
        labelY = (sy + ty) / 2;
        labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, gapWidth - 2 * LABEL_GAP_MARGIN - badgeReserve);
        labelWidth = Math.min(estimateLabelWidth(label), labelMaxWidth);
        const vertical = Math.abs(ty - sy);
        labelMinY = vertical >= 24 ? Math.min(sy, ty) + 12 : labelY;
        labelMaxY = vertical >= 24 ? Math.max(sy, ty) - 12 : labelY;
        pathH1 = Math.abs(laneX - (source.x + source.width));
        pathTotal = pathH1 + vertical + Math.abs(target.x - laneX);
        pathStartY = sy;
        labelFraction = pathTotal > 0 ? 2 * ((pathH1 + vertical / 2) / pathTotal) - 1 : 0;
        labelPlacement = "gap";
      }
    } else if (kind === "subcolumn") {
      const gapLeft = item.gapLeft ?? 0;
      const gapRight = item.gapRight ?? 0;
      const gapWidth = gapRight - gapLeft;
      laneX = laneXByItem.get(index) ?? (gapLeft + gapRight) / 2;
      const sy = source.y + source.height * exitFraction;
      const ty = target.y + target.height * entryFraction;
      points = [
        [source.x + source.width, sy],
        [laneX, sy],
        [laneX, ty],
        [target.x, ty],
      ];
      labelX = laneX;
      labelY = (sy + ty) / 2;
      labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, gapWidth - 8 - badgeReserve);
      labelWidth = Math.min(estimateLabelWidth(label), labelMaxWidth);
      labelSuppressed = true;
      labelPlacement = "suppressed";
      const vertical = Math.abs(ty - sy);
      labelMinY = vertical >= 24 ? Math.min(sy, ty) + 12 : labelY;
      labelMaxY = vertical >= 24 ? Math.max(sy, ty) - 12 : labelY;
      pathH1 = Math.abs(laneX - (source.x + source.width));
      pathTotal = pathH1 + vertical + Math.abs(target.x - laneX);
      pathStartY = sy;
      labelFraction = pathTotal > 0 ? 2 * ((pathH1 + vertical / 2) / pathTotal) - 1 : 0;
    } else if (kind === "same") {
      if (item.sameBypass) {
        const sy = source.y + source.height * exitFraction;
        const ty = target.y + target.height * entryFraction;
        const sourceRight = source.x + source.width;
        const sourceSideX = sourceRight + 1.5;
        const targetSideX = target.x - 1.5;
        const bottomLaneY = bottomLaneByItem.get(index) ?? Math.min(layout.height - 4, (zoneBoxFor(layout, source.zone)?.y ?? 0) + (zoneBoxFor(layout, source.zone)?.height ?? 0) + 8);
        points = [
          [sourceRight, sy],
          [sourceSideX, sy],
          [sourceSideX, bottomLaneY],
          [targetSideX, bottomLaneY],
          [targetSideX, ty],
          [target.x, ty],
        ];
        labelX = (sourceSideX + targetSideX) / 2;
        labelY = bottomLaneY;
        labelMaxWidth = MIN_TOPOLOGY_LABEL_WIDTH;
        labelWidth = Math.min(estimateLabelWidth(label), labelMaxWidth);
        labelSuppressed = true;
        labelPlacement = "suppressed";
        labelMinY = bottomLaneY;
        labelMaxY = bottomLaneY;
        pathH1 = Math.abs(sourceSideX - sourceRight);
        pathTotal =
          pathH1 +
          Math.abs(bottomLaneY - sy) +
          Math.abs(targetSideX - sourceSideX) +
          Math.abs(ty - bottomLaneY) +
          Math.abs(target.x - targetSideX);
        pathStartY = sy;
        labelFraction = 0.5;
      } else {
      const lane = sameLanePlan.get(index);
      if (!lane) continue;
      laneX = lane.laneX;
      side = lane.side;
      const gapIndex = lane.side === "right" ? sourceColumn : sourceColumn - 1;
      let gapLeft: number;
      let gapRight: number;
      if (lane.gapLeft !== undefined && lane.gapRight !== undefined) {
        gapLeft = lane.gapLeft;
        gapRight = lane.gapRight;
      } else if (gapIndex < 0) {
        gapLeft = 0;
        gapRight = layout.zoneBoxes[0]?.x ?? ZONE_GAP;
      } else if (gapIndex + 1 >= layout.zoneBoxes.length) {
        const zone = layout.zoneBoxes[gapIndex];
        gapLeft = (zone?.x ?? 0) + (zone?.width ?? COL_W);
        gapRight = layout.width;
      } else {
        const leftZone = layout.zoneBoxes[gapIndex];
        const rightZone = layout.zoneBoxes[gapIndex + 1];
        gapLeft = (leftZone?.x ?? 0) + (leftZone?.width ?? COL_W);
        gapRight = rightZone?.x ?? layout.width;
      }
      const sy = source.y + source.height * exitFraction;
      const ty = target.y + target.height * entryFraction;
      const sourceSideX = lane.side === "right" ? source.x + source.width : source.x;
      const targetSideX = lane.side === "right" ? target.x + target.width : target.x;
      points = [
        [sourceSideX, sy],
        [laneX, sy],
        [laneX, ty],
        [targetSideX, ty],
      ];
      const vertical = Math.abs(ty - sy);
      pathH1 = Math.abs(laneX - sourceSideX);
      pathTotal = pathH1 + vertical + Math.abs(laneX - targetSideX);
      pathStartY = sy;
      labelX = laneX;
      labelY = (sy + ty) / 2;
      const badgeDistance = lane.side === "right" ? gapRight - laneX : laneX - gapLeft;
      labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, 2 * (badgeDistance - badgeReserve));
      labelWidth = Math.min(estimateLabelWidth(label), labelMaxWidth);
      labelMinY = vertical >= 24 ? Math.min(sy, ty) + 12 : labelY;
      labelMaxY = vertical >= 24 ? Math.max(sy, ty) - 12 : labelY;
      labelFraction = pathTotal > 0 ? 2 * ((pathH1 + vertical / 2) / pathTotal) - 1 : 0;
      if (lane.suppressed) {
        labelSuppressed = true;
        labelPlacement = "suppressed";
      } else {
        labelPlacement = "gap";
      }
      }
    } else {
      const lane = layout.corridorLaneByFlow.get(bundle.primaryFlow.flow_key) ?? 0;
      const laneY = TOP_CORRIDOR_BASE + lane * TOP_CORRIDOR_STEP;
      const sourceZoneBox = zoneBoxFor(layout, source.zone);
      const targetZoneBox = zoneBoxFor(layout, target.zone);
      if (!sourceZoneBox || !targetZoneBox) continue;
      const sourceLaneX = sourceZoneBox.x + sourceZoneBox.width + CROSS_LANE_OFFSET;
      const targetLaneX = targetZoneBox.x + targetZoneBox.width + CROSS_LANE_OFFSET;
      const sy = source.y + source.height * exitFraction;
      const ty = target.y + target.height * entryFraction;
      const sourceRight = source.x + source.width;
      const targetRight = target.x + target.width;
      points = [
        [sourceRight, sy],
        [sourceLaneX, sy],
        [sourceLaneX, laneY],
        [targetLaneX, laneY],
        [targetLaneX, ty],
        [targetRight, ty],
      ];
      const h1 = Math.abs(sourceLaneX - sourceRight);
      const v1 = Math.abs(sy - laneY);
      const h2 = Math.abs(targetLaneX - sourceLaneX);
      const v2 = Math.abs(ty - laneY);
      const h3 = Math.abs(targetLaneX - targetRight);
      pathH1 = h1;
      pathTotal = h1 + v1 + h2 + v2 + h3;
      pathStartY = sy;
      labelX = (sourceLaneX + targetLaneX) / 2;
      labelY = laneY;
      labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, Math.min(220, Math.abs(targetLaneX - sourceLaneX) - 16 - badgeReserve));
      labelWidth = Math.min(estimateLabelWidth(label), labelMaxWidth);
      labelMinY = laneY;
      labelMaxY = laneY;
      labelFraction = pathTotal > 0 ? 2 * ((h1 + v1 + h2 / 2) / pathTotal) - 1 : 0;
      labelPlacement = "gap";
    }

    const roundedPath = roundedOrthogonalPath(points, metrics.CORNER_RADIUS);
    plans.push({
      flow: bundle.primaryFlow,
      index,
      kind,
      sourceKey: source.assetKey,
      targetKey: target.assetKey,
      sourceColumn,
      targetColumn,
      source,
      target,
      label,
      stroke: baseStroke(bundle),
      strokeWidth: String(baseStrokeWidth(bundle)),
      exitX,
      exitY: exitFraction,
      entryX,
      entryY: entryFraction,
      points,
      labelX,
      labelY,
      labelWidth,
      labelMaxWidth,
      labelMinY,
      labelMaxY,
      labelFraction,
      pathH1,
      pathTotal,
      pathStartY,
      laneX,
      side,
      trunkX,
      bundle,
      bundleKey: bundle.key,
      flowKeys: bundle.flowKeys,
      labelSuppressed,
      labelPlacement,
      busId,
      busClass,
      busRole,
      busDirection,
      busTrunkX: bus?.trunkX,
      busTrunkY1,
      busTrunkY2,
      junctionPoints,
      markerEnd,
      markerStart,
      roundedPath,
      haloPath: roundedPath,
      pathPoints: points,
      internalSafe: bundle.internalSafe,
      sourceSubColumn: item.sourceSubColumn,
      targetSubColumn: item.targetSubColumn,
      subColumnGap: kind === "subcolumn",
      bidirectional: bundle.bidirectional,
      hasForward: item.hasForward,
      hasReverse: item.hasReverse,
      busClusterSize,
    });
  }

  const placed: { x: number; y: number; w: number; h: number }[] = [];
  const orderedPlans = [...plans].sort((a, b) => {
    const rank = (kind: EdgeKind) => (kind === "corridor" ? 0 : kind === "forward" || kind === "subcolumn" ? 1 : 2);
    return rank(a.kind) - rank(b.kind) || a.index - b.index;
  });
  for (const plan of orderedPlans) {
    if (plan.labelSuppressed) continue;
    const shifts = [0, 24, -24, 48, -48, 72, -72];
    let chosenY = plan.labelY;
    let bestOverlap = Number.POSITIVE_INFINITY;
    for (const shift of shifts) {
      const y = Math.min(plan.labelMaxY, Math.max(plan.labelMinY, plan.labelY + shift));
      const overlapCount = placed.filter(
        (box) =>
          Math.abs(box.x - plan.labelX) < (box.w + plan.labelWidth) / 2 + LABEL_MARGIN &&
          Math.abs(box.y - y) < (box.h + LABEL_HEIGHT) / 2 + LABEL_MARGIN,
      ).length;
      if (overlapCount === 0) {
        chosenY = y;
        bestOverlap = 0;
        break;
      }
      if (overlapCount < bestOverlap) {
        bestOverlap = overlapCount;
        chosenY = y;
      }
    }
    plan.labelY = chosenY;
    if (plan.kind !== "corridor" && plan.trunkX === undefined && plan.pathTotal > 0) {
      const distanceFromStart = Math.abs(chosenY - plan.pathStartY);
      plan.labelFraction = 2 * ((plan.pathH1 + distanceFromStart) / plan.pathTotal) - 1;
    }
    placed.push({ x: plan.labelX, y: plan.labelY, w: plan.labelWidth, h: LABEL_HEIGHT });
  }

  const buses: RoutedBus[] = busPlans.map((plan) => ({
    id: plan.id,
    direction: plan.direction,
    busClass: plan.busClass,
    trunkX: plan.trunkX,
    y1: plan.y1,
    y2: plan.y2,
    sourceKey: plan.sourceKey,
    targetGroupKey: plan.targetGroupKey,
    branchKeys: plan.branchKeys,
    representativeKey: plan.representativeKey,
    junctionPoints: plan.junctionPoints,
    attack: plan.attack,
    crossTB: plan.crossTB,
    risk: plan.risk,
    stroke: plan.stroke,
    strokeWidth: plan.strokeWidth,
    gapLeft: plan.gapLeft,
    gapRight: plan.gapRight,
    trunkPoints: plan.trunkPoints,
    trunkPath: plan.trunkPath,
  }));

  return { edges: plans.sort((a, b) => a.index - b.index), buses };
}

