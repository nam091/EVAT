import type { Flow } from "../types";
import { protocolFromFlowKey } from "./helpers";
import type { FlowBundle } from "./topologyFlows";
import type { DiagramLayout, DiagramNodeBox } from "./layout";
import { DIAGRAM_COLORS, DIAGRAM_METRICS, MIN_TOPOLOGY_LABEL_WIDTH, estimateLabelWidth, type DiagramMetrics } from "./themeTokens";

export type EdgeKind = "forward" | "same" | "corridor" | "subcolumn";

export interface RoutedEdge {
  flow: Flow;
  index: number;
  kind: EdgeKind;
  sourceKey: string;
  targetKey: string;
  sourceColumn: number;
  targetColumn: number;
  source: DiagramNodeBox;
  target: DiagramNodeBox;
  label: string;
  stroke: string;
  strokeWidth: string;
  exitX: number;
  exitY: number;
  entryX: number;
  entryY: number;
  points: [number, number][];
  labelX: number;
  labelY: number;
  labelWidth: number;
  labelMaxWidth: number;
  labelMinY: number;
  labelMaxY: number;
  labelFraction: number;
  pathH1: number;
  pathTotal: number;
  pathStartY: number;
  laneX?: number;
  side?: "left" | "right";
  trunkX?: number;
  bundle?: FlowBundle;
  bundleKey?: string;
  flowKeys?: string[];
  labelSuppressed?: boolean;
  labelPlacement?: "gap" | "branch" | "trunk" | "suppressed";
  busId?: string;
  busClass?: "normal" | "risk";
  busRole?: "branch" | "single";
  busDirection?: "fanout" | "fanin";
  busTrunkX?: number;
  busTrunkY1?: number;
  busTrunkY2?: number;
  junctionPoints?: [number, number][];
  markerEnd?: boolean;
  markerStart?: boolean;
  roundedPath?: string;
  haloPath?: string;
  pathPoints?: [number, number][];
  internalSafe?: boolean;
  dimmedInternal?: boolean;
  sourceSubColumn?: number;
  targetSubColumn?: number;
  subColumnGap?: boolean;
  bidirectional?: boolean;
  hasForward?: boolean;
  hasReverse?: boolean;
  busClusterSize?: number;
}

export interface RoutedDiagram {
  edges: RoutedEdge[];
}

interface RouteItem {
  flow: Flow;
  index: number;
  source: DiagramNodeBox;
  target: DiagramNodeBox;
  sourceColumn: number;
  targetColumn: number;
  kind: EdgeKind;
}

interface PortRequest {
  flowKey: string;
  role: "exit" | "entry";
  otherCenterY: number;
  index: number;
}

function centerY(node: DiagramNodeBox): number {
  return node.y + node.height / 2;
}

function portFractions(count: number, height: number, portMinGap: number): number[] {
  if (count <= 1) return [0.5];
  const span = Math.min(0.84, Math.max(0.36, ((count - 1) * portMinGap) / height));
  return Array.from({ length: count }, (_, index) => 0.5 - span / 2 + (span * index) / (count - 1));
}

export function routeDiagram(layout: DiagramLayout, metrics: DiagramMetrics = DIAGRAM_METRICS): RoutedDiagram {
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

  const zoneBox = (zone: string) => layout.zoneBoxes.find((box) => box.zone === zone);
  const items: RouteItem[] = [];
  for (const [index, flow] of layout.drawableFlows.entries()) {
    const source = layout.positions.get(flow.source_asset_key);
    const target = layout.positions.get(flow.target_asset_key);
    if (!source || !target) continue;
    const sourceColumn = layout.zoneColumn.get(source.zone) ?? 0;
    const targetColumn = layout.zoneColumn.get(target.zone) ?? 0;
    const kind: EdgeKind =
      targetColumn === sourceColumn + 1 ? "forward" : targetColumn === sourceColumn ? "same" : "corridor";
    items.push({ flow, index, source, target, sourceColumn, targetColumn, kind });
  }

  const forwardLabelsByGap = new Map<number, number[]>();
  for (const item of items) {
    if (item.kind !== "forward") continue;
    const labelY = (centerY(item.source) + centerY(item.target)) / 2;
    const list = forwardLabelsByGap.get(item.sourceColumn) ?? [];
    list.push(labelY);
    forwardLabelsByGap.set(item.sourceColumn, list);
  }

  const sameLanePlan = new Map<string, { side: "left" | "right"; laneX: number; laneIndex: number }>();
  const sameLabelsByGap = new Map<number, number[]>();
  const sameByColumn = new Map<number, RouteItem[]>();
  for (const item of items) {
    if (item.kind !== "same") continue;
    const list = sameByColumn.get(item.sourceColumn) ?? [];
    list.push(item);
    sameByColumn.set(item.sourceColumn, list);
  }
  for (const [columnIndex, columnFlows] of sameByColumn) {
    const frameX = layout.zoneBoxes[columnIndex]?.x ?? 0;
    const sorted = [...columnFlows].sort((a, b) => {
      const distanceA = Math.abs(centerY(a.source) - centerY(a.target));
      const distanceB = Math.abs(centerY(b.source) - centerY(b.target));
      return distanceA - distanceB;
    });
    const sideCounts = { left: 0, right: 0 };
    for (const item of sorted) {
      const labelY = (centerY(item.source) + centerY(item.target)) / 2;
      const candidates: ("left" | "right")[] = ["right", "left"];
      const sideScore = (side: "left" | "right") => {
        const gapIndex = side === "right" ? columnIndex : columnIndex - 1;
        const cross = forwardLabelsByGap.get(gapIndex) ?? [];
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
          ? frameX + COL_W + SAME_LANE_OFFSET + laneIndex * SAME_LANE_STEP
          : frameX - SAME_LANE_OFFSET - laneIndex * SAME_LANE_STEP;
      sameLanePlan.set(item.flow.flow_key, { side, laneX, laneIndex });
      const gapIndex = side === "right" ? columnIndex : columnIndex - 1;
      const list = sameLabelsByGap.get(gapIndex) ?? [];
      list.push(labelY);
      sameLabelsByGap.set(gapIndex, list);
    }
  }

  const forwardGroups = new Map<string, RouteItem[]>();
  for (const item of items) {
    if (item.kind !== "forward") continue;
    const key = `${item.source.assetKey}:${item.targetColumn}`;
    const list = forwardGroups.get(key) ?? [];
    list.push(item);
    forwardGroups.set(key, list);
  }
  const fanoutGroups = new Map<string, { trunkX: number }>();
  for (const [key, group] of forwardGroups) {
    if (group.length <= 6) continue;
    const sourceZoneBox = zoneBox(group[0].source.zone);
    const targetZoneBox = zoneBox(group[0].target.zone);
    if (!sourceZoneBox || !targetZoneBox) continue;
    const gapLeft = sourceZoneBox.x + sourceZoneBox.width;
    const gapRight = targetZoneBox.x;
    fanoutGroups.set(key, { trunkX: gapLeft + Math.min(24, Math.max(12, (gapRight - gapLeft) * 0.2)) });
  }

  const portRequests = new Map<string, PortRequest[]>();
  const addPortRequest = (assetKey: string, side: "left" | "right", request: PortRequest) => {
    const key = `${assetKey}:${side}`;
    const list = portRequests.get(key) ?? [];
    list.push(request);
    portRequests.set(key, list);
  };
  for (const item of items) {
    const lane = item.kind === "same" ? sameLanePlan.get(item.flow.flow_key) : undefined;
    const fanout = item.kind === "forward" ? fanoutGroups.get(`${item.source.assetKey}:${item.targetColumn}`) : undefined;
    const sourceSide: "left" | "right" = item.kind === "same" ? lane?.side ?? "right" : "right";
    const targetSide: "left" | "right" = item.kind === "forward" ? "left" : item.kind === "same" ? lane?.side ?? "right" : "right";
    if (!fanout) {
      addPortRequest(item.source.assetKey, sourceSide, {
        flowKey: item.flow.flow_key,
        role: "exit",
        otherCenterY: centerY(item.target),
        index: item.index,
      });
    }
    addPortRequest(item.target.assetKey, targetSide, {
      flowKey: item.flow.flow_key,
      role: "entry",
      otherCenterY: centerY(item.source),
      index: item.index,
    });
  }
  const exitFractions = new Map<string, number>();
  const entryFractions = new Map<string, number>();
  for (const [key, requests] of portRequests) {
    const [assetKey] = key.split(":");
    const node = layout.positions.get(assetKey);
    if (!node) continue;
    const sorted = [...requests].sort(
      (a, b) => a.otherCenterY - b.otherCenterY || a.index - b.index || a.role.localeCompare(b.role),
    );
    const fractions = portFractions(sorted.length, node.height, PORT_MIN_GAP);
    sorted.forEach((request, index) => {
      if (request.role === "exit") exitFractions.set(request.flowKey, fractions[index]);
      else entryFractions.set(request.flowKey, fractions[index]);
    });
  }
  for (const group of forwardGroups.values()) {
    if (!fanoutGroups.has(`${group[0].source.assetKey}:${group[0].targetColumn}`)) continue;
    for (const item of group) exitFractions.set(item.flow.flow_key, 0.5);
  }

  const plans: RoutedEdge[] = [];
  for (const item of items) {
    const { flow, index, source, target, sourceColumn, targetColumn, kind } = item;
    const protocol = protocolFromFlowKey(flow.flow_key);
    const label = `${protocol} · ${flow.auth_mode}`;
    const stroke = flow.crosses_trust_boundary ? DIAGRAM_COLORS.edgeCross : DIAGRAM_COLORS.edgeInternal;
    const strokeWidth = flow.crosses_trust_boundary ? "1.75" : "1.5";
    const exitFraction = exitFractions.get(flow.flow_key) ?? 0.5;
    const entryFraction = entryFractions.get(flow.flow_key) ?? 0.5;
    let exitX = 1;
    let entryX = 0;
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

    if (kind === "forward") {
      const sourceZoneBox = zoneBox(source.zone);
      const targetZoneBox = zoneBox(target.zone);
      if (!sourceZoneBox || !targetZoneBox) continue;
      const gapLeft = sourceZoneBox.x + sourceZoneBox.width;
      const gapRight = targetZoneBox.x;
      const gapMidX = (gapLeft + gapRight) / 2;
      const fanout = fanoutGroups.get(`${source.assetKey}:${targetColumn}`);
      const sy = source.y + source.height * exitFraction;
      const ty = target.y + target.height * entryFraction;
      labelX = gapMidX;
      labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, ZONE_GAP - 2 * LABEL_GAP_MARGIN - badgeReserve);
      labelWidth = Math.min(estimateLabelWidth(label), labelMaxWidth);
      if (fanout) {
        trunkX = fanout.trunkX;
        labelY = ty;
        const h1 = Math.abs(trunkX - (source.x + source.width));
        const h2 = Math.abs(target.x - trunkX);
        const vertical = Math.abs(ty - sy);
        pathH1 = h1;
        pathTotal = h1 + vertical + h2;
        pathStartY = sy;
        labelMinY = ty;
        labelMaxY = ty;
        const labelDistance = h1 + vertical + Math.abs(gapMidX - trunkX);
        labelFraction = pathTotal > 0 ? 2 * (labelDistance / pathTotal) - 1 : 0;
      } else {
        labelY = (sy + ty) / 2;
        const h1 = Math.abs(gapMidX - (source.x + source.width));
        const h2 = Math.abs(target.x - gapMidX);
        const vertical = Math.abs(ty - sy);
        pathH1 = h1;
        pathTotal = h1 + vertical + h2;
        pathStartY = sy;
        labelMinY = vertical >= 24 ? Math.min(sy, ty) + 12 : labelY;
        labelMaxY = vertical >= 24 ? Math.max(sy, ty) - 12 : labelY;
        labelFraction = pathTotal > 0 ? 2 * ((h1 + vertical / 2) / pathTotal) - 1 : 0;
      }
      exitX = 1;
      entryX = 0;
    } else if (kind === "same") {
      const lane = sameLanePlan.get(flow.flow_key);
      if (!lane) continue;
      laneX = lane.laneX;
      side = lane.side;
      const gapIndex = lane.side === "right" ? sourceColumn : sourceColumn - 1;
      let gapLeft: number;
      let gapRight: number;
      if (gapIndex < 0) {
        gapLeft = 0;
        gapRight = layout.zoneBoxes[0]?.x ?? ZONE_GAP;
      } else if (gapIndex + 1 >= layout.zoneBoxes.length) {
        gapLeft = (layout.zoneBoxes[gapIndex]?.x ?? 0) + COL_W;
        gapRight = layout.width;
      } else {
        gapLeft = layout.zoneBoxes[gapIndex].x + COL_W;
        gapRight = layout.zoneBoxes[gapIndex + 1].x;
      }
      const exitY = source.y + source.height * exitFraction;
      const entryY = target.y + target.height * entryFraction;
      const sourceSideX = lane.side === "right" ? source.x + source.width : source.x;
      const targetSideX = lane.side === "right" ? target.x + target.width : target.x;
      const h1 = Math.abs(lane.laneX - sourceSideX);
      const vertical = Math.abs(entryY - exitY);
      const h2 = Math.abs(lane.laneX - targetSideX);
      pathH1 = h1;
      pathTotal = h1 + vertical + h2;
      pathStartY = exitY;
      labelX = lane.laneX;
      labelY = (exitY + entryY) / 2;
      const badgeDistance = lane.side === "right" ? gapRight - lane.laneX : lane.laneX - gapLeft;
      labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, 2 * (badgeDistance - badgeReserve));
      labelWidth = Math.min(estimateLabelWidth(label), labelMaxWidth);
      labelMinY = vertical >= 24 ? Math.min(exitY, entryY) + 12 : labelY;
      labelMaxY = vertical >= 24 ? Math.max(exitY, entryY) - 12 : labelY;
      labelFraction = pathTotal > 0 ? 2 * ((h1 + vertical / 2) / pathTotal) - 1 : 0;
      exitX = lane.side === "right" ? 1 : 0;
      entryX = exitX;
      points = [
        [lane.laneX, exitY],
        [lane.laneX, entryY],
      ];
    } else {
      const lane = layout.corridorLaneByFlow.get(flow.flow_key) ?? 0;
      const laneY = TOP_CORRIDOR_BASE + lane * TOP_CORRIDOR_STEP;
      const sourceZoneBox = zoneBox(source.zone);
      const targetZoneBox = zoneBox(target.zone);
      if (!sourceZoneBox || !targetZoneBox) continue;
      const sourceLaneX = sourceZoneBox.x + COL_W + CROSS_LANE_OFFSET;
      const targetLaneX = targetZoneBox.x + COL_W + CROSS_LANE_OFFSET;
      const sourceY = source.y + source.height * exitFraction;
      const targetY = target.y + target.height * entryFraction;
      const sourceRight = source.x + source.width;
      const targetRight = target.x + target.width;
      const h1 = Math.abs(sourceLaneX - sourceRight);
      const v1 = Math.abs(sourceY - laneY);
      const h2 = Math.abs(targetLaneX - sourceLaneX);
      const v2 = Math.abs(targetY - laneY);
      const h3 = Math.abs(targetLaneX - targetRight);
      pathH1 = h1;
      pathTotal = h1 + v1 + h2 + v2 + h3;
      pathStartY = sourceY;
      labelX = (sourceLaneX + targetLaneX) / 2;
      labelY = laneY;
      labelMaxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, Math.min(220, Math.abs(targetLaneX - sourceLaneX) - 16 - badgeReserve));
      labelWidth = Math.min(estimateLabelWidth(label), labelMaxWidth);
      labelMinY = laneY;
      labelMaxY = laneY;
      labelFraction = pathTotal > 0 ? 2 * ((h1 + v1 + h2 / 2) / pathTotal) - 1 : 0;
      exitX = 1;
      entryX = 1;
      points = [
        [sourceLaneX, sourceY],
        [sourceLaneX, laneY],
        [targetLaneX, laneY],
        [targetLaneX, targetY],
      ];
    }

    plans.push({
      flow,
      index,
      kind,
      sourceKey: flow.source_asset_key,
      targetKey: flow.target_asset_key,
      sourceColumn,
      targetColumn,
      source,
      target,
      label,
      stroke,
      strokeWidth,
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
    });
  }

  const placed: { x: number; y: number; w: number; h: number }[] = [];
  const orderedPlans = [...plans].sort((a, b) => {
    const rank = (kind: EdgeKind) => (kind === "corridor" ? 0 : kind === "forward" ? 1 : 2);
    return rank(a.kind) - rank(b.kind) || a.index - b.index;
  });
  for (const plan of orderedPlans) {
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
      const distance = Math.abs(chosenY - plan.pathStartY);
      plan.labelFraction = 2 * ((plan.pathH1 + distance) / plan.pathTotal) - 1;
    }
    placed.push({ x: plan.labelX, y: plan.labelY, w: plan.labelWidth, h: LABEL_HEIGHT });
  }

  return { edges: plans };
}
