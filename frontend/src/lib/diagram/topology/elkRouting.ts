import type { ElkEdgeSection, ElkExtendedEdge, ElkNode } from "elkjs/lib/elk-api";

import type { DiagramLayout, DiagramNodeBox } from "../layout";
import type { RoutedEdge } from "../routing";
import type { RoutedTopologyDiagram } from "../topologyRouting";
import type { FlowBundle } from "../topologyFlows";
import { DIAGRAM_COLORS, DIAGRAM_METRICS, MIN_TOPOLOGY_LABEL_WIDTH, estimateLabelWidth, type DiagramMetrics } from "../themeTokens";
import { elkEdgeId } from "./elkLayout";

const MIN_ARROW_STEM = 16;
const LABEL_HEIGHT = 18;
const LABEL_MARGIN = 4;

function fmt(value: number): string {
  return String(Math.round(value * 100) / 100);
}

function distance(a: [number, number], b: [number, number]): number {
  return Math.hypot(a[0] - b[0], a[1] - b[1]);
}

export function cleanOrthogonalPoints(points: [number, number][]): [number, number][] {
  const deduped: [number, number][] = [];
  for (const point of points) {
    const last = deduped[deduped.length - 1];
    if (last && distance(last, point) < 0.01) continue;
    deduped.push([point[0], point[1]]);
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

export function pointsToRoundedPath(points: [number, number][], radius: number = 6): string {
  const cleaned = cleanOrthogonalPoints(points);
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

export function elkSectionsToPoints(
  sections: ElkEdgeSection[] | undefined,
  offsetX: number = 0,
  offsetY: number = 0,
): [number, number][] {
  const points: [number, number][] = [];
  for (const section of sections ?? []) {
    points.push([section.startPoint.x + offsetX, section.startPoint.y + offsetY]);
    for (const bend of section.bendPoints ?? []) {
      points.push([bend.x + offsetX, bend.y + offsetY]);
    }
    points.push([section.endPoint.x + offsetX, section.endPoint.y + offsetY]);
  }
  return cleanOrthogonalPoints(points);
}

export function elkSectionsToRoundedPath(
  sections: ElkEdgeSection[] | undefined,
  radius: number = 6,
  offsetX: number = 0,
  offsetY: number = 0,
): string {
  return pointsToRoundedPath(elkSectionsToPoints(sections, offsetX, offsetY), radius);
}

function enforceEndStem(result: [number, number][], minStem: number): void {
  const count = result.length;
  if (count < 3) return;
  const end = result[count - 1];
  const prev = result[count - 2];
  const dx = end[0] - prev[0];
  const dy = end[1] - prev[1];
  if (Math.hypot(dx, dy) >= minStem) return;
  const horizontal = Math.abs(dy) < 0.5 && Math.abs(dx) >= 0.5;
  const vertical = Math.abs(dx) < 0.5 && Math.abs(dy) >= 0.5;
  if (!horizontal && !vertical) return;
  if (horizontal) {
    const sign = Math.sign(dx) || 1;
    const newX = end[0] - sign * minStem;
    if (count === 3) {
      const start = result[0];
      if (sign > 0 ? start[0] <= newX : start[0] >= newX) {
        result.splice(1, 0, [newX, start[1]]);
        result[2][0] = newX;
      }
      return;
    }
    const anchor = result[count - 4];
    if (sign > 0 ? anchor[0] <= newX : anchor[0] >= newX) {
      result[count - 2][0] = newX;
      result[count - 3][0] = newX;
    }
  } else {
    const sign = Math.sign(dy) || 1;
    const newY = end[1] - sign * minStem;
    if (count === 3) {
      const start = result[0];
      if (sign > 0 ? start[1] <= newY : start[1] >= newY) {
        result.splice(1, 0, [start[0], newY]);
        result[2][1] = newY;
      }
      return;
    }
    const anchor = result[count - 4];
    if (sign > 0 ? anchor[1] <= newY : anchor[1] >= newY) {
      result[count - 2][1] = newY;
      result[count - 3][1] = newY;
    }
  }
}

function enforceStartStem(result: [number, number][], minStem: number): void {
  const count = result.length;
  if (count < 4) return;
  const start = result[0];
  const next = result[1];
  const dx = next[0] - start[0];
  const dy = next[1] - start[1];
  if (Math.hypot(dx, dy) >= minStem) return;
  const horizontal = Math.abs(dy) < 0.5 && Math.abs(dx) >= 0.5;
  const vertical = Math.abs(dx) < 0.5 && Math.abs(dy) >= 0.5;
  if (!horizontal && !vertical) return;
  if (horizontal) {
    const sign = Math.sign(dx) || 1;
    const newX = start[0] + sign * minStem;
    const anchor = result[3];
    if (sign > 0 ? anchor[0] >= newX : anchor[0] <= newX) {
      result[1][0] = newX;
      result[2][0] = newX;
    }
  } else {
    const sign = Math.sign(dy) || 1;
    const newY = start[1] + sign * minStem;
    const anchor = result[3];
    if (sign > 0 ? anchor[1] >= newY : anchor[1] <= newY) {
      result[1][1] = newY;
      result[2][1] = newY;
    }
  }
}

export interface ArrowStemOptions {
  start?: boolean;
  end?: boolean;
}

export function enforceMinArrowStem(
  points: [number, number][],
  minStem: number = MIN_ARROW_STEM,
  options: ArrowStemOptions = {},
): [number, number][] {
  const cleaned = cleanOrthogonalPoints(points);
  if (cleaned.length < 2) return cleaned;
  const result = cleaned.map((point) => [point[0], point[1]] as [number, number]);
  const enforceStart = options.start ?? true;
  const enforceEnd = options.end ?? true;
  if (enforceEnd) enforceEndStem(result, minStem);
  if (enforceStart) enforceStartStem(result, minStem);
  return cleanOrthogonalPoints(result);
}

function baseStroke(bundle: FlowBundle): string {
  if (bundle.attack) return DIAGRAM_COLORS.edgeAttack;
  return bundle.crossesTrustBoundary ? DIAGRAM_COLORS.edgeCross : DIAGRAM_COLORS.edgeInternal;
}

function baseStrokeWidth(bundle: FlowBundle): number {
  if (bundle.attack) return 2.2;
  if (bundle.crossesTrustBoundary) return 2.0;
  if (bundle.hasRiskOrWeak) return 1.9;
  if (bundle.internalSafe) return 1.5;
  return 1.6;
}

function edgeKindFor(
  source: DiagramNodeBox,
  target: DiagramNodeBox,
  sourceColumn: number,
  targetColumn: number,
): RoutedEdge["kind"] {
  if (targetColumn === sourceColumn + 1) return "forward";
  if (targetColumn === sourceColumn) {
    return Math.abs(source.x - target.x) > 1 ? "subcolumn" : "same";
  }
  return "corridor";
}

function rectsOverlap(
  ax: number,
  ay: number,
  aw: number,
  ah: number,
  bx: number,
  by: number,
  bw: number,
  bh: number,
  margin: number = 0,
): boolean {
  return ax < bx + bw + margin && ax + aw > bx - margin && ay < by + bh + margin && ay + ah > by - margin;
}

interface LabelCandidate {
  x: number;
  y: number;
  width: number;
  maxWidth: number;
  suppressed: boolean;
  placement: RoutedEdge["labelPlacement"];
  score: number;
}

function nodeOverlapCount(x: number, y: number, width: number, nodes: DiagramNodeBox[], margin: number): number {
  let count = 0;
  for (const node of nodes) {
    if (rectsOverlap(x - width / 2, y - LABEL_HEIGHT / 2, width, LABEL_HEIGHT, node.x, node.y, node.width, node.height, margin)) {
      count += 1;
    }
  }
  return count;
}

function labelOverlapCount(
  x: number,
  y: number,
  width: number,
  placed: { x: number; y: number; width: number }[],
  margin: number,
): number {
  let count = 0;
  for (const label of placed) {
    if (rectsOverlap(x - width / 2, y - LABEL_HEIGHT / 2, width, LABEL_HEIGHT, label.x - label.width / 2, label.y - LABEL_HEIGHT / 2, label.width, LABEL_HEIGHT, margin)) {
      count += 1;
    }
  }
  return count;
}

export function placeLabelsForEdges(
  edges: RoutedEdge[],
  layout: DiagramLayout,
  metrics: DiagramMetrics = DIAGRAM_METRICS,
): void {
  const nodes = [...layout.positions.values()];
  const badgeReserve = metrics.RISK_BADGE_WIDTH + metrics.RISK_BADGE_GAP;
  const placed: { x: number; y: number; width: number }[] = [];
  const ordered = [...edges].sort((a, b) => {
    const rank = (edge: RoutedEdge) => (edge.kind === "corridor" ? 0 : edge.kind === "forward" || edge.kind === "subcolumn" ? 1 : 2);
    return rank(a) - rank(b) || a.index - b.index;
  });
  const horizontalOffsets = [0, -22, 22, -44, 44, -66, 66, -88, 88, -110, 110, -132, 132, -154, 154];

  for (const edge of ordered) {
    const points = edge.pathPoints ?? edge.points;
    const desired = estimateLabelWidth(edge.label);
    const hasRisk = (edge.bundle?.riskCount ?? 0) > 0;
    const badgeExtra = hasRisk ? badgeReserve : 0;
    const horizontal: { x1: number; x2: number; y: number; length: number }[] = [];
    const vertical: { y1: number; y2: number; x: number; length: number }[] = [];
    for (let index = 0; index < points.length - 1; index += 1) {
      const [x1, y1] = points[index];
      const [x2, y2] = points[index + 1];
      if (Math.abs(y1 - y2) < 0.5 && Math.abs(x1 - x2) > 1) {
        horizontal.push({ x1: Math.min(x1, x2), x2: Math.max(x1, x2), y: y1, length: Math.abs(x2 - x1) });
      } else if (Math.abs(x1 - x2) < 0.5 && Math.abs(y1 - y2) > 1) {
        vertical.push({ y1: Math.min(y1, y2), y2: Math.max(y1, y2), x: x1, length: Math.abs(y2 - y1) });
      }
    }

    const sourceZone = layout.zoneBoxes.find((box) => box.zone === edge.source.zone);
    const targetZone = layout.zoneBoxes.find((box) => box.zone === edge.target.zone);
    const gapCenter =
      edge.kind === "forward" && sourceZone && targetZone
        ? (sourceZone.x + sourceZone.width + targetZone.x) / 2
        : undefined;

    const candidates: LabelCandidate[] = [];
    for (const segment of horizontal) {
      const maxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, Math.min(220, segment.length - 16 - badgeReserve));
      const width = Math.min(desired, maxWidth);
      const suppressed = segment.length < Math.max(80, desired + 16);
      const groupWidth = width + badgeExtra;
      const xs: number[] = [];
      if (gapCenter !== undefined && gapCenter > segment.x1 && gapCenter < segment.x2) xs.push(gapCenter);
      xs.push((segment.x1 + segment.x2) / 2);
      xs.push(segment.x1 + segment.length * 0.25);
      xs.push(segment.x1 + segment.length * 0.75);
      xs.push(segment.x1 + groupWidth / 2 + 4);
      xs.push(segment.x2 - groupWidth / 2 - 4);
      for (const yOffset of horizontalOffsets) {
        const y = segment.y + yOffset;
        for (const x of xs) {
          if (x < segment.x1 - 1 || x > segment.x2 + 1) continue;
          const groupCenterX = edge.kind === "same" ? x + badgeExtra / 2 : x;
          const left = groupCenterX - groupWidth / 2;
          const right = groupCenterX + groupWidth / 2;
          if (yOffset === 0 && (left < segment.x1 + 2 || right > segment.x2 - 2)) continue;
          const nodeOverlaps = nodeOverlapCount(groupCenterX, y, groupWidth, nodes, LABEL_MARGIN);
          const labelOverlaps = labelOverlapCount(groupCenterX, y, groupWidth, placed, LABEL_MARGIN);
          const nearestNodeDistance = Math.min(
            ...nodes.map((node) => {
              const dx = Math.max(node.x - (groupCenterX + groupWidth / 2), 0, groupCenterX - groupWidth / 2 - (node.x + node.width));
              const dy = Math.max(node.y - (y + LABEL_HEIGHT / 2), 0, y - LABEL_HEIGHT / 2 - (node.y + node.height));
              return Math.hypot(dx, dy);
            }),
          );
          const score =
            nodeOverlaps * 100000 +
            labelOverlaps * 10000 +
            (nearestNodeDistance < 24 ? (24 - nearestNodeDistance) * 100 : 0) +
            Math.abs(yOffset) * 2 -
            Math.min(segment.length, 600) -
            (gapCenter !== undefined && Math.abs(x - gapCenter) < 1 ? 500 : 0);
          candidates.push({ x, y, width, maxWidth, suppressed, placement: suppressed ? "suppressed" : "gap", score });
        }
      }
    }
    if (candidates.length === 0) {
      for (const segment of vertical) {
        const maxWidth = Math.max(MIN_TOPOLOGY_LABEL_WIDTH, Math.min(220, segment.length - 16 - badgeReserve));
        const width = Math.min(desired, maxWidth);
        const groupWidth = width + badgeExtra;
        const yPositions = [
          (segment.y1 + segment.y2) / 2,
          segment.y1 + 12,
          segment.y2 - 12,
          segment.y1 + 24,
          segment.y2 - 24,
        ];
        const xOffsets = [0, -(groupWidth / 2 + 6), groupWidth / 2 + 6, -(groupWidth + 8), groupWidth + 8];
        for (const y of yPositions) {
          for (const dx of xOffsets) {
            const x = segment.x + dx;
            const groupCenterX = edge.kind === "same" ? x + badgeExtra / 2 : x;
            const nodeOverlaps = nodeOverlapCount(groupCenterX, y, groupWidth, nodes, LABEL_MARGIN);
            const labelOverlaps = labelOverlapCount(groupCenterX, y, groupWidth, placed, LABEL_MARGIN);
            candidates.push({
              x,
              y,
              width,
              maxWidth,
              suppressed: true,
              placement: "suppressed",
              score: nodeOverlaps * 100000 + labelOverlaps * 10000 + Math.abs(dx) * 2 - segment.length,
            });
          }
        }
      }
    }
    if (candidates.length === 0) {
      const [x, y] = points[Math.floor(points.length / 2)] ?? [edge.labelX, edge.labelY];
      const width = Math.min(desired, 220);
      candidates.push({ x, y, width, maxWidth: width, suppressed: true, placement: "suppressed", score: 0 });
    }
    candidates.sort((a, b) => a.score - b.score);
    const chosen = candidates[0];
    edge.labelX = chosen.x;
    edge.labelY = chosen.y;
    edge.labelWidth = chosen.width;
    edge.labelMaxWidth = chosen.maxWidth;
    edge.labelMinY = chosen.y;
    edge.labelMaxY = chosen.y;
    edge.labelSuppressed = chosen.suppressed;
    edge.labelPlacement = chosen.placement;
    placed.push({
      x: edge.kind === "same" ? chosen.x + badgeExtra / 2 : chosen.x,
      y: chosen.y,
      width: chosen.width + badgeExtra,
    });
  }
}

export function routeElkDiagram(
  root: ElkNode,
  layout: DiagramLayout,
  bundles: FlowBundle[],
  metrics: DiagramMetrics = DIAGRAM_METRICS,
): RoutedTopologyDiagram {
  const containerOffsets = new Map<string, { x: number; y: number }>();
  for (const zoneNode of root.children ?? []) {
    containerOffsets.set(zoneNode.id, { x: zoneNode.x ?? 0, y: zoneNode.y ?? 0 });
  }
  const elkEdges = new Map<string, ElkExtendedEdge>();
  for (const edge of root.edges ?? []) {
    elkEdges.set(edge.id, edge);
  }
  const edges: RoutedEdge[] = [];
  for (const [index, bundle] of bundles.entries()) {
    const source = layout.positions.get(bundle.sourceKey);
    const target = layout.positions.get(bundle.targetKey);
    if (!source || !target) continue;
    const elkEdge = elkEdges.get(elkEdgeId(bundle.key));
    if (!elkEdge) continue;
    const container = (elkEdge as ElkExtendedEdge & { container?: string }).container;
    const offset = container ? containerOffsets.get(container) ?? { x: 0, y: 0 } : { x: 0, y: 0 };
    const rawPoints = elkSectionsToPoints(elkEdge.sections, offset.x, offset.y);
    if (rawPoints.length < 2) continue;
    const points = enforceMinArrowStem(rawPoints, MIN_ARROW_STEM, {
      start: bundle.reverseFlows.length > 0,
      end: bundle.forwardFlows.length > 0,
    });
    const roundedPath = pointsToRoundedPath(points, 6);
    const sourceColumn = layout.zoneColumn.get(source.zone) ?? 0;
    const targetColumn = layout.zoneColumn.get(target.zone) ?? 0;
    const kind = edgeKindFor(source, target, sourceColumn, targetColumn);
    const start = points[0];
    const end = points[points.length - 1];
    const exitX = Math.min(1, Math.max(0, (start[0] - source.x) / source.width));
    const exitY = Math.min(1, Math.max(0, (start[1] - source.y) / source.height));
    const entryX = Math.min(1, Math.max(0, (end[0] - target.x) / target.width));
    const entryY = Math.min(1, Math.max(0, (end[1] - target.y) / target.height));
    const pathTotal = points.reduce((sum, point, pointIndex) => {
      if (pointIndex === 0) return 0;
      return sum + distance(points[pointIndex - 1], point);
    }, 0);
    const firstSegment = distance(points[0], points[1]);
    const label = bundle.label;
    edges.push({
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
      exitY,
      entryX,
      entryY,
      points,
      labelX: (start[0] + end[0]) / 2,
      labelY: (start[1] + end[1]) / 2,
      labelWidth: estimateLabelWidth(label),
      labelMaxWidth: 220,
      labelMinY: (start[1] + end[1]) / 2,
      labelMaxY: (start[1] + end[1]) / 2,
      labelFraction: 0,
      pathH1: firstSegment,
      pathTotal,
      pathStartY: start[1],
      bundle,
      bundleKey: bundle.key,
      flowKeys: bundle.flowKeys,
      markerEnd: bundle.forwardFlows.length > 0,
      markerStart: bundle.reverseFlows.length > 0,
      roundedPath,
      haloPath: roundedPath,
      pathPoints: points,
      internalSafe: bundle.internalSafe,
      sourceSubColumn: source.subColumn,
      targetSubColumn: target.subColumn,
      subColumnGap: kind === "subcolumn",
      bidirectional: bundle.bidirectional,
      hasForward: bundle.forwardFlows.length > 0,
      hasReverse: bundle.reverseFlows.length > 0,
      busRole: "single",
    });
  }
  placeLabelsForEdges(edges, layout, metrics);
  return { edges: edges.sort((a, b) => a.index - b.index), buses: [] };
}
