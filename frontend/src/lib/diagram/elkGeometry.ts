import { measureTextWidth } from "./text";

export interface GraphBoundsNode {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface GraphBoundsEdge {
  points: [number, number][];
  labelX?: number;
  labelY?: number;
  labelWidth?: number;
  labelHeight?: number;
}

export interface GraphBounds {
  minX: number;
  minY: number;
  maxX: number;
  maxY: number;
  width: number;
  height: number;
}

export interface GraphBoundsOptions {
  nodeMargin?: number;
  edgeMargin?: number;
  labelMargin?: number;
}

export interface FitToViewOptions {
  padding?: number;
  minAutoZoom?: number;
  maxAutoZoom?: number;
}

export interface FitToViewResult {
  scale: number;
  panX: number;
  panY: number;
  padding: number;
  bounds: GraphBounds;
  viewportWidth: number;
  viewportHeight: number;
}

export function computeGraphBounds(
  nodes: Iterable<GraphBoundsNode>,
  edges: Iterable<GraphBoundsEdge>,
  options: GraphBoundsOptions = {},
): GraphBounds {
  const nodeMargin = options.nodeMargin ?? 8;
  const edgeMargin = options.edgeMargin ?? 8;
  const labelMargin = options.labelMargin ?? 4;
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;

  const include = (x: number, y: number, width: number, height: number) => {
    minX = Math.min(minX, x);
    minY = Math.min(minY, y);
    maxX = Math.max(maxX, x + width);
    maxY = Math.max(maxY, y + height);
  };

  for (const node of nodes) {
    include(node.x - nodeMargin, node.y - nodeMargin, node.width + nodeMargin * 2, node.height + nodeMargin * 2);
  }
  for (const edge of edges) {
    for (const [x, y] of edge.points ?? []) {
      include(x - edgeMargin, y - edgeMargin, edgeMargin * 2, edgeMargin * 2);
    }
    if (
      Number.isFinite(edge.labelX) &&
      Number.isFinite(edge.labelY) &&
      Number.isFinite(edge.labelWidth) &&
      Number.isFinite(edge.labelHeight)
    ) {
      const width = edge.labelWidth as number;
      const height = edge.labelHeight as number;
      include(
        (edge.labelX as number) - width / 2 - labelMargin,
        (edge.labelY as number) - height / 2 - labelMargin,
        width + labelMargin * 2,
        height + labelMargin * 2,
      );
    }
  }

  if (!Number.isFinite(minX) || !Number.isFinite(minY) || !Number.isFinite(maxX) || !Number.isFinite(maxY)) {
    return { minX: 0, minY: 0, maxX: 0, maxY: 0, width: 0, height: 0 };
  }
  return { minX, minY, maxX, maxY, width: maxX - minX, height: maxY - minY };
}

export function fitToView(
  viewportWidth: number,
  viewportHeight: number,
  bounds: GraphBounds,
  options: FitToViewOptions = {},
): FitToViewResult {
  const padding = Math.max(12, options.padding ?? 20);
  const minAutoZoom = Math.max(0.01, options.minAutoZoom ?? 0.25);
  const maxAutoZoom = Math.max(minAutoZoom, options.maxAutoZoom ?? 1);
  const graphWidth = Math.max(bounds.width, 1);
  const graphHeight = Math.max(bounds.height, 1);
  const availableWidth = Math.max(1, viewportWidth - padding * 2);
  const availableHeight = Math.max(1, viewportHeight - padding * 2);
  const rawScale = Math.min(availableWidth / graphWidth, availableHeight / graphHeight, maxAutoZoom);
  const scale = Math.max(minAutoZoom, Math.floor(rawScale * 10000) / 10000);
  const scaledWidth = graphWidth * scale;
  const scaledHeight = graphHeight * scale;
  const panX = (viewportWidth - scaledWidth) / 2 - bounds.minX * scale;
  const panY = (viewportHeight - scaledHeight) / 2 - bounds.minY * scale;
  return { scale, panX, panY, padding, bounds, viewportWidth, viewportHeight };
}

export function fitGraphToView(
  viewportWidth: number,
  viewportHeight: number,
  nodes: Iterable<GraphBoundsNode>,
  edges: Iterable<GraphBoundsEdge>,
  options: FitToViewOptions & GraphBoundsOptions = {},
): FitToViewResult {
  const bounds = computeGraphBounds(nodes, edges, options);
  return fitToView(viewportWidth, viewportHeight, bounds, options);
}

export interface EdgeLabelNode {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface EdgeLabelEdge {
  key: string;
  label: string;
  points: [number, number][];
  labelWidth?: number;
  labelHeight?: number;
  status?: string;
  detected?: boolean;
  priority?: number;
}

export interface EdgeLabelPlacement {
  key: string;
  labelX: number;
  labelY: number;
  labelWidth: number;
  labelHeight: number;
}

export interface EdgeLabelFrame {
  x: number;
  y: number;
  width: number;
  height: number;
  headerHeight?: number;
}

export interface ResolveEdgeLabelOptions {
  labelHeight?: number;
  gap?: number;
  maxPerpendicularSteps?: number;
  maxDisplacement?: number;
  tSteps?: number;
  measureLabelWidth?: (label: string) => number;
  bounds?: Pick<GraphBounds, "minX" | "minY" | "maxX" | "maxY">;
  frames?: EdgeLabelFrame[];
  frameClearance?: number;
}

interface LabelCandidate {
  x: number;
  y: number;
  cost: number;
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
  margin: number,
): boolean {
  return ax < bx + bw + margin && ax + aw > bx - margin && ay < by + bh + margin && ay + ah > by - margin;
}

export function estimateLabelWidth(label: string): number {
  return measureTextWidth(label, 10.5, true) + 16;
}

function defaultMeasureLabelWidth(label: string): number {
  return Math.max(estimateLabelWidth(label), label.length * 6.2 + 18);
}

function edgePriority(edge: EdgeLabelEdge): number {
  if (typeof edge.priority === "number") return edge.priority;
  if (edge.status === "EXPLOITED") return 3;
  if (edge.status === "BLOCKED") return 2;
  if (edge.detected) return 1;
  return 0;
}

function polylineLength(points: [number, number][]): number {
  let total = 0;
  for (let index = 0; index < points.length - 1; index += 1) {
    total += Math.hypot(points[index + 1][0] - points[index][0], points[index + 1][1] - points[index][1]);
  }
  return total;
}

function generateCandidates(
  edge: EdgeLabelEdge,
  width: number,
  height: number,
  gap: number,
  tSteps: number,
  maxPerpendicularSteps: number,
  maxDisplacement: number,
  bounds?: ResolveEdgeLabelOptions["bounds"],
): LabelCandidate[] {
  const segments: {
    x1: number;
    y1: number;
    dx: number;
    dy: number;
    length: number;
    horizontal: boolean;
    vertical: boolean;
    index: number;
  }[] = [];
  for (let index = 0; index < edge.points.length - 1; index += 1) {
    const [x1, y1] = edge.points[index];
    const [x2, y2] = edge.points[index + 1];
    const dx = x2 - x1;
    const dy = y2 - y1;
    const length = Math.hypot(dx, dy);
    if (length < 0.5) continue;
    segments.push({
      x1,
      y1,
      dx,
      dy,
      length,
      horizontal: Math.abs(dy) < 0.5,
      vertical: Math.abs(dx) < 0.5,
      index,
    });
  }
  segments.sort((a, b) => {
    const aRank = a.horizontal ? 0 : a.vertical ? 1 : 2;
    const bRank = b.horizontal ? 0 : b.vertical ? 1 : 2;
    if (aRank !== bRank) return aRank - bRank;
    if (Math.abs(b.length - a.length) > 0.01) return b.length - a.length;
    return a.index - b.index;
  });

  const candidates: LabelCandidate[] = [];
  const addCandidate = (x: number, y: number, cost: number) => {
    let adjusted = cost;
    if (bounds) {
      const left = x - width / 2;
      const top = y - height / 2;
      if (
        left < bounds.minX + gap ||
        left + width > bounds.maxX - gap ||
        top < bounds.minY + gap ||
        top + height > bounds.maxY - gap
      ) {
        adjusted += 5000;
      }
    }
    candidates.push({ x, y, cost: adjusted });
  };

  for (let segmentIndex = 0; segmentIndex < segments.length; segmentIndex += 1) {
    const segment = segments[segmentIndex];
    const alongDimension = segment.horizontal ? width : segment.vertical ? height : Math.max(width, height);
    const halfSpan = Math.min(0.5, (alongDimension / 2 + gap) / segment.length);
    const minT = halfSpan < 0.5 ? halfSpan : 0.5;
    const maxT = halfSpan < 0.5 ? 1 - halfSpan : 0.5;
    const tValues: number[] = [];
    if (minT >= maxT - 1e-6) {
      tValues.push(0.5);
    } else {
      for (let step = 0; step < tSteps; step += 1) {
        tValues.push(minT + ((maxT - minT) * step) / Math.max(1, tSteps - 1));
      }
    }
    tValues.sort((a, b) => Math.abs(a - 0.5) - Math.abs(b - 0.5));

    const perpendicular = segment.horizontal
      ? { x: 0, y: 1 }
      : segment.vertical
        ? { x: 1, y: 0 }
        : { x: -segment.dy / segment.length, y: segment.dx / segment.length };
    const offsets: number[] = [0];
    const offsetLimit = Math.min(maxDisplacement, 80);
    const offsetStep = Math.max(4, Math.min(8, gap - 2));
    for (let step = 1; step <= maxPerpendicularSteps; step += 1) {
      const magnitude = offsetStep * step;
      if (magnitude > offsetLimit) break;
      offsets.push(magnitude, -magnitude);
    }

    for (const t of tValues) {
      const px = segment.x1 + segment.dx * t;
      const py = segment.y1 + segment.dy * t;
      for (const offset of offsets) {
        const x = px + perpendicular.x * offset;
        const y = py + perpendicular.y * offset;
        const orientationPenalty = segment.horizontal ? 0 : segment.vertical ? 40 : 80;
        const offSegment =
          segment.horizontal && (x - width / 2 < Math.min(segment.x1, segment.x1 + segment.dx) - 0.5 ||
            x + width / 2 > Math.max(segment.x1, segment.x1 + segment.dx) + 0.5)
            ? 200
            : segment.vertical && (y - height / 2 < Math.min(segment.y1, segment.y1 + segment.dy) - 0.5 ||
                y + height / 2 > Math.max(segment.y1, segment.y1 + segment.dy) + 0.5)
              ? 200
              : 0;
        const cost =
          segmentIndex * 1000 +
          Math.abs(offset) * 5 +
          (offset !== 0 ? 24 : 0) +
          Math.abs(t - 0.5) * segment.length * 0.5 +
          orientationPenalty +
          offSegment;
        addCandidate(x, y, cost);
      }
    }
  }

  if (candidates.length === 0) {
    const first = edge.points[0] ?? [0, 0];
    const last = edge.points[edge.points.length - 1] ?? first;
    addCandidate((first[0] + last[0]) / 2, (first[1] + last[1]) / 2, 0);
  }
  return candidates;
}

export function resolveEdgeLabelPositions(
  edges: EdgeLabelEdge[],
  nodes: EdgeLabelNode[],
  options: ResolveEdgeLabelOptions = {},
): EdgeLabelPlacement[] {
  const labelHeight = options.labelHeight ?? 20;
  const gap = Math.max(6, options.gap ?? 6);
  const tSteps = Math.max(3, options.tSteps ?? 11);
  const maxPerpendicularSteps = Math.max(1, options.maxPerpendicularSteps ?? 10);
  const maxDisplacement = Math.max(12, options.maxDisplacement ?? 48);
  const measure = options.measureLabelWidth ?? defaultMeasureLabelWidth;
  const bounds = options.bounds;
  const frames = options.frames ?? [];
  const frameClearance = Math.max(gap, options.frameClearance ?? 10);
  const nodeRects = nodes.map((node) => ({ x: node.x, y: node.y, width: node.width, height: node.height }));
  const placements: EdgeLabelPlacement[] = new Array(edges.length);

  type Evaluated = LabelCandidate & { baseCost: number; nodeOverlaps: number; labelOverlaps: number; frameOverlaps: number };
  type PlacedRecord = { index: number; x: number; y: number; width: number; height: number; baseCost: number };

  const order = edges
    .map((edge, index) => ({ edge, index, length: polylineLength(edge.points), priority: edgePriority(edge) }))
    .sort((a, b) => {
      if (b.priority !== a.priority) return b.priority - a.priority;
      if (Math.abs(a.length - b.length) > 0.01) return a.length - b.length;
      return a.index - b.index;
    });
  const internalFramesByEdge = new Map<number, Set<EdgeLabelFrame>>();
  edges.forEach((edge, index) => {
    const internal = new Set<EdgeLabelFrame>();
    for (const frame of frames) {
      if (edge.points.length === 0) continue;
      const inside = edge.points.every(
        ([x, y]) =>
          x >= frame.x - 1.5 &&
          x <= frame.x + frame.width + 1.5 &&
          y >= frame.y - 1.5 &&
          y <= frame.y + frame.height + 1.5,
      );
      if (inside) internal.add(frame);
    }
    internalFramesByEdge.set(index, internal);
  });

  const evaluateCandidates = (
    itemIndex: number,
    width: number,
    height: number,
    candidates: LabelCandidate[],
    others: PlacedRecord[],
  ): Evaluated | null => {
    const internalFrames = internalFramesByEdge.get(itemIndex) ?? new Set<EdgeLabelFrame>();
    let best: Evaluated | null = null;
    for (const candidate of candidates) {
      const left = candidate.x - width / 2;
      const top = candidate.y - height / 2;
      let nodeOverlaps = 0;
      for (const node of nodeRects) {
        if (rectsOverlap(left, top, width, height, node.x, node.y, node.width, node.height, gap)) {
          nodeOverlaps += 1;
        }
      }
      let labelOverlaps = 0;
      for (const label of others) {
        if (
          rectsOverlap(
            left,
            top,
            width,
            height,
            label.x - label.width / 2,
            label.y - label.height / 2,
            label.width,
            label.height,
            gap,
          )
        ) {
          labelOverlaps += 1;
        }
      }
      let frameOverlaps = 0;
      let internalPenalty = 0;
      for (const frame of frames) {
        const headerHeight = frame.headerHeight ?? 44;
        if (headerHeight > 0) {
          const headerRect = {
            x: frame.x + 4,
            y: frame.y + 4,
            width: frame.width - 8,
            height: headerHeight - 8,
          };
          if (rectsOverlap(left, top, width, height, headerRect.x, headerRect.y, headerRect.width, headerRect.height, 2)) {
            frameOverlaps += 1;
            continue;
          }
        }
        const insideBody =
          left >= frame.x + frameClearance &&
          left + width <= frame.x + frame.width - frameClearance &&
          top >= frame.y + headerHeight + frameClearance &&
          top + height <= frame.y + frame.height - frameClearance;
        const outsideFrame =
          left + width <= frame.x - frameClearance ||
          left >= frame.x + frame.width + frameClearance ||
          top + height <= frame.y - frameClearance ||
          top >= frame.y + frame.height + frameClearance;
        if (internalFrames.has(frame)) {
          if (!insideBody) internalPenalty += 60_000;
        } else if (!insideBody && !outsideFrame) {
          frameOverlaps += 1;
        }
      }
      const totalCost =
        candidate.cost + nodeOverlaps * 1_000_000 + labelOverlaps * 100_000 + frameOverlaps * 2_000_000 + internalPenalty;
      const evaluated: Evaluated = { ...candidate, cost: totalCost, baseCost: candidate.cost, nodeOverlaps, labelOverlaps, frameOverlaps };
      if (
        !best ||
        evaluated.frameOverlaps < best.frameOverlaps ||
        (evaluated.frameOverlaps === best.frameOverlaps &&
          (evaluated.nodeOverlaps < best.nodeOverlaps ||
            (evaluated.nodeOverlaps === best.nodeOverlaps &&
              (evaluated.labelOverlaps < best.labelOverlaps ||
                (evaluated.labelOverlaps === best.labelOverlaps && evaluated.cost < best.cost)))))
      ) {
        best = evaluated;
      }
    }
    return best;
  };

  const isBetter = (candidate: Evaluated, incumbent: Evaluated) =>
    candidate.frameOverlaps < incumbent.frameOverlaps ||
    (candidate.frameOverlaps === incumbent.frameOverlaps &&
      (candidate.nodeOverlaps < incumbent.nodeOverlaps ||
        (candidate.nodeOverlaps === incumbent.nodeOverlaps &&
          (candidate.labelOverlaps < incumbent.labelOverlaps ||
            (candidate.labelOverlaps === incumbent.labelOverlaps && candidate.cost < incumbent.cost)))));

  const choosePlacement = (item: (typeof order)[number], width: number, height: number, others: PlacedRecord[]): Evaluated => {
    const edge = item.edge;
    let best = evaluateCandidates(
      item.index,
      width,
      height,
      generateCandidates(edge, width, height, gap, tSteps, maxPerpendicularSteps, maxDisplacement, bounds),
      others,
    );
    if (best && (best.frameOverlaps > 0 || best.nodeOverlaps > 0 || best.labelOverlaps > 0)) {
      const expanded = evaluateCandidates(
        item.index,
        width,
        height,
        generateCandidates(
          edge,
          width,
          height,
          gap,
          Math.max(61, tSteps * 3),
          Math.max(20, maxPerpendicularSteps * 2),
          maxDisplacement,
          bounds,
        ),
        others,
      );
      if (expanded && (!best || isBetter(expanded, best))) {
        best = expanded;
      }
    }
    if (!best) {
      const first = edge.points[0] ?? [0, 0];
      const last = edge.points[edge.points.length - 1] ?? first;
      best = {
        x: (first[0] + last[0]) / 2,
        y: (first[1] + last[1]) / 2,
        cost: 0,
        baseCost: 0,
        nodeOverlaps: 0,
        labelOverlaps: 0,
        frameOverlaps: 0,
      };
    }
    return best;
  };

  const placedByIndex = new Map<number, PlacedRecord>();
  const itemByIndex = new Map<number, (typeof order)[number]>();
  const widthByIndex = new Map<number, number>();
  const heightByIndex = new Map<number, number>();

  for (const item of order) {
    const edge = item.edge;
    const width = edge.labelWidth ?? measure(edge.label);
    const height = edge.labelHeight ?? labelHeight;
    itemByIndex.set(item.index, item);
    widthByIndex.set(item.index, width);
    heightByIndex.set(item.index, height);
    const others = Array.from(placedByIndex.values());
    const best = choosePlacement(item, width, height, others);
    placedByIndex.set(item.index, { index: item.index, x: best.x, y: best.y, width, height, baseCost: best.baseCost });
  }

  const currentConflicts = (record: PlacedRecord, others: PlacedRecord[]): number => {
    const evaluated = evaluateCandidates(
      record.index,
      record.width,
      record.height,
      [{ x: record.x, y: record.y, cost: 0 }],
      others,
    );
    return evaluated ? evaluated.frameOverlaps + evaluated.nodeOverlaps + evaluated.labelOverlaps : 0;
  };

  for (let pass = 0; pass < 12; pass += 1) {
    let improved = false;
    const conflictOrder = Array.from(placedByIndex.values())
      .map((record) => {
        const others = Array.from(placedByIndex.values()).filter((entry) => entry.index !== record.index);
        return { record, conflicts: currentConflicts(record, others) };
      })
      .filter((entry) => entry.conflicts > 0)
      .sort((a, b) => b.conflicts - a.conflicts || a.record.index - b.record.index);
    for (const entry of conflictOrder) {
      const record = entry.record;
      const item = itemByIndex.get(record.index);
      if (!item) continue;
      const others = Array.from(placedByIndex.values()).filter((entry) => entry.index !== record.index);
      const best = choosePlacement(item, record.width, record.height, others);
      const bestConflicts = best.frameOverlaps + best.nodeOverlaps + best.labelOverlaps;
      if (bestConflicts < entry.conflicts || (bestConflicts === entry.conflicts && best.baseCost < record.baseCost - 0.01)) {
        placedByIndex.set(record.index, {
          index: record.index,
          x: best.x,
          y: best.y,
          width: record.width,
          height: record.height,
          baseCost: best.baseCost,
        });
        improved = true;
      }
    }
    if (!improved) break;
  }

  for (const [index, record] of placedByIndex.entries()) {
    placements[index] = {
      key: edges[index].key,
      labelX: record.x,
      labelY: record.y,
      labelWidth: record.width,
      labelHeight: record.height,
    };
  }

  return placements;
}
