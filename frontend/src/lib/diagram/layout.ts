import ELK from "elkjs/lib/elk.bundled.js";
import type { Boundary, GraphEdge, GraphNode, Layer } from "../types";
import {
  computeGraphBounds,
  estimateLabelWidth,
  resolveEdgeLabelPositions,
  type EdgeLabelEdge,
  type GraphBounds,
} from "./elkGeometry";
import { clampNumber, measureTextWidth } from "./text";

export const NODE_H = 68;
export const NODE_MIN_W = 200;
export const NODE_MAX_W = 276;
export const NODE_FONT = 12.5;
export const NODE_ROLE_FONT = 10.5;
export const NODE_META_FONT = 10;
export const COL_GAP = 72;
export const ROW_GAP = 56;
export const FRAME_PAD = 24;
export const FRAME_HEADER = 44;
export const FRAME_GAP = 64;
export const BAND_GAP = 72;
export const STEM = 16;
export const OBSTACLE_MARGIN = 15.5;
export const EDGE_LANE_GAP = 18;
export const LABEL_HEIGHT = 20;
export const LABEL_FONT = 10.5;
export const LABEL_MAX_DISPLACEMENT = 84;
const FRAMELESS_GAP = 32;

const TARGET_CANVAS_W = 1400;
const TARGET_CANVAS_H = 900;
const FRAME_TARGET_ASPECT = 2.0;

export interface LayoutNode {
  id: string;
  node: GraphNode;
  x: number;
  y: number;
  width: number;
  height: number;
  integratedBoundary?: string;
}

export interface LayoutFrame {
  key: string;
  title: string;
  x: number;
  y: number;
  width: number;
  height: number;
  clusterCount: number;
  memberCount: number;
  layers: Layer[];
  isSubdiagram?: boolean;
}

export interface LayoutEdge {
  id: string;
  edge: GraphEdge;
  points: [number, number][];
  displayLabel: string;
  labelX: number;
  labelY: number;
  labelWidth: number;
  labelHeight: number;
}

export interface DiagramLayout {
  nodes: LayoutNode[];
  frames: LayoutFrame[];
  edges: LayoutEdge[];
  bounds: GraphBounds;
  width: number;
  height: number;
  nodeById: Map<string, LayoutNode>;
}

export interface LayoutInput {
  nodes: GraphNode[];
  edges: GraphEdge[];
  boundaries?: Boundary[];
  subdiagram?: boolean;
  frameTitle?: string;
  frameless?: boolean;
  signal?: AbortSignal;
}

const SEVERITY_ORDER: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4, NONE: 5 };

function nodeDisplayLabel(node: GraphNode): string {
  return (node.label || node.display_name || node.name || node.key || node.id || "").trim();
}

export function measureNodeBox(node: GraphNode): { width: number; height: number } {
  const label = nodeDisplayLabel(node);
  const nameWidth = measureTextWidth(label, NODE_FONT, true);
  const clusterReserve = node.is_cluster ? 30 : 0;
  const metaRaw = node.is_complex
    ? `${node.member_count} thành phần · ${node.attack_path_count ?? 0} đường tấn công`
    : `${node.finding_count} phát hiện`;
  const metaWidth = measureTextWidth(metaRaw, NODE_META_FONT, false);
  const iconReserve = (node.is_crown_jewel ? 16 : 0) + (node.outlier ? 16 : 0);
  const needed = Math.max(33 + nameWidth + 12 + clusterReserve, 43 + metaWidth + 12 + iconReserve);
  const width = clampNumber(Math.ceil(needed), NODE_MIN_W, NODE_MAX_W);
  return { width, height: NODE_H };
}

interface FramePlan {
  key: string;
  title: string;
  nodes: GraphNode[];
  layers: Layer[];
  order: number;
  cols: number;
  rows: number;
  colW: number;
  width: number;
  height: number;
  integrated: boolean;
}

function normalizeBoundaryName(value: string): string {
  return value.trim().toLocaleLowerCase("vi");
}

function frameOrderFromBoundaries(boundaries: Boundary[] | undefined, groups: Map<string, GraphNode[]>): string[] {
  const ordered: string[] = [];
  if (boundaries) {
    for (const boundary of boundaries) {
      const name = boundary.trust_boundary || boundary.name;
      if (groups.has(name) && !ordered.includes(name)) ordered.push(name);
    }
  }
  const rest = Array.from(groups.keys())
    .filter((name) => !ordered.includes(name))
    .sort((a, b) => {
      const aExt = a.trim().toLowerCase() === "external" ? 0 : 1;
      const bExt = b.trim().toLowerCase() === "external" ? 0 : 1;
      if (aExt !== bExt) return aExt - bExt;
      return a.localeCompare(b);
    });
  return [...ordered, ...rest];
}

function headerMinWidth(title: string, count: number, isSubdiagram: boolean): number {
  const badgeText = isSubdiagram ? `${count} thành phần` : `${count} khối`;
  const badgeWidth = measureTextWidth(badgeText, 9.5, true) + 14;
  const titleWidth = measureTextWidth(title, 11, true);
  return Math.ceil(titleWidth + badgeWidth + 40);
}

function planFrame(
  key: string,
  title: string,
  nodes: GraphNode[],
  order: number,
  isSubdiagram: boolean,
  frameless = false,
  integrated = false,
): FramePlan {
  const boxes = nodes.map((node) => measureNodeBox(node));
  const colW = Math.max(...boxes.map((box) => box.width), NODE_MIN_W);
  const count = nodes.length;
  const pad = integrated ? 8 : frameless ? 0 : FRAME_PAD;
  const headerH = integrated ? 18 : frameless ? 0 : FRAME_HEADER;
  const colGap = integrated || frameless ? 0 : COL_GAP;
  const rowGap = integrated || frameless ? 0 : ROW_GAP;
  const minHeaderWidth = integrated || frameless ? 0 : headerMinWidth(title, count, isSubdiagram);
  let bestCols = 1;
  let bestScore = Number.POSITIVE_INFINITY;
  const maxCols = Math.min(4, Math.max(1, count));
  for (let cols = 1; cols <= maxCols; cols += 1) {
    const rows = Math.ceil(count / cols);
    const width = 2 * pad + cols * colW + (cols - 1) * colGap;
    const height = headerH + rows * NODE_H + (rows - 1) * rowGap + pad;
    const aspect = width / height;
    const score = Math.abs(Math.log(aspect / FRAME_TARGET_ASPECT));
    if (score < bestScore - 1e-9) {
      bestScore = score;
      bestCols = cols;
    }
  }
  if (integrated) bestCols = 1;
  else if (isSubdiagram && !frameless) bestCols = Math.min(4, Math.max(1, count));
  const rows = Math.ceil(count / bestCols);
  const gridWidth = 2 * pad + bestCols * colW + (bestCols - 1) * colGap;
  const width = Math.max(gridWidth, minHeaderWidth);
  const height = headerH + rows * NODE_H + (rows - 1) * rowGap + pad;
  const layers = Array.from(new Set(nodes.map((node) => node.layer)));
  return { key, title, nodes, layers, order, cols: bestCols, rows, colW, width, height, integrated };
}

let elkInstance: InstanceType<typeof ELK> | null = null;
let elkWorker: Worker | null = null;
let elkWorkerUnavailable = false;
let nextElkRequestId = 1;

interface ElkGraphPayload {
  id: string;
  layoutOptions: Record<string, string>;
  children: { id: string; width: number; height: number }[];
  edges: { id: string; sources: string[]; targets: string[] }[];
}

interface ElkChildPosition {
  id: string;
  x?: number;
  y?: number;
}

interface PendingElkRequest {
  resolve: (children: ElkChildPosition[] | null) => void;
  reject: (error: unknown) => void;
}

const pendingElkRequests = new Map<number, PendingElkRequest>();

function fallbackOrder(nodes: GraphNode[]): string[] {
  return [...nodes]
    .sort((a, b) => {
      const sa = SEVERITY_ORDER[a.severity] ?? 9;
      const sb = SEVERITY_ORDER[b.severity] ?? 9;
      if (sa !== sb) return sa - sb;
      return nodeDisplayLabel(a).localeCompare(nodeDisplayLabel(b));
    })
    .map((node) => node.id);
}

function getElkWorker(): Worker | null {
  if (elkWorkerUnavailable || typeof Worker === "undefined") return null;
  if (elkWorker) return elkWorker;
  try {
    const worker = new Worker(new URL("./elkWorker.ts", import.meta.url), { type: "module" });
    worker.onmessage = (event: MessageEvent<{ requestId?: number; children?: ElkChildPosition[]; error?: string }>) => {
      const data = event.data;
      if (!data || typeof data.requestId !== "number") return;
      const pending = pendingElkRequests.get(data.requestId);
      if (!pending) return;
      pendingElkRequests.delete(data.requestId);
      if (data.children) pending.resolve(data.children);
      else pending.reject(new Error(data.error || "ELK worker layout failed"));
    };
    worker.onerror = () => {
      elkWorkerUnavailable = true;
      elkWorker = null;
      for (const pending of pendingElkRequests.values()) pending.reject(new Error("ELK worker failed"));
      pendingElkRequests.clear();
      try {
        worker.terminate();
      } catch {
        // ignore termination failures
      }
    };
    elkWorker = worker;
    return worker;
  } catch {
    elkWorkerUnavailable = true;
    return null;
  }
}

function layoutWithWorker(graph: ElkGraphPayload, signal?: AbortSignal): Promise<ElkChildPosition[] | null> {
  const worker = getElkWorker();
  if (!worker) return Promise.resolve(null);
  if (signal?.aborted) return Promise.resolve(null);
  const requestId = nextElkRequestId;
  nextElkRequestId += 1;
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      pendingElkRequests.delete(requestId);
      signal?.removeEventListener("abort", onAbort);
      fn();
    };
    const onAbort = () => {
      try {
        worker.postMessage({ type: "cancel", requestId });
      } catch {
        // worker may already be gone
      }
      finish(() => resolve(null));
    };
    pendingElkRequests.set(requestId, {
      resolve: (children) => finish(() => resolve(children)),
      reject: (error) => finish(() => reject(error)),
    });
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      worker.postMessage({ type: "layout", requestId, graph });
    } catch (error) {
      finish(() => reject(error));
    }
  });
}

function sortByElkChildren(nodes: GraphNode[], children: ElkChildPosition[]): string[] {
  const positions = new Map<string, { x: number; y: number }>();
  for (const child of children) positions.set(child.id, { x: child.x ?? 0, y: child.y ?? 0 });
  return [...nodes]
    .sort((a, b) => {
      const pa = positions.get(a.id) ?? { x: 0, y: 0 };
      const pb = positions.get(b.id) ?? { x: 0, y: 0 };
      if (Math.abs(pa.y - pb.y) > 6) return pa.y - pb.y;
      if (Math.abs(pa.x - pb.x) > 1) return pa.x - pb.x;
      return a.id.localeCompare(b.id);
    })
    .map((node) => node.id);
}

async function orderNodesWithElk(nodes: GraphNode[], edges: GraphEdge[], signal?: AbortSignal): Promise<string[]> {
  if (nodes.length <= 1) return nodes.map((node) => node.id);
  const ids = new Set(nodes.map((node) => node.id));
  const boxes = new Map(nodes.map((node) => [node.id, measureNodeBox(node)]));
  const graph: ElkGraphPayload = {
    id: "root",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "DOWN",
      "elk.spacing.nodeNode": "28",
      "elk.spacing.edgeEdge": "20",
      "elk.spacing.edgeNode": "18",
      "elk.layered.spacing.nodeNodeBetweenLayers": "34",
      "elk.layered.spacing.edgeEdgeBetweenLayers": "20",
      "elk.layered.spacing.edgeNodeBetweenLayers": "18",
      "elk.layered.nodePlacement.strategy": "NETWORK_SIMPLEX",
      "elk.separateConnectedComponents": "true",
      "elk.randomSeed": "7",
    },
    children: nodes.map((node) => {
      const box = boxes.get(node.id)!;
      return { id: node.id, width: box.width, height: box.height };
    }),
    edges: edges
      .filter((edge) => ids.has(edge.source) && ids.has(edge.target))
      .map((edge) => ({ id: edge.id, sources: [edge.source], targets: [edge.target] })),
  };
  try {
    const workerChildren = await layoutWithWorker(graph, signal);
    if (signal?.aborted) return fallbackOrder(nodes);
    if (workerChildren) return sortByElkChildren(nodes, workerChildren);
    if (!elkInstance) elkInstance = new ELK();
    const result = await elkInstance.layout(graph);
    return sortByElkChildren(nodes, (result.children ?? []).map((child) => ({ id: child.id, x: child.x ?? 0, y: child.y ?? 0 })));
  } catch {
    return fallbackOrder(nodes);
  }
}

function packFrames(plans: FramePlan[], maxWidth: number): { positions: Map<string, { x: number; y: number }>; width: number; height: number } {
  const positions = new Map<string, { x: number; y: number }>();
  let x = 0;
  let y = 0;
  let rowHeight = 0;
  let usedWidth = 0;
  for (const plan of plans) {
    if (x > 0 && x + plan.width > maxWidth) {
      x = 0;
      y += rowHeight + BAND_GAP;
      rowHeight = 0;
    }
    positions.set(plan.key, { x, y });
    x += plan.width + FRAME_GAP;
    usedWidth = Math.max(usedWidth, x - FRAME_GAP);
    rowHeight = Math.max(rowHeight, plan.height);
  }
  return { positions, width: usedWidth, height: y + rowHeight };
}

function choosePacking(plans: FramePlan[]): { positions: Map<string, { x: number; y: number }>; width: number; height: number } {
  if (plans.length === 1) {
    return { positions: new Map([[plans[0].key, { x: 0, y: 0 }]]), width: plans[0].width, height: plans[0].height };
  }
  const maxFrame = Math.max(...plans.map((plan) => plan.width));
  const totalWidth = plans.reduce((sum, plan) => sum + plan.width, 0) + (plans.length - 1) * FRAME_GAP;
  const orders: FramePlan[][] = [
    plans,
    [...plans].sort((a, b) => b.height - a.height || a.order - b.order),
    [...plans].sort((a, b) => b.width * b.height - a.width * a.height || a.order - b.order),
    [...plans].sort((a, b) => b.width - a.width || a.order - b.order),
  ];
  interface Candidate {
    mode: number;
    maxWidth: number;
    width: number;
    height: number;
    score: number;
    positions: Map<string, { x: number; y: number }>;
  }
  const candidates: Candidate[] = [];
  for (let mode = 0; mode < orders.length; mode += 1) {
    const ordered = orders[mode];
    const widths = new Set<number>();
    widths.add(maxFrame);
    widths.add(totalWidth);
    const step = Math.max(24, Math.round((totalWidth - maxFrame) / 48));
    for (let w = maxFrame; w <= totalWidth; w += step) widths.add(w);
    for (const maxWidth of widths) {
      const packed = packFrames(ordered, maxWidth);
      const score = Math.min(TARGET_CANVAS_W / packed.width, TARGET_CANVAS_H / packed.height);
      candidates.push({ mode, maxWidth, width: packed.width, height: packed.height, score, positions: packed.positions });
    }
  }
  let bestScore = 0;
  for (const candidate of candidates) bestScore = Math.max(bestScore, candidate.score);
  const viable = candidates
    .filter((candidate) => candidate.score >= bestScore * 0.975)
    .sort((a, b) => a.mode - b.mode || a.width - b.width || a.height - b.height);
  return viable[0] ?? candidates[0];
}

type Side = "left" | "right" | "top" | "bottom";

interface Port {
  border: [number, number];
  stub: [number, number];
  dir: number;
  side: Side;
}

const SIDE_DIR: Record<Side, number> = { right: 0, left: 1, bottom: 2, top: 3 };
const DIR_VECTORS: [number, number][] = [
  [1, 0],
  [-1, 0],
  [0, 1],
  [0, -1],
];

function chooseSides(source: LayoutNode, target: LayoutNode): [Side, Side] {
  const scx = source.x + source.width / 2;
  const scy = source.y + source.height / 2;
  const tcx = target.x + target.width / 2;
  const tcy = target.y + target.height / 2;
  const dx = tcx - scx;
  const dy = tcy - scy;
  if (Math.abs(dx) >= Math.abs(dy)) {
    return dx >= 0 ? ["right", "left"] : ["left", "right"];
  }
  return dy >= 0 ? ["bottom", "top"] : ["top", "bottom"];
}

function computePorts(nodes: LayoutNode[], edges: GraphEdge[]): Map<string, Port> {
  const nodeById = new Map(nodes.map((node) => [node.id, node]));
  interface Request {
    edgeId: string;
    otherCenter: number;
    side: Side;
    nodeId: string;
  }
  const requests: Request[] = [];
  for (const edge of edges) {
    const source = nodeById.get(edge.source);
    const target = nodeById.get(edge.target);
    if (!source || !target) continue;
    const [sSide, tSide] = chooseSides(source, target);
    requests.push({
      edgeId: edge.id,
      side: sSide,
      nodeId: source.id,
      otherCenter: sSide === "left" || sSide === "right" ? target.y + target.height / 2 : target.x + target.width / 2,
    });
    requests.push({
      edgeId: edge.id,
      side: tSide,
      nodeId: target.id,
      otherCenter: tSide === "left" || tSide === "right" ? source.y + source.height / 2 : source.x + source.width / 2,
    });
  }
  const groups = new Map<string, Request[]>();
  for (const request of requests) {
    const key = `${request.nodeId}|${request.side}`;
    const list = groups.get(key) ?? [];
    list.push(request);
    groups.set(key, list);
  }
  const portByEdge = new Map<string, Port>();
  for (const [key, list] of groups) {
    const [nodeId, side] = key.split("|") as [string, Side];
    const node = nodeById.get(nodeId);
    if (!node) continue;
    list.sort((a, b) => a.otherCenter - b.otherCenter || a.edgeId.localeCompare(b.edgeId));
    const horizontalSide = side === "left" || side === "right";
    const sideStart = horizontalSide ? node.y : node.x;
    const sideLength = horizontalSide ? node.height : node.width;
    const margin = Math.min(16, sideLength / 4);
    const usable = Math.max(0, sideLength - 2 * margin);
    list.forEach((request, index) => {
      const offset = list.length === 1 ? sideLength / 2 : margin + usable * ((index + 0.5) / list.length);
      const along = sideStart + offset;
      let border: [number, number];
      let stub: [number, number];
      if (side === "right") {
        border = [node.x + node.width, along];
        stub = [node.x + node.width + STEM, along];
      } else if (side === "left") {
        border = [node.x, along];
        stub = [node.x - STEM, along];
      } else if (side === "bottom") {
        border = [along, node.y + node.height];
        stub = [along, node.y + node.height + STEM];
      } else {
        border = [along, node.y];
        stub = [along, node.y - STEM];
      }
      portByEdge.set(`${request.edgeId}|${request.nodeId}`, { border, stub, dir: SIDE_DIR[side], side });
    });
  }
  return portByEdge;
}

class MinHeap {
  private items: number[] = [];
  private priorities: number[] = [];

  get size(): number {
    return this.items.length;
  }

  push(item: number, priority: number): void {
    this.items.push(item);
    this.priorities.push(priority);
    let index = this.items.length - 1;
    while (index > 0) {
      const parent = (index - 1) >> 1;
      if (this.priorities[parent] <= this.priorities[index]) break;
      this.swap(parent, index);
      index = parent;
    }
  }

  pop(): { item: number; priority: number } | null {
    if (this.items.length === 0) return null;
    const item = this.items[0];
    const priority = this.priorities[0];
    const lastItem = this.items.pop()!;
    const lastPriority = this.priorities.pop()!;
    if (this.items.length > 0) {
      this.items[0] = lastItem;
      this.priorities[0] = lastPriority;
      let index = 0;
      for (;;) {
        const left = index * 2 + 1;
        const right = left + 1;
        let smallest = index;
        if (left < this.items.length && this.priorities[left] < this.priorities[smallest]) smallest = left;
        if (right < this.items.length && this.priorities[right] < this.priorities[smallest]) smallest = right;
        if (smallest === index) break;
        this.swap(index, smallest);
        index = smallest;
      }
    }
    return { item, priority };
  }

  private swap(a: number, b: number): void {
    const item = this.items[a];
    this.items[a] = this.items[b];
    this.items[b] = item;
    const priority = this.priorities[a];
    this.priorities[a] = this.priorities[b];
    this.priorities[b] = priority;
  }
}

interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface FrameHeader {
  title: string;
  titleWidth: number;
  badgeText: string;
  badgeWidth: number;
}

export function getFrameHeader(frame: LayoutFrame): FrameHeader {
  const badgeText = frame.isSubdiagram ? `${frame.clusterCount} thành phần` : `${frame.clusterCount} khối`;
  const badgeWidth = measureTextWidth(badgeText, 9.5, true) + 14;
  const titleMax = Math.max(24, frame.width - 24 - badgeWidth - 10);
  const title = truncateFrameTitle(frame.title, titleMax);
  const titleWidth = measureTextWidth(title, 11, true);
  return { title, titleWidth, badgeText, badgeWidth };
}

function buildObstacles(nodes: LayoutNode[], frames: LayoutFrame[]): Rect[] {
  const obstacles: Rect[] = [];
  for (const node of nodes) {
    obstacles.push({
      x: node.x - OBSTACLE_MARGIN,
      y: node.y - OBSTACLE_MARGIN,
      width: node.width + OBSTACLE_MARGIN * 2,
      height: node.height + OBSTACLE_MARGIN * 2,
    });
  }
  for (const frame of frames) {
    const header = getFrameHeader(frame);
    obstacles.push({ x: frame.x + 8, y: frame.y + 7, width: header.titleWidth + 10, height: 19 });
    obstacles.push({ x: frame.x + frame.width - header.badgeWidth - 12, y: frame.y + 7, width: header.badgeWidth + 6, height: 19 });
  }
  return obstacles;
}

function truncateFrameTitle(text: string, maxWidth: number): string {
  if (measureTextWidth(text, 11, true) <= maxWidth) return text;
  const ellipsis = "…";
  let low = 0;
  let high = text.length;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (measureTextWidth(text.slice(0, mid) + ellipsis, 11, true) <= maxWidth) low = mid;
    else high = mid - 1;
  }
  return text.slice(0, Math.max(0, low)) + ellipsis;
}

interface GridRouter {
  xs: number[];
  ys: number[];
  xIndex: Map<number, number>;
  yIndex: Map<number, number>;
  hBlocked: Uint8Array;
  vBlocked: Uint8Array;
  hUsage: Uint16Array;
  vUsage: Uint16Array;
  nx: number;
  ny: number;
  obstacles: Rect[];
}

function coordKey(value: number): number {
  return Math.round(value * 100) / 100;
}

function buildGridRouter(
  nodes: LayoutNode[],
  frames: LayoutFrame[],
  obstacles: Rect[],
  ports: Port[],
): GridRouter {
  const xsSet = new Set<number>();
  const ysSet = new Set<number>();
  for (const node of nodes) {
    xsSet.add(coordKey(node.x - STEM));
    xsSet.add(coordKey(node.x + node.width + STEM));
    xsSet.add(coordKey(node.x + node.width / 2));
    ysSet.add(coordKey(node.y - STEM));
    ysSet.add(coordKey(node.y + node.height + STEM));
    ysSet.add(coordKey(node.y + node.height / 2));
  }
  for (const frame of frames) {
    xsSet.add(coordKey(frame.x - 12));
    xsSet.add(coordKey(frame.x + frame.width + 12));
    ysSet.add(coordKey(frame.y - 12));
    ysSet.add(coordKey(frame.y + frame.height + 12));
  }
  for (const port of ports) {
    xsSet.add(coordKey(port.stub[0]));
    ysSet.add(coordKey(port.stub[1]));
  }
  const allX = Array.from(xsSet);
  const allY = Array.from(ysSet);
  const minX = Math.min(...allX) - 24;
  const maxX = Math.max(...allX) + 24;
  const minY = Math.min(...allY) - 24;
  const maxY = Math.max(...allY) + 24;
  xsSet.add(coordKey(minX));
  xsSet.add(coordKey(maxX));
  ysSet.add(coordKey(minY));
  ysSet.add(coordKey(maxY));
  for (let x = minX; x <= maxX; x += EDGE_LANE_GAP) xsSet.add(coordKey(x));
  for (let y = minY; y <= maxY; y += EDGE_LANE_GAP) ysSet.add(coordKey(y));
  const xs = Array.from(xsSet).sort((a, b) => a - b);
  const ys = Array.from(ysSet).sort((a, b) => a - b);
  const nx = xs.length;
  const ny = ys.length;
  const xIndex = new Map(xs.map((value, index) => [value, index]));
  const yIndex = new Map(ys.map((value, index) => [value, index]));
  const hBlocked = new Uint8Array(Math.max(0, ny * (nx - 1)));
  const vBlocked = new Uint8Array(Math.max(0, (ny - 1) * nx));
  for (let iy = 0; iy < ny; iy += 1) {
    const y = ys[iy];
    for (let ix = 0; ix < nx - 1; ix += 1) {
      const x1 = xs[ix];
      const x2 = xs[ix + 1];
      let blocked = 0;
      for (const rect of obstacles) {
        if (rect.y - 0.5 < y && y < rect.y + rect.height + 0.5 && rect.x < x2 - 0.01 && rect.x + rect.width > x1 + 0.01) {
          blocked = 1;
          break;
        }
      }
      hBlocked[iy * (nx - 1) + ix] = blocked;
    }
  }
  for (let iy = 0; iy < ny - 1; iy += 1) {
    const y1 = ys[iy];
    const y2 = ys[iy + 1];
    for (let ix = 0; ix < nx; ix += 1) {
      const x = xs[ix];
      let blocked = 0;
      for (const rect of obstacles) {
        if (rect.x - 0.5 < x && x < rect.x + rect.width + 0.5 && rect.y < y2 - 0.01 && rect.y + rect.height > y1 + 0.01) {
          blocked = 1;
          break;
        }
      }
      vBlocked[iy * nx + ix] = blocked;
    }
  }
  return {
    xs,
    ys,
    xIndex,
    yIndex,
    hBlocked,
    vBlocked,
    hUsage: new Uint16Array(hBlocked.length),
    vUsage: new Uint16Array(vBlocked.length),
    nx,
    ny,
    obstacles,
  };
}

function simplifyOrthogonal(points: [number, number][]): [number, number][] {
  const dedup: [number, number][] = [];
  for (const point of points) {
    const last = dedup[dedup.length - 1];
    if (last && Math.abs(last[0] - point[0]) < 0.01 && Math.abs(last[1] - point[1]) < 0.01) continue;
    dedup.push(point);
  }
  if (dedup.length <= 2) return dedup;
  const result: [number, number][] = [dedup[0]];
  for (let index = 1; index < dedup.length - 1; index += 1) {
    const prev = result[result.length - 1];
    const current = dedup[index];
    const next = dedup[index + 1];
    const collinearX = Math.abs(prev[0] - current[0]) < 0.01 && Math.abs(current[0] - next[0]) < 0.01;
    const collinearY = Math.abs(prev[1] - current[1]) < 0.01 && Math.abs(current[1] - next[1]) < 0.01;
    if (collinearX || collinearY) continue;
    result.push(current);
  }
  result.push(dedup[dedup.length - 1]);
  return result;
}

const TURN_COST = 28;
const USAGE_PENALTY = 14;
const LANE_PROXIMITY = 6;

function horizontalUsageNear(router: GridRouter, iy: number, cellX: number): number {
  let total = 0;
  const y = router.ys[iy];
  for (let jy = iy; jy >= 0 && y - router.ys[jy] < LANE_PROXIMITY; jy -= 1) total += router.hUsage[jy * (router.nx - 1) + cellX];
  for (let jy = iy + 1; jy < router.ny && router.ys[jy] - y < LANE_PROXIMITY; jy += 1) total += router.hUsage[jy * (router.nx - 1) + cellX];
  return total;
}

function verticalUsageNear(router: GridRouter, ix: number, cellY: number): number {
  let total = 0;
  const x = router.xs[ix];
  for (let jx = ix; jx >= 0 && x - router.xs[jx] < LANE_PROXIMITY; jx -= 1) total += router.vUsage[cellY * router.nx + jx];
  for (let jx = ix + 1; jx < router.nx && router.xs[jx] - x < LANE_PROXIMITY; jx += 1) total += router.vUsage[cellY * router.nx + jx];
  return total;
}

function routeBetweenPorts(router: GridRouter, sourcePort: Port, targetPort: Port): [number, number][] {
  const sx = coordKey(sourcePort.stub[0]);
  const sy = coordKey(sourcePort.stub[1]);
  const tx = coordKey(targetPort.stub[0]);
  const ty = coordKey(targetPort.stub[1]);
  const six = router.xIndex.get(sx);
  const siy = router.yIndex.get(sy);
  const tix = router.xIndex.get(tx);
  const tiy = router.yIndex.get(ty);
  if (six === undefined || siy === undefined || tix === undefined || tiy === undefined) {
    return [
      sourcePort.border,
      sourcePort.stub,
      [targetPort.stub[0], sourcePort.stub[1]],
      targetPort.stub,
      targetPort.border,
    ];
  }
  const nx = router.nx;
  const ny = router.ny;
  const stateCount = nx * ny * 4;
  const dist = new Float64Array(stateCount).fill(Number.POSITIVE_INFINITY);
  const prev = new Int32Array(stateCount).fill(-1);
  const closed = new Uint8Array(stateCount);
  const encode = (ix: number, iy: number, dir: number) => (iy * nx + ix) * 4 + dir;
  const startState = encode(six, siy, sourcePort.dir);
  dist[startState] = 0;
  const heap = new MinHeap();
  const goalX = router.xs[tix];
  const goalY = router.ys[tiy];
  const heuristic = (ix: number, iy: number) => Math.abs(router.xs[ix] - goalX) + Math.abs(router.ys[iy] - goalY);
  heap.push(startState, heuristic(six, siy));
  let foundState = -1;
  while (heap.size > 0) {
    const current = heap.pop();
    if (!current) break;
    const state = current.item;
    if (closed[state]) continue;
    closed[state] = 1;
    const dir = state % 4;
    const cell = (state - dir) / 4;
    const ix = cell % nx;
    const iy = Math.floor(cell / nx);
    if (ix === tix && iy === tiy) {
      foundState = state;
      break;
    }
    const baseDist = dist[state];
    for (let nd = 0; nd < 4; nd += 1) {
      if (nd === (dir ^ 1)) continue;
      const [dx, dy] = DIR_VECTORS[nd];
      const nix = ix + dx;
      const niy = iy + dy;
      if (nix < 0 || nix >= nx || niy < 0 || niy >= ny) continue;
      let blocked = 0;
      let usage = 0;
      let length = 0;
      if (nd === 0) {
        blocked = router.hBlocked[iy * (nx - 1) + ix];
        usage = horizontalUsageNear(router, iy, ix);
        length = router.xs[ix + 1] - router.xs[ix];
      } else if (nd === 1) {
        blocked = router.hBlocked[iy * (nx - 1) + (ix - 1)];
        usage = horizontalUsageNear(router, iy, ix - 1);
        length = router.xs[ix] - router.xs[ix - 1];
      } else if (nd === 2) {
        blocked = router.vBlocked[iy * nx + ix];
        usage = verticalUsageNear(router, ix, iy);
        length = router.ys[iy + 1] - router.ys[iy];
      } else {
        blocked = router.vBlocked[(iy - 1) * nx + ix];
        usage = verticalUsageNear(router, ix, iy - 1);
        length = router.ys[iy] - router.ys[iy - 1];
      }
      if (blocked) continue;
      const turn = nd === dir ? 0 : TURN_COST;
      const stepCost = length * (1 + USAGE_PENALTY * usage) + turn;
      const nextState = encode(nix, niy, nd);
      const nextDist = baseDist + stepCost;
      if (nextDist + 1e-9 < dist[nextState]) {
        dist[nextState] = nextDist;
        prev[nextState] = state;
        heap.push(nextState, nextDist + heuristic(nix, niy));
      }
    }
  }
  if (foundState < 0) {
    return [
      sourcePort.border,
      sourcePort.stub,
      [targetPort.stub[0], sourcePort.stub[1]],
      targetPort.stub,
      targetPort.border,
    ];
  }
  const gridPoints: [number, number][] = [];
  const gridStates: number[] = [];
  let cursor = foundState;
  while (cursor >= 0) {
    const dir = cursor % 4;
    const cell = (cursor - dir) / 4;
    const ix = cell % nx;
    const iy = Math.floor(cell / nx);
    gridPoints.push([router.xs[ix], router.ys[iy]]);
    gridStates.push(cursor);
    cursor = prev[cursor];
  }
  gridPoints.reverse();
  gridStates.reverse();
  for (let index = 0; index < gridStates.length - 1; index += 1) {
    const a = gridStates[index];
    const b = gridStates[index + 1];
    const dirA = a % 4;
    const cellA = (a - dirA) / 4;
    const ixA = cellA % nx;
    const iyA = Math.floor(cellA / nx);
    const dirB = b % 4;
    const cellB = (b - dirB) / 4;
    const ixB = cellB % nx;
    const iyB = Math.floor(cellB / nx);
    if (iyA === iyB && ixA !== ixB) {
      const minIx = Math.min(ixA, ixB);
      router.hUsage[iyA * (nx - 1) + minIx] = Math.min(65000, router.hUsage[iyA * (nx - 1) + minIx] + 1);
    } else if (ixA === ixB && iyA !== iyB) {
      const minIy = Math.min(iyA, iyB);
      router.vUsage[minIy * nx + ixA] = Math.min(65000, router.vUsage[minIy * nx + ixA] + 1);
    }
  }
  const full: [number, number][] = [sourcePort.border, ...gridPoints, targetPort.border];
  return simplifyOrthogonal(full);
}

export function edgeDisplayLabel(edge: GraphEdge): string {
  const label = (edge.label || edge.kind || "FLOW").trim();
  if (edge.provenance === "INFERRED" && edge.status !== "CONFIRMED") return `${label} · [Inferred]`;
  return label;
}

const MAX_EDGE_LABEL_CHARS = 58;

function clipEdgeLabel(label: string): string {
  return label.length > MAX_EDGE_LABEL_CHARS ? `${label.slice(0, MAX_EDGE_LABEL_CHARS - 1)}…` : label;
}

function mergeParallelEdgeLabels(edges: GraphEdge[]): Map<string, string> {
  const groups = new Map<string, GraphEdge[]>();
  for (const edge of edges) {
    const key = `${edge.source}\u0000${edge.target}`;
    const list = groups.get(key) ?? [];
    list.push(edge);
    groups.set(key, list);
  }
  const result = new Map<string, string>();
  for (const group of groups.values()) {
    if (group.length === 1) {
      result.set(group[0].id, clipEdgeLabel(edgeDisplayLabel(group[0])));
      continue;
    }
    const ordered = [...group].sort((a, b) => a.id.localeCompare(b.id));
    const labels = ordered.map((edge) => edgeDisplayLabel(edge)).filter(Boolean);
    const unique = Array.from(new Set(labels));
    let merged = unique.join(" · ");
    if (group.length > unique.length || unique.length === 1) merged = `${merged} ×${group.length}`;
    result.set(ordered[0].id, clipEdgeLabel(merged));
    for (let index = 1; index < ordered.length; index += 1) result.set(ordered[index].id, "");
  }
  return result;
}

export async function buildDiagramLayout(input: LayoutInput): Promise<DiagramLayout> {
  const { nodes, edges, boundaries, subdiagram = false, frameTitle, frameless = false, signal } = input;
  if (nodes.length === 0) {
    return {
      nodes: [],
      frames: [],
      edges: [],
      bounds: { minX: 0, minY: 0, maxX: 0, maxY: 0, width: 0, height: 0 },
      width: 0,
      height: 0,
      nodeById: new Map(),
    };
  }

  const groups = new Map<string, GraphNode[]>();
  for (const node of nodes) {
    const key = frameless ? "__root__" : subdiagram ? "__subdiagram__" : node.trust_boundary || "Khác";
    const list = groups.get(key) ?? [];
    list.push(node);
    groups.set(key, list);
  }
  const orderedKeys = frameless ? ["__root__"] : subdiagram ? ["__subdiagram__"] : frameOrderFromBoundaries(boundaries, groups);

  const integratedKeys = new Set<string>();
  if (!frameless && !subdiagram) {
    for (const key of orderedKeys) {
      const groupNodes = groups.get(key) ?? [];
      if (
        groupNodes.length === 1 &&
        groupNodes[0].is_complex &&
        normalizeBoundaryName(nodeDisplayLabel(groupNodes[0])) === normalizeBoundaryName(key)
      ) {
        integratedKeys.add(key);
      }
    }
  }

  const plans: FramePlan[] = orderedKeys.map((key, order) => {
    const groupNodes = groups.get(key) ?? [];
    const title = frameless ? "" : subdiagram ? frameTitle || groupNodes[0]?.trust_boundary || "Chi tiết" : key;
    return planFrame(key, title, groupNodes, order, subdiagram, frameless, integratedKeys.has(key));
  });

  const nodeOrders = await Promise.all(
    plans.map((plan) => {
      const ids = new Set(plan.nodes.map((node) => node.id));
      const localEdges = edges.filter((edge) => ids.has(edge.source) && ids.has(edge.target));
      return orderNodesWithElk(plan.nodes, localEdges, signal);
    }),
  );

  const packed = choosePacking(plans);
  const frames: LayoutFrame[] = [];
  const layoutNodes: LayoutNode[] = [];
  const nodeById = new Map<string, LayoutNode>();
  const framePad = frameless ? 0 : FRAME_PAD;
  const frameHeaderH = frameless ? 0 : FRAME_HEADER;
  const colGap = frameless ? FRAMELESS_GAP : COL_GAP;
  const rowGap = frameless ? FRAMELESS_GAP : ROW_GAP;
  plans.forEach((plan, planIndex) => {
    const origin = packed.positions.get(plan.key) ?? { x: 0, y: 0 };
    const order = nodeOrders[planIndex];
    const byId = new Map(plan.nodes.map((node) => [node.id, node]));
    const integrated = plan.integrated;
    if (!frameless && !integrated) {
      frames.push({
        key: plan.key,
        title: plan.title,
        x: origin.x,
        y: origin.y,
        width: plan.width,
        height: plan.height,
        clusterCount: plan.nodes.length,
        memberCount: plan.nodes.reduce((sum, node) => sum + (node.member_count || 1), 0),
        layers: plan.layers,
        isSubdiagram: subdiagram,
      });
    }
    const planPad = integrated ? 8 : framePad;
    const planHeaderH = integrated ? 18 : frameHeaderH;
    order.forEach((nodeId, index) => {
      const node = byId.get(nodeId);
      if (!node) return;
      const box = measureNodeBox(node);
      const row = Math.floor(index / plan.cols);
      const col = index % plan.cols;
      const x = origin.x + planPad + col * (plan.colW + colGap) + (plan.colW - box.width) / 2;
      const y = origin.y + planHeaderH + row * (NODE_H + rowGap);
      const layoutNode: LayoutNode = {
        id: node.id,
        node,
        x,
        y,
        width: box.width,
        height: box.height,
        integratedBoundary: integrated ? plan.title : undefined,
      };
      layoutNodes.push(layoutNode);
      nodeById.set(node.id, layoutNode);
    });
  });

  const validEdges = edges.filter((edge) => nodeById.has(edge.source) && nodeById.has(edge.target));
  const ports = computePorts(layoutNodes, validEdges);
  const obstacles = buildObstacles(layoutNodes, frames);
  const portList = Array.from(ports.values());
  const router = buildGridRouter(layoutNodes, frames, obstacles, portList);

  const routingOrder = [...validEdges].sort((a, b) => {
    const aBoundary = a.is_boundary_crossing ? 0 : 1;
    const bBoundary = b.is_boundary_crossing ? 0 : 1;
    if (aBoundary !== bBoundary) return aBoundary - bBoundary;
    const sa = nodeById.get(a.source)!;
    const sb = nodeById.get(b.source)!;
    const ta = nodeById.get(a.target)!;
    const tb = nodeById.get(b.target)!;
    const da = Math.abs(sa.x + sa.width / 2 - (ta.x + ta.width / 2)) + Math.abs(sa.y + sa.height / 2 - (ta.y + ta.height / 2));
    const db = Math.abs(sb.x + sb.width / 2 - (tb.x + tb.width / 2)) + Math.abs(sb.y + sb.height / 2 - (tb.y + tb.height / 2));
    if (da !== db) return da - db;
    return a.id.localeCompare(b.id);
  });

  const pointsByEdge = new Map<string, [number, number][]>();
  for (const edge of routingOrder) {
    const sourcePort = ports.get(`${edge.id}|${edge.source}`);
    const targetPort = ports.get(`${edge.id}|${edge.target}`);
    if (!sourcePort || !targetPort) continue;
    pointsByEdge.set(edge.id, routeBetweenPorts(router, sourcePort, targetPort));
  }

  const preLabelBounds = computeGraphBounds(
    [...layoutNodes, ...frames],
    Array.from(pointsByEdge.values()).map((points) => ({ points })),
    { nodeMargin: 10, edgeMargin: 10 },
  );
  const labelBounds = {
    minX: preLabelBounds.minX - 24,
    minY: preLabelBounds.minY - 24,
    maxX: preLabelBounds.maxX + 24,
    maxY: preLabelBounds.maxY + 24,
  };

  const mergedLabelByEdge = mergeParallelEdgeLabels(validEdges);
  const labelEdges: EdgeLabelEdge[] = validEdges
    .filter((edge) => pointsByEdge.has(edge.id) && mergedLabelByEdge.get(edge.id))
    .map((edge) => {
      const displayLabel = mergedLabelByEdge.get(edge.id) || "";
      return {
        key: edge.id,
        label: displayLabel,
        points: pointsByEdge.get(edge.id)!,
        labelWidth: estimateLabelWidth(displayLabel),
        labelHeight: LABEL_HEIGHT,
      };
    });
  const labelFrames = [
    ...frames.map((frame) => ({
      x: frame.x,
      y: frame.y,
      width: frame.width,
      height: frame.height,
      headerHeight: FRAME_HEADER,
    })),
    ...layoutNodes
      .filter((node) => Boolean(node.integratedBoundary))
      .map((node) => ({
        x: node.x - 3,
        y: node.y - 3,
        width: node.width + 6,
        height: node.height + 6,
        headerHeight: 0,
      })),
  ];
  const placements = resolveEdgeLabelPositions(labelEdges, layoutNodes, {
    labelHeight: LABEL_HEIGHT,
    gap: 6,
    frameClearance: 10,
    tSteps: 21,
    maxPerpendicularSteps: 10,
    maxDisplacement: LABEL_MAX_DISPLACEMENT,
    bounds: labelBounds,
    frames: labelFrames,
  });
  const placementByKey = new Map(placements.map((placement) => [placement.key, placement]));

  const layoutEdges: LayoutEdge[] = validEdges
    .filter((edge) => pointsByEdge.has(edge.id))
    .map((edge) => {
      const placement = placementByKey.get(edge.id);
      const displayLabel = mergedLabelByEdge.get(edge.id) ?? "";
      return {
        id: edge.id,
        edge,
        points: pointsByEdge.get(edge.id)!,
        displayLabel,
        labelX: placement?.labelX ?? Number.NaN,
        labelY: placement?.labelY ?? Number.NaN,
        labelWidth: placement?.labelWidth ?? 0,
        labelHeight: placement?.labelHeight ?? 0,
      };
    });

  const bounds = computeGraphBounds([...layoutNodes, ...frames], layoutEdges, { nodeMargin: 12, edgeMargin: 12, labelMargin: 6 });
  return {
    nodes: layoutNodes,
    frames,
    edges: layoutEdges,
    bounds,
    width: bounds.width,
    height: bounds.height,
    nodeById,
  };
}
