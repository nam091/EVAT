import ELK from "elkjs/lib/elk.bundled.js";
import type { ElkExtendedEdge, ElkNode, ElkPort } from "elkjs/lib/elk-api";

import type { Asset, Flow } from "../../types";
import { componentTypeForAsset, componentTypeMeta } from "../catalog";
import type { DiagramLayout, DiagramNodeBox, DiagramSubColumnBox, DiagramZoneBox, DiagramZoneSubColumns } from "../layout";
import { nodeNameLines, nodeTextLayout } from "../nodeText";
import { topologyNodeHeight } from "../nodeSizing";
import { DIAGRAM_METRICS, MIN_TOPOLOGY_LABEL_WIDTH, estimateTopologyLabelWidth, type DiagramMetrics } from "../themeTokens";
import type { FlowBundle } from "../topologyFlows";

export const ELK_ZONE_ORDER = ["EXTERNAL", "DMZ", "APP", "DATA"] as const;

export interface ElkLayoutInput {
  assets: Asset[];
  bundles: FlowBundle[];
  metrics?: DiagramMetrics;
  nodeHeights?: Map<string, number>;
  zoneGap?: number;
}

export interface ElkLayoutResult {
  root: ElkNode;
  elapsedMs: number;
}

export interface ElkGraphBundle {
  graph: ElkNode;
  edgeIds: Map<string, string>;
  portOwners: Map<string, string>;
}

const ZONE_PADDING = "[top=40,left=16,bottom=16,right=16]";
const ELK_SUBLAYER_MIN_CAP = 20;
const ELK_SUBLAYER_MAX_CAP = 40;
const ELK_SUBLAYER_TARGET_COUNT = 3;
const ZONE_SPACING_OPTIONS = {
  "elk.layered.spacing.nodeNodeBetweenLayers": "32",
  "elk.layered.spacing.edgeNodeBetweenLayers": "8",
  "elk.layered.spacing.edgeEdgeBetweenLayers": "6",
};

function zoneComponents(zoneAssets: Asset[], bundles: FlowBundle[]): string[][] {
  const keys = new Set(zoneAssets.map((asset) => asset.asset_key));
  const adjacency = new Map<string, Set<string>>(zoneAssets.map((asset) => [asset.asset_key, new Set<string>()]));
  for (const bundle of bundles) {
    if (!keys.has(bundle.sourceKey) || !keys.has(bundle.targetKey)) continue;
    adjacency.get(bundle.sourceKey)?.add(bundle.targetKey);
    adjacency.get(bundle.targetKey)?.add(bundle.sourceKey);
  }
  const seen = new Set<string>();
  const components: string[][] = [];
  for (const asset of zoneAssets) {
    if (seen.has(asset.asset_key)) continue;
    const component: string[] = [];
    const stack = [asset.asset_key];
    seen.add(asset.asset_key);
    while (stack.length > 0) {
      const key = stack.pop()!;
      component.push(key);
      for (const neighbor of adjacency.get(key) ?? []) {
        if (seen.has(neighbor)) continue;
        seen.add(neighbor);
        stack.push(neighbor);
      }
    }
    component.sort();
    components.push(component);
  }
  return components;
}

function partitionZoneNodes(zoneAssets: Asset[], bundles: FlowBundle[], maxPerSub: number): string[][] | null {
  if (zoneAssets.length <= maxPerSub) return null;
  const components = zoneComponents(zoneAssets, bundles);
  if (components.some((component) => component.length > maxPerSub)) return null;
  const chunks = [...components].sort((a, b) => b.length - a.length || a[0].localeCompare(b[0]));
  const subCount = Math.ceil(zoneAssets.length / maxPerSub);
  const subs: string[][] = Array.from({ length: subCount }, () => []);
  for (const chunk of chunks) {
    let best = -1;
    for (let index = 0; index < subs.length; index += 1) {
      if (subs[index].length + chunk.length > maxPerSub) continue;
      if (best === -1 || subs[index].length < subs[best].length) best = index;
    }
    if (best === -1) {
      best = 0;
      for (let index = 1; index < subs.length; index += 1) {
        if (subs[index].length < subs[best].length) best = index;
      }
    }
    subs[best].push(...chunk);
  }
  return subs.filter((sub) => sub.length > 0);
}

function zoneOf(asset: Asset): string {
  return (asset.zone || "APP").toUpperCase();
}

function nodeHeightFor(asset: Asset, nodeHeights?: Map<string, number>): number {
  const provided = nodeHeights?.get(asset.asset_key);
  if (provided !== undefined) return provided;
  const meta = componentTypeMeta(componentTypeForAsset(asset));
  const base = topologyNodeHeight(meta, 0);
  const wrapped = nodeNameLines(asset).length > 1;
  return base + (wrapped ? (meta.value === "people_actor" ? 16 : 12) : 0);
}

export function elkEdgeId(bundleKey: string): string {
  return `elk-edge-${bundleKey}`;
}

export function elkPortId(bundleKey: string, side: "out" | "in"): string {
  return `elk-port-${bundleKey}-${side}`;
}

export function buildElkGraph(input: ElkLayoutInput): ElkGraphBundle {
  const metrics = input.metrics ?? DIAGRAM_METRICS;
  const assets = [...input.assets].sort((a, b) => a.asset_key.localeCompare(b.asset_key));
  const assetByKey = new Map(assets.map((asset) => [asset.asset_key, asset]));
  const activeZones = ELK_ZONE_ORDER.filter((zone) => assets.some((asset) => zoneOf(asset) === zone));
  const bundles = [...input.bundles]
    .filter((bundle) => assetByKey.has(bundle.sourceKey) && assetByKey.has(bundle.targetKey) && bundle.sourceKey !== bundle.targetKey)
    .sort((a, b) => a.key.localeCompare(b.key));

  const portsByNode = new Map<string, ElkPort[]>();
  const portOwners = new Map<string, string>();
  const addPort = (assetKey: string, bundleKey: string, side: "out" | "in") => {
    const id = elkPortId(bundleKey, side);
    portOwners.set(id, assetKey);
    const list = portsByNode.get(assetKey) ?? [];
    list.push({
      id,
      width: 0,
      height: 0,
      layoutOptions: { "elk.port.side": side === "out" ? "EAST" : "WEST" },
    });
    portsByNode.set(assetKey, list);
  };

  const edgeIds = new Map<string, string>();
  for (const bundle of bundles) {
    addPort(bundle.sourceKey, bundle.key, "out");
    addPort(bundle.targetKey, bundle.key, "in");
    edgeIds.set(bundle.key, elkEdgeId(bundle.key));
  }

  const nodeFor = (asset: Asset): ElkNode => {
    const meta = componentTypeMeta(componentTypeForAsset(asset));
    const width = nodeTextLayout(asset, "svg", meta, metrics).width;
    const height = nodeHeightFor(asset, input.nodeHeights);
    return {
      id: asset.asset_key,
      width,
      height,
      layoutOptions: { "elk.portConstraints": "FIXED_SIDE" },
      ports: portsByNode.get(asset.asset_key) ?? [],
    };
  };

  const splitZones = new Map<string, string[][]>();
  const children: ElkNode[] = [];
  for (const zone of activeZones) {
    const partition = ELK_ZONE_ORDER.indexOf(zone as (typeof ELK_ZONE_ORDER)[number]);
    const zoneAssets = assets.filter((asset) => zoneOf(asset) === zone);
    const subLayerCap = Math.min(
      ELK_SUBLAYER_MAX_CAP,
      Math.max(ELK_SUBLAYER_MIN_CAP, Math.ceil(zoneAssets.length / ELK_SUBLAYER_TARGET_COUNT)),
    );
    const subs = partitionZoneNodes(zoneAssets, bundles, subLayerCap);
    if (!subs) {
      const wrapLongChain = zoneAssets.length > subLayerCap;
      children.push({
        id: `zone-${zone}`,
        layoutOptions: {
          "elk.partitioning.partition": String(partition),
          "elk.padding": ZONE_PADDING,
          ...ZONE_SPACING_OPTIONS,
          ...(wrapLongChain
            ? {
                "elk.layered.wrapping.strategy": "MULTI_EDGE",
                "elk.aspectRatio": "0.1",
              }
            : {}),
        },
        children: zoneAssets.map(nodeFor),
      });
      continue;
    }
    splitZones.set(zone, subs);
    subs.forEach((sub, index) => {
      children.push({
        id: `zone-${zone}-sub-${index}`,
        layoutOptions: {
          "elk.partitioning.partition": String(partition),
          "elk.padding": ZONE_PADDING,
          ...ZONE_SPACING_OPTIONS,
        },
        children: sub.map((key) => nodeFor(assetByKey.get(key)!)),
      });
    });
  }

  const edges: ElkExtendedEdge[] = bundles.map((bundle) => ({
    id: elkEdgeId(bundle.key),
    sources: [elkPortId(bundle.key, "out")],
    targets: [elkPortId(bundle.key, "in")],
  }));
  for (const [zone, subs] of splitZones) {
    for (let index = 0; index < subs.length - 1; index += 1) {
      edges.push({
        id: `elk-sub-edge-${zone}-${index}`,
        sources: [`zone-${zone}-sub-${index}`],
        targets: [`zone-${zone}-sub-${index + 1}`],
      });
    }
  }

  const hasSplitZones = splitZones.size > 0;
  const maxLabelWidth = bundles.reduce((max, bundle) => Math.max(max, estimateTopologyLabelWidth(bundle.label)), MIN_TOPOLOGY_LABEL_WIDTH);
  const defaultZoneGap = Math.max(96, Math.min(168, maxLabelWidth - 26));
  const graph: ElkNode = {
    id: "root",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "RIGHT",
      "elk.edgeRouting": "ORTHOGONAL",
      "elk.hierarchyHandling": "INCLUDE_CHILDREN",
      "elk.partitioning.activate": "true",
      "elk.spacing.nodeNode": "28",
      "elk.layered.spacing.nodeNodeBetweenLayers": hasSplitZones ? "32" : String(input.zoneGap ?? defaultZoneGap),
      "elk.spacing.edgeNode": "20",
      "elk.layered.spacing.edgeNodeBetweenLayers": hasSplitZones ? "8" : "24",
      "elk.spacing.edgeEdge": "12",
      "elk.layered.spacing.edgeEdgeBetweenLayers": hasSplitZones ? "6" : "14",
      "elk.spacing.portPort": "8",
      "elk.layered.unnecessaryBendpoints": "true",
      "elk.layered.nodePlacement.strategy": hasSplitZones ? "SIMPLE" : "NETWORK_SIMPLEX",
      "elk.layered.crossingMinimization.strategy": "LAYER_SWEEP",
      "elk.layered.considerModelOrder.strategy": "NODES_AND_EDGES",
    },
    children,
    edges,
  };

  return { graph, edgeIds, portOwners };
}

let elkInstance: InstanceType<typeof ELK> | null = null;

function getElk(): InstanceType<typeof ELK> {
  if (!elkInstance) elkInstance = new ELK();
  return elkInstance;
}

function nowMs(): number {
  return typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now();
}

export async function runElkLayout(graph: ElkNode): Promise<ElkLayoutResult> {
  const started = nowMs();
  const cloned = JSON.parse(JSON.stringify(graph)) as ElkNode;
  const root = (await getElk().layout(cloned)) as ElkNode;
  return { root, elapsedMs: nowMs() - started };
}

function zoneNodesFor(root: ElkNode, zone: string): ElkNode[] {
  return (root.children ?? []).filter(
    (child) => child.id === `zone-${zone}` || child.id.startsWith(`zone-${zone}-sub-`),
  );
}

export function elkToDiagramLayout(
  root: ElkNode,
  assets: Asset[],
  flows: Flow[],
  metrics: DiagramMetrics = DIAGRAM_METRICS,
): DiagramLayout {
  const sortedAssets = [...assets].sort((a, b) => a.asset_key.localeCompare(b.asset_key));
  const assetByKey = new Map(sortedAssets.map((asset) => [asset.asset_key, asset]));
  const activeZones = ELK_ZONE_ORDER.filter((zone) => sortedAssets.some((asset) => zoneOf(asset) === zone));
  const zoneColumn = new Map<string, number>(activeZones.map((zone, index) => [zone, index]));
  const zoneBoxes: DiagramZoneBox[] = [];
  const positions = new Map<string, DiagramNodeBox>();
  const zoneSubColumns = new Map<string, DiagramZoneSubColumns>();

  for (const zone of activeZones) {
    const zoneNodes = zoneNodesFor(root, zone);
    if (zoneNodes.length === 0) continue;
    const zoneX = Math.min(...zoneNodes.map((node) => node.x ?? 0));
    const zoneY = Math.min(...zoneNodes.map((node) => node.y ?? 0));
    const zoneRight = Math.max(...zoneNodes.map((node) => (node.x ?? 0) + (node.width ?? 0)));
    const zoneBottom = Math.max(...zoneNodes.map((node) => (node.y ?? 0) + (node.height ?? 0)));
    const zoneWidth = zoneRight - zoneX;
    const zoneHeight = zoneBottom - zoneY;
    const zoneAssets = sortedAssets.filter((asset) => zoneOf(asset) === zone);
    zoneBoxes.push({ zone, x: zoneX, y: zoneY, width: zoneWidth, height: zoneHeight, count: zoneAssets.length });

    const rawNodes = zoneNodes.flatMap((zoneNode) =>
      (zoneNode.children ?? []).map((child) => {
        const asset = assetByKey.get(child.id);
        const meta = componentTypeMeta(componentTypeForAsset(asset ?? ({ asset_key: child.id, zone } as Asset)));
        return {
          id: child.id,
          x: (zoneNode.x ?? 0) + (child.x ?? 0),
          y: (zoneNode.y ?? 0) + (child.y ?? 0),
          width: child.width ?? metrics.NODE_W,
          height: child.height ?? metrics.NODE_H,
          componentType: meta.value,
        };
      }),
    );
    const columnXs = [...new Set(rawNodes.map((node) => Math.round(node.x * 100) / 100))].sort((a, b) => a - b);
    const columns: DiagramSubColumnBox[] = columnXs.map((x) => {
      const members = rawNodes.filter((node) => Math.round(node.x * 100) / 100 === x);
      const minX = Math.min(...members.map((node) => node.x));
      const maxX = Math.max(...members.map((node) => node.x + node.width));
      return { x: minX, width: maxX - minX };
    });
    const gaps: number[] = [];
    for (let index = 1; index < columns.length; index += 1) {
      gaps.push(Math.max(0, columns[index].x - (columns[index - 1].x + columns[index - 1].width)));
    }
    const gap = gaps.length > 0 ? gaps.reduce((sum, value) => sum + value, 0) / gaps.length : 0;
    zoneSubColumns.set(zone, {
      count: columns.length,
      x: zoneX,
      width: zoneWidth,
      gap,
      columns,
    });

    for (const node of rawNodes) {
      const columnIndex = columnXs.findIndex((x) => Math.round(x * 100) / 100 === Math.round(node.x * 100) / 100);
      const subColumn = columnIndex >= 0 ? columnIndex : 0;
      const column = columns[subColumn] ?? { x: node.x, width: node.width };
      positions.set(node.id, {
        assetKey: node.id,
        x: node.x,
        y: node.y,
        width: node.width,
        height: node.height,
        zone,
        columnIndex: zoneColumn.get(zone) ?? 0,
        componentType: node.componentType,
        subColumn,
        subColumnCount: columns.length,
        subColumnX: column.x,
        subColumnWidth: column.width,
      });
    }
  }

  const drawableFlows = flows.filter((flow) => assetByKey.has(flow.source_asset_key) && assetByKey.has(flow.target_asset_key));
  const corridorFlows = drawableFlows.filter((flow) => {
    const sourceColumn = zoneColumn.get(zoneOf(assetByKey.get(flow.source_asset_key)!)) ?? 0;
    const targetColumn = zoneColumn.get(zoneOf(assetByKey.get(flow.target_asset_key)!)) ?? 0;
    return Math.abs(targetColumn - sourceColumn) > 1;
  });
  const corridorLaneByFlow = new Map(corridorFlows.map((flow, lane) => [flow.flow_key, lane]));
  const topPad = zoneBoxes.length > 0 ? Math.min(...zoneBoxes.map((box) => box.y)) : 0;

  return {
    variant: "svg",
    width: root.width ?? 0,
    height: root.height ?? 0,
    activeZones,
    zoneColumn,
    zoneBoxes,
    zoneSubColumns,
    positions,
    topPad,
    corridorLaneByFlow,
    corridorCount: corridorFlows.length,
    sortedAssets,
    drawableFlows,
  };
}

export function zoneOrderIndex(zone: string): number {
  const index = ELK_ZONE_ORDER.indexOf(zone.toUpperCase() as (typeof ELK_ZONE_ORDER)[number]);
  return index >= 0 ? index : 99;
}

export function activeZoneOrder(assets: Asset[]): string[] {
  return ELK_ZONE_ORDER.filter((zone) => assets.some((asset) => zoneOf(asset) === zone));
}
