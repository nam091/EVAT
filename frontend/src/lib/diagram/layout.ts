import type { Asset, Flow } from "../types";
import { componentTypeForAsset, componentTypeMeta, zoneOrder, type ComponentType } from "./catalog";
import { nodeTextLayout } from "./nodeText";
import { DIAGRAM_METRICS, type DiagramMetrics } from "./themeTokens";

export type DiagramVariant = "drawio" | "svg";

export interface DiagramNodeBox {
  assetKey: string;
  x: number;
  y: number;
  width: number;
  height: number;
  zone: string;
  columnIndex: number;
  componentType: ComponentType;
  subColumn: number;
  subColumnCount: number;
  subColumnX: number;
  subColumnWidth: number;
}

export interface DiagramZoneBox {
  zone: string;
  x: number;
  y: number;
  width: number;
  height: number;
  count: number;
}

export interface DiagramSubColumnBox {
  x: number;
  width: number;
}

export interface DiagramZoneSubColumns {
  count: number;
  x: number;
  width: number;
  gap: number;
  columns: DiagramSubColumnBox[];
}

export interface LayoutOptions {
  nodeHeights?: Map<string, number>;
}

export interface DiagramLayout {
  variant: DiagramVariant;
  width: number;
  height: number;
  activeZones: string[];
  zoneColumn: Map<string, number>;
  zoneBoxes: DiagramZoneBox[];
  zoneSubColumns: Map<string, DiagramZoneSubColumns>;
  positions: Map<string, DiagramNodeBox>;
  topPad: number;
  corridorLaneByFlow: Map<string, number>;
  corridorCount: number;
  sortedAssets: Asset[];
  drawableFlows: Flow[];
}

const CENTRAL_COMPONENT_TYPES = new Set([
  "identity_sso",
  "vault_kms",
  "message_queue",
  "cache",
  "siem_logging",
]);

export function subColumnCountFor(nodeCount: number): number {
  if (nodeCount > 16) return 3;
  if (nodeCount > 6) return 2;
  return 1;
}

function zoneOfAsset(assetByKey: Map<string, Asset>, key: string): string {
  return (assetByKey.get(key)?.zone || "APP").toUpperCase();
}

export function subColumnLayout(
  zoneAssets: Asset[],
  flows: Flow[],
  zoneColumn: Map<string, number>,
  assetByKey: Map<string, Asset>,
): Map<string, number> {
  const result = new Map<string, number>();
  const count = subColumnCountFor(zoneAssets.length);
  if (count <= 1) {
    for (const asset of zoneAssets) result.set(asset.asset_key, 0);
    return result;
  }
  const zone = (zoneAssets[0]?.zone || "APP").toUpperCase();
  const zoneCol = zoneColumn.get(zone) ?? 0;
  const scored: { key: string; score: number }[] = [];

  for (const asset of zoneAssets) {
    const key = asset.asset_key;
    let incomingLeft = false;
    let outgoingRight = false;
    let incomingOther = false;
    let outgoingOther = false;
    let internalCount = 0;
    for (const flow of flows) {
      const isSource = flow.source_asset_key === key;
      const isTarget = flow.target_asset_key === key;
      if (!isSource && !isTarget) continue;
      const otherKey = isSource ? flow.target_asset_key : flow.source_asset_key;
      const otherZone = zoneOfAsset(assetByKey, otherKey);
      const otherCol = zoneColumn.get(otherZone) ?? zoneCol;
      if (otherZone === zone) {
        internalCount += 1;
        continue;
      }
      if (isTarget) {
        incomingOther = true;
        if (otherCol < zoneCol) incomingLeft = true;
      }
      if (isSource) {
        outgoingOther = true;
        if (otherCol > zoneCol) outgoingRight = true;
      }
    }
    const componentType = componentTypeForAsset(asset);
    const central = CENTRAL_COMPONENT_TYPES.has(componentType);
    const terminal = incomingOther && !outgoingOther;
    let score: number;
    if (incomingLeft && !outgoingRight) score = 0;
    else if (outgoingRight || (terminal && !incomingLeft)) score = 2;
    else if (central) score = 1;
    else if (internalCount > 0 && !incomingLeft && !outgoingRight) score = 1;
    else if (outgoingOther) score = 2;
    else if (incomingOther) score = 0;
    else score = 1;
    scored.push({ key, score });
  }

  scored.sort((a, b) => a.score - b.score || a.key.localeCompare(b.key));
  const columns: string[][] = Array.from({ length: count }, () => []);
  if (count === 2) {
    const leftCount = Math.ceil(scored.length / 2);
    scored.forEach((item, index) => columns[index < leftCount ? 0 : 1].push(item.key));
  } else {
    const leftCount = Math.ceil(scored.length / 3);
    const rightCount = Math.ceil(scored.length / 3);
    const centerCount = Math.max(0, scored.length - leftCount - rightCount);
    scored.forEach((item, index) => {
      if (index < leftCount) columns[0].push(item.key);
      else if (index < leftCount + centerCount) columns[1].push(item.key);
      else columns[2].push(item.key);
    });
  }

  columns.forEach((keys, index) => {
    for (const key of keys) result.set(key, index);
  });
  for (const asset of zoneAssets) {
    if (!result.has(asset.asset_key)) result.set(asset.asset_key, 0);
  }
  return result;
}

export function barycenterOrder(
  zoneAssets: Asset[],
  flows: Flow[],
  centers: Map<string, number>,
  subColumns: Map<string, number>,
): Map<number, string[]> {
  const neighbors = new Map<string, string[]>();
  for (const asset of zoneAssets) neighbors.set(asset.asset_key, []);
  for (const flow of flows) {
    if (!neighbors.has(flow.source_asset_key) || !neighbors.has(flow.target_asset_key)) continue;
    if (flow.source_asset_key === flow.target_asset_key) continue;
    neighbors.get(flow.source_asset_key)?.push(flow.target_asset_key);
    neighbors.get(flow.target_asset_key)?.push(flow.source_asset_key);
  }
  const groups = new Map<number, { key: string; barycenter: number }[]>();
  for (const asset of zoneAssets) {
    const subColumn = subColumns.get(asset.asset_key) ?? 0;
    const connected = (neighbors.get(asset.asset_key) ?? [])
      .map((key) => centers.get(key))
      .filter((value): value is number => value !== undefined);
    const own = centers.get(asset.asset_key) ?? 0;
    const barycenter =
      connected.length > 0 ? connected.reduce((sum, value) => sum + value, 0) / connected.length : own;
    const list = groups.get(subColumn) ?? [];
    list.push({ key: asset.asset_key, barycenter });
    groups.set(subColumn, list);
  }
  const ordered = new Map<number, string[]>();
  for (const [subColumn, list] of groups) {
    ordered.set(
      subColumn,
      [...list]
        .sort((a, b) => a.barycenter - b.barycenter || a.key.localeCompare(b.key))
        .map((item) => item.key),
    );
  }
  return ordered;
}

function layoutDrawio(
  sortedAssets: Asset[],
  flows: Flow[],
  metrics: DiagramMetrics,
  options: LayoutOptions,
): DiagramLayout {
  const {
    PAD,
    COL_W,
    ZONE_GAP,
    HEADER_H,
    NODE_H,
    DRAWIO_ROW_GAP,
    ZONE_TOP_BASE,
    TOP_CORRIDOR_STEP,
    RIGHT_PAD,
    FRAME_PAD_BOTTOM,
    LABEL_RESERVE,
    SAME_LANE_OFFSET,
    SAME_LANE_STEP,
    MAX_SAME_LANES_PER_SIDE,
    LANE_LABEL_MARGIN,
  } = metrics;
  const activeZones = zoneOrder(sortedAssets).filter((zone) =>
    sortedAssets.some((asset) => (asset.zone || "APP").toUpperCase() === zone),
  );
  const zoneColumn = new Map(activeZones.map((zone, index) => [zone, index]));
  const assetByKey = new Map(sortedAssets.map((asset) => [asset.asset_key, asset]));
  const zoneOf = (assetKey: string) => (assetByKey.get(assetKey)?.zone || "APP").toUpperCase();
  const drawableFlows = flows.filter((flow) => assetByKey.has(flow.source_asset_key) && assetByKey.has(flow.target_asset_key));
  const corridorFlows = drawableFlows.filter((flow) => {
    const sourceColumn = zoneColumn.get(zoneOf(flow.source_asset_key)) ?? 0;
    const targetColumn = zoneColumn.get(zoneOf(flow.target_asset_key)) ?? 0;
    return targetColumn !== sourceColumn + 1 && targetColumn !== sourceColumn;
  });
  const corridorLaneByFlow = new Map(corridorFlows.map((flow, lane) => [flow.flow_key, lane]));
  const topPad = ZONE_TOP_BASE + corridorFlows.length * TOP_CORRIDOR_STEP;

  const sameColumnCounts = new Map<number, number>();
  for (const flow of drawableFlows) {
    const sourceColumn = zoneColumn.get(zoneOf(flow.source_asset_key)) ?? 0;
    const targetColumn = zoneColumn.get(zoneOf(flow.target_asset_key)) ?? 0;
    if (sourceColumn === targetColumn) {
      sameColumnCounts.set(sourceColumn, (sameColumnCounts.get(sourceColumn) ?? 0) + 1);
    }
  }
  const baseWidth = PAD * 2 + activeZones.length * COL_W + Math.max(0, activeZones.length - 1) * ZONE_GAP + RIGHT_PAD;
  let leftPad = 0;
  let rightPad = 0;
  for (const [columnIndex, count] of sameColumnCounts) {
    const lanes = Math.min(MAX_SAME_LANES_PER_SIDE, Math.max(1, Math.ceil(count / 2)));
    const offset = SAME_LANE_OFFSET + (lanes - 1) * SAME_LANE_STEP;
    const baseFrameX = PAD + columnIndex * (COL_W + ZONE_GAP);
    const leftLaneMin = baseFrameX - offset;
    if (leftLaneMin < LANE_LABEL_MARGIN) leftPad = Math.max(leftPad, LANE_LABEL_MARGIN - leftLaneMin);
    const rightLaneMax = baseFrameX + COL_W + offset;
    if (rightLaneMax + LANE_LABEL_MARGIN > baseWidth) {
      rightPad = Math.max(rightPad, rightLaneMax + LANE_LABEL_MARGIN - baseWidth);
    }
  }

  const rowGap = DRAWIO_ROW_GAP;
  const positions = new Map<string, DiagramNodeBox>();
  const zoneBoxes: DiagramZoneBox[] = [];
  const zoneSubColumns = new Map<string, DiagramZoneSubColumns>();
  let maxFrameBottom = topPad + HEADER_H + NODE_H + FRAME_PAD_BOTTOM;

  activeZones.forEach((zone, columnIndex) => {
    const zoneAssets = sortedAssets.filter((asset) => (asset.zone || "APP").toUpperCase() === zone);
    const rowHeights = zoneAssets.map((asset) => {
      const meta = componentTypeMeta(componentTypeForAsset(asset));
      const override = options.nodeHeights?.get(asset.asset_key);
      if (override !== undefined) return override;
      const textLayout = nodeTextLayout(asset, "drawio", meta, metrics);
      if (!meta.labelBelow) return Math.max(meta.minHeight, Math.ceil(textLayout.lines.length * textLayout.lineHeight + 12));
      const reserve = meta.value === "people_actor" ? LABEL_RESERVE + 16 : LABEL_RESERVE;
      const extraLines = Math.max(0, textLayout.lines.length - 1) * 18;
      return meta.minHeight + reserve + extraLines;
    });
    const rowsHeight = rowHeights.reduce((sum, height) => sum + height, 0) + Math.max(0, zoneAssets.length - 1) * rowGap;
    const frameX = PAD + leftPad + columnIndex * (COL_W + ZONE_GAP);
    const frameY = topPad;
    const frameH = HEADER_H + Math.max(NODE_H, rowsHeight) + FRAME_PAD_BOTTOM;
    zoneBoxes.push({ zone, x: frameX, y: frameY, width: COL_W, height: frameH, count: zoneAssets.length });
    zoneSubColumns.set(zone, {
      count: 1,
      x: frameX,
      width: COL_W,
      gap: 0,
      columns: [{ x: frameX, width: COL_W }],
    });
    maxFrameBottom = Math.max(maxFrameBottom, frameY + frameH);

    let cursorY = frameY + HEADER_H;
    zoneAssets.forEach((asset, rowIndex) => {
      const componentType = componentTypeForAsset(asset);
      const meta = componentTypeMeta(componentType);
      const nodeWidth = nodeTextLayout(asset, "drawio", meta, metrics).width;
      const nodeHeight = meta.minHeight;
      positions.set(asset.asset_key, {
        assetKey: asset.asset_key,
        x: frameX + (COL_W - nodeWidth) / 2,
        y: cursorY,
        width: nodeWidth,
        height: nodeHeight,
        zone,
        columnIndex,
        componentType,
        subColumn: 0,
        subColumnCount: 1,
        subColumnX: frameX,
        subColumnWidth: COL_W,
      });
      cursorY += rowHeights[rowIndex] + rowGap;
    });
  });

  const width = baseWidth + leftPad + rightPad;
  const height = maxFrameBottom + PAD;
  return {
    variant: "drawio",
    width,
    height,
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

function layoutSvg(
  sortedAssets: Asset[],
  flows: Flow[],
  metrics: DiagramMetrics,
  options: LayoutOptions,
): DiagramLayout {
  const {
    PAD,
    COL_W,
    ZONE_GAP,
    HEADER_H,
    NODE_H,
    ROW_GAP,
    ZONE_TOP_BASE,
    TOP_CORRIDOR_STEP,
    RIGHT_PAD,
    FRAME_PAD_BOTTOM,
    SAME_LANE_OFFSET,
    SAME_LANE_STEP,
    MAX_SAME_LANES_PER_SIDE,
    LANE_LABEL_MARGIN,
    SUBCOL_GAP,
  } = metrics;
  const activeZones = zoneOrder(sortedAssets).filter((zone) =>
    sortedAssets.some((asset) => (asset.zone || "APP").toUpperCase() === zone),
  );
  const zoneColumn = new Map(activeZones.map((zone, index) => [zone, index]));
  const assetByKey = new Map(sortedAssets.map((asset) => [asset.asset_key, asset]));
  const zoneOf = (assetKey: string) => (assetByKey.get(assetKey)?.zone || "APP").toUpperCase();
  const drawableFlows = flows.filter((flow) => assetByKey.has(flow.source_asset_key) && assetByKey.has(flow.target_asset_key));
  const corridorFlows = drawableFlows.filter((flow) => {
    const sourceColumn = zoneColumn.get(zoneOf(flow.source_asset_key)) ?? 0;
    const targetColumn = zoneColumn.get(zoneOf(flow.target_asset_key)) ?? 0;
    return targetColumn !== sourceColumn + 1 && targetColumn !== sourceColumn;
  });
  const corridorLaneByFlow = new Map(corridorFlows.map((flow, lane) => [flow.flow_key, lane]));
  const topPad = ZONE_TOP_BASE + corridorFlows.length * TOP_CORRIDOR_STEP;

  const zoneAssetsByZone = new Map<string, Asset[]>();
  for (const zone of activeZones) {
    zoneAssetsByZone.set(
      zone,
      sortedAssets.filter((asset) => (asset.zone || "APP").toUpperCase() === zone),
    );
  }
  const subColumnsByZone = new Map<string, Map<string, number>>();
  const subColumnCounts = new Map<string, number>();
  const zoneWidths = new Map<string, number>();
  for (const zone of activeZones) {
    const zoneAssets = zoneAssetsByZone.get(zone) ?? [];
    const count = subColumnCountFor(zoneAssets.length);
    subColumnCounts.set(zone, count);
    subColumnsByZone.set(zone, subColumnLayout(zoneAssets, drawableFlows, zoneColumn, assetByKey));
    zoneWidths.set(zone, count * COL_W + Math.max(0, count - 1) * SUBCOL_GAP);
  }

  const baseFrameXs = new Map<string, number>();
  let cursorX = PAD;
  for (const zone of activeZones) {
    baseFrameXs.set(zone, cursorX);
    cursorX += (zoneWidths.get(zone) ?? COL_W) + ZONE_GAP;
  }
  const baseWidth = PAD * 2 + activeZones.reduce((sum, zone) => sum + (zoneWidths.get(zone) ?? COL_W), 0) + Math.max(0, activeZones.length - 1) * ZONE_GAP + RIGHT_PAD;

  const sameColumnCounts = new Map<number, number>();
  for (const flow of drawableFlows) {
    const sourceZone = zoneOf(flow.source_asset_key);
    const targetZone = zoneOf(flow.target_asset_key);
    const sourceColumn = zoneColumn.get(sourceZone) ?? 0;
    const targetColumn = zoneColumn.get(targetZone) ?? 0;
    if (sourceColumn !== targetColumn) continue;
    const sourceSub = subColumnsByZone.get(sourceZone)?.get(flow.source_asset_key) ?? 0;
    const targetSub = subColumnsByZone.get(targetZone)?.get(flow.target_asset_key) ?? 0;
    if (sourceSub === targetSub) {
      sameColumnCounts.set(sourceColumn, (sameColumnCounts.get(sourceColumn) ?? 0) + 1);
    }
  }
  let leftPad = 0;
  let rightPad = 0;
  for (const [columnIndex, count] of sameColumnCounts) {
    const zone = activeZones[columnIndex];
    if (!zone) continue;
    const lanes = Math.min(MAX_SAME_LANES_PER_SIDE, Math.max(1, Math.ceil(count / 2)));
    const offset = SAME_LANE_OFFSET + (lanes - 1) * SAME_LANE_STEP;
    const frameX = baseFrameXs.get(zone) ?? PAD;
    const frameWidth = zoneWidths.get(zone) ?? COL_W;
    const leftLaneMin = frameX - offset;
    if (leftLaneMin < LANE_LABEL_MARGIN) leftPad = Math.max(leftPad, LANE_LABEL_MARGIN - leftLaneMin);
    const rightLaneMax = frameX + frameWidth + offset;
    if (rightLaneMax + LANE_LABEL_MARGIN > baseWidth) {
      rightPad = Math.max(rightPad, rightLaneMax + LANE_LABEL_MARGIN - baseWidth);
    }
  }

  const rowHeights = new Map<string, number>();
  for (const asset of sortedAssets) {
    const meta = componentTypeMeta(componentTypeForAsset(asset));
    const override = options.nodeHeights?.get(asset.asset_key);
    if (override !== undefined) {
      rowHeights.set(asset.asset_key, override);
      continue;
    }
    const textLayout = nodeTextLayout(asset, "svg", meta, metrics);
    const extraLines = textLayout.lines.length > 1 ? 12 : 0;
    rowHeights.set(asset.asset_key, meta.svgHeight + extraLines);
  }

  const positions = new Map<string, DiagramNodeBox>();
  const zoneBoxMap = new Map<string, DiagramZoneBox>();
  const zoneSubColumns = new Map<string, DiagramZoneSubColumns>();
  const frameY = topPad;
  const frameXs = new Map<string, number>();
  for (const zone of activeZones) frameXs.set(zone, (baseFrameXs.get(zone) ?? PAD) + leftPad);

  const placeZone = (zone: string, orders: Map<number, string[]>) => {
    const frameX = frameXs.get(zone) ?? PAD;
    const count = subColumnCounts.get(zone) ?? 1;
    const columns: DiagramSubColumnBox[] = [];
    for (let subColumn = 0; subColumn < count; subColumn += 1) {
      columns.push({ x: frameX + subColumn * (COL_W + SUBCOL_GAP), width: COL_W });
    }
    zoneSubColumns.set(zone, {
      count,
      x: frameX,
      width: zoneWidths.get(zone) ?? COL_W,
      gap: SUBCOL_GAP,
      columns,
    });
    let maxBottom = frameY + HEADER_H + NODE_H;
    for (let subColumn = 0; subColumn < count; subColumn += 1) {
      const order = orders.get(subColumn) ?? [];
      let cursorY = frameY + HEADER_H;
      for (const key of order) {
        const asset = assetByKey.get(key);
        if (!asset) continue;
        const componentType = componentTypeForAsset(asset);
        const meta = componentTypeMeta(componentType);
        const nodeWidth = nodeTextLayout(asset, "svg", meta, metrics).width;
        const nodeHeight = rowHeights.get(key) ?? meta.svgHeight;
        const column = columns[subColumn];
        positions.set(key, {
          assetKey: key,
          x: column.x + (COL_W - nodeWidth) / 2,
          y: cursorY,
          width: nodeWidth,
          height: nodeHeight,
          zone,
          columnIndex: zoneColumn.get(zone) ?? 0,
          componentType,
          subColumn,
          subColumnCount: count,
          subColumnX: column.x,
          subColumnWidth: COL_W,
        });
        cursorY += nodeHeight + ROW_GAP;
        maxBottom = Math.max(maxBottom, cursorY - ROW_GAP);
      }
    }
    const frameH = Math.max(HEADER_H + NODE_H + FRAME_PAD_BOTTOM, maxBottom - frameY + FRAME_PAD_BOTTOM);
    zoneBoxMap.set(zone, {
      zone,
      x: frameX,
      y: frameY,
      width: zoneWidths.get(zone) ?? COL_W,
      height: frameH,
      count: zoneAssetsByZone.get(zone)?.length ?? 0,
    });
  };

  const initialOrders = new Map<string, Map<number, string[]>>();
  for (const zone of activeZones) {
    const zoneAssets = zoneAssetsByZone.get(zone) ?? [];
    const subColumns = subColumnsByZone.get(zone) ?? new Map<string, number>();
    const orders = new Map<number, string[]>();
    const count = subColumnCounts.get(zone) ?? 1;
    for (let subColumn = 0; subColumn < count; subColumn += 1) {
      orders.set(
        subColumn,
        zoneAssets
          .filter((asset) => (subColumns.get(asset.asset_key) ?? 0) === subColumn)
          .map((asset) => asset.asset_key)
          .sort((a, b) => a.localeCompare(b)),
      );
    }
    initialOrders.set(zone, orders);
    placeZone(zone, orders);
  }

  for (let pass = 0; pass < 3; pass += 1) {
    const centers = new Map<string, number>();
    for (const [key, box] of positions) centers.set(key, box.y + box.height / 2);
    const nextOrders = new Map<string, Map<number, string[]>>();
    for (const zone of activeZones) {
      const zoneAssets = zoneAssetsByZone.get(zone) ?? [];
      const subColumns = subColumnsByZone.get(zone) ?? new Map<string, number>();
      nextOrders.set(zone, barycenterOrder(zoneAssets, drawableFlows, centers, subColumns));
    }
    for (const zone of activeZones) {
      const orders = nextOrders.get(zone);
      if (orders) placeZone(zone, orders);
    }
  }

  const zoneBoxes = activeZones.map((zone) => zoneBoxMap.get(zone)).filter((box): box is DiagramZoneBox => Boolean(box));
  const width = baseWidth + leftPad + rightPad;
  const height = Math.max(...zoneBoxes.map((box) => box.y + box.height), frameY + HEADER_H + NODE_H + FRAME_PAD_BOTTOM) + PAD;
  return {
    variant: "svg",
    width,
    height,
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

export function layoutDiagram(
  assets: Asset[],
  flows: Flow[],
  variant: DiagramVariant,
  metrics: DiagramMetrics = DIAGRAM_METRICS,
  options: LayoutOptions = {},
): DiagramLayout {
  const sortedAssets = [...assets].sort((a, b) => a.asset_key.localeCompare(b.asset_key));
  if (variant === "drawio") return layoutDrawio(sortedAssets, flows, metrics, options);
  return layoutSvg(sortedAssets, flows, metrics, options);
}
