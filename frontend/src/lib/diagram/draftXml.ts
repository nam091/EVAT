import type { Asset, Flow } from "../types";
import { componentTypeForAsset, componentTypeMeta, privilegeTierLabel } from "./catalog";
import { layoutDiagram } from "./layout";
import { nodeTextLayout } from "./nodeText";
import { routeDiagram } from "./routing";
import { DIAGRAM_FONT, DIAGRAM_METRICS, DRAWIO_EDGE_BASE, DRAWIO_ZONE_STYLE } from "./themeTokens";

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function zoneLabelHtml(zone: string, count: number): string {
  return `<span style="font-family:${DIAGRAM_FONT};font-size:11px;font-weight:700;letter-spacing:0.06em;color:#475569">${escapeXml(zone)}</span><span style="font-family:${DIAGRAM_FONT};font-size:10px;font-weight:600;color:#64748b">\u00a0·\u00a0${count}</span>`;
}

function lifecycleLabel(asset: Asset): string | null {
  const status = (asset.lifecycle_status || "").toUpperCase();
  if (status === "PENDING_DECOMMISSION") return "Sắp ngừng dùng";
  if (status === "OBSOLETE" || status === "LEGACY") return "Legacy";
  return null;
}

function assetLabelHtml(asset: Asset, componentType: string, lines: string[], fontSize: number): string {
  const isPeople = componentType === "people_actor";
  const mainHtml = `<span style="font-family:${DIAGRAM_FONT};font-size:${fontSize}px;font-weight:700;color:#0f172a">${lines.map(escapeXml).join("<br>")}</span>`;
  if (isPeople) {
    const privilege = privilegeTierLabel(String(asset.selectors?.privilege_tier ?? "STANDARD_USER"));
    return `${mainHtml}<br><span style="font-family:${DIAGRAM_FONT};font-size:12.5px;font-weight:500;color:#475569">${escapeXml(privilege)}</span>`;
  }
  const lifecycle = lifecycleLabel(asset);
  if (lifecycle) {
    return `${mainHtml}<br><span style="font-family:${DIAGRAM_FONT};font-size:11px;font-weight:600;color:#92400e">${escapeXml(lifecycle)}</span>`;
  }
  return mainHtml;
}

export function buildDraftDrawioXml(assets: Asset[], flows: Flow[]): string {
  const layout = layoutDiagram(assets, flows, "drawio");
  const routed = routeDiagram(layout);
  const cells: string[] = [];

  for (const zoneBox of layout.zoneBoxes) {
    cells.push(
      `<mxCell id="zone-${escapeXml(zoneBox.zone)}" value="${escapeXml(zoneLabelHtml(zoneBox.zone, zoneBox.count))}" style="${escapeXml(DRAWIO_ZONE_STYLE)}" vertex="1" parent="1"><mxGeometry x="${zoneBox.x}" y="${zoneBox.y}" width="${zoneBox.width}" height="${zoneBox.height}" as="geometry"/></mxCell>`,
    );
  }

  for (const asset of layout.sortedAssets) {
    const position = layout.positions.get(asset.asset_key);
    if (!position) continue;
    const componentType = componentTypeForAsset(asset);
    const meta = componentTypeMeta(componentType);
    const textLayout = nodeTextLayout(asset, "drawio", meta, DIAGRAM_METRICS);
    const label = assetLabelHtml(asset, componentType, textLayout.lines, textLayout.fontSize);
    const style = meta.drawioStyle.replace("fontSize=15", `fontSize=${textLayout.fontSize}`);
    const cellId = `asset-${escapeXml(asset.asset_key)}`;
    cells.push(
      `<object label="${escapeXml(label)}" asset_key="${escapeXml(asset.asset_key)}" component_type="${escapeXml(componentType)}" id="${cellId}"><mxCell style="${escapeXml(style)}" vertex="1" parent="1"><mxGeometry x="${position.x}" y="${position.y}" width="${position.width}" height="${position.height}" as="geometry"/></mxCell></object>`,
    );
  }

  for (const edge of routed.edges) {
    const style = `${DRAWIO_EDGE_BASE}strokeWidth=${edge.strokeWidth};strokeColor=${edge.stroke};exitX=${edge.exitX};exitY=${edge.exitY.toFixed(4)};entryX=${edge.entryX};entryY=${edge.entryY.toFixed(4)};`;
    const pointsXml = edge.points.map(([x, y]) => `<mxPoint x="${x}" y="${y}"/>`).join("");
    const geometry =
      edge.points.length > 0
        ? `<mxGeometry x="${edge.labelFraction.toFixed(4)}" relative="1" as="geometry"><Array as="points">${pointsXml}</Array></mxGeometry>`
        : `<mxGeometry x="${edge.labelFraction.toFixed(4)}" relative="1" as="geometry"/>`;
    cells.push(
      `<object label="${escapeXml(edge.label)}" flow_key="${escapeXml(edge.flow.flow_key)}" id="flow-${edge.index}"><mxCell style="${escapeXml(style)}" edge="1" parent="1" source="asset-${escapeXml(edge.flow.source_asset_key)}" target="asset-${escapeXml(edge.flow.target_asset_key)}">${geometry}</mxCell></object>`,
    );
  }

  const pageWidth = Math.ceil(layout.width + 40);
  const pageHeight = Math.ceil(layout.height + 40);
  return `<mxfile host="app.diagrams.net"><diagram id="sac-draft" name="SAC DFD"><mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="${pageWidth}" pageHeight="${pageHeight}" math="0" shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>${cells.join("")}</root></mxGraphModel></diagram></mxfile>`;
}
