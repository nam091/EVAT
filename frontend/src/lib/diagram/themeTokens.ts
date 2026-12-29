export const DIAGRAM_FONT = '"Inter Variable", Inter, system-ui, sans-serif';
export const DIAGRAM_MONO_FONT = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace';

export const DIAGRAM_COLORS = {
  zoneStroke: "#94a3b8",
  zoneFill: "#f8fafc",
  zoneTitle: "#475569",
  zoneTitleDark: "#cbd5e1",
  nodeName: "#0f172a",
  nodeNameDark: "#f8fafc",
  nodeSub: "#475569",
  nodeSubDark: "#94a3b8",
  nodeMeta: "#64748b",
  nodeStroke: "#334155",
  nodeStrokeBlue: "#2563eb",
  nodeFill: "#ffffff",
  edgeInternal: "#475569",
  edgeCross: "#2563eb",
  edgeAttack: "#e11d48",
  labelBg: "#ffffff",
  labelBorder: "#cbd5e1",
  labelText: "#334155",
  attackLabelBg: "#fff1f2",
  attackLabelBorder: "#fda4af",
  attackLabelText: "#be123c",
  attackFill: "#fff1f2",
  attackStroke: "#e11d48",
} as const;

export const DIAGRAM_RADII = {
  zone: 10,
  external: 2,
  box: 8,
  sidecar: 12,
  cylinderSize: 10,
  bevel: 10,
  label: 5,
} as const;

export const DIAGRAM_TYPOGRAPHY = {
  zoneTitle: { size: 11, weight: 700, letterSpacing: "0.06em" },
  nodeName: { size: 15.5, weight: 700 },
  nodeSub: { size: 12.5, weight: 500 },
  nodeMeta: { size: 10.5, weight: 500 },
  nodeBadge: { size: 9, weight: 600 },
  edgeLabel: { size: 11, weight: 500 },
} as const;

export const DIAGRAM_METRICS = {
  PAD: 10,
  COL_W: 192,
  ZONE_GAP: 168,
  HEADER_H: 28,
  NODE_W: 184,
  BEVEL_NODE_W: 184,
  NODE_H: 56,
  CYLINDER_H: 68,
  ROW_GAP: 14,
  DRAWIO_ROW_GAP: 22,
  BEVEL: 10,
  RIM_H: 10,
  TOP_CORRIDOR_BASE: 16,
  TOP_CORRIDOR_STEP: 36,
  ZONE_TOP_BASE: 40,
  RIGHT_PAD: 16,
  SAME_LANE_OFFSET: 56,
  SAME_LANE_STEP: 36,
  MAX_SAME_LANES_PER_SIDE: 4,
  LANE_LABEL_MARGIN: 32,
  CROSS_LANE_OFFSET: 20,
  LABEL_HEIGHT: 18,
  RISK_BADGE_WIDTH: 58,
  RISK_BADGE_HEIGHT: 14,
  RISK_BADGE_GAP: 4,
  LABEL_MARGIN: 4,
  LABEL_GAP_MARGIN: 8,
  PORT_MIN_GAP: 20,
  FRAME_HEADER: 28,
  FRAME_PAD_BOTTOM: 12,
  LABEL_RESERVE: 34,
  SUBCOL_GAP: 56,
  HALO_EXTRA: 3.5,
  CORNER_RADIUS: 7,
  BUS_JUNCTION_RADIUS: 2.75,
  MIN_PARALLEL_GAP: 12,
} as const;

export type DiagramMetrics = { [K in keyof typeof DIAGRAM_METRICS]: number };

export const VISUAL_METRICS: DiagramMetrics = {
  ...DIAGRAM_METRICS,
  ZONE_GAP: 208,
};

export const SIMULATION_METRICS: DiagramMetrics = {
  ...DIAGRAM_METRICS,
  PAD: 10,
  COL_W: 192,
  ZONE_GAP: 168,
  HEADER_H: 28,
  NODE_W: 184,
  BEVEL_NODE_W: 184,
  NODE_H: 56,
  CYLINDER_H: 68,
  ROW_GAP: 14,
  DRAWIO_ROW_GAP: 22,
  TOP_CORRIDOR_STEP: 36,
  ZONE_TOP_BASE: 36,
  RIGHT_PAD: 20,
  FRAME_PAD_BOTTOM: 12,
  SAME_LANE_OFFSET: 56,
  SAME_LANE_STEP: 36,
  CROSS_LANE_OFFSET: 24,
  LABEL_GAP_MARGIN: 8,
};

export interface DiagramSafeInsets {
  top: number;
  right: number;
  bottom: number;
  left: number;
}

export function safeInsetsFor(shapeKind: string): DiagramSafeInsets {
  if (shapeKind === "cylinder") return { top: DIAGRAM_METRICS.RIM_H + 8, right: 12, bottom: 14, left: 12 };
  if (shapeKind === "bevel") {
    return { top: 8, right: DIAGRAM_METRICS.BEVEL + 8, bottom: 8, left: DIAGRAM_METRICS.BEVEL + 8 };
  }
  if (shapeKind === "queue") return { top: 8, right: 24, bottom: 8, left: 12 };
  if (shapeKind === "cache") return { top: 8, right: 12, bottom: 8, left: 12 };
  if (shapeKind === "monitor") return { top: 16, right: 12, bottom: 8, left: 12 };
  return { top: 8, right: 12, bottom: 8, left: 12 };
}

export const MIN_TOPOLOGY_LABEL_WIDTH = 96;

export function estimateLabelWidth(label: string): number {
  return Math.min(220, Math.max(48, label.length * 6.0 + 14));
}

export function estimateTopologyLabelWidth(label: string): number {
  return Math.max(MIN_TOPOLOGY_LABEL_WIDTH, estimateLabelWidth(label));
}

export const DRAWIO_FONT_STYLE = `fontFamily=${DIAGRAM_FONT};`;
export const DRAWIO_BOX_BASE = `whiteSpace=wrap;html=1;spacing=6;align=center;verticalAlign=middle;fillColor=#ffffff;strokeColor=#334155;strokeWidth=2;fontColor=#0f172a;fontSize=15;fontStyle=1;${DRAWIO_FONT_STYLE}`;
export const DRAWIO_BOX_BLUE = `whiteSpace=wrap;html=1;spacing=6;align=center;verticalAlign=middle;fillColor=#ffffff;strokeColor=#2563eb;strokeWidth=2;fontColor=#0f172a;fontSize=15;fontStyle=1;${DRAWIO_FONT_STYLE}`;
export const DRAWIO_NET_BASE = `aspect=fixed;html=1;outlineConnect=0;gradientColor=none;verticalLabelPosition=bottom;verticalAlign=top;labelPosition=center;align=center;fillColor=#ffffff;strokeColor=#334155;strokeWidth=2;fontColor=#0f172a;fontSize=15;fontStyle=1;spacingTop=2;spacing=0;labelBackgroundColor=none;absoluteArcSize=1;arcSize=${DIAGRAM_RADII.box};${DRAWIO_FONT_STYLE}`;
export const DRAWIO_K8S_BASE = `aspect=fixed;sketch=0;html=1;dashed=0;whitespace=wrap;verticalLabelPosition=bottom;verticalAlign=top;align=center;fillColor=#2563eb;strokeColor=#ffffff;fontColor=#0f172a;fontSize=15;fontStyle=1;spacingTop=2;spacing=0;labelBackgroundColor=none;absoluteArcSize=1;arcSize=${DIAGRAM_RADII.box};${DRAWIO_FONT_STYLE}`;
export const DRAWIO_CYLINDER_BASE = `shape=cylinder3;whiteSpace=wrap;html=1;boundedLbl=1;size=${DIAGRAM_RADII.cylinderSize};spacingTop=0;spacingLeft=8;spacingRight=8;align=center;verticalAlign=middle;fillColor=#ffffff;strokeColor=#334155;strokeWidth=2;fontColor=#0f172a;fontSize=15;fontStyle=1;${DRAWIO_FONT_STYLE}`;
export const DRAWIO_ZONE_STYLE = `rounded=1;absoluteArcSize=1;arcSize=${DIAGRAM_RADII.zone};whiteSpace=wrap;html=1;dashed=1;dashPattern=6 4;fillColor=#f8fafc;strokeColor=#94a3b8;verticalAlign=top;align=left;spacingLeft=12;spacingTop=8;fontStyle=1;fontSize=11;fontColor=#475569;letterSpacing=0.06em;${DRAWIO_FONT_STYLE}`;
export const DRAWIO_EDGE_BASE = `edgeStyle=orthogonalEdgeStyle;rounded=1;jettySize=auto;html=1;labelBackgroundColor=#ffffff;labelBorderColor=#cbd5e1;spacing=4;fontSize=11;fontColor=#334155;fontStyle=0;${DRAWIO_FONT_STYLE}endArrow=block;endFill=1;`;
