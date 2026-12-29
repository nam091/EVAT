import type { Flow } from "../../lib/types";
import type { RoutedEdge } from "../../lib/diagram";
import { DIAGRAM_COLORS, DIAGRAM_FONT, DIAGRAM_METRICS, DIAGRAM_RADII, DIAGRAM_TYPOGRAPHY } from "../../lib/diagram";

export interface TopologyEdgeProps {
  edge: RoutedEdge;
  attack: boolean;
  connected: boolean;
  focused?: boolean;
  hovered: boolean;
  hoverDimmed: boolean;
  dimmed: boolean;
  dimmedInternal?: boolean;
  onHover: (bundleKey: string | null) => void;
  riskCount?: number;
  riskSeverity?: string;
  onSelect?: (edge: RoutedEdge) => void;
  onSelectFlow?: (flow: Flow) => void;
  opacity?: number;
  strokeWidth?: number;
}

function edgeKindLabel(kind: RoutedEdge["kind"]): "adjacent" | "same-column" | "corridor" | "subcolumn" {
  if (kind === "forward") return "adjacent";
  if (kind === "same") return "same-column";
  if (kind === "subcolumn") return "subcolumn";
  return "corridor";
}

export function edgePathData(edge: RoutedEdge): string {
  if (edge.roundedPath) return edge.roundedPath;
  const { source, target, exitY, entryY } = edge;
  const sy = source.y + source.height * exitY;
  const ty = target.y + target.height * entryY;
  if (edge.kind === "forward" || edge.kind === "subcolumn") {
    const sourceRight = source.x + source.width;
    const targetLeft = target.x;
    const branchX = edge.trunkX ?? edge.labelX;
    return `M ${sourceRight} ${sy} L ${branchX} ${sy} L ${branchX} ${ty} L ${targetLeft} ${ty}`;
  }
  if (edge.kind === "same") {
    const side = edge.side ?? "right";
    const sourceSideX = side === "right" ? source.x + source.width : source.x;
    const targetSideX = side === "right" ? target.x + target.width : target.x;
    const laneX = edge.laneX ?? edge.points[0]?.[0] ?? edge.labelX;
    return `M ${sourceSideX} ${sy} L ${laneX} ${sy} L ${laneX} ${ty} L ${targetSideX} ${ty}`;
  }
  const [sourceLane, sourceLaneY] = edge.points[0] ?? [edge.labelX, sy];
  const [, laneY] = edge.points[1] ?? [sourceLane, edge.labelY];
  const [targetLane, targetLaneY] = edge.points[3] ?? edge.points[2] ?? [edge.labelX, laneY];
  const sourceRight = source.x + source.width;
  const targetRight = target.x + target.width;
  return `M ${sourceRight} ${sourceLaneY} L ${sourceLane} ${sourceLaneY} L ${sourceLane} ${laneY} L ${targetLane} ${laneY} L ${targetLane} ${targetLaneY} L ${targetRight} ${targetLaneY}`;
}

function edgeKeyOf(edge: RoutedEdge): string {
  return edge.bundleKey ?? edge.flow.flow_key;
}

export function TopologyEdgePath({
  edge,
  attack,
  connected,
  focused = false,
  hovered,
  hoverDimmed,
  dimmed,
  dimmedInternal = false,
  onHover,
  onSelect,
  onSelectFlow,
  opacity,
  strokeWidth,
}: TopologyEdgeProps) {
  const flowKey = edge.flow.flow_key;
  const edgeKey = edgeKeyOf(edge);
  const pathData = edgePathData(edge);
  const stroke = attack
    ? DIAGRAM_COLORS.attackStroke
    : connected || focused || hovered
      ? DIAGRAM_COLORS.edgeCross
      : edge.stroke;
  const computedWidth = strokeWidth ?? (hovered ? 3.2 : attack ? 2.8 : connected || focused ? 2.4 : Number(edge.strokeWidth));
  const markerId = attack
    ? "topo-arrow-attack"
    : connected || focused || edge.bundle?.crossesTrustBoundary || edge.flow.crosses_trust_boundary || hovered
      ? "topo-arrow-cross"
      : "topo-arrow-normal";
  const markerEnd = edge.markerEnd === false ? undefined : `url(#${markerId})`;
  const markerStart = edge.markerStart ? `url(#${markerId})` : undefined;
  const computedOpacity = opacity ?? (hoverDimmed ? 0.15 : dimmed ? 0.18 : 1);
  const handleSelect = () => {
    if (onSelect) onSelect(edge);
    else onSelectFlow?.(edge.flow);
  };
  return (
    <g
      data-testid={`topology-edge-${edgeKey}`}
      data-flow-key={flowKey}
      data-bundle-key={edgeKey}
      data-source-key={edge.sourceKey}
      data-target-key={edge.targetKey}
      data-flow-keys={(edge.flowKeys ?? [flowKey]).join(",")}
      data-edge-kind={edgeKindLabel(edge.kind)}
      data-shared-trunk={edge.trunkX !== undefined || edge.busRole === "branch" ? "true" : "false"}
      data-bus-id={edge.busId ?? ""}
      data-bus-class={edge.busClass ?? ""}
      data-bus-direction={edge.busDirection ?? ""}
      data-bus-role={edge.busRole ?? "single"}
      data-bus-trunk-x={edge.busTrunkX ?? ""}
      data-focused={focused ? "true" : "false"}
      data-dimmed-internal={dimmedInternal ? "true" : "false"}
      data-hovered={hovered ? "true" : "false"}
      style={{ opacity: computedOpacity, transition: "opacity 120ms ease" }}
      onMouseEnter={() => onHover(edgeKey)}
      onMouseLeave={() => onHover(null)}
      onClick={(event) => {
        event.stopPropagation();
        handleSelect();
      }}
    >
      <path
        data-testid={`topology-edge-halo-${edgeKey}`}
        data-halo="true"
        d={pathData}
        fill="none"
        stroke="var(--canvas)"
        strokeWidth={computedWidth + DIAGRAM_METRICS.HALO_EXTRA}
        strokeLinejoin="round"
        style={{ pointerEvents: "none" }}
      />
      <path
        data-testid={`topology-edge-path-${edgeKey}`}
        d={pathData}
        fill="none"
        stroke={stroke}
        strokeWidth={computedWidth}
        strokeLinejoin="round"
        markerEnd={markerEnd}
        markerStart={markerStart}
        style={{ pointerEvents: "stroke", cursor: "pointer", transition: "opacity 120ms ease" }}
      />
      <path
        data-testid={`topology-edge-hit-${edgeKey}`}
        d={pathData}
        fill="none"
        stroke="transparent"
        strokeWidth={Math.max(12, computedWidth + 8)}
        strokeLinejoin="round"
        style={{ pointerEvents: "stroke", cursor: "pointer" }}
      />
    </g>
  );
}

export function TopologyEdgeLabel({
  edge,
  attack,
  connected,
  focused = false,
  hovered,
  hoverDimmed,
  dimmed,
  onHover,
  riskCount = 0,
  riskSeverity,
  onSelect,
  onSelectFlow,
  opacity,
}: TopologyEdgeProps) {
  const flowKey = edge.flow.flow_key;
  const edgeKey = edgeKeyOf(edge);
  const maxChars = Math.max(12, Math.floor((Math.max(edge.labelMaxWidth, 96) - 14) / 6.0));
  const countSuffix = edge.label.match(/ · ×\d+$/)?.[0] ?? "";
  const baseLabel = countSuffix ? edge.label.slice(0, -countSuffix.length) : edge.label;
  const parts = baseLabel.split(" · ");
  const authPart = parts.length > 1 ? parts[parts.length - 1] : "";
  const protocolPart = parts[0] ?? baseLabel;
  const budget = Math.max(1, maxChars - countSuffix.length);
  let label: string;
  if (edge.label.length <= maxChars) {
    label = edge.label;
  } else if (authPart && budget >= authPart.length + 4) {
    const protocolBudget = budget - authPart.length - 3;
    const protocol = protocolPart.length > protocolBudget ? `${protocolPart.slice(0, Math.max(1, protocolBudget - 1))}…` : protocolPart;
    label = `${protocol} · ${authPart}${countSuffix}`;
  } else if (authPart && budget >= authPart.length) {
    label = `${authPart}${countSuffix}`;
  } else {
    label = `${baseLabel.slice(0, Math.max(1, budget - 1))}…${countSuffix}`;
  }
  const badgeWidth = DIAGRAM_METRICS.RISK_BADGE_WIDTH;
  const badgeHeight = DIAGRAM_METRICS.RISK_BADGE_HEIGHT;
  const badgeGap = DIAGRAM_METRICS.RISK_BADGE_GAP;
  const hasRisk = riskCount > 0;
  const groupWidth = edge.labelWidth + (hasRisk ? badgeGap + badgeWidth : 0);
  const pillX = hasRisk && edge.kind !== "same" ? edge.labelX - groupWidth / 2 : edge.labelX - edge.labelWidth / 2;
  const badgeX =
    edge.kind === "same"
      ? edge.side === "left"
        ? pillX - badgeGap - badgeWidth
        : pillX + edge.labelWidth + badgeGap
      : pillX + edge.labelWidth + badgeGap;
  const fill = attack ? DIAGRAM_COLORS.attackLabelBg : DIAGRAM_COLORS.labelBg;
  const stroke = hovered
    ? DIAGRAM_COLORS.edgeCross
    : attack
      ? DIAGRAM_COLORS.attackLabelBorder
      : connected || focused
        ? DIAGRAM_COLORS.edgeCross
        : DIAGRAM_COLORS.labelBorder;
  const textColor = hovered
    ? DIAGRAM_COLORS.edgeCross
    : attack
      ? DIAGRAM_COLORS.attackLabelText
      : connected || focused
        ? DIAGRAM_COLORS.edgeCross
        : DIAGRAM_COLORS.labelText;
  const handleSelect = () => {
    if (onSelect) onSelect(edge);
    else onSelectFlow?.(edge.flow);
  };
  return (
    <g
      data-testid={`topology-edge-label-${edgeKey}`}
      data-flow-key={flowKey}
      data-bundle-key={edgeKey}
      data-bus-id={edge.busId ?? ""}
      data-label-suppressed={edge.labelSuppressed ? "true" : "false"}
      data-hovered={hovered ? "true" : "false"}
      style={{ opacity: opacity ?? (hoverDimmed ? 0.3 : 1), transition: "opacity 120ms ease", pointerEvents: "all", cursor: "pointer" }}
      onMouseEnter={() => onHover(edgeKey)}
      onMouseLeave={() => onHover(null)}
      onClick={(event) => {
        event.stopPropagation();
        handleSelect();
      }}
    >
      <rect
        x={pillX}
        y={edge.labelY - 9}
        width={edge.labelWidth}
        height={18}
        rx={DIAGRAM_RADII.label}
        fill={fill}
        stroke={stroke}
        strokeWidth={hovered ? 1.4 : 0.9}
      />
      <text
        x={pillX + edge.labelWidth / 2}
        y={edge.labelY + 4}
        textAnchor="middle"
        fontFamily={DIAGRAM_FONT}
        fontSize={DIAGRAM_TYPOGRAPHY.edgeLabel.size}
        fontWeight={DIAGRAM_TYPOGRAPHY.edgeLabel.weight}
        fill={textColor}
        opacity={dimmed ? 0.55 : 1}
        style={{ fontVariantNumeric: "tabular-nums" }}
      >
        {label}
      </text>
      {hasRisk ? (
        <g
          data-testid={`topology-edge-risk-${edgeKey}`}
          transform={`translate(${badgeX}, ${edge.labelY - badgeHeight / 2})`}
        >
          <rect width={badgeWidth} height={badgeHeight} rx={4} fill={riskSeverity === "Critical" ? "#fee2e2" : riskSeverity === "High" ? "#fff1f2" : riskSeverity === "Medium" ? "#fef3c7" : "#f1f5f9"} stroke={riskSeverity === "Critical" ? "#b91c1c" : riskSeverity === "High" ? "#e11d48" : riskSeverity === "Medium" ? "#d97706" : "#94a3b8"} strokeWidth={0.8} />
          <text x={badgeWidth / 2} y={10} textAnchor="middle" fontFamily={DIAGRAM_FONT} fontSize={9.5} fontWeight={600} fill={riskSeverity === "Critical" ? "#991b1b" : riskSeverity === "High" ? "#be123c" : riskSeverity === "Medium" ? "#92400e" : "#475569"}>
            {riskCount} rủi ro
          </text>
        </g>
      ) : null}
    </g>
  );
}
