import { AssetIcon } from "./assetIcon";
import {
  componentTypeIconKey,
  componentTypeLabel,
  componentTypeMeta,
  dangerousFlagLabels,
  exposureFlagChips,
  findingsForAsset,
  highestFindingSummary,
  lifecycleBadge,
  privilegeTierLabel,
  severityTone,
} from "../../lib/diagram";
import type { DiagramNodeBox, HiddenInternalCount } from "../../lib/diagram";
import { DIAGRAM_COLORS, DIAGRAM_METRICS, DIAGRAM_RADII, DIAGRAM_TYPOGRAPHY, nodeTextLayoutForWidth, safeInsetsFor } from "../../lib/diagram";
import type { Asset, Finding } from "../../lib/types";

const BLUE_TYPES = new Set([
  "firewall",
  "waf_proxy",
  "load_balancer",
  "ingress_gateway",
  "web_app",
  "service_api",
  "k8s_workload",
  "sidecar_worker",
  "cache",
  "message_queue",
]);

type NodeBadgeTone = "critical" | "high" | "medium" | "low" | "flag" | "lifecycle";

const NODE_BADGE_CLASS: Record<NodeBadgeTone, string> = {
  critical: "border-[#fca5a5] bg-[#fee2e2] text-[#991b1b]",
  high: "border-[#fda4af] bg-[#fff1f2] text-[#be123c]",
  medium: "border-[#fde68a] bg-[#fef3c7] text-[#92400e]",
  low: "border-[#cbd5e1] bg-[#f1f5f9] text-[#475569]",
  flag: "border-[#fda4af] bg-[#fff1f2] text-[#be123c]",
  lifecycle: "border-[#fde68a] bg-[#fef3c7] text-[#92400e]",
};

function NodeBadge({
  tone,
  children,
  testId,
}: {
  tone: NodeBadgeTone;
  children: string;
  testId?: string;
}) {
  return (
    <span
      data-testid={testId}
      className={`inline-flex shrink-0 items-center whitespace-nowrap rounded border px-0.5 py-[1px] leading-none ${NODE_BADGE_CLASS[tone]}`}
      style={{ fontSize: DIAGRAM_TYPOGRAPHY.nodeBadge.size, fontWeight: DIAGRAM_TYPOGRAPHY.nodeBadge.weight }}
    >
      {children}
    </span>
  );
}

function findingBadgeTone(severity: string): NodeBadgeTone {
  const tone = severityTone(severity);
  return tone === "critical" ? "critical" : tone === "high" ? "high" : tone === "medium" ? "medium" : "low";
}

function riskBadgeTone(severity: string | undefined): NodeBadgeTone {
  if (severity === "Critical") return "critical";
  if (severity === "High") return "high";
  if (severity === "Medium") return "medium";
  return "low";
}

function NodeShape({
  type,
  width,
  height,
  stroke,
  attack = false,
}: {
  type: string;
  width: number;
  height: number;
  stroke: string;
  attack?: boolean;
}) {
  const kind = componentTypeMeta(type).shapeKind;
  const effectiveStroke = attack ? DIAGRAM_COLORS.attackStroke : stroke;
  const common = {
    fill: attack ? DIAGRAM_COLORS.attackFill : "var(--surface)",
    stroke: effectiveStroke,
    strokeWidth: attack ? 2.5 : 2,
    strokeLinejoin: "round" as const,
    style: attack ? { filter: "drop-shadow(0 0 6px rgba(225, 29, 72, 0.28))" } : undefined,
  };
  if (kind === "rect") {
    return <rect x={1} y={1} width={width - 2} height={height - 2} rx={DIAGRAM_RADII.external} {...common} />;
  }
  if (kind === "rounded") {
    if (type === "sidecar_worker") {
      return (
        <g>
          <rect x={1} y={1} width={width - 2} height={height - 2} rx={DIAGRAM_RADII.sidecar} {...common} />
          <rect
            x={4}
            y={4}
            width={width - 8}
            height={height - 8}
            rx={DIAGRAM_RADII.sidecar - 3}
            fill="none"
            stroke={effectiveStroke}
            strokeWidth={attack ? 1.6 : 1.1}
            opacity={0.7}
          />
        </g>
      );
    }
    return <rect x={1} y={1} width={width - 2} height={height - 2} rx={DIAGRAM_RADII.box} {...common} />;
  }
  if (kind === "cache") {
    return (
      <rect
        x={1}
        y={1}
        width={width - 2}
        height={height - 2}
        rx={DIAGRAM_RADII.box}
        strokeDasharray="6 4"
        {...common}
      />
    );
  }
  if (kind === "bevel") {
    const bevel = DIAGRAM_RADII.bevel;
    const points = `${bevel},1 ${width - bevel},1 ${width - 1},${height / 2} ${width - bevel},${height - 1} ${bevel},${height - 1} 1,${height / 2}`;
    return <polygon points={points} {...common} />;
  }
  if (kind === "cylinder") {
    const cx = width / 2;
    const rx = width / 2 - 2;
    const ry = 6;
    const rim = DIAGRAM_METRICS.RIM_H;
    const bottom = height - 8;
    return (
      <g>
        <path
          d={`M 2 ${rim} V ${bottom} C 2 ${bottom + ry * 0.55} ${cx - rx * 0.55} ${height - 2} ${cx} ${height - 2} C ${cx + rx * 0.55} ${height - 2} ${width - 2} ${bottom + ry * 0.55} ${width - 2} ${bottom} V ${rim} Z`}
          {...common}
        />
        <ellipse cx={cx} cy={rim} rx={rx} ry={ry} {...common} />
        <path
          d={`M 2 ${rim} C 2 ${rim + ry} ${cx - rx * 0.55} ${rim + ry} ${cx} ${rim + ry} C ${cx + rx * 0.55} ${rim + ry} ${width - 2} ${rim + ry} ${width - 2} ${rim}`}
          fill="none"
          stroke={effectiveStroke}
          strokeWidth={attack ? 2.5 : 2}
        />
      </g>
    );
  }
  if (kind === "queue") {
    return (
      <g>
        <rect x={1} y={1} width={width - 2} height={height - 2} rx={DIAGRAM_RADII.box} {...common} />
        <path
          d={`M 12 10 V ${height - 10} M ${width - 12} 10 V ${height - 10}`}
          fill="none"
          stroke={effectiveStroke}
          strokeWidth={attack ? 2.5 : 2}
          strokeLinecap="round"
        />
      </g>
    );
  }
  if (kind === "monitor") {
    return (
      <g>
        <rect x={1} y={1} width={width - 2} height={height - 2} rx={DIAGRAM_RADII.box} {...common} />
        <path
          d={`M 12 14 H ${width - 12}`}
          fill="none"
          stroke={effectiveStroke}
          strokeWidth={attack ? 2.5 : 2}
          strokeLinecap="round"
        />
      </g>
    );
  }
  return <rect x={1} y={1} width={width - 2} height={height - 2} rx={DIAGRAM_RADII.box} {...common} />;
}

export interface TopologyNodeProps {
  asset: Asset;
  position: DiagramNodeBox;
  findings: Finding[];
  selected: boolean;
  attack: boolean;
  dimmed: boolean;
  onSelect: (asset: Asset) => void;
  onHover?: (assetKey: string | null) => void;
  riskCount?: number;
  riskSeverity?: string;
  hiddenInternal?: HiddenInternalCount | null;
  dimOpacity?: number;
  pinned?: boolean;
}

export function TopologyNode({ asset, position, findings, selected, attack, dimmed, onSelect, onHover, riskCount = 0, riskSeverity, hiddenInternal = null, dimOpacity, pinned = false }: TopologyNodeProps) {
  const componentType = position.componentType;
  const meta = componentTypeMeta(componentType);
  const insets = safeInsetsFor(meta.shapeKind);
  const assetFindings = findingsForAsset(findings, asset.asset_key);
  const summary = highestFindingSummary(assetFindings);
  const isPeople = componentType === "people_actor";
  const actorLabel = typeof asset.selectors?.actor_label === "string" && asset.selectors.actor_label.trim()
    ? asset.selectors.actor_label.trim()
    : asset.asset_key;
  const textLayout = nodeTextLayoutForWidth(asset, meta.shapeKind, position.width);
  const privilege = privilegeTierLabel(String(asset.selectors?.privilege_tier ?? "STANDARD_USER"));
  const dangerFlags = dangerousFlagLabels(asset);
  const lifecycle = lifecycleBadge(asset);
  const stroke = attack
    ? DIAGRAM_COLORS.attackStroke
    : selected
      ? DIAGRAM_COLORS.nodeStrokeBlue
      : BLUE_TYPES.has(componentType)
        ? DIAGRAM_COLORS.nodeStrokeBlue
        : DIAGRAM_COLORS.nodeStroke;
  const exposureLabels = exposureFlagChips(asset.exposure_flags).map((chip) => chip.label);
  const tooltip = [
    `Asset: ${asset.asset_key}`,
    ...(isPeople ? [`Vai trò: ${actorLabel}`, `Bậc quyền: ${privilege}`] : []),
    `Đội ngũ: ${asset.owner_team}`,
    `Loại thành phần: ${componentTypeLabel(componentType)}`,
    `Zone: ${position.zone}`,
    `Lifecycle: ${asset.lifecycle_status}`,
    `Exposure flags: ${exposureLabels.length > 0 ? exposureLabels.join(", ") : "Không có"}`,
    `Findings: ${summary ? `${summary.total} (cao nhất ${summary.severity})` : "Không có"}`,
    ...(riskCount > 0 ? [`Rủi ro: ${riskCount}${riskSeverity ? ` (cao nhất ${riskSeverity})` : ""}`] : []),
  ].join("\n");

  return (
    <button
      type="button"
      data-testid={`topology-node-${asset.asset_key}`}
      data-component-type={componentType}
      data-zone={position.zone}
      data-safe-top={insets.top}
      data-safe-right={insets.right}
      data-safe-bottom={insets.bottom}
      data-safe-left={insets.left}
      data-pinned={pinned ? "true" : "false"}
      data-hidden-internal-count={hiddenInternal?.count ?? 0}
      aria-label={`Asset ${asset.asset_key}`}
      aria-pressed={selected}
      title={tooltip}
      onMouseEnter={() => onHover?.(asset.asset_key)}
      onMouseLeave={() => onHover?.(null)}
      onClick={(event) => {
        event.stopPropagation();
        onSelect(asset);
      }}
      className={`absolute flex flex-col items-center justify-center gap-[5px] text-center transition-opacity duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
        dimOpacity === undefined && dimmed ? "opacity-60" : "opacity-100"
      }`}
      style={{
        left: position.x,
        top: position.y,
        width: position.width,
        height: position.height,
        padding: `${insets.top}px ${insets.right}px ${insets.bottom}px ${insets.left}px`,
        opacity: dimOpacity,
        transition: "opacity 120ms ease",
        boxShadow: selected ? "0 0 0 2px rgba(37, 99, 235, 0.25)" : undefined,
      }}
    >
      <svg
        className="pointer-events-none absolute inset-0 h-full w-full"
        viewBox={`0 0 ${position.width} ${position.height}`}
        preserveAspectRatio="none"
        aria-hidden="true"
      >
        <NodeShape type={componentType} width={position.width} height={position.height} stroke={stroke} attack={attack} />
      </svg>
      <div className="relative flex max-w-full items-center justify-center gap-1.5">
        <AssetIcon iconKey={componentTypeIconKey(componentType)} size={14} className="shrink-0 text-muted" />
        <span
          data-testid={`topology-node-key-${asset.asset_key}`}
          className="text-center font-semibold"
          style={{
            fontSize: textLayout.fontSize,
            fontWeight: DIAGRAM_TYPOGRAPHY.nodeName.weight,
            lineHeight: `${textLayout.lineHeight}px`,
            color: "var(--diagram-node-name)",
          }}
        >
          {textLayout.lines.map((line, index) => (
            <span key={`${line}-${index}`} className="block whitespace-nowrap">
              {line}
            </span>
          ))}
        </span>
      </div>
      {hiddenInternal && hiddenInternal.count > 0 ? (
        <div
          data-testid={`topology-node-hidden-internal-${asset.asset_key}`}
          data-hidden-internal-count={hiddenInternal.count}
          data-hidden-internal-in={hiddenInternal.incoming}
          data-hidden-internal-out={hiddenInternal.outgoing}
          title={`Ẩn ${hiddenInternal.count} luồng nội bộ (${hiddenInternal.incoming} vào, ${hiddenInternal.outgoing} ra)`}
          className="pointer-events-none absolute -right-1.5 -top-1.5 z-10 rounded border border-subtle bg-surface px-1 py-[1px] text-[9px] font-semibold leading-none text-muted shadow-sm"
        >
          +{hiddenInternal.count} nội bộ
        </div>
      ) : null}
      {isPeople ? (
        <p
          data-testid={`topology-node-sub-${asset.asset_key}`}
          className="relative whitespace-nowrap"
          style={{ fontSize: DIAGRAM_TYPOGRAPHY.nodeSub.size, fontWeight: DIAGRAM_TYPOGRAPHY.nodeSub.weight, color: "var(--diagram-node-sub)" }}
        >
          {privilege}
        </p>
      ) : null}
      {summary || riskCount > 0 || dangerFlags.length > 0 || lifecycle ? (
      <div
        data-testid={`topology-node-meta-${asset.asset_key}`}
        className="relative flex min-w-0 flex-wrap items-center justify-center gap-[5px]"
      >
        {summary ? (
          <NodeBadge tone={findingBadgeTone(summary.severity)} testId={`topology-node-finding-${asset.asset_key}`}>
            {`${summary.count} ${summary.severity}`}
          </NodeBadge>
        ) : null}
        {riskCount > 0 ? (
          <NodeBadge tone={riskBadgeTone(riskSeverity)} testId={`topology-node-risk-${asset.asset_key}`}>
            {`${riskCount} rủi ro`}
          </NodeBadge>
        ) : null}
        {dangerFlags.map((flag, index) => (
          <NodeBadge key={flag} tone="flag" testId={`topology-node-flag-${asset.asset_key}-${index}`}>
            {flag}
          </NodeBadge>
        ))}
        {lifecycle ? (
          <NodeBadge tone="lifecycle" testId={`topology-node-lifecycle-${asset.asset_key}`}>
            {lifecycle}
          </NodeBadge>
        ) : null}
      </div>
      ) : null}
    </button>
  );
}
