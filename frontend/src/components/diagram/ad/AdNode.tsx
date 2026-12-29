import { FileCog, FolderTree, Globe, Layers, Monitor, User, Users } from "lucide-react";

import type { AdLayoutNode } from "../../../lib/ad/adElkLayout";
import { measureAdaptiveNodeBox } from "../../../lib/diagram/nodeText";

const KIND_ICON: Record<string, typeof User> = {
  USER: User,
  GROUP: Users,
  COMPUTER: Monitor,
  GPO: FileCog,
  OU: FolderTree,
  DOMAIN: Globe,
  CLUSTER: Layers,
};

export interface AdNodeProps {
  node: AdLayoutNode;
  pinned: boolean;
  dimmed: boolean;
  pathStatus: "EXPLOITED" | "BLOCKED" | "NONE";
  onSelect: (node: AdLayoutNode) => void;
  onToggleCluster: (clusterId: string) => void;
}

export function AdNode({ node, pinned, dimmed, pathStatus, onSelect, onToggleCluster }: AdNodeProps) {
  const box = measureAdaptiveNodeBox(node);
  const Icon = KIND_ICON[node.kind] ?? KIND_ICON.USER;
  const isCluster = node.kind === "CLUSTER";
  const badges = box.badges;
  const borderColor =
    pathStatus === "BLOCKED"
      ? "#16a34a"
      : pathStatus === "EXPLOITED"
        ? "#e11d48"
        : node.is_tier0
          ? "#b91c1c"
          : isCluster
            ? "#2563eb"
            : "#64748b";
  const background = isCluster ? "var(--canvas)" : "var(--surface)";
  const tooltip = [
    `${box.metaLabel}: ${node.name}`,
    node.is_tier0 ? "Tier-0 / high-value" : "",
    ...badges,
    isCluster ? `Bấm để bung ${node.cluster?.count ?? 0} node lá` : "Bấm để ghim đường tới node này",
  ]
    .filter(Boolean)
    .join("\n");
  return (
    <button
      type="button"
      data-testid={isCluster ? `ad-cluster-${node.object_id}` : `ad-node-${node.object_id}`}
      data-kind={node.kind}
      data-node-name={node.name}
      data-tier0={node.is_tier0 ? "true" : "false"}
      data-layer={node.layer}
      data-cluster={isCluster ? "true" : "false"}
      data-pinned={pinned ? "true" : "false"}
      data-path-status={pathStatus}
      aria-label={`${box.metaLabel} ${node.name}`}
      aria-pressed={pinned}
      title={tooltip}
      onClick={(event) => {
        event.stopPropagation();
        if (isCluster && node.cluster) onToggleCluster(node.cluster.id);
        else onSelect(node);
      }}
      className="absolute flex flex-col items-center justify-center rounded-[10px] text-center transition-opacity duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      style={{
        left: node.x,
        top: node.y,
        width: node.width,
        height: node.height,
        paddingLeft: box.paddingX,
        paddingRight: box.paddingX,
        paddingTop: box.paddingY,
        paddingBottom: box.paddingY,
        gap: box.gap,
        background,
        border: `${isCluster ? "1.5px dashed" : "1.5px solid"} ${borderColor}`,
        boxShadow: pinned ? "0 0 0 2px rgba(37, 99, 235, 0.28)" : undefined,
        opacity: dimmed ? 0.14 : 1,
        transition: "opacity 120ms ease",
      }}
    >
      <div className="flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap">
        <Icon size={14} strokeWidth={1.75} className="shrink-0 text-muted" data-node-child="icon" />
        <span
          data-testid={`ad-node-name-${node.object_id}`}
          data-node-child="title"
          className="shrink-0 whitespace-nowrap font-semibold"
          style={{
            color: "var(--diagram-node-name)",
            fontSize: box.titleFontSize,
            lineHeight: `${box.titleLineHeight}px`,
          }}
        >
          {node.name}
        </span>
      </div>
      <div className="flex shrink-0 flex-nowrap items-center justify-center gap-1 whitespace-nowrap">
        <span
          data-node-child="meta"
          className="shrink-0 whitespace-nowrap font-medium uppercase tracking-wide text-muted"
          style={{ fontSize: box.metaFontSize, lineHeight: `${box.metaRowHeight}px` }}
        >
          {box.metaLabel}
        </span>
        {badges.map((badge) => (
          <span
            key={badge}
            data-node-child="badge"
            className="shrink-0 whitespace-nowrap rounded border border-subtle bg-canvas px-1 py-[1px] font-semibold leading-none text-muted"
            style={{ fontSize: box.badgeFontSize, lineHeight: `${Math.max(10, box.badgeFontSize)}px` }}
          >
            {badge}
          </span>
        ))}
      </div>
    </button>
  );
}
