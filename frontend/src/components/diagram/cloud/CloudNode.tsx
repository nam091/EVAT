import {
  Box,
  Cloud,
  Database,
  FileText,
  Globe,
  HardDrive,
  KeyRound,
  Layers,
  Lock,
  Monitor,
  Network,
  Server,
  Shield,
  Zap,
} from "lucide-react";

import type { CloudLayoutNode } from "../../../lib/cloud/cloudElkLayout";
import { measureAdaptiveNodeBox } from "../../../lib/diagram/nodeText";

const KIND_ICON: Record<string, typeof Cloud> = {
  COMPUTE: Monitor,
  STORAGE: HardDrive,
  DATABASE: Database,
  NETWORK: Network,
  SECURITY: Shield,
  IAM: KeyRound,
  LOGGING: FileText,
  CONTAINER: Box,
  SERVERLESS: Zap,
  SECRET: Lock,
  KEY: KeyRound,
  OTHER: Server,
  INTERNET: Globe,
  CLUSTER: Layers,
};

export interface CloudNodeProps {
  node: CloudLayoutNode;
  pinned: boolean;
  dimmed: boolean;
  pathStatus: "EXPLOITED" | "BLOCKED" | "NONE";
  onSelect: (node: CloudLayoutNode) => void;
  onToggleCluster: (clusterId: string) => void;
}

export function CloudNode({ node, pinned, dimmed, pathStatus, onSelect, onToggleCluster }: CloudNodeProps) {
  const box = measureAdaptiveNodeBox(node, { paddingX: 18, paddingY: 18 });
  const Icon = KIND_ICON[node.kind] ?? Cloud;
  const isCluster = node.kind === "CLUSTER";
  const badges = box.badges;
  const borderColor =
    pathStatus === "BLOCKED"
      ? "#16a34a"
      : pathStatus === "EXPLOITED"
        ? "#e11d48"
        : node.is_crown_jewel
          ? "#b91c1c"
          : node.is_public
            ? "#d97706"
            : isCluster
              ? "#2563eb"
              : "#64748b";
  const background = isCluster ? "var(--canvas)" : "var(--surface)";
  const tooltip = [
    `${box.metaLabel}: ${node.name}`,
    node.is_crown_jewel ? "Crown jewel" : "",
    node.is_public ? "Public exposure" : "",
    ...badges,
    isCluster ? `Bấm để bung ${node.cluster?.count ?? 0} node` : "Bấm để ghim đường tới node này",
  ]
    .filter(Boolean)
    .join("\n");
  return (
    <button
      type="button"
      data-testid={isCluster ? `cloud-cluster-${node.address}` : `cloud-node-${node.address}`}
      data-kind={node.kind}
      data-node-name={node.name}
      data-crown={node.is_crown_jewel ? "true" : "false"}
      data-public={node.is_public ? "true" : "false"}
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
          data-testid={`cloud-node-name-${node.address}`}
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
            style={{
              fontSize: box.badgeFontSize,
              lineHeight: `${Math.max(10, box.badgeFontSize)}px`,
              whiteSpace: box.badgeWhiteSpace,
            }}
          >
            {badge}
          </span>
        ))}
      </div>
    </button>
  );
}
