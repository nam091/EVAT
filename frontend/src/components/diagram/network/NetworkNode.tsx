import {
  Boxes,
  Globe,
  Layers,
  Lock,
  Network,
  Router,
  Server,
  Shield,
  ShieldAlert,
  Users,
} from "lucide-react";

import type { NetworkLayoutNode } from "../../../lib/network/networkElkLayout";
import { measureAdaptiveNodeBox } from "../../../lib/diagram/nodeText";

const NODE_ICON: Record<string, typeof Network> = {
  WAN_INTERNET: Globe,
  FIREWALL: Shield,
  ROUTER: Router,
  CORE_SWITCH: Network,
  ACCESS_SWITCH: Network,
  VPN_GATEWAY: Lock,
  VLAN_SEGMENT: Layers,
  SUBNET: Boxes,
  MGMT_ZONE: ShieldAlert,
  SERVER_ZONE: Server,
  USER_ZONE: Users,
  DMZ_ZONE: ShieldAlert,
  CLUSTER: Layers,
};

export interface NetworkNodeProps {
  node: NetworkLayoutNode;
  pinned: boolean;
  dimmed: boolean;
  pathStatus: "EXPLOITED" | "BLOCKED" | "NONE";
  onSelect: (node: NetworkLayoutNode) => void;
  onToggleCluster: (clusterId: string) => void;
}

export function NetworkNode({ node, pinned, dimmed, pathStatus, onSelect, onToggleCluster }: NetworkNodeProps) {
  const box = measureAdaptiveNodeBox(
    {
      name: node.name,
      kind: node.kind,
      provider: node.vendor,
      category: node.node_type,
      resource_type: node.node_type,
      is_public: node.zone_tier === "WAN" || node.node_type === "WAN_INTERNET",
      is_crown_jewel: node.is_crown_jewel,
      properties: {
        ...(node.properties ?? {}),
        _node_type: node.node_type,
        _zone_tier: node.zone_tier,
        _vlan_id: node.vlan_id,
        _vendor: node.vendor,
        _is_entry: node.is_entry,
        _is_crown_jewel: node.is_crown_jewel,
      },
      cluster: node.cluster,
    },
    { paddingX: 18, paddingY: 18 },
  );
  const Icon = NODE_ICON[node.kind] ?? Network;
  const isCluster = node.kind === "CLUSTER";
  const badges = box.badges;
  const borderColor =
    pathStatus === "BLOCKED"
      ? "#16a34a"
      : pathStatus === "EXPLOITED"
        ? "#e11d48"
        : node.is_crown_jewel
          ? "#b91c1c"
          : node.node_type === "WAN_INTERNET"
            ? "#d97706"
            : isCluster
              ? "#2563eb"
              : "#64748b";
  const background = isCluster ? "var(--canvas)" : "var(--surface)";
  const tooltip = [
    `${box.metaLabel}: ${node.name}`,
    node.zone_tier ? `Zone: ${node.zone_tier}` : "",
    node.vlan_id !== null && node.vlan_id !== undefined ? `VLAN ${node.vlan_id}` : "",
    node.is_crown_jewel ? "Crown jewel" : "",
    node.is_entry ? "Entry point" : "",
    ...badges,
    isCluster ? `Bấm để bung ${node.cluster?.count ?? 0} node` : "Bấm để ghim đường tới node này",
  ]
    .filter(Boolean)
    .join("\n");
  return (
    <button
      type="button"
      data-testid={isCluster ? `network-cluster-${node.node_key}` : `network-node-${node.node_key}`}
      data-kind={node.kind}
      data-node-type={node.node_type}
      data-zone-tier={node.zone_tier}
      data-vendor={node.vendor}
      data-node-name={node.name}
      data-crown={node.is_crown_jewel ? "true" : "false"}
      data-entry={node.is_entry ? "true" : "false"}
      data-layer={node.layer}
      data-cluster={isCluster ? "true" : "false"}
      data-pinned={pinned ? "true" : "false"}
      data-path-status={pathStatus}
      data-dimmed={dimmed ? "true" : "false"}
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
          data-testid={`network-node-name-${node.node_key}`}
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
