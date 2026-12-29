import type { Asset } from "../types";
import { componentTypeForAsset, type ComponentTypeMeta } from "./catalog";
import { DIAGRAM_TYPOGRAPHY, safeInsetsFor, type DiagramMetrics } from "./themeTokens";

export const NODE_NAME_MAX_LINE_CHARS = 16;
export const NODE_TEXT_CHAR_WIDTH = 9.0;
export const NODE_ICON_WIDTH = 14;
export const NODE_ICON_GAP = 6;
export const NODE_MIN_H_PADDING = 16;
export const NODE_MAX_W = 200;
export const DRAWIO_MAX_NODE_W = 192;
export const NODE_MIN_FONT_SIZE = 10.5;

function isBreakChar(char: string): boolean {
  return char === "-" || char === "_" || char === "/" || char === " ";
}

export function splitNodeName(name: string, maxChars = NODE_NAME_MAX_LINE_CHARS): string[] {
  const trimmed = name.trim();
  if (trimmed.length <= maxChars) return [trimmed];
  if (trimmed.length <= maxChars * 2) {
    const mid = Math.ceil(trimmed.length / 2);
    const start = Math.max(1, trimmed.length - maxChars);
    const end = Math.min(maxChars, trimmed.length - 1);
    let best = mid;
    let bestScore = Number.POSITIVE_INFINITY;
    for (let index = start; index <= end; index += 1) {
      const score = Math.abs(index - mid) + (isBreakChar(trimmed[index - 1]) ? 0 : 5);
      if (score < bestScore) {
        bestScore = score;
        best = index;
      }
    }
    return [trimmed.slice(0, best), trimmed.slice(best).trimStart()];
  }
  const lines: string[] = [];
  let remaining = trimmed;
  while (remaining.length > maxChars) {
    const window = remaining.slice(0, maxChars + 1);
    const breakIndex = Math.max(
      window.lastIndexOf("-"),
      window.lastIndexOf("_"),
      window.lastIndexOf("/"),
      window.lastIndexOf(" "),
    );
    const cut = breakIndex >= Math.floor(maxChars / 2) ? breakIndex + 1 : maxChars;
    lines.push(remaining.slice(0, cut));
    remaining = remaining.slice(cut).trimStart();
  }
  if (remaining) lines.push(remaining);
  return lines;
}

export function nodeDisplayName(asset: Asset): string {
  const componentType = componentTypeForAsset(asset);
  if (componentType === "people_actor") {
    const actorLabel = asset.selectors?.actor_label;
    if (typeof actorLabel === "string" && actorLabel.trim()) return actorLabel.trim();
  }
  return asset.asset_key;
}

export function nodeNameLines(asset: Asset): string[] {
  return splitNodeName(nodeDisplayName(asset));
}

function charWidth(char: string): number {
  if (char === " ") return 4.8;
  if (char === "-" || char === "_" || char === "/" || char === ".") return 6.5;
  if (char === "W" || char === "M") return 14.0;
  if (char >= "A" && char <= "Z") return 11.0;
  if (char >= "0" && char <= "9") return 10.0;
  return 9.4;
}

export function estimateNodeTextWidth(text: string): number {
  let width = 0;
  for (const char of text) width += charWidth(char);
  return width;
}

function horizontalPadding(shapeKind: string, variant: "svg" | "drawio"): number {
  if (variant === "drawio") return NODE_MIN_H_PADDING * 2;
  const insets = safeInsetsFor(shapeKind);
  return Math.max(NODE_MIN_H_PADDING * 2, insets.left + insets.right);
}

function iconWidth(variant: "svg" | "drawio"): number {
  return variant === "drawio" ? 0 : NODE_ICON_WIDTH + NODE_ICON_GAP;
}

export function nodeNameFontSize(
  lines: string[],
  shapeKind: string,
  width: number,
  variant: "svg" | "drawio",
  labelBelow = false,
): number {
  const baseFont = variant === "drawio" ? 15 : DIAGRAM_TYPOGRAPHY.nodeName.size;
  const available =
    variant === "drawio" && labelBelow
      ? DRAWIO_MAX_NODE_W - NODE_MIN_H_PADDING * 2
      : Math.max(40, width - horizontalPadding(shapeKind, variant) - iconWidth(variant));
  const maxLineWidth = Math.max(...lines.map(estimateNodeTextWidth), 1);
  const scaled = baseFont * (available / maxLineWidth);
  return Math.round(Math.min(baseFont, Math.max(NODE_MIN_FONT_SIZE, scaled)) * 10) / 10;
}

export function nodeWidthForAsset(
  asset: Asset,
  variant: "svg" | "drawio",
  meta: ComponentTypeMeta,
  metrics: DiagramMetrics,
): number {
  const lines = nodeNameLines(asset);
  if (variant === "drawio" && meta.labelBelow) return meta.minWidth;
  const baseWidth = variant === "drawio" ? meta.minWidth : meta.shapeKind === "bevel" ? metrics.BEVEL_NODE_W : metrics.NODE_W;
  const maxWidth = variant === "drawio" ? DRAWIO_MAX_NODE_W : NODE_MAX_W;
  const needed = Math.max(...lines.map(estimateNodeTextWidth), 1) + iconWidth(variant) + horizontalPadding(meta.shapeKind, variant);
  return Math.max(baseWidth, Math.min(maxWidth, Math.ceil(needed)));
}

export interface NodeTextLayout {
  lines: string[];
  width: number;
  fontSize: number;
  lineHeight: number;
}

export function nodeTextLayout(
  asset: Asset,
  variant: "svg" | "drawio",
  meta: ComponentTypeMeta,
  metrics: DiagramMetrics,
): NodeTextLayout {
  const lines = nodeNameLines(asset);
  const width = nodeWidthForAsset(asset, variant, meta, metrics);
  const fontSize = nodeNameFontSize(lines, meta.shapeKind, width, variant, meta.labelBelow);
  return {
    lines,
    width,
    fontSize,
    lineHeight: Math.round(fontSize * 1.15 * 10) / 10,
  };
}

export function nodeTextLayoutForWidth(asset: Asset, shapeKind: string, width: number): NodeTextLayout {
  const lines = nodeNameLines(asset);
  const fontSize = nodeNameFontSize(lines, shapeKind, width, "svg");
  return {
    lines,
    width,
    fontSize,
    lineHeight: Math.round(fontSize * 1.15 * 10) / 10,
  };
}

export interface AdaptiveNodeBoxInput {
  name: string;
  kind: string;
  is_tier0?: boolean;
  is_public?: boolean;
  is_crown_jewel?: boolean;
  provider?: string;
  category?: string;
  resource_type?: string;
  properties?: Record<string, unknown>;
  cluster?: unknown;
}

export interface AdaptiveNodeBoxOptions {
  paddingX?: number;
  paddingY?: number;
}

export interface AdaptiveNodeBox {
  width: number;
  height: number;
  titleFontSize: number;
  metaFontSize: number;
  badgeFontSize: number;
  paddingX: number;
  paddingY: number;
  titleLineHeight: number;
  metaRowHeight: number;
  gap: number;
  metaLabel: string;
  badges: string[];
  badgeWhiteSpace: "nowrap";
}

const AD_KIND_LABELS: Record<string, string> = {
  USER: "User",
  GROUP: "Group",
  COMPUTER: "Computer",
  GPO: "GPO",
  OU: "OU",
  DOMAIN: "Domain",
  CLUSTER: "Cluster",
  COMPUTE: "Compute",
  STORAGE: "Storage",
  DATABASE: "Database",
  NETWORK: "Network",
  SECURITY: "Security",
  IAM: "IAM",
  LOGGING: "Logging",
  CONTAINER: "Container",
  SERVERLESS: "Serverless",
  SECRET: "Secret",
  KEY: "Key",
  OTHER: "Resource",
  INTERNET: "Internet",
  WAN_INTERNET: "WAN",
  FIREWALL: "Firewall",
  ROUTER: "Router",
  CORE_SWITCH: "Core Switch",
  ACCESS_SWITCH: "Access Switch",
  VPN_GATEWAY: "VPN Gateway",
  VLAN_SEGMENT: "VLAN",
  SUBNET: "Subnet",
  MGMT_ZONE: "MGMT Zone",
  SERVER_ZONE: "Server Zone",
  USER_ZONE: "User Zone",
  DMZ_ZONE: "DMZ Zone",
};

const CLOUD_KINDS = new Set([
  "COMPUTE",
  "STORAGE",
  "DATABASE",
  "NETWORK",
  "SECURITY",
  "IAM",
  "LOGGING",
  "CONTAINER",
  "SERVERLESS",
  "SECRET",
  "KEY",
  "OTHER",
  "INTERNET",
]);

const NETWORK_KINDS = new Set([
  "WAN_INTERNET",
  "FIREWALL",
  "ROUTER",
  "CORE_SWITCH",
  "ACCESS_SWITCH",
  "VPN_GATEWAY",
  "VLAN_SEGMENT",
  "SUBNET",
  "MGMT_ZONE",
  "SERVER_ZONE",
  "USER_ZONE",
  "DMZ_ZONE",
]);

function networkVendorLabel(vendor: string): string {
  const upper = vendor.trim().toUpperCase();
  if (upper === "CISCO") return "Cisco";
  if (upper === "FORTINET") return "FortiGate";
  if (upper === "PALOALTO") return "Palo Alto";
  if (upper === "JUNIPER") return "Juniper";
  return "Generic";
}

function networkZoneLabel(zone: string): string {
  const upper = zone.trim().toUpperCase();
  if (upper === "WAN") return "WAN";
  if (upper === "DMZ") return "DMZ";
  if (upper === "USER_LAN") return "User LAN";
  if (upper === "SERVER_LAN") return "Server LAN";
  if (upper === "MGMT_OOB") return "MGMT OOB";
  if (upper === "BRANCH_WAN") return "Branch WAN";
  return zone.trim();
}

function cloudProviderLabel(provider: string): string {
  const upper = provider.trim().toUpperCase();
  if (upper === "AZURE") return "Azure";
  if (upper === "GCP") return "GCP";
  if (upper === "AWS") return "AWS";
  return provider.trim();
}

export function adKindLabel(kind: string): string {
  return AD_KIND_LABELS[kind] ?? "User";
}

export function adNodeBadges(node: AdaptiveNodeBoxInput): string[] {
  const badges: string[] = [];
  const props = node.cluster ? {} : node.properties ?? {};
  if (CLOUD_KINDS.has(node.kind)) {
    const provider = node.provider || (typeof props._provider === "string" ? props._provider : "");
    if (provider) badges.push(cloudProviderLabel(provider));
    if (node.is_public || props._is_public === true) badges.push("Public");
    if (node.is_crown_jewel || props._is_crown_jewel === true) badges.push("Crown");
    if (props._has_inline_secret === true) badges.push("Secret");
    if (props._open_ingress === true) badges.push("Open SG");
    if (props._iam_wildcard === true) badges.push("Wildcard");
    if (props._imdsv1 === true) badges.push("IMDSv1");
    return badges;
  }
  if (NETWORK_KINDS.has(node.kind)) {
    const vendor = node.provider || (typeof props._vendor === "string" ? props._vendor : "");
    if (vendor) badges.push(networkVendorLabel(vendor));
    const vlanId = props._vlan_id;
    const zone = typeof props._zone_tier === "string" ? props._zone_tier : "";
    if (vlanId !== null && vlanId !== undefined && String(vlanId).trim() !== "") badges.push(`VLAN ${vlanId}`);
    else if (zone) badges.push(networkZoneLabel(zone));
    if (node.kind === "WAN_INTERNET" || zone.toUpperCase() === "WAN" || props._is_public === true) badges.push("Public/WAN");
    if (node.is_crown_jewel || props._is_crown_jewel === true) badges.push("Crown");
    const legacy = props._legacy === true || props.legacy_mgmt;
    if (legacy === true || (Array.isArray(legacy) && legacy.length > 0) || (typeof legacy === "string" && legacy.trim())) {
      badges.push("Telnet/Legacy");
    }
    if (props._any_any === true || props.any_any === true) badges.push("Any-Any");
    if (props._weak_vpn === true || props.weak_vpn === true) badges.push("Weak VPN");
    return [...new Set(badges)];
  }
  if (node.is_tier0) badges.push("Tier-0");
  if (props.is_dc) badges.push("DC");
  if (props.has_spn) badges.push("SPN");
  if (props.dontreqpreauth) badges.push("No Preauth");
  if (props.unconstrained_delegation) badges.push("Unconstrained");
  if (props.constrained_delegation) badges.push("Constrained");
  if (props.rbcd) badges.push("RBCD");
  if (props.laps_enabled === false && node.kind === "COMPUTER") badges.push("LAPS off");
  if (props.admin_count) badges.push("AdminCount");
  return badges;
}

function adaptiveCharRatio(char: string, weight: "title" | "meta" | "badge"): number {
  if (char === " ") return 0.32;
  if ("ilIjtfr.,:;'|!".includes(char)) return 0.28;
  if (char === "W" || char === "M" || char === "m" || char === "w") return 0.88;
  if (char === "-" || char === "_" || char === "/" || char === "=" || char === "(" || char === ")") return 0.42;
  if (char >= "A" && char <= "Z") return 0.68;
  if (char >= "0" && char <= "9") return 0.6;
  if (char >= "a" && char <= "z") return weight === "title" ? 0.56 : 0.56;
  return 0.58;
}

export function measureAdaptiveTextWidth(text: string, fontSize: number, weight: "title" | "meta" | "badge" = "title"): number {
  let width = 0;
  for (const char of text) width += adaptiveCharRatio(char, weight) * fontSize;
  return Math.ceil(width);
}

export function measureAdaptiveNodeBox(node: AdaptiveNodeBoxInput, options: AdaptiveNodeBoxOptions = {}): AdaptiveNodeBox {
  const titleFontSize = 15.5;
  const metaFontSize = 10.5;
  const badgeFontSize = 10;
  const paddingX = options.paddingX ?? 16;
  const paddingY = options.paddingY ?? 16;
  const gap = 3;
  const metaLabel = adKindLabel(node.kind);
  const badges = adNodeBadges(node);
  const titleLineHeight = Math.ceil(titleFontSize * 1.22);
  const metaRowHeight = Math.ceil(Math.max(metaFontSize * 1.2, badgeFontSize * 1.2 + 2));
  const titleWidth = measureAdaptiveTextWidth(node.name, titleFontSize, "title") + 12;
  const metaWidth = measureAdaptiveTextWidth(metaLabel.toUpperCase(), metaFontSize, "meta") + metaLabel.length * 0.6 + 8;
  const badgeWidths = badges.map((badge) => measureAdaptiveTextWidth(badge, badgeFontSize, "badge") + 16);
  const badgeRowWidth = badgeWidths.reduce((sum, width) => sum + width, 0) + Math.max(0, badges.length) * gap;
  const metaRowWidth = metaWidth + (badges.length > 0 ? gap + badgeRowWidth : 0);
  const titleRowWidth = NODE_ICON_WIDTH + NODE_ICON_GAP + titleWidth;
  const width = Math.max(96, Math.ceil(Math.max(titleRowWidth, metaRowWidth) + paddingX * 2 + 4));
  const height = Math.ceil(paddingY * 2 + titleLineHeight + gap + metaRowHeight + 4);
  return {
    width,
    height,
    titleFontSize,
    metaFontSize,
    badgeFontSize,
    paddingX,
    paddingY,
    titleLineHeight,
    metaRowHeight,
    gap,
    metaLabel,
    badges,
    badgeWhiteSpace: "nowrap",
  };
}
