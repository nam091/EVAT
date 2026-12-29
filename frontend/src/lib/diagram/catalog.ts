import type { Asset } from "../types";
import {
  DIAGRAM_RADII,
  DRAWIO_BOX_BASE,
  DRAWIO_BOX_BLUE,
  DRAWIO_CYLINDER_BASE,
  DRAWIO_FONT_STYLE,
  DRAWIO_K8S_BASE,
  DRAWIO_NET_BASE,
} from "./themeTokens";

export const ZONE_ORDER = ["EXTERNAL", "DMZ", "APP", "DATA"] as const;

export interface ZoneMeta {
  stroke: string;
  fill: string;
  text: string;
}

const ZONE_META: Record<string, ZoneMeta> = {
  EXTERNAL: { stroke: "#94a3b8", fill: "#f8fafc", text: "#475569" },
  DMZ: { stroke: "#94a3b8", fill: "#f8fafc", text: "#475569" },
  APP: { stroke: "#94a3b8", fill: "#f8fafc", text: "#475569" },
  DATA: { stroke: "#94a3b8", fill: "#f8fafc", text: "#475569" },
};

const FALLBACK_ZONE: ZoneMeta = { stroke: "#94a3b8", fill: "#f8fafc", text: "#475569" };

export function zoneMeta(zone: string | null | undefined): ZoneMeta {
  return ZONE_META[(zone ?? "").toUpperCase()] ?? FALLBACK_ZONE;
}

export function zoneOrder(assets: Asset[]): string[] {
  const present = new Set(assets.map((asset) => (asset.zone || "APP").toUpperCase()));
  const ordered: string[] = [...ZONE_ORDER];
  for (const zone of present) {
    if (!ordered.includes(zone)) ordered.push(zone);
  }
  return ordered;
}

export const COMPONENT_TYPES = [
  "people_actor",
  "external_user",
  "client_app",
  "external_saas",
  "firewall",
  "waf_proxy",
  "load_balancer",
  "ingress_gateway",
  "bastion_vpn",
  "web_app",
  "service_api",
  "k8s_workload",
  "sidecar_worker",
  "vm_host",
  "database",
  "cache",
  "message_queue",
  "storage_nas",
  "identity_sso",
  "vault_kms",
  "siem_logging",
] as const;

export type ComponentType = (typeof COMPONENT_TYPES)[number];

export type ComponentShapeKind = "rect" | "rounded" | "bevel" | "cylinder" | "queue" | "cache" | "monitor" | "person";

export const PRIVILEGE_TIERS = [
  { value: "ANONYMOUS", label: "Ẩn danh" },
  { value: "STANDARD_USER", label: "Người dùng thường" },
  { value: "OPERATOR", label: "Vận hành" },
  { value: "PRIVILEGED_ADMIN", label: "Quản trị đặc quyền" },
] as const;

export type PrivilegeTierValue = (typeof PRIVILEGE_TIERS)[number]["value"];

export function privilegeTierLabel(value: string | null | undefined): string {
  return PRIVILEGE_TIERS.find((item) => item.value === value)?.label ?? "Người dùng thường";
}

export const IDENTITY_CONTROL_FLAGS = [
  { key: "has_mfa", label: "Đã bật MFA" },
  { key: "has_pam_jit", label: "Quản lý đặc quyền PAM/JIT" },
  { key: "endpoint_edr", label: "Thiết bị có EDR" },
] as const;

export interface ComponentTypeGroup {
  id: string;
  label: string;
  types: ComponentType[];
}

export const COMPONENT_TYPE_GROUPS: ComponentTypeGroup[] = [
  {
    id: "people",
    label: "Con người & Tài khoản",
    types: ["people_actor"],
  },
  {
    id: "edge",
    label: "Người dùng & Biên ngoài",
    types: ["external_user", "client_app", "external_saas"],
  },
  {
    id: "network",
    label: "Mạng & Bảo mật biên",
    types: ["firewall", "waf_proxy", "load_balancer", "ingress_gateway", "bastion_vpn"],
  },
  {
    id: "compute",
    label: "Tính toán & Ứng dụng",
    types: ["web_app", "service_api", "k8s_workload", "sidecar_worker", "vm_host"],
  },
  {
    id: "data",
    label: "Dữ liệu & Hàng đợi",
    types: ["database", "cache", "message_queue", "storage_nas"],
  },
  {
    id: "security",
    label: "Định danh & Bảo mật vận hành",
    types: ["identity_sso", "vault_kms", "siem_logging"],
  },
];

export const COMPONENT_TYPE_ALIASES: Record<string, ComponentType> = {
  people: "people_actor",
  actor: "people_actor",
  user_account: "people_actor",
  external_entity: "external_user",
  firewall_waf: "firewall",
  service_workload: "service_api",
  data_store: "database",
  identity_auth: "identity_sso",
  ingress_gateway: "ingress_gateway",
  sidecar_worker: "sidecar_worker",
};

export interface ComponentTypeMeta {
  value: ComponentType;
  label: string;
  shortLabel: string;
  iconKey: string;
  group: string;
  shapeKind: ComponentShapeKind;
  drawioStyle: string;
  labelBelow: boolean;
  minWidth: number;
  minHeight: number;
  svgHeight: number;
}

const BOX_RADIUS = `rounded=1;absoluteArcSize=1;arcSize=${DIAGRAM_RADII.box};`;
const SIDECAR_RADIUS = `rounded=1;absoluteArcSize=1;arcSize=${DIAGRAM_RADII.sidecar};double=1;`;
const EXTERNAL_STYLE = `shape=rectangle;rounded=0;${DRAWIO_BOX_BASE}`;

const COMPONENT_TYPE_META: Record<ComponentType, ComponentTypeMeta> = {
  people_actor: {
    value: "people_actor",
    label: "Con người / Tài khoản (Actor)",
    shortLabel: "Con người",
    iconKey: "person",
    group: "Con người & Tài khoản",
    shapeKind: "person",
    drawioStyle: `shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top;html=1;outlineConnect=0;fillColor=#ffffff;strokeColor=#334155;strokeWidth=2;fontColor=#0f172a;fontSize=15;fontStyle=1;spacingTop=2;spacing=0;labelBackgroundColor=none;${DRAWIO_FONT_STYLE}`,
    labelBelow: true,
    minWidth: 48,
    minHeight: 48,
    svgHeight: 64,
  },
  external_user: {
    value: "external_user",
    label: "Người dùng cuối (End-User / Actor)",
    shortLabel: "Người dùng cuối",
    iconKey: "user",
    group: "Người dùng & Biên ngoài",
    shapeKind: "rect",
    drawioStyle: EXTERNAL_STYLE,
    labelBelow: false,
    minWidth: 148,
    minHeight: 54,
    svgHeight: 56,
  },
  client_app: {
    value: "client_app",
    label: "Ứng dụng Client (Web Browser / Mobile App)",
    shortLabel: "Ứng dụng Client",
    iconKey: "web",
    group: "Người dùng & Biên ngoài",
    shapeKind: "rect",
    drawioStyle: EXTERNAL_STYLE,
    labelBelow: false,
    minWidth: 148,
    minHeight: 54,
    svgHeight: 56,
  },
  external_saas: {
    value: "external_saas",
    label: "Hệ thống Đối tác / 3rd-party API / Internet",
    shortLabel: "Đối tác / Internet",
    iconKey: "globe",
    group: "Người dùng & Biên ngoài",
    shapeKind: "rect",
    drawioStyle: EXTERNAL_STYLE,
    labelBelow: false,
    minWidth: 148,
    minHeight: 54,
    svgHeight: 56,
  },
  firewall: {
    value: "firewall",
    label: "Firewall",
    shortLabel: "Firewall",
    iconKey: "firewall",
    group: "Mạng & Bảo mật biên",
    shapeKind: "bevel",
    drawioStyle: `shape=mxgraph.networks.firewall;${DRAWIO_NET_BASE}`,
    labelBelow: true,
    minWidth: 48,
    minHeight: 48,
    svgHeight: 56,
  },
  waf_proxy: {
    value: "waf_proxy",
    label: "WAF / Reverse Proxy",
    shortLabel: "WAF / Proxy",
    iconKey: "proxy",
    group: "Mạng & Bảo mật biên",
    shapeKind: "bevel",
    drawioStyle: `shape=mxgraph.networks.proxy_server;${DRAWIO_NET_BASE}`,
    labelBelow: true,
    minWidth: 48,
    minHeight: 48,
    svgHeight: 56,
  },
  load_balancer: {
    value: "load_balancer",
    label: "Load Balancer (L4/L7)",
    shortLabel: "Load Balancer",
    iconKey: "lb",
    group: "Mạng & Bảo mật biên",
    shapeKind: "bevel",
    drawioStyle: `shape=mxgraph.networks.load_balancer;${DRAWIO_NET_BASE}`,
    labelBelow: true,
    minWidth: 48,
    minHeight: 48,
    svgHeight: 56,
  },
  ingress_gateway: {
    value: "ingress_gateway",
    label: "K8s Ingress / API Gateway",
    shortLabel: "Ingress / Gateway",
    iconKey: "gateway",
    group: "Mạng & Bảo mật biên",
    shapeKind: "bevel",
    drawioStyle: `shape=mxgraph.kubernetes.icon2;prIcon=ing;${DRAWIO_K8S_BASE}`,
    labelBelow: true,
    minWidth: 48,
    minHeight: 48,
    svgHeight: 56,
  },
  bastion_vpn: {
    value: "bastion_vpn",
    label: "Bastion / VPN / Jump Host",
    shortLabel: "Bastion / VPN",
    iconKey: "vpn",
    group: "Mạng & Bảo mật biên",
    shapeKind: "bevel",
    drawioStyle: `shape=mxgraph.kubernetes.icon2;prIcon=vpn_concentrator;${DRAWIO_K8S_BASE}`,
    labelBelow: true,
    minWidth: 48,
    minHeight: 48,
    svgHeight: 56,
  },
  web_app: {
    value: "web_app",
    label: "Web Server / Frontend App",
    shortLabel: "Web App",
    iconKey: "web",
    group: "Tính toán & Ứng dụng",
    shapeKind: "monitor",
    drawioStyle: `shape=mxgraph.networks.web_server;rounded=1;${DRAWIO_NET_BASE}`,
    labelBelow: true,
    minWidth: 48,
    minHeight: 48,
    svgHeight: 56,
  },
  service_api: {
    value: "service_api",
    label: "Microservice / Backend API",
    shortLabel: "Microservice / API",
    iconKey: "service",
    group: "Tính toán & Ứng dụng",
    shapeKind: "rounded",
    drawioStyle: `${BOX_RADIUS}${DRAWIO_BOX_BLUE}`,
    labelBelow: false,
    minWidth: 148,
    minHeight: 54,
    svgHeight: 56,
  },
  k8s_workload: {
    value: "k8s_workload",
    label: "K8s Deployment / StatefulSet / Pod",
    shortLabel: "K8s Workload",
    iconKey: "k8s",
    group: "Tính toán & Ứng dụng",
    shapeKind: "rounded",
    drawioStyle: `shape=mxgraph.kubernetes.icon2;prIcon=deploy;rounded=1;${DRAWIO_K8S_BASE}`,
    labelBelow: true,
    minWidth: 48,
    minHeight: 48,
    svgHeight: 56,
  },
  sidecar_worker: {
    value: "sidecar_worker",
    label: "Sidecar Proxy / Background Worker",
    shortLabel: "Sidecar / Worker",
    iconKey: "sidecar",
    group: "Tính toán & Ứng dụng",
    shapeKind: "rounded",
    drawioStyle: `${SIDECAR_RADIUS}${DRAWIO_BOX_BLUE}`,
    labelBelow: false,
    minWidth: 148,
    minHeight: 54,
    svgHeight: 56,
  },
  vm_host: {
    value: "vm_host",
    label: "Máy chủ vật lý / VM / ESXi Hypervisor",
    shortLabel: "VM / Hypervisor",
    iconKey: "vm",
    group: "Tính toán & Ứng dụng",
    shapeKind: "rounded",
    drawioStyle: `shape=mxgraph.networks.virtual_server;rounded=1;${DRAWIO_NET_BASE}`,
    labelBelow: true,
    minWidth: 48,
    minHeight: 48,
    svgHeight: 56,
  },
  database: {
    value: "database",
    label: "Cơ sở dữ liệu (RDBMS / NoSQL)",
    shortLabel: "Cơ sở dữ liệu",
    iconKey: "db",
    group: "Dữ liệu & Hàng đợi",
    shapeKind: "cylinder",
    drawioStyle: DRAWIO_CYLINDER_BASE,
    labelBelow: false,
    minWidth: 148,
    minHeight: 68,
    svgHeight: 68,
  },
  cache: {
    value: "cache",
    label: "Bộ nhớ đệm (Redis / Memcached)",
    shortLabel: "Cache",
    iconKey: "cache",
    group: "Dữ liệu & Hàng đợi",
    shapeKind: "cache",
    drawioStyle: `${BOX_RADIUS}dashed=1;dashPattern=6 4;${DRAWIO_BOX_BLUE}`,
    labelBelow: false,
    minWidth: 148,
    minHeight: 54,
    svgHeight: 56,
  },
  message_queue: {
    value: "message_queue",
    label: "Hàng đợi / Broker (Kafka / RabbitMQ)",
    shortLabel: "Message Queue",
    iconKey: "queue",
    group: "Dữ liệu & Hàng đợi",
    shapeKind: "queue",
    drawioStyle: `shape=process;${BOX_RADIUS}${DRAWIO_BOX_BLUE}`,
    labelBelow: false,
    minWidth: 148,
    minHeight: 54,
    svgHeight: 56,
  },
  storage_nas: {
    value: "storage_nas",
    label: "Lưu trữ (Object Storage / S3 / NAS / File Share)",
    shortLabel: "Storage / NAS",
    iconKey: "storage",
    group: "Dữ liệu & Hàng đợi",
    shapeKind: "cylinder",
    drawioStyle: DRAWIO_CYLINDER_BASE,
    labelBelow: false,
    minWidth: 148,
    minHeight: 68,
    svgHeight: 68,
  },
  identity_sso: {
    value: "identity_sso",
    label: "Định danh (Active Directory / Keycloak / IAM)",
    shortLabel: "Định danh / SSO",
    iconKey: "identity",
    group: "Định danh & Bảo mật vận hành",
    shapeKind: "bevel",
    drawioStyle: `shape=hexagon;perimeter=hexagonPerimeter2;absoluteArcSize=1;arcSize=${DIAGRAM_RADII.box};${DRAWIO_BOX_BASE}`,
    labelBelow: false,
    minWidth: 160,
    minHeight: 54,
    svgHeight: 56,
  },
  vault_kms: {
    value: "vault_kms",
    label: "Quản lý bí mật (Vault / KMS / HSM)",
    shortLabel: "Vault / KMS",
    iconKey: "vault",
    group: "Định danh & Bảo mật vận hành",
    shapeKind: "bevel",
    drawioStyle: `shape=mxgraph.kubernetes.icon2;prIcon=secret;${DRAWIO_K8S_BASE}`,
    labelBelow: true,
    minWidth: 48,
    minHeight: 48,
    svgHeight: 56,
  },
  siem_logging: {
    value: "siem_logging",
    label: "Giám sát & Log (SIEM / EDR / Monitoring)",
    shortLabel: "SIEM / Logging",
    iconKey: "siem",
    group: "Định danh & Bảo mật vận hành",
    shapeKind: "monitor",
    drawioStyle: `shape=mxgraph.kubernetes.icon2;prIcon=monitoring;${DRAWIO_K8S_BASE}`,
    labelBelow: true,
    minWidth: 48,
    minHeight: 48,
    svgHeight: 56,
  },
};

export function isComponentType(value: unknown): value is ComponentType {
  return typeof value === "string" && (COMPONENT_TYPES as readonly string[]).includes(value);
}

export function resolveComponentType(value: unknown): ComponentType | null {
  if (typeof value !== "string") return null;
  if (isComponentType(value)) return value;
  return COMPONENT_TYPE_ALIASES[value] ?? null;
}

export function componentTypeMeta(type: string | null | undefined): ComponentTypeMeta {
  const resolved = resolveComponentType(type);
  return resolved ? COMPONENT_TYPE_META[resolved] : COMPONENT_TYPE_META.service_api;
}

export function componentTypeLabel(type: string | null | undefined): string {
  return componentTypeMeta(type).label;
}

export function componentTypeShortLabel(type: string | null | undefined): string {
  return componentTypeMeta(type).shortLabel;
}

export function componentTypeIconKey(type: string | null | undefined): string {
  return componentTypeMeta(type).iconKey;
}

export function componentTypeLabelBelow(type: string | null | undefined): boolean {
  return componentTypeMeta(type).labelBelow;
}

export function componentTypeOptions(): { value: ComponentType; label: string; group: string }[] {
  return COMPONENT_TYPE_GROUPS.flatMap((group) =>
    group.types.map((type) => ({ value: type, label: componentTypeLabel(type), group: group.label })),
  );
}

export function componentTypeForAsset(asset: Asset): ComponentType {
  const explicit = resolveComponentType(asset.selectors?.component_type);
  if (explicit) return explicit;
  const key = asset.asset_key.toLowerCase();
  const zone = (asset.zone || "APP").toUpperCase();

  if (zone === "EXTERNAL") {
    if (/client|browser|mobile|spa/.test(key)) return "client_app";
    if (/saas|partner|third-party|3rd|internet/.test(key)) return "external_saas";
    return "external_user";
  }
  if (/^people[-_]|people|actor|account|staff|employee|privileged-user|admin-user/.test(key)) return "people_actor";
  if (/firewall|fortigate|palo|\bfw\b|fw-/.test(key)) return "firewall";
  if (/waf|nginx|reverse-proxy|proxy/.test(key)) return "waf_proxy";
  if (/loadbalancer|load-balancer|\blb\b|haproxy/.test(key)) return "load_balancer";
  if (/ingress|gateway|api-gw|apigw|^ing-|\bing\b/.test(key)) return "ingress_gateway";
  if (/bastion|jump|vpn/.test(key)) return "bastion_vpn";
  if (/keycloak|identity|sso|iam|ldap|\bad\b|active-directory/.test(key)) return "identity_sso";
  if (/vault|kms|hsm/.test(key)) return "vault_kms";
  if (/siem|elk|splunk|logging|monitor|edr/.test(key)) return "siem_logging";
  if (/redis|cache|memcached/.test(key)) return "cache";
  if (/kafka|rabbit|\bmq\b|queue|broker|sqs/.test(key)) return "message_queue";
  if (/nas|s3|minio|storage|file-share|nfs/.test(key)) return "storage_nas";
  if (/db|database|postgres|mysql|oracle|mongo|sql/.test(key)) return "database";
  if (/esxi|hypervisor|vm-|virtual-machine|\bvm\b|host/.test(key)) return "vm_host";
  if (/k8s|deployment|statefulset|pod|replicaset|daemonset/.test(key)) return "k8s_workload";
  if (/sidecar|worker/.test(key)) return "sidecar_worker";
  if (/web-app|webapp|web-server|web-portal|^web-|frontend-app/.test(key)) return "web_app";
  if (/client|browser|mobile|spa/.test(key)) return "client_app";
  if (/saas|partner|third-party|3rd|internet/.test(key)) return "external_saas";
  if (/svc|service|api|backend|microservice/.test(key)) return "service_api";
  if (zone === "DATA") return "database";
  if (zone === "DMZ") return "firewall";
  return "service_api";
}

const ICON_SVGS: Record<string, string> = {
  person: '<circle cx="24" cy="15" r="7"/><path d="M9 41c1.5-8.5 7.5-13 15-13s13.5 4.5 15 13"/><path d="M18 41v-5M30 41v-5"/>',
  user: '<circle cx="24" cy="16" r="7"/><path d="M10 40c1.5-8 7-12 14-12s12.5 4 14 12"/>',
  globe: '<circle cx="24" cy="24" r="16"/><path d="M8 24h32M24 8c5 4.5 7.5 10 7.5 16S29 35.5 24 40c-5-4.5-7.5-10-7.5-16S19 12.5 24 8Z"/>',
  firewall: '<path d="M24 6 40 12v11c0 9-6.5 15.5-16 19-9.5-3.5-16-10-16-19V12l16-6Z"/><path d="M14 22h20M14 29h20M20 16v6M28 22v7M20 29v6"/>',
  proxy: '<rect x="7" y="14" width="34" height="20" rx="4"/><path d="M13 24h22M29 18l6 6-6 6M19 18l-6 6 6 6"/>',
  gateway: '<rect x="7" y="14" width="34" height="20" rx="4"/><path d="M13 24h22M29 18l6 6-6 6M19 18l-6 6 6 6"/>',
  lb: '<circle cx="24" cy="10" r="4"/><circle cx="10" cy="38" r="4"/><circle cx="24" cy="38" r="4"/><circle cx="38" cy="38" r="4"/><path d="M24 14v8M24 22 10 34M24 22v12M24 22l14 12"/>',
  vpn: '<rect x="8" y="18" width="32" height="22" rx="4"/><path d="M16 18v-5a8 8 0 0 1 16 0v5M24 26v6"/>',
  service: '<path d="M24 5 41 14.5v19L24 43 7 33.5v-19L24 5Z"/><path d="M7 14.5 24 24l17-9.5M24 24v19"/>',
  k8s: '<path d="M24 5 41 14.5v19L24 43 7 33.5v-19L24 5Z"/><path d="M16 18h16v12H16zM16 24h16M24 18v12"/>',
  pod: '<path d="M24 5 41 14.5v19L24 43 7 33.5v-19L24 5Z"/><path d="M16 18h16v12H16zM16 24h16M24 18v12"/>',
  web: '<rect x="6" y="9" width="36" height="30" rx="4"/><path d="M6 17h36M12 13h.01M16 13h.01M20 13h.01M14 24h20M14 30h12"/>',
  queue: '<rect x="7" y="9" width="34" height="9" rx="2"/><rect x="7" y="21" width="34" height="9" rx="2"/><rect x="7" y="33" width="22" height="7" rx="2"/><path d="M35 36h6M38 33l3 3-3 3"/>',
  sidecar: '<rect x="6" y="10" width="24" height="24" rx="4"/><rect x="18" y="18" width="24" height="24" rx="4"/><path d="M12 18h6M12 23h4M24 28h6M24 33h4"/>',
  vm: '<rect x="6" y="8" width="36" height="24" rx="3"/><path d="M18 40h12M24 32v8M12 16h10M12 22h16"/>',
  db: '<ellipse cx="24" cy="11" rx="15" ry="6"/><path d="M9 11v26c0 3.3 6.7 6 15 6s15-2.7 15-6V11M9 24c0 3.3 6.7 6 15 6s15-2.7 15-6"/>',
  cache: '<path d="M24 5 42 14 24 23 6 14 24 5ZM6 24l18 9 18-9M6 34l18 9 18-9"/><path d="M24 14v9"/>',
  storage: '<rect x="7" y="8" width="34" height="12" rx="3"/><rect x="7" y="24" width="34" height="12" rx="3"/><path d="M13 14h.01M13 30h.01M20 14h12M20 30h12"/>',
  identity: '<rect x="5" y="10" width="38" height="28" rx="4"/><circle cx="16" cy="22" r="4"/><path d="M10 32c1-4 3.5-6 6-6s5 2 6 6M27 19h10M27 25h8M27 31h6"/>',
  vault: '<rect x="8" y="20" width="32" height="22" rx="4"/><path d="M16 20v-6a8 8 0 0 1 16 0v6M24 28v6"/>',
  siem: '<rect x="6" y="9" width="36" height="24" rx="3"/><path d="M12 27l6-8 5 5 5-9 6 12M18 40h12M24 33v7"/>',
};

export function iconKeyForAsset(asset: Asset): string {
  return componentTypeIconKey(componentTypeForAsset(asset));
}

export function iconSvg(iconKey: string): string {
  const inner = ICON_SVGS[iconKey] ?? ICON_SVGS.service;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 48 48" fill="none" stroke="#475569" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">${inner}</svg>`;
}

export function iconDataUri(iconKey: string): string {
  return `data:image/svg+xml,${encodeURIComponent(iconSvg(iconKey))}`;
}
