import { describe, expect, it } from "vitest";

import {
  COMPONENT_TYPES,
  COMPONENT_TYPE_ALIASES,
  COMPONENT_TYPE_GROUPS,
  applyRiskOverlay,
  buildDraftDrawioXml,
  componentTypeForAsset,
  componentTypeLabelBelow,
  componentTypeMeta,
  componentTypeOptions,
  computeAttackPath,
  exposureFlagChips,
  findingsForAsset,
  formatSelectorChips,
  highestFindingSummary,
  iconDataUri,
  iconKeyForAsset,
  layoutDiagram,
  routeDiagram,
  protocolFromFlowKey,
  resolveComponentType,
  verificationSummary,
  zoneOrder,
} from "./diagramDraft";
import type { Asset, Finding, Flow } from "./types";

const PID = "11111111-1111-4111-8111-111111111111";

function asset(overrides: Partial<Asset> & Pick<Asset, "asset_key" | "zone">): Asset {
  return {
    asset_id: `id-${overrides.asset_key}`,
    project_id: PID,
    owner_team: "Team-Payment",
    selectors: {},
    exposure_flags: {},
    lifecycle_status: "ACTIVE",
    created_at: "2026-12-25T10:00:00Z",
    updated_at: "2026-12-25T10:00:00Z",
    ...overrides,
  };
}

function flow(overrides: Partial<Flow> & Pick<Flow, "flow_key" | "source_asset_key" | "target_asset_key">): Flow {
  return {
    flow_id: `flow-${overrides.flow_key}`,
    project_id: PID,
    crosses_trust_boundary: false,
    data_class: ["PII"],
    auth_mode: "JWT",
    op_type: "WRITE",
    has_object_id_param: false,
    idempotency_implemented: "UNKNOWN",
    object_level_authz_verified: "UNKNOWN",
    sensitive_logging_masked: "UNKNOWN",
    rate_limit_and_lockout_verified: "UNKNOWN",
    webhook_hmac_and_replay_verified: "UNKNOWN",
    created_at: "2026-12-25T10:00:00Z",
    updated_at: "2026-12-25T10:00:00Z",
    ...overrides,
  };
}

function finding(overrides: Partial<Finding> & Pick<Finding, "finding_id" | "severity" | "affected_asset_keys">): Finding {
  return {
    project_id: PID,
    fingerprint: "a".repeat(64),
    jira_tag: "TM-Design",
    owner_type: "APP",
    owner_team: "Team-Payment",
    vex_status: "AFFECTED",
    status: "OPEN",
    disposition: "MITIGATE",
    risk_acceptance_review_date: null,
    jira_issue_key: null,
    jira_pushed_at: null,
    rule_id: "R1",
    target_key: overrides.affected_asset_keys[0] ?? null,
    title: "Finding",
    evidence_summary: null,
    recommendation: null,
    created_at: "2026-12-25T10:00:00Z",
    updated_at: "2026-12-25T10:00:00Z",
    ...overrides,
  };
}

const ASSETS: Asset[] = [
  asset({
    asset_key: "ext-user",
    zone: "EXTERNAL",
    owner_team: "Customer",
    selectors: { fqdns: ["portal.example.local"] },
    exposure_flags: { is_public_ingress: true },
  }),
  asset({
    asset_key: "svc-payment-gw",
    zone: "APP",
    owner_team: "Team-Payment",
    selectors: { k8s_workload: "payment-gw", fqdns: ["pay.example.local"], ips: ["10.0.0.5"] },
    exposure_flags: { is_public_ingress: true, has_network_policy_ingress: false, runs_as_root_or_privileged: true },
  }),
  asset({
    asset_key: "db-payments",
    zone: "DATA",
    owner_team: "Team-Data",
    selectors: { image_repos: ["registry.local/payments-db:15"] },
    exposure_flags: { has_network_policy_ingress: true },
  }),
  asset({ asset_key: "dmz-waf", zone: "DMZ", owner_team: "Team-Infra", selectors: { ips: ["10.0.0.2"] } }),
];

const FLOWS: Flow[] = [
  flow({
    flow_key: "ext-user->svc-payment-gw:https",
    source_asset_key: "ext-user",
    target_asset_key: "svc-payment-gw",
    crosses_trust_boundary: true,
    auth_mode: "JWT",
  }),
  flow({
    flow_key: "svc-payment-gw->db-payments:postgres-tls",
    source_asset_key: "svc-payment-gw",
    target_asset_key: "db-payments",
    crosses_trust_boundary: true,
    auth_mode: "MTLS",
    object_level_authz_verified: "VERIFIED_FALSE",
  }),
];

const FINDINGS: Finding[] = [
  finding({ finding_id: "f1", severity: "High", affected_asset_keys: ["svc-payment-gw"], title: "Missing idempotency" }),
  finding({ finding_id: "f2", severity: "Critical", affected_asset_keys: ["db-payments"], title: "Public DB" }),
  finding({ finding_id: "f3", severity: "Low", affected_asset_keys: ["db-payments"], status: "CLOSED" }),
];

describe("diagramDraft helpers", () => {
  it("orders zones EXTERNAL → DMZ → APP → DATA and formats selector/exposure chips without raw JSON", () => {
    expect(zoneOrder(ASSETS)).toEqual(["EXTERNAL", "DMZ", "APP", "DATA"]);
    expect(iconKeyForAsset(ASSETS[1])).toBe("service");
    expect(iconDataUri("pod")).toMatch(/^data:image\/svg\+xml,/);
    expect(iconDataUri("pod")).not.toContain(";base64");

    const chips = formatSelectorChips(ASSETS[1].selectors);
    expect(chips).toContain("K8s: payment-gw");
    expect(chips.some((chip) => chip.startsWith("FQDN: pay.example.local"))).toBe(true);
    expect(chips.some((chip) => chip.startsWith("IP: 10.0.0.5"))).toBe(true);
    expect(chips.join(" ")).not.toContain("{");
    expect(formatSelectorChips({ component_type: "data_store", fqdn: "db.local" })).toEqual(["FQDN: db.local"]);

    expect(exposureFlagChips(ASSETS[1].exposure_flags).map((chip) => chip.label)).toEqual([
      "Public Ingress",
      "No NetPol",
      "Root",
    ]);
    expect(protocolFromFlowKey("svc-payment-gw->db-payments:postgres-tls")).toBe("postgres-tls");
  });

  it("filters active findings per asset and summarizes the highest severity", () => {
    const dbFindings = findingsForAsset(FINDINGS, "db-payments");
    expect(dbFindings.map((item) => item.finding_id)).toEqual(["f2"]);
    expect(highestFindingSummary(dbFindings)).toEqual({ severity: "Critical", count: 1, total: 1 });
    expect(highestFindingSummary(findingsForAsset(FINDINGS, "dmz-waf"))).toBeNull();
    expect(verificationSummary(FLOWS[1])).toEqual({ unknown: 4, failed: 1, verified: 0 });
  });

  it("exposes 21 canonical component types in 6 groups with 10 backward-compatible aliases", () => {
    expect(COMPONENT_TYPES).toHaveLength(21);
    expect(COMPONENT_TYPE_GROUPS).toHaveLength(6);
    expect(COMPONENT_TYPE_GROUPS.flatMap((group) => group.types)).toEqual([...COMPONENT_TYPES]);
    expect(COMPONENT_TYPE_GROUPS.map((group) => group.types.length)).toEqual([1, 3, 5, 5, 4, 3]);
    expect(componentTypeOptions()).toHaveLength(21);
    expect(new Set(componentTypeOptions().map((option) => option.group)).size).toBe(6);

    expect(COMPONENT_TYPE_ALIASES).toEqual({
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
    });
    expect(resolveComponentType("external_entity")).toBe("external_user");
    expect(resolveComponentType("firewall_waf")).toBe("firewall");
    expect(resolveComponentType("service_workload")).toBe("service_api");
    expect(resolveComponentType("data_store")).toBe("database");
    expect(resolveComponentType("identity_auth")).toBe("identity_sso");
    expect(componentTypeMeta("data_store").value).toBe("database");
    expect(componentTypeForAsset(asset({ asset_key: "legacy-db", zone: "DATA", selectors: { component_type: "data_store" } }))).toBe("database");
  });

  it("maps all 21 component types to distinct OWASP/STRIDE Draw.io geometry and infers defaults", () => {
    const expected: Record<string, string> = {
      people_actor: "shape=umlActor",
      external_user: "rounded=0",
      client_app: "rounded=0",
      external_saas: "rounded=0",
      firewall: "mxgraph.networks.firewall",
      waf_proxy: "mxgraph.networks.proxy_server",
      load_balancer: "mxgraph.networks.load_balancer",
      ingress_gateway: "mxgraph.kubernetes.icon2",
      bastion_vpn: "prIcon=vpn_concentrator",
      web_app: "mxgraph.networks.web_server",
      service_api: "arcSize=8",
      k8s_workload: "prIcon=deploy",
      sidecar_worker: "arcSize=12",
      vm_host: "mxgraph.networks.virtual_server",
      database: "cylinder3",
      cache: "dashPattern=6 4",
      message_queue: "shape=process",
      storage_nas: "cylinder3",
      identity_sso: "hexagon",
      vault_kms: "prIcon=secret",
      siem_logging: "prIcon=monitoring",
    };
    const typedAssets = COMPONENT_TYPES.map((type, index) =>
      asset({
        asset_key: `shape-${index}`,
        zone: "APP",
        selectors: { component_type: type },
      }),
    );
    const xml = buildDraftDrawioXml(typedAssets, []);
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    for (const [index, type] of COMPONENT_TYPES.entries()) {
      const obj = doc.getElementById(`asset-shape-${index}`);
      expect(obj?.getAttribute("component_type")).toBe(type);
      const cell = obj?.getElementsByTagName("mxCell")[0];
      const style = cell?.getAttribute("style") ?? "";
      expect(style).toContain(expected[type]);
      expect(style).toContain("html=1");
      expect(style).toContain('fontFamily="Inter Variable"');
      expect(style).not.toContain("arcSize=50");
      expect(style).not.toContain("capsule");
      if (type === "people_actor") {
        expect(style).toContain("shape=umlActor");
        expect(style).not.toContain("arcSize=50");
      } else if (type === "external_user" || type === "client_app" || type === "external_saas") {
        expect(style).toContain("rounded=0");
        expect(style).not.toContain("arcSize=");
      } else if (type === "database" || type === "storage_nas") {
        expect(style).toContain("size=10");
        expect(style).toContain("spacingTop=0");
        expect(style).not.toContain("arcSize=50");
      } else {
        expect(style).toContain("absoluteArcSize=1");
        const arc = Number(/arcSize=(\d+)/.exec(style)?.[1] ?? 0);
        expect(arc).toBeGreaterThan(0);
        expect(arc).toBeLessThanOrEqual(12);
      }
      if (type === "sidecar_worker") expect(style).toContain("double=1");
      if (type === "cache") expect(style).toContain("dashed=1");
      if (type === "message_queue") expect(style).toContain("shape=process");
      expect(componentTypeMeta(type).label.length).toBeGreaterThan(0);
      const geometry = cell?.getElementsByTagName("mxGeometry")[0];
      const width = Number(geometry?.getAttribute("width"));
      const height = Number(geometry?.getAttribute("height"));
      const iconTypes = new Set([
        "firewall",
        "waf_proxy",
        "load_balancer",
        "ingress_gateway",
        "bastion_vpn",
        "web_app",
        "k8s_workload",
        "vm_host",
        "vault_kms",
        "siem_logging",
      ]);
      if (type === "people_actor") {
        expect(width).toBe(48);
        expect(height).toBe(48);
        expect(style).toContain("shape=umlActor");
        expect(style).toContain("spacingTop=2");
        expect(style).toContain("spacing=0");
        expect(style).toContain("labelBackgroundColor=none");
        expect(style).toContain("fontSize=15");
      } else if (iconTypes.has(type)) {
        expect(width).toBe(48);
        expect(height).toBe(48);
        expect(width / height).toBeLessThanOrEqual(1.5);
        expect(style).toContain("aspect=fixed");
        expect(style).toContain("spacingTop=2");
        expect(style).toContain("spacing=0");
        expect(style).toContain("labelBackgroundColor=none");
        expect(style).toContain("fontSize=15");
      } else if (type === "database" || type === "storage_nas") {
        expect(width).toBe(148);
        expect(height).toBe(68);
        expect(style).toContain("size=10");
        expect(style).toContain("spacingTop=0");
        expect(style).toContain("fontSize=15");
        expect(style).toContain("align=center");
        expect(style).toContain("verticalAlign=middle");
      } else if (type === "identity_sso") {
        expect(width).toBe(160);
        expect(height).toBe(54);
        expect(style).toContain("fontSize=15");
        expect(style).toContain("align=center");
        expect(style).toContain("verticalAlign=middle");
      } else {
        expect(width).toBe(148);
        expect(height).toBe(54);
        expect(style).toContain("fontSize=15");
        expect(style).toContain("align=center");
        expect(style).toContain("verticalAlign=middle");
      }
      if (componentTypeLabelBelow(type)) {
        expect(style).toContain("verticalLabelPosition=bottom");
        expect(style).toContain("verticalAlign=top");
      }
    }

    expect(componentTypeForAsset(asset({ asset_key: "ext-user", zone: "EXTERNAL" }))).toBe("external_user");
    expect(componentTypeForAsset(asset({ asset_key: "people-admin", zone: "APP" }))).toBe("people_actor");
    expect(componentTypeForAsset(asset({ asset_key: "people-customer", zone: "EXTERNAL", selectors: { component_type: "people_actor" } }))).toBe("people_actor");
    expect(componentTypeForAsset(asset({ asset_key: "client-app", zone: "APP" }))).toBe("client_app");
    expect(componentTypeForAsset(asset({ asset_key: "ext-saas", zone: "EXTERNAL" }))).toBe("external_saas");
    expect(componentTypeForAsset(asset({ asset_key: "edge-firewall", zone: "DMZ" }))).toBe("firewall");
    expect(componentTypeForAsset(asset({ asset_key: "waf-edge", zone: "DMZ" }))).toBe("waf_proxy");
    expect(componentTypeForAsset(asset({ asset_key: "lb-edge", zone: "DMZ" }))).toBe("load_balancer");
    expect(componentTypeForAsset(asset({ asset_key: "ing-public", zone: "DMZ" }))).toBe("ingress_gateway");
    expect(componentTypeForAsset(asset({ asset_key: "bastion-vpn", zone: "DMZ" }))).toBe("bastion_vpn");
    expect(componentTypeForAsset(asset({ asset_key: "web-portal", zone: "APP" }))).toBe("web_app");
    expect(componentTypeForAsset(asset({ asset_key: "svc-payment-gw", zone: "APP" }))).toBe("service_api");
    expect(componentTypeForAsset(asset({ asset_key: "k8s-workload", zone: "APP" }))).toBe("k8s_workload");
    expect(componentTypeForAsset(asset({ asset_key: "svc-sidecar", zone: "APP" }))).toBe("sidecar_worker");
    expect(componentTypeForAsset(asset({ asset_key: "vm-host", zone: "APP" }))).toBe("vm_host");
    expect(componentTypeForAsset(asset({ asset_key: "db-core", zone: "DATA" }))).toBe("database");
    expect(componentTypeForAsset(asset({ asset_key: "redis-cache", zone: "DATA" }))).toBe("cache");
    expect(componentTypeForAsset(asset({ asset_key: "mq-orders", zone: "DATA" }))).toBe("message_queue");
    expect(componentTypeForAsset(asset({ asset_key: "nas-storage", zone: "DATA" }))).toBe("storage_nas");
    expect(componentTypeForAsset(asset({ asset_key: "sso-keycloak", zone: "APP" }))).toBe("identity_sso");
    expect(componentTypeForAsset(asset({ asset_key: "vault-kms", zone: "APP" }))).toBe("vault_kms");
    expect(componentTypeForAsset(asset({ asset_key: "siem-log", zone: "APP" }))).toBe("siem_logging");
    expect(componentTypeForAsset(asset({ asset_key: "svc-orders", zone: "APP" }))).toBe("service_api");
  });

  it("builds a DFD draft with neutral Trust Boundary frames, component geometry, asset_key and matching flow endpoints", () => {
    const xml = buildDraftDrawioXml(ASSETS, FLOWS);
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    expect(doc.getElementsByTagName("parsererror")).toHaveLength(0);

    for (const zone of ["EXTERNAL", "DMZ", "APP", "DATA"]) {
      const frame = doc.getElementById(`zone-${zone}`);
      expect(frame).not.toBeNull();
      const frameValue = frame?.getAttribute("value") ?? "";
      expect(frameValue).toContain(zone);
      expect(frameValue).toContain("·");
      expect(frameValue).not.toMatch(new RegExp(`${zone}\\d`));
      const frameStyle = frame?.getAttribute("style") ?? "";
      expect(frameStyle).toContain("dashed=1");
      expect(frameStyle).toContain("absoluteArcSize=1");
      expect(frameStyle).toContain("arcSize=10");
      expect(frameStyle).toContain("spacingLeft=12");
      expect(frameStyle).toContain("spacingTop=8");
      expect(frameStyle).toContain("fontSize=11");
      expect(frameStyle).toContain("fontColor=#475569");
      expect(frameStyle).toContain('fontFamily="Inter Variable"');
      expect(frameStyle).toContain("strokeColor=#94a3b8");
      expect(frameStyle).not.toContain("#d97706");
      expect(frameStyle).not.toContain("#7c3aed");
    }

    const objects = Array.from(doc.getElementsByTagName("object"));
    const assetObjects = objects.filter((obj) => obj.getAttribute("asset_key"));
    expect(assetObjects.map((obj) => obj.getAttribute("asset_key")).sort()).toEqual(
      ["db-payments", "dmz-waf", "ext-user", "svc-payment-gw"].sort(),
    );
    for (const obj of assetObjects) {
      expect(obj.getAttribute("asset_key")).toMatch(/^[a-z0-9-]+$/);
      const cell = obj.getElementsByTagName("mxCell")[0];
      const style = cell.getAttribute("style") ?? "";
      expect(style).toMatch(/strokeColor=#[0-9a-f]{6}/);
      expect(style).not.toContain(";base64");
    }
    expect(doc.getElementById("asset-ext-user")?.getElementsByTagName("mxCell")[0].getAttribute("style")).toContain("rounded=0");
    expect(doc.getElementById("asset-svc-payment-gw")?.getElementsByTagName("mxCell")[0].getAttribute("style")).toContain("arcSize=8");
    expect(doc.getElementById("asset-db-payments")?.getElementsByTagName("mxCell")[0].getAttribute("style")).toContain("cylinder3");
    expect(doc.getElementById("asset-dmz-waf")?.getElementsByTagName("mxCell")[0].getAttribute("style")).toContain("mxgraph.networks.proxy_server");

    const flowObjects = objects.filter((obj) => obj.getAttribute("flow_key"));
    expect(flowObjects).toHaveLength(2);
    for (const obj of flowObjects) {
      const flowKey = obj.getAttribute("flow_key") ?? "";
      expect(flowKey).toMatch(/^([a-z0-9-]+)->([a-z0-9-]+):([a-z0-9-]+)$/);
      const [endpoints] = flowKey.split(":");
      const [source, target] = endpoints.split("->");
      const cell = obj.getElementsByTagName("mxCell")[0];
      expect(cell.getAttribute("source")).toBe(`asset-${source}`);
      expect(cell.getAttribute("target")).toBe(`asset-${target}`);
      expect(doc.getElementById(`asset-${source}`)).not.toBeNull();
      expect(doc.getElementById(`asset-${target}`)).not.toBeNull();
      const style = cell.getAttribute("style") ?? "";
      expect(style).toContain("strokeColor=#2563eb");
      expect(style).toContain("strokeWidth=1.75");
      expect(style).toContain("rounded=1");
      expect(style).toContain("labelBackgroundColor=#ffffff");
      expect(style).toContain("labelBorderColor=#cbd5e1");
      expect(style).toContain("spacing=4");
      expect(style).toContain("fontSize=11");
      expect(style).toContain("fontColor=#334155");
      expect(style).toContain('fontFamily="Inter Variable"');
    }
    expect(flowObjects[0].getAttribute("label")).toBe("https · JWT");
    expect(flowObjects[1].getAttribute("label")).toBe("postgres-tls · MTLS");
  });

  it("keeps 8+ mixed component types collision-free, skips empty zones and routes skip flows through the top corridor", () => {
    const richAssets: Asset[] = [
      asset({ asset_key: "ext-user", zone: "EXTERNAL", selectors: { component_type: "external_user" } }),
      asset({ asset_key: "waf-edge", zone: "DMZ", selectors: { component_type: "waf_proxy" } }),
      asset({ asset_key: "ing-public", zone: "DMZ", selectors: { component_type: "ingress_gateway" } }),
      asset({ asset_key: "svc-payment-gw", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "mq-orders", zone: "APP", selectors: { component_type: "message_queue" } }),
      asset({ asset_key: "redis-cache", zone: "APP", selectors: { component_type: "cache" } }),
      asset({ asset_key: "sso-keycloak", zone: "APP", selectors: { component_type: "identity_sso" } }),
      asset({ asset_key: "db-core", zone: "DATA", selectors: { component_type: "database" } }),
      asset({ asset_key: "nas-storage", zone: "DATA", selectors: { component_type: "storage_nas" } }),
    ];
    const richFlows: Flow[] = [
      flow({ flow_key: "ext-user->waf-edge:https", source_asset_key: "ext-user", target_asset_key: "waf-edge", crosses_trust_boundary: true }),
      flow({ flow_key: "waf-edge->ing-public:https", source_asset_key: "waf-edge", target_asset_key: "ing-public" }),
      flow({ flow_key: "ing-public->svc-payment-gw:https", source_asset_key: "ing-public", target_asset_key: "svc-payment-gw", crosses_trust_boundary: true }),
      flow({ flow_key: "svc-payment-gw->mq-orders:amqp", source_asset_key: "svc-payment-gw", target_asset_key: "mq-orders" }),
      flow({ flow_key: "mq-orders->db-core:postgres-tls", source_asset_key: "mq-orders", target_asset_key: "db-core", crosses_trust_boundary: true }),
      flow({ flow_key: "ext-user->db-core:https", source_asset_key: "ext-user", target_asset_key: "db-core", crosses_trust_boundary: true }),
    ];
    const xml = buildDraftDrawioXml(richAssets, richFlows);
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    expect(doc.getElementsByTagName("parsererror")).toHaveLength(0);

    const assetObjects = Array.from(doc.getElementsByTagName("object")).filter((obj) => obj.getAttribute("asset_key"));
    expect(assetObjects).toHaveLength(9);
    const boxes = assetObjects.map((obj) => {
      const cell = obj.getElementsByTagName("mxCell")[0];
      const geom = cell.getElementsByTagName("mxGeometry")[0];
      return {
        key: obj.getAttribute("asset_key") ?? "",
        x: Number(geom.getAttribute("x")),
        y: Number(geom.getAttribute("y")),
        w: Number(geom.getAttribute("width")),
        h: Number(geom.getAttribute("height")),
        style: cell.getAttribute("style") ?? "",
      };
    });
    for (let i = 0; i < boxes.length; i += 1) {
      for (let j = i + 1; j < boxes.length; j += 1) {
        const a = boxes[i];
        const b = boxes[j];
        const overlap = a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
        expect(overlap, `${a.key} overlaps ${b.key}`).toBe(false);
      }
    }
    const db = boxes.find((box) => box.key === "db-core");
    expect(db?.w).toBe(148);
    expect(db?.h).toBe(68);
    expect(db?.style).toContain("spacingTop=0");
    expect(db?.style).toContain("size=10");
    expect(db?.style).toContain("fontSize=15");
    expect(db?.style).toContain("align=center");
    expect(db?.style).toContain("verticalAlign=middle");

    const zoneFrames = Array.from(doc.getElementsByTagName("mxCell")).filter((cell) => (cell.getAttribute("id") ?? "").startsWith("zone-"));
    expect(zoneFrames.map((cell) => cell.getAttribute("id"))).toEqual(["zone-EXTERNAL", "zone-DMZ", "zone-APP", "zone-DATA"]);
    const frameXs = zoneFrames.map((cell) => Number(cell.getElementsByTagName("mxGeometry")[0].getAttribute("x")));
    for (let i = 1; i < frameXs.length; i += 1) {
      expect(frameXs[i] - frameXs[i - 1]).toBeGreaterThanOrEqual(320);
    }

    const skipEdge = Array.from(doc.getElementsByTagName("object")).find(
      (obj) => obj.getAttribute("flow_key") === "ext-user->db-core:https",
    );
    const skipCell = skipEdge?.getElementsByTagName("mxCell")[0];
    const skipStyle = skipCell?.getAttribute("style") ?? "";
    expect(skipStyle).toMatch(/exitX=1;exitY=0\.\d+;entryX=1;entryY=0\.\d+;/);
    const waypoints = Array.from(skipCell?.getElementsByTagName("mxPoint") ?? []);
    expect(waypoints.length).toBe(4);
    const frameTop = Number(zoneFrames[0].getElementsByTagName("mxGeometry")[0].getAttribute("y"));
    expect(Number(waypoints[1].getAttribute("y"))).toBeLessThan(frameTop);
    expect(Number(waypoints[2].getAttribute("y"))).toBeLessThan(frameTop);
    expect(Number(waypoints[0].getAttribute("y"))).toBeGreaterThan(frameTop);
    expect(Number(waypoints[3].getAttribute("y"))).toBeGreaterThan(frameTop);

    const sameEdge = Array.from(doc.getElementsByTagName("object")).find(
      (obj) => obj.getAttribute("flow_key") === "waf-edge->ing-public:https",
    );
    const sameCell = sameEdge?.getElementsByTagName("mxCell")[0];
    expect(sameCell?.getAttribute("style")).toMatch(/exitX=1;exitY=0\.\d+;entryX=1;entryY=0\.\d+;/);
    const sameWaypoints = Array.from(sameCell?.getElementsByTagName("mxPoint") ?? []);
    expect(sameWaypoints.length).toBe(2);
    const sameLaneX = Number(sameWaypoints[0].getAttribute("x"));
    expect(sameLaneX).toBeGreaterThan(frameXs[1] + 184);
    expect(sameLaneX).toBeLessThan(frameXs[2]);
    expect(Number(sameWaypoints[1].getAttribute("x"))).toBe(sameLaneX);
    expect(Number(sameWaypoints[0].getAttribute("y"))).toBeGreaterThan(frameTop);
    expect(Number(sameWaypoints[1].getAttribute("y"))).toBeGreaterThan(frameTop);
    expect(sameCell?.getElementsByTagName("mxGeometry")[0].getAttribute("x")).not.toBeNull();
  });

  it("does not render an empty zone frame between connected zones", () => {
    const assets = [
      asset({ asset_key: "ext-user", zone: "EXTERNAL" }),
      asset({ asset_key: "svc-api", zone: "APP" }),
      asset({ asset_key: "db-core", zone: "DATA" }),
    ];
    const flows = [
      flow({ flow_key: "ext-user->svc-api:https", source_asset_key: "ext-user", target_asset_key: "svc-api", crosses_trust_boundary: true }),
      flow({ flow_key: "svc-api->db-core:postgres-tls", source_asset_key: "svc-api", target_asset_key: "db-core", crosses_trust_boundary: true }),
    ];
    const xml = buildDraftDrawioXml(assets, flows);
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    expect(doc.getElementById("zone-DMZ")).toBeNull();
    expect(doc.getElementById("zone-EXTERNAL")).not.toBeNull();
    expect(doc.getElementById("zone-APP")).not.toBeNull();
    expect(doc.getElementById("zone-DATA")).not.toBeNull();
  });

  it("uses compact Draw.io labels without owner team/component description and keeps the four-zone layout compact", () => {
    const people = asset({
      asset_key: "people-admin",
      zone: "APP",
      owner_team: "Team-IAM",
      selectors: { component_type: "people_actor", actor_label: "Quản trị viên", privilege_tier: "PRIVILEGED_ADMIN" },
      exposure_flags: { has_mfa: false },
    });
    const legacy = asset({
      asset_key: "legacy-db",
      zone: "DATA",
      owner_team: "Team-Data",
      lifecycle_status: "PENDING_DECOMMISSION",
      selectors: { component_type: "database" },
    });
    const assets = [...ASSETS, people, legacy];
    const xml = buildDraftDrawioXml(assets, FLOWS);
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    expect(doc.getElementsByTagName("parsererror")).toHaveLength(0);

    const svcLabel = doc.getElementById("asset-svc-payment-gw")?.getAttribute("label") ?? "";
    expect(svcLabel).toContain("svc-payment-gw");
    expect(svcLabel).toContain("font-size:15px");
    expect(svcLabel).not.toContain("Team-Payment");
    expect(svcLabel).not.toContain("Microservice");

    const peopleLabel = doc.getElementById("asset-people-admin")?.getAttribute("label") ?? "";
    expect(peopleLabel).toContain("Quản trị viên");
    expect(peopleLabel).toContain("Quản trị đặc quyền");
    expect(peopleLabel).toContain("font-size:15px");
    expect(peopleLabel).toContain("font-size:12.5px");
    expect(peopleLabel).not.toContain("Team-IAM");

    const legacyLabel = doc.getElementById("asset-legacy-db")?.getAttribute("label") ?? "";
    expect(legacyLabel).toContain("legacy-db");
    expect(legacyLabel).toContain("Sắp ngừng dùng");

    const layout = layoutDiagram(assets, FLOWS, "drawio");
    expect(layout.width).toBeLessThanOrEqual(1310);
    expect(layout.height).toBeLessThanOrEqual(620);
  });

  it("applies a temporary risk overlay without mutating the clean XML", () => {
    const clean = buildDraftDrawioXml(ASSETS, FLOWS);
    const overlaid = applyRiskOverlay(clean, FINDINGS);
    expect(clean).not.toContain("sacRiskOverlay");
    expect(overlaid).toContain("sacRiskOverlay=1");
    expect(overlaid).toContain("strokeColor=#e11d48");
    expect(overlaid).toContain("strokeColor=#881337");
    expect(overlaid).toContain(" · 1 findings");
    expect(overlaid.match(/sacRiskOverlay=1/g)).toHaveLength(2);
    const overlaidDoc = new DOMParser().parseFromString(overlaid, "text/xml");
    expect(overlaidDoc.getElementById("asset-dmz-waf")?.getAttribute("label")).not.toContain("findings");
  });

  it("routes same-column flows as C-shapes beside the column with independent lanes and no top corridor", () => {
    const assets: Asset[] = [
      asset({ asset_key: "ext-user", zone: "EXTERNAL", selectors: { component_type: "external_user" } }),
      asset({ asset_key: "waf-edge", zone: "DMZ", selectors: { component_type: "waf_proxy" } }),
      asset({ asset_key: "ing-public", zone: "DMZ", selectors: { component_type: "ingress_gateway" } }),
      asset({ asset_key: "svc-payment-gw", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "mq-orders", zone: "APP", selectors: { component_type: "message_queue" } }),
      asset({ asset_key: "redis-cache", zone: "APP", selectors: { component_type: "cache" } }),
      asset({ asset_key: "sso-keycloak", zone: "APP", selectors: { component_type: "identity_sso" } }),
      asset({ asset_key: "svc-sidecar", zone: "APP", selectors: { component_type: "sidecar_worker" } }),
      asset({ asset_key: "db-core", zone: "DATA", selectors: { component_type: "database" } }),
    ];
    const flows: Flow[] = [
      flow({ flow_key: "waf-edge->ing-public:https", source_asset_key: "waf-edge", target_asset_key: "ing-public" }),
      flow({ flow_key: "svc-payment-gw->mq-orders:amqp", source_asset_key: "svc-payment-gw", target_asset_key: "mq-orders" }),
      flow({ flow_key: "svc-payment-gw->redis-cache:redis-tls", source_asset_key: "svc-payment-gw", target_asset_key: "redis-cache" }),
      flow({ flow_key: "svc-payment-gw->sso-keycloak:oidc", source_asset_key: "svc-payment-gw", target_asset_key: "sso-keycloak" }),
      flow({ flow_key: "svc-payment-gw->svc-sidecar:grpc", source_asset_key: "svc-payment-gw", target_asset_key: "svc-sidecar" }),
      flow({ flow_key: "svc-payment-gw->db-core:postgres-tls", source_asset_key: "svc-payment-gw", target_asset_key: "db-core" }),
    ];
    const xml = buildDraftDrawioXml(assets, flows);
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    const zoneTop = Number(doc.getElementById("zone-APP")?.getElementsByTagName("mxGeometry")[0].getAttribute("y"));
    const sameFlows = Array.from(doc.getElementsByTagName("object")).filter((obj) => {
      const key = obj.getAttribute("flow_key") || "";
      return key.startsWith("waf-edge->ing-public") || key.startsWith("svc-payment-gw->mq-orders") || key.startsWith("svc-payment-gw->redis-cache") || key.startsWith("svc-payment-gw->sso-keycloak") || key.startsWith("svc-payment-gw->svc-sidecar");
    });
    expect(sameFlows).toHaveLength(5);
    const lanesByZone = new Map<string, number[]>();
    for (const obj of sameFlows) {
      const cell = obj.getElementsByTagName("mxCell")[0];
      const style = cell.getAttribute("style") || "";
      expect(style).toMatch(/exitX=[01];exitY=0\.\d+;entryX=[01];entryY=0\.\d+;/);
      const points = Array.from(cell.getElementsByTagName("mxPoint"));
      expect(points).toHaveLength(2);
      const laneX = Number(points[0].getAttribute("x"));
      expect(Number(points[1].getAttribute("x"))).toBe(laneX);
      for (const point of points) {
        expect(Number(point.getAttribute("y"))).toBeGreaterThan(zoneTop);
      }
      const zone = (obj.getAttribute("flow_key") || "").startsWith("waf-edge") ? "DMZ" : "APP";
      const lanes = lanesByZone.get(zone) ?? [];
      lanes.push(laneX);
      lanesByZone.set(zone, lanes);
    }
    for (const lanes of lanesByZone.values()) {
      const sorted = [...lanes].sort((a, b) => a - b);
      for (let i = 1; i < sorted.length; i += 1) {
        expect(sorted[i] - sorted[i - 1]).toBeGreaterThanOrEqual(28);
      }
    }
    const waf = doc.getElementById("asset-waf-edge")?.getElementsByTagName("mxCell")[0];
    const wafGeom = waf?.getElementsByTagName("mxGeometry")[0];
    expect(waf?.getAttribute("style")).toContain("aspect=fixed");
    expect(Number(wafGeom?.getAttribute("width")) / Number(wafGeom?.getAttribute("height"))).toBeLessThanOrEqual(1.5);
  });

  it("separates ports on shared node edges and centers cross-column labels in the clean gap", () => {
    const assets: Asset[] = [
      asset({ asset_key: "ext-user", zone: "EXTERNAL", selectors: { component_type: "external_user" } }),
      asset({ asset_key: "waf-edge", zone: "DMZ", selectors: { component_type: "waf_proxy" } }),
      asset({ asset_key: "ing-public", zone: "DMZ", selectors: { component_type: "ingress_gateway" } }),
      asset({ asset_key: "svc-payment-gw", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "db-core", zone: "DATA", selectors: { component_type: "database" } }),
    ];
    const flows: Flow[] = [
      flow({ flow_key: "ext-user->waf-edge:https", source_asset_key: "ext-user", target_asset_key: "waf-edge", crosses_trust_boundary: true }),
      flow({ flow_key: "waf-edge->ing-public:https", source_asset_key: "waf-edge", target_asset_key: "ing-public" }),
      flow({ flow_key: "ing-public->svc-payment-gw:https", source_asset_key: "ing-public", target_asset_key: "svc-payment-gw", crosses_trust_boundary: true }),
      flow({ flow_key: "svc-payment-gw->db-core:postgres-tls", source_asset_key: "svc-payment-gw", target_asset_key: "db-core", crosses_trust_boundary: true }),
    ];
    const layout = layoutDiagram(assets, flows, "drawio");
    const routed = routeDiagram(layout);
    const ing = layout.positions.get("ing-public");
    expect(ing).toBeDefined();
    const same = routed.edges.find((edge) => edge.flow.flow_key === "waf-edge->ing-public:https");
    const forward = routed.edges.find((edge) => edge.flow.flow_key === "ing-public->svc-payment-gw:https");
    expect(same?.entryX).toBe(1);
    expect(forward?.exitX).toBe(1);
    expect(Math.abs((same?.entryY ?? 0) - (forward?.exitY ?? 0)) * (ing?.height ?? 0)).toBeGreaterThanOrEqual(18);

    const dmz = layout.zoneBoxes.find((box) => box.zone === "DMZ");
    const app = layout.zoneBoxes.find((box) => box.zone === "APP");
    expect(dmz).toBeDefined();
    expect(app).toBeDefined();
    const gapLeft = (dmz?.x ?? 0) + (dmz?.width ?? 0);
    const gapRight = app?.x ?? 0;
    expect(forward?.labelX).toBe((gapLeft + gapRight) / 2);
    expect((forward?.labelX ?? 0) - (forward?.labelWidth ?? 0) / 2).toBeGreaterThan(gapLeft);
    expect((forward?.labelX ?? 0) + (forward?.labelWidth ?? 0) / 2).toBeLessThan(gapRight);

    const xml = buildDraftDrawioXml(assets, flows);
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    const sameStyle = doc.getElementById("flow-1")?.getElementsByTagName("mxCell")[0].getAttribute("style") ?? "";
    const forwardStyle = doc.getElementById("flow-2")?.getElementsByTagName("mxCell")[0].getAttribute("style") ?? "";
    expect(sameStyle).toContain(`entryY=${(same?.entryY ?? 0).toFixed(4)}`);
    expect(forwardStyle).toContain(`exitY=${(forward?.exitY ?? 0).toFixed(4)}`);
  });

  it("wraps long node names and widens Draw.io auto-draft boxes without overflowing", () => {
    const assets: Asset[] = [
      asset({ asset_key: "recommendation-service", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "comments-webservice", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "abcdefghijklmnopqrstuvwxyzabcdef", zone: "APP", selectors: { component_type: "service_api" } }),
    ];
    const xml = buildDraftDrawioXml(assets, []);
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    const recommendation = doc.getElementById("asset-recommendation-service");
    const label = recommendation?.getAttribute("label") ?? "";
    expect(label).toContain("recommendation-<br>service");
    const geometry = recommendation?.getElementsByTagName("mxGeometry")[0];
    expect(Number(geometry?.getAttribute("width"))).toBeGreaterThan(148);
    const comments = doc.getElementById("asset-comments-webservice")?.getAttribute("label") ?? "";
    expect(comments).toContain("comments-<br>webservice");
    const longName = doc.getElementById("asset-abcdefghijklmnopqrstuvwxyzabcdef")?.getAttribute("label") ?? "";
    expect(longName).toContain("<br>");
  });

  it("computes the attack path from EXTERNAL/Public Ingress to High/Critical findings", () => {
    const path = computeAttackPath(ASSETS, FLOWS, FINDINGS);
    expect([...path.nodes].sort()).toEqual(["db-payments", "ext-user", "svc-payment-gw"]);
    expect([...path.edges].sort()).toEqual([
      "ext-user->svc-payment-gw:https",
      "svc-payment-gw->db-payments:postgres-tls",
    ]);
    expect(computeAttackPath(ASSETS, FLOWS, []).nodes.size).toBe(0);
  });
});
