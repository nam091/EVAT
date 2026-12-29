import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

import { TopologyView, TOPOLOGY_GEOMETRY } from "./TopologyView";
import type { Asset, DiagramRisk, Finding, Flow } from "../../lib/types";

const PID = "11111111-1111-4111-8111-111111111111";

function asset(overrides: Partial<Asset> & Pick<Asset, "asset_key" | "zone">): Asset {
  return {
    asset_id: `id-${overrides.asset_key}`,
    project_id: PID,
    owner_team: "Team-Platform",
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

const RICH_ASSETS: Asset[] = [
  asset({ asset_key: "ext-user", zone: "EXTERNAL", selectors: { component_type: "external_user" }, exposure_flags: { is_public_ingress: true } }),
  asset({ asset_key: "waf-edge", zone: "DMZ", selectors: { component_type: "waf_proxy" } }),
  asset({ asset_key: "ing-public", zone: "DMZ", selectors: { component_type: "ingress_gateway" } }),
  asset({ asset_key: "svc-payment-gw", zone: "APP", selectors: { component_type: "service_api" }, exposure_flags: { is_public_ingress: true, has_network_policy_ingress: false, runs_as_root_or_privileged: true } }),
  asset({ asset_key: "mq-orders", zone: "APP", selectors: { component_type: "message_queue" } }),
  asset({ asset_key: "redis-cache", zone: "APP", selectors: { component_type: "cache" } }),
  asset({ asset_key: "sso-keycloak", zone: "APP", selectors: { component_type: "identity_sso" } }),
  asset({ asset_key: "svc-sidecar", zone: "APP", selectors: { component_type: "sidecar_worker" } }),
  asset({ asset_key: "db-core", zone: "DATA", selectors: { component_type: "database" } }),
  asset({ asset_key: "nas-storage", zone: "DATA", selectors: { component_type: "storage_nas" } }),
];

const RICH_FLOWS: Flow[] = [
  flow({ flow_key: "ext-user->waf-edge:https", source_asset_key: "ext-user", target_asset_key: "waf-edge", crosses_trust_boundary: true }),
  flow({ flow_key: "waf-edge->ing-public:https", source_asset_key: "waf-edge", target_asset_key: "ing-public" }),
  flow({ flow_key: "ing-public->svc-payment-gw:https", source_asset_key: "ing-public", target_asset_key: "svc-payment-gw", crosses_trust_boundary: true }),
  flow({ flow_key: "svc-payment-gw->mq-orders:amqp", source_asset_key: "svc-payment-gw", target_asset_key: "mq-orders" }),
  flow({ flow_key: "mq-orders->db-core:postgres-tls", source_asset_key: "mq-orders", target_asset_key: "db-core", crosses_trust_boundary: true }),
  flow({ flow_key: "ext-user->db-core:https", source_asset_key: "ext-user", target_asset_key: "db-core", crosses_trust_boundary: true }),
];

const RISKS: DiagramRisk[] = [
  {
    risk_id: "risk-flow",
    project_id: PID,
    target_type: "FLOW",
    asset_id: null,
    flow_id: "flow-ext",
    asset_key: null,
    flow_key: "ext-user->waf-edge:https",
    rule_id: "R1",
    source_origin: "AUTO_RULE",
    sources: [],
    mitre_tactic: null,
    mitre_technique: null,
    title: "Flow risk",
    severity: "High",
    confidence: "INFERRED",
    review_status: "PENDING",
    required_privilege: "ANONYMOUS",
    granted_privilege: "STANDARD_USER",
    condition_tree: { op: "AND", children: [] },
    compensating_control: null,
    exploit_action_template: "",
    created_at: "2026-12-25T10:00:00Z",
    updated_at: "2026-12-25T10:00:00Z",
  },
  {
    risk_id: "risk-node",
    project_id: PID,
    target_type: "NODE",
    asset_id: "id-svc-payment-gw",
    flow_id: null,
    asset_key: "svc-payment-gw",
    flow_key: null,
    rule_id: "R2",
    source_origin: "AUTO_RULE",
    sources: [],
    mitre_tactic: null,
    mitre_technique: null,
    title: "Node risk",
    severity: "Medium",
    confidence: "INFERRED",
    review_status: "PENDING",
    required_privilege: "STANDARD_USER",
    granted_privilege: "STANDARD_USER",
    condition_tree: { op: "AND", children: [] },
    compensating_control: null,
    exploit_action_template: "",
    created_at: "2026-12-25T10:00:00Z",
    updated_at: "2026-12-25T10:00:00Z",
  },
];

const FINDINGS: Finding[] = [
  {
    finding_id: "f1",
    project_id: PID,
    fingerprint: "a".repeat(64),
    jira_tag: "TM-Design",
    owner_type: "APP",
    owner_team: "Team-Payment",
    severity: "High",
    vex_status: "AFFECTED",
    status: "OPEN",
    disposition: "MITIGATE",
    risk_acceptance_review_date: null,
    jira_issue_key: null,
    jira_pushed_at: null,
    rule_id: "R1",
    target_key: "svc-payment-gw",
    title: "Missing idempotency",
    evidence_summary: null,
    recommendation: null,
    affected_asset_keys: ["svc-payment-gw"],
    created_at: "2026-12-25T10:00:00Z",
    updated_at: "2026-12-25T10:00:00Z",
  },
];

function parseBox(element: HTMLElement) {
  return {
    left: Number.parseFloat(element.style.left),
    top: Number.parseFloat(element.style.top),
    width: Number.parseFloat(element.style.width),
    height: Number.parseFloat(element.style.height),
  };
}

describe("TopologyView geometry", () => {
  it("renders 9 mixed component types with safe insets, no overlapping nodes and corridor routing for skip flows", () => {
    render(<TopologyView assets={RICH_ASSETS} flows={RICH_FLOWS} findings={FINDINGS} selectedAssetKey={null} onSelectAsset={vi.fn()} />);

    for (const zone of ["EXTERNAL", "DMZ", "APP", "DATA"]) {
      expect(screen.getByTestId(`topology-zone-${zone}`)).toBeInTheDocument();
    }
    const nodes = RICH_ASSETS.map((item) => screen.getByTestId(`topology-node-${item.asset_key}`));
    expect(nodes).toHaveLength(10);

    const boxes = nodes.map(parseBox);
    for (const box of boxes) {
      expect(box.width).toBeGreaterThanOrEqual(TOPOLOGY_GEOMETRY.NODE_W);
      expect(box.height).toBeGreaterThanOrEqual(TOPOLOGY_GEOMETRY.NODE_H);
    }
    for (let i = 0; i < boxes.length; i += 1) {
      for (let j = i + 1; j < boxes.length; j += 1) {
        const a = boxes[i];
        const b = boxes[j];
        const overlap = a.left < b.left + b.width && a.left + a.width > b.left && a.top < b.top + b.height && a.top + a.height > b.top;
        expect(overlap, `node ${i} overlaps node ${j}`).toBe(false);
      }
    }

    const dbNode = screen.getByTestId("topology-node-db-core");
    expect(dbNode).toHaveAttribute("data-component-type", "database");
    expect(Number.parseFloat(dbNode.style.height)).toBeGreaterThanOrEqual(68);
    expect(Number(dbNode.getAttribute("data-safe-top"))).toBeGreaterThanOrEqual(TOPOLOGY_GEOMETRY.RIM_H + 8);
    expect(dbNode.style.paddingTop).toBe(`${TOPOLOGY_GEOMETRY.RIM_H + 8}px`);
    expect(dbNode.className).toContain("items-center");
    expect(dbNode.className).toContain("justify-center");
    expect(dbNode.className).toContain("text-center");

    const bevelNode = screen.getByTestId("topology-node-waf-edge");
    expect(bevelNode).toHaveAttribute("data-component-type", "waf_proxy");
    expect(Number.parseFloat(bevelNode.style.width)).toBeGreaterThanOrEqual(184);
    expect(Number(bevelNode.getAttribute("data-safe-left"))).toBeGreaterThanOrEqual(TOPOLOGY_GEOMETRY.BEVEL + 8);
    expect(Number(bevelNode.getAttribute("data-safe-right"))).toBeGreaterThanOrEqual(TOPOLOGY_GEOMETRY.BEVEL + 8);

    const sidecarNode = screen.getByTestId("topology-node-svc-sidecar");
    expect(sidecarNode).toHaveAttribute("data-component-type", "sidecar_worker");
    expect(Number(sidecarNode.getAttribute("data-safe-left"))).toBeGreaterThanOrEqual(12);
    const sidecarRects = sidecarNode.querySelectorAll("svg rect");
    expect(sidecarRects.length).toBeGreaterThanOrEqual(2);
    expect(sidecarRects[0]).toHaveAttribute("rx", "12");
    expect(sidecarRects[0]).not.toHaveAttribute("rx", "20");

    const queueNode = screen.getByTestId("topology-node-mq-orders");
    expect(queueNode).toHaveAttribute("data-component-type", "message_queue");
    expect(Number(queueNode.getAttribute("data-safe-right"))).toBeGreaterThanOrEqual(24);
    expect(queueNode.querySelector("svg path")?.getAttribute("d")).toContain("V");

    const zoneFrame = screen.getByTestId("topology-zone-APP");
    expect(zoneFrame.style.borderRadius).toBe("10px");
    const zoneTitle = zoneFrame.querySelector("span");
    expect(zoneTitle?.style.fontSize).toBe("11px");
    expect(zoneTitle?.style.fontWeight).toBe("700");
    expect(zoneTitle?.style.letterSpacing).toBe("0.06em");

    const nodeKey = screen.getByTestId("topology-node-key-svc-payment-gw");
    expect(nodeKey.style.fontSize).toBe("15.5px");
    expect(nodeKey.style.fontWeight).toBe("700");
    const svcMeta = screen.getByTestId("topology-node-meta-svc-payment-gw");
    expect(svcMeta.className).toContain("justify-center");
    expect(svcMeta.className).toContain("gap-[5px]");
    expect(screen.queryByTestId("topology-node-sub-svc-payment-gw")).not.toBeInTheDocument();
    const svcNode = screen.getByTestId("topology-node-svc-payment-gw");
    expect(svcNode.textContent).not.toContain("Team-");
    expect(svcNode.textContent).not.toContain("ACTIVE");
    expect(svcNode.textContent).toContain("1 High");
    expect(svcNode.textContent).toContain("Public");
    expect(svcNode.textContent).toContain("No NetPol");
    expect(svcNode.textContent).toContain("Root");
    expect(svcNode.getAttribute("title")).toContain("Team-Platform");
    expect(svcNode.getAttribute("title")).toContain("Microservice / Backend API");

    const skipEdge = screen.getByTestId("topology-edge-ext-user->db-core:https");
    expect(skipEdge).toHaveAttribute("data-edge-kind", "corridor");
    const skipPath = screen.getByTestId("topology-edge-path-ext-user->db-core:https").getAttribute("d") ?? "";
    const zoneTop = Number.parseFloat(screen.getByTestId("topology-zone-EXTERNAL").style.top);
    const pathYs = [...skipPath.matchAll(/[ML] [-\d.]+ ([-\d.]+)/g)].map((match) => Number(match[1]));
    expect(Math.min(...pathYs)).toBeLessThan(zoneTop);
    const skipLabel = screen.getByTestId("topology-edge-label-ext-user->db-core:https");
    const skipRect = skipLabel.querySelector("rect");
    expect(Number(skipRect?.getAttribute("width"))).toBeLessThanOrEqual(220);

    const adjacentEdge = screen.getByTestId("topology-edge-ext-user->waf-edge:https");
    expect(adjacentEdge).toHaveAttribute("data-edge-kind", "adjacent");
    const adjacentLabel = screen.getByTestId("topology-edge-label-ext-user->waf-edge:https");
    const adjacentRect = adjacentLabel.querySelector("rect");
    expect(Number(adjacentRect?.getAttribute("width"))).toBeLessThanOrEqual(TOPOLOGY_GEOMETRY.ZONE_GAP - 16);
    expect(adjacentRect?.getAttribute("rx")).toBe("5");
    const adjacentText = adjacentLabel.querySelector("text");
    expect(adjacentText?.getAttribute("font-size")).toBe("11");
    expect(adjacentText?.getAttribute("font-weight")).toBe("500");
  });

  it("separates ports on a shared node edge and centers cross-column labels in the gap", () => {
    render(<TopologyView assets={RICH_ASSETS} flows={RICH_FLOWS} findings={FINDINGS} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const samePath = screen.getByTestId("topology-edge-path-waf-edge->ing-public:https").getAttribute("d") ?? "";
    const forwardPath = screen.getByTestId("topology-edge-path-ing-public->svc-payment-gw:https").getAttribute("d") ?? "";
    const samePoints = [...samePath.matchAll(/[ML] ([\-\d.]+) ([\-\d.]+)/g)].map((match) => ({ x: Number(match[1]), y: Number(match[2]) }));
    const forwardPoints = [...forwardPath.matchAll(/[ML] ([\-\d.]+) ([\-\d.]+)/g)].map((match) => ({ x: Number(match[1]), y: Number(match[2]) }));
    expect(samePoints.length).toBe(4);
    expect(forwardPoints.length).toBe(4);
    const sameEntryY = samePoints[samePoints.length - 1].y;
    const forwardExitY = forwardPoints[0].y;
    expect(Math.abs(sameEntryY - forwardExitY)).toBeGreaterThanOrEqual(18);

    const dmz = screen.getByTestId("topology-zone-DMZ");
    const app = screen.getByTestId("topology-zone-APP");
    const gapLeft = Number.parseFloat(dmz.style.left) + Number.parseFloat(dmz.style.width);
    const gapRight = Number.parseFloat(app.style.left);
    const labelRect = screen.getByTestId("topology-edge-label-ing-public->svc-payment-gw:https").querySelector("rect");
    const labelCenter = Number(labelRect?.getAttribute("x")) + Number(labelRect?.getAttribute("width")) / 2;
    expect(labelCenter).toBe((gapLeft + gapRight) / 2);
    expect(Number(labelRect?.getAttribute("x"))).toBeGreaterThan(gapLeft);
    expect(Number(labelRect?.getAttribute("x")) + Number(labelRect?.getAttribute("width"))).toBeLessThan(gapRight);
  });

  it("places edge risk badges on the same row as protocol pills and keeps node risk chips in the compact badge row", () => {
    render(<TopologyView assets={RICH_ASSETS} flows={RICH_FLOWS} findings={FINDINGS} risks={RISKS} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const edgeLabel = screen.getByTestId("topology-edge-label-ext-user->waf-edge:https");
    const pill = edgeLabel.querySelector("rect");
    const risk = screen.getByTestId("topology-edge-risk-ext-user->waf-edge:https");
    const labelX = Number(pill?.getAttribute("x")) + Number(pill?.getAttribute("width")) / 2;
    const labelY = Number(pill?.getAttribute("y")) + Number(pill?.getAttribute("height")) / 2;
    const pillWidth = Number(pill?.getAttribute("width"));
    const transform = risk.getAttribute("transform")?.match(/translate\(([-\d.]+), ([-\d.]+)\)/);
    expect(Number(transform?.[1])).toBeCloseTo(labelX + pillWidth / 2 + 4);
    expect(Number(transform?.[2])).toBeCloseTo(labelY - 7);
    const riskRect = risk.querySelector("rect");
    expect(Number(riskRect?.getAttribute("height"))).toBe(14);
    expect(Number(transform?.[2]) + Number(riskRect?.getAttribute("height")) / 2).toBeCloseTo(labelY);

    const nodeRisk = screen.getByTestId("topology-node-risk-svc-payment-gw");
    const meta = screen.getByTestId("topology-node-meta-svc-payment-gw");
    expect(meta.contains(nodeRisk)).toBe(true);
    expect(screen.getByTestId("topology-node-svc-payment-gw").contains(nodeRisk)).toBe(true);
    expect(screen.getByTestId("topology-node-finding-svc-payment-gw")).toHaveTextContent("1 High");
  });

  it("renders people actor_label + privilege tier and compact exception badges without owner/active noise", () => {
    const assets = [
      asset({
        asset_key: "people-admin",
        zone: "APP",
        owner_team: "Team-IAM",
        selectors: { component_type: "people_actor", actor_label: "Quản trị viên", privilege_tier: "PRIVILEGED_ADMIN" },
        exposure_flags: { has_mfa: false },
        lifecycle_status: "PENDING_DECOMMISSION",
      }),
      asset({ asset_key: "svc-legacy", zone: "APP", owner_team: "Team-Legacy", selectors: { component_type: "service_api" }, lifecycle_status: "OBSOLETE" }),
    ];
    render(<TopologyView assets={assets} flows={[]} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const peopleNode = screen.getByTestId("topology-node-people-admin");
    const peopleKey = screen.getByTestId("topology-node-key-people-admin");
    expect(peopleKey).toHaveTextContent("Quản trị viên");
    expect(peopleKey.style.fontSize).toBe("15.5px");
    expect(peopleKey.style.fontWeight).toBe("700");
    const peopleSub = screen.getByTestId("topology-node-sub-people-admin");
    expect(peopleSub).toHaveTextContent("Quản trị đặc quyền");
    expect(peopleSub.style.fontSize).toBe("12.5px");
    expect(peopleSub.style.fontWeight).toBe("500");
    expect(screen.getByTestId("topology-node-flag-people-admin-0")).toHaveTextContent("No MFA");
    expect(screen.getByTestId("topology-node-lifecycle-people-admin")).toHaveTextContent("Sắp ngừng dùng");
    expect(peopleNode.getAttribute("title")).toContain("Team-IAM");
    expect(peopleNode.getAttribute("title")).toContain("Con người / Tài khoản (Actor)");
    expect(peopleNode.textContent).not.toContain("Team-IAM");
    expect(peopleNode.textContent).not.toContain("ACTIVE");

    const legacyNode = screen.getByTestId("topology-node-svc-legacy");
    expect(screen.getByTestId("topology-node-lifecycle-svc-legacy")).toHaveTextContent("Legacy");
    expect(screen.queryByTestId("topology-node-sub-svc-legacy")).not.toBeInTheDocument();
    expect(legacyNode.textContent).not.toContain("Team-Legacy");
    expect(legacyNode.textContent).not.toContain("ACTIVE");
  });

  it("hides empty zones so no frame blocks edges between connected zones", () => {
    const assets = [
      asset({ asset_key: "ext-user", zone: "EXTERNAL", selectors: { component_type: "external_user" } }),
      asset({ asset_key: "svc-api", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "db-core", zone: "DATA", selectors: { component_type: "database" } }),
    ];
    const flows = [
      flow({ flow_key: "ext-user->svc-api:https", source_asset_key: "ext-user", target_asset_key: "svc-api", crosses_trust_boundary: true }),
      flow({ flow_key: "svc-api->db-core:postgres-tls", source_asset_key: "svc-api", target_asset_key: "db-core", crosses_trust_boundary: true }),
    ];
    render(<TopologyView assets={assets} flows={flows} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    expect(screen.queryByTestId("topology-zone-DMZ")).not.toBeInTheDocument();
    expect(screen.getByTestId("topology-zone-EXTERNAL")).toBeInTheDocument();
    expect(screen.getByTestId("topology-zone-APP")).toBeInTheDocument();
    expect(screen.getByTestId("topology-zone-DATA")).toBeInTheDocument();
  });

  it("toggles the attack path overlay without changing node geometry", () => {
    render(<TopologyView assets={RICH_ASSETS} flows={RICH_FLOWS} findings={FINDINGS} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    fireEvent.click(screen.getByTestId("attack-path-toggle"));
    expect(screen.getByTestId("attack-path-summary")).toHaveTextContent("node");
    expect(screen.getByTestId("topology-node-svc-payment-gw")).toHaveAttribute("data-component-type", "service_api");
    expect(screen.getByTestId("topology-node-redis-cache").className).toContain("opacity-60");
  });

  it("sizes clean nodes compactly and expands nodes with badges/cylinder bodies without clipping", () => {
    const assets = [
      asset({ asset_key: "clean-svc", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "badge-svc", zone: "APP", selectors: { component_type: "service_api" }, exposure_flags: { is_public_ingress: true, has_network_policy_ingress: false, runs_as_root_or_privileged: true } }),
      asset({ asset_key: "clean-db", zone: "DATA", selectors: { component_type: "database" } }),
      asset({ asset_key: "badge-db", zone: "DATA", selectors: { component_type: "database" }, exposure_flags: { has_network_policy_ingress: false } }),
    ];
    render(<TopologyView assets={assets} flows={[]} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const cleanSvc = screen.getByTestId("topology-node-clean-svc");
    const badgeSvc = screen.getByTestId("topology-node-badge-svc");
    const cleanDb = screen.getByTestId("topology-node-clean-db");
    const badgeDb = screen.getByTestId("topology-node-badge-db");
    expect(Number.parseFloat(cleanSvc.style.height)).toBe(56);
    expect(Number.parseFloat(badgeSvc.style.height)).toBe(72);
    expect(Number.parseFloat(cleanDb.style.height)).toBe(68);
    expect(Number.parseFloat(badgeDb.style.height)).toBe(74);
    expect(cleanSvc.querySelector('[data-testid="topology-node-meta-clean-svc"]')).toBeNull();
    expect(badgeSvc.querySelector('[data-testid="topology-node-meta-badge-svc"]')).not.toBeNull();
    expect(cleanDb.className).toContain("items-center");
    expect(cleanDb.className).toContain("justify-center");
  });

  it("routes same-column flows as C-shapes beside the column and highlights hovered edges + endpoints", () => {
    const flows = [
      ...RICH_FLOWS,
      flow({ flow_key: "svc-payment-gw->redis-cache:redis-tls", source_asset_key: "svc-payment-gw", target_asset_key: "redis-cache" }),
      flow({ flow_key: "svc-payment-gw->sso-keycloak:oidc", source_asset_key: "svc-payment-gw", target_asset_key: "sso-keycloak" }),
      flow({ flow_key: "svc-payment-gw->svc-sidecar:grpc", source_asset_key: "svc-payment-gw", target_asset_key: "svc-sidecar" }),
    ];
    render(<TopologyView assets={RICH_ASSETS} flows={flows} findings={FINDINGS} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const sameEdges = Array.from(document.querySelectorAll('[data-testid^="topology-edge-"][data-edge-kind="same-column"]'));
    expect(sameEdges).toHaveLength(5);
    const lanesByZone = new Map<string, number[]>();
    for (const edge of sameEdges) {
      const flowKey = edge.getAttribute("data-flow-key") || "";
      const sourceKey = flowKey.split("->")[0];
      const node = screen.getByTestId(`topology-node-${sourceKey}`);
      const zone = node.getAttribute("data-zone") || "";
      const zoneTop = Number.parseFloat(screen.getByTestId(`topology-zone-${zone}`).style.top);
      const d = edge.querySelector("path")?.getAttribute("d") || "";
      const points = [...d.matchAll(/[ML] ([-\d.]+) ([-\d.]+)/g)].map((match) => ({ x: Number(match[1]), y: Number(match[2]) }));
      expect(points.length).toBe(4);
      expect(Math.min(...points.map((point) => point.y))).toBeGreaterThanOrEqual(zoneTop - 20);
      const laneX = points[2].x;
      const qControls = [...d.matchAll(/Q ([\-\d.]+) ([\-\d.]+)/g)].map((match) => ({ x: Number(match[1]), y: Number(match[2]) }));
      expect(qControls.length).toBeGreaterThanOrEqual(2);
      expect(qControls.every((point) => point.x === laneX)).toBe(true);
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

    fireEvent.mouseEnter(screen.getByTestId("topology-edge-label-svc-payment-gw->mq-orders:amqp"));
    expect(screen.getByTestId("topology-edge-svc-payment-gw->mq-orders:amqp")).toHaveAttribute("data-hovered", "true");
    expect(screen.getByTestId("topology-edge-svc-payment-gw->redis-cache:redis-tls")).toHaveAttribute("data-hovered", "false");
    fireEvent.mouseLeave(screen.getByTestId("topology-edge-label-svc-payment-gw->mq-orders:amqp"));

    fireEvent.click(screen.getByTestId("attack-path-toggle"));
    const wafNode = screen.getByTestId("topology-node-waf-edge");
    expect(wafNode.style.boxShadow).toBe("");
    const polygon = wafNode.querySelector("svg polygon");
    expect(polygon).toHaveAttribute("fill", "#fff1f2");
    expect(polygon).toHaveAttribute("stroke", "#e11d48");
  });

  it("anchors corridor arrowheads at the target border and spaces overhead lanes by at least 34px", () => {
    const flows = [
      ...RICH_FLOWS,
      flow({ flow_key: "ext-user->nas-storage:https", source_asset_key: "ext-user", target_asset_key: "nas-storage", crosses_trust_boundary: true }),
    ];
    render(<TopologyView assets={RICH_ASSETS} flows={flows} findings={FINDINGS} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const targetNode = screen.getByTestId("topology-node-db-core");
    const targetLeft = Number.parseFloat(targetNode.style.left);
    const targetTop = Number.parseFloat(targetNode.style.top);
    const targetWidth = Number.parseFloat(targetNode.style.width);
    const targetHeight = Number.parseFloat(targetNode.style.height);
    const path = screen.getByTestId("topology-edge-path-ext-user->db-core:https").getAttribute("d") ?? "";
    const points = [...path.matchAll(/[ML] ([-\d.]+) ([-\d.]+)/g)].map((match) => ({ x: Number(match[1]), y: Number(match[2]) }));
    expect(points).toHaveLength(6);
    const end = points[points.length - 1];
    expect(end.x).toBeCloseTo(targetLeft + targetWidth, 1);
    expect(end.y).toBeGreaterThanOrEqual(targetTop);
    expect(end.y).toBeLessThanOrEqual(targetTop + targetHeight);
    expect(end.y).not.toBeCloseTo(points[1].y, 1);
    expect(screen.getByTestId("topology-edge-path-ext-user->db-core:https").getAttribute("marker-end")).toContain("topo-arrow");
    const marker = document.querySelector("#topo-arrow-cross");
    expect(marker?.getAttribute("refX")).toBe("10");

    const corridorPaths = ["ext-user->db-core:https", "ext-user->nas-storage:https"].map((key) => {
      const d = screen.getByTestId(`topology-edge-path-${key}`).getAttribute("d") ?? "";
      const qControls = [...d.matchAll(/Q ([-\d.]+) ([-\d.]+)/g)].map((match) => ({ x: Number(match[1]), y: Number(match[2]) }));
      expect(qControls.length).toBeGreaterThanOrEqual(4);
      return qControls[1].y;
    });
    expect(Math.abs(corridorPaths[0] - corridorPaths[1])).toBeGreaterThanOrEqual(34);
  });

  it("wraps long node names into two lines and keeps the text box inside the shape", () => {
    const assets = [
      asset({ asset_key: "recommendation-service", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "comments-webservice", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "abcdefghijklmnopqrstuvwxyzabcdef", zone: "APP", selectors: { component_type: "service_api" } }),
    ];
    render(<TopologyView assets={assets} flows={[]} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const recommendation = screen.getByTestId("topology-node-key-recommendation-service");
    expect(recommendation.textContent).toBe("recommendation-service");
    expect(recommendation.querySelectorAll("span")).toHaveLength(2);
    expect(recommendation.querySelectorAll("span")[0].textContent).toBe("recommendation-");
    expect(recommendation.querySelectorAll("span")[1].textContent).toBe("service");
    const comments = screen.getByTestId("topology-node-key-comments-webservice");
    expect(comments.querySelectorAll("span")).toHaveLength(2);
    const longName = screen.getByTestId("topology-node-key-abcdefghijklmnopqrstuvwxyzabcdef");
    expect(longName.querySelectorAll("span")).toHaveLength(2);
    expect(Number.parseFloat(screen.getByTestId("topology-node-recommendation-service").style.width)).toBeGreaterThanOrEqual(TOPOLOGY_GEOMETRY.NODE_W);
  });

  it("groups forward fan-out above six flows onto shared tree bus trunks with dot junctions", () => {
    const assets = [
      asset({ asset_key: "waf-edge", zone: "DMZ", selectors: { component_type: "waf_proxy" } }),
      ...Array.from({ length: 8 }, (_, index) =>
        asset({ asset_key: `svc-${index}`, zone: "APP", selectors: { component_type: "service_api" } }),
      ),
    ];
    const flows = Array.from({ length: 8 }, (_, index) =>
      flow({
        flow_key: `waf-edge->svc-${index}:https`,
        source_asset_key: "waf-edge",
        target_asset_key: `svc-${index}`,
        crosses_trust_boundary: true,
      }),
    );
    render(<TopologyView assets={assets} flows={flows} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const edges = Array.from(document.querySelectorAll('[data-testid^="topology-edge-"][data-shared-trunk="true"]'));
    expect(edges).toHaveLength(8);
    const source = screen.getByTestId("topology-node-waf-edge");
    const sourceTop = Number.parseFloat(source.style.top);
    const sourceHeight = Number.parseFloat(source.style.height);
    const byBus = new Map<string, typeof edges>();
    for (const edge of edges) {
      const busId = edge.getAttribute("data-bus-id") || "";
      expect(busId).not.toBe("");
      expect(edge.getAttribute("data-bus-direction")).toBe("fanout");
      const list = byBus.get(busId) ?? [];
      list.push(edge);
      byBus.set(busId, list);
    }
    expect(byBus.size).toBeGreaterThanOrEqual(2);
    const trunkXs: number[] = [];
    for (const [busId, busEdges] of byBus) {
      expect(busEdges.length).toBeGreaterThanOrEqual(2);
      const trunkX = Number(busEdges[0].getAttribute("data-bus-trunk-x"));
      trunkXs.push(trunkX);
      const trunk = screen.getByTestId(`topology-bus-trunk-${busId}`);
      expect(trunk.getAttribute("d")).toContain("M");
      const junctions = Array.from(document.querySelectorAll(`[data-bus-junction="true"][data-bus-id="${busId}"]`));
      expect(junctions.length).toBeGreaterThanOrEqual(busEdges.length);
      for (const junction of junctions) {
        const radius = Number(junction.getAttribute("r"));
        expect(radius).toBeGreaterThanOrEqual(2.5);
        expect(radius).toBeLessThanOrEqual(3);
      }
      const sharedExitY = Number.parseFloat(
        (busEdges[0].querySelector('[data-testid^="topology-edge-path-"]')?.getAttribute("d") ?? "").match(/M [-\d.]+ ([-\d.]+)/)?.[1] ?? "NaN",
      );
      for (const edge of busEdges) {
        const d = edge.querySelector('[data-testid^="topology-edge-path-"]')?.getAttribute("d") ?? "";
        expect(d).toContain("Q");
        const points = [...d.matchAll(/[ML] ([-\d.]+) ([-\d.]+)/g)].map((match) => ({ x: Number(match[1]), y: Number(match[2]) }));
        expect([4, 6]).toContain(points.length);
        expect(points[0].y).toBeCloseTo(sharedExitY, 1);
        expect(points[0].y).toBeGreaterThanOrEqual(sourceTop);
        expect(points[0].y).toBeLessThanOrEqual(sourceTop + sourceHeight);
        const targetKey = edge.getAttribute("data-flow-key")?.split("->")[1]?.split(":")[0] ?? "";
        expect(points[points.length - 1].x).toBeCloseTo(Number.parseFloat(screen.getByTestId(`topology-node-${targetKey}`).style.left), 1);
      }
    }
    const sortedTrunks = [...trunkXs].sort((a, b) => a - b);
    for (let index = 1; index < sortedTrunks.length; index += 1) {
      expect(sortedTrunks[index] - sortedTrunks[index - 1]).toBeGreaterThanOrEqual(12);
    }
  });

  it("keeps left-side same-column detours inside the layout bounds", () => {
    const assets = [
      asset({ asset_key: "ext-a", zone: "EXTERNAL", selectors: { component_type: "external_user" } }),
      asset({ asset_key: "ext-b", zone: "EXTERNAL", selectors: { component_type: "external_user" } }),
      asset({ asset_key: "ext-c", zone: "EXTERNAL", selectors: { component_type: "external_user" } }),
    ];
    const flows = [
      flow({ flow_key: "ext-a->ext-b:https", source_asset_key: "ext-a", target_asset_key: "ext-b" }),
      flow({ flow_key: "ext-a->ext-c:https", source_asset_key: "ext-a", target_asset_key: "ext-c" }),
      flow({ flow_key: "ext-b->ext-c:https", source_asset_key: "ext-b", target_asset_key: "ext-c" }),
    ];
    render(<TopologyView assets={assets} flows={flows} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const paths = Array.from(document.querySelectorAll('[data-testid^="topology-edge-path-"]'));
    expect(paths.length).toBe(3);
    for (const path of paths) {
      const d = path.getAttribute("d") ?? "";
      const xs = [...d.matchAll(/[ML] ([-\d.]+) ([-\d.]+)/g)].map((match) => Number(match[1]));
      expect(Math.min(...xs)).toBeGreaterThanOrEqual(0);
    }
    const external = screen.getByTestId("topology-zone-EXTERNAL");
    expect(Number.parseFloat(external.style.left)).toBeGreaterThan(TOPOLOGY_GEOMETRY.PAD);
  });

  it("auto-hides edge labels above 40 flows or below 60% zoom and reveals them on node hover, selection or the more menu", () => {
    const manyFlows: Flow[] = Array.from({ length: 41 }, (_, index) =>
      flow({
        flow_key: `ext-user->waf-edge:https#${index}`,
        source_asset_key: "ext-user",
        target_asset_key: "waf-edge",
        crosses_trust_boundary: true,
      }),
    );
    const { unmount } = render(
      <TopologyView assets={RICH_ASSETS} flows={manyFlows} findings={FINDINGS} selectedAssetKey={null} onSelectAsset={vi.fn()} />,
    );
    expect(screen.getByTestId("topology-canvas")).toHaveAttribute("data-labels-visible", "false");
    expect(document.querySelectorAll('[data-testid^="topology-edge-label-"]')).toHaveLength(0);
    fireEvent.mouseEnter(screen.getByTestId("topology-node-svc-payment-gw"));
    expect(screen.getByTestId("topology-canvas")).toHaveAttribute("data-labels-visible", "true");
    expect(document.querySelectorAll('[data-testid^="topology-edge-label-"]').length).toBeGreaterThan(0);
    fireEvent.mouseLeave(screen.getByTestId("topology-node-svc-payment-gw"));
    expect(screen.getByTestId("topology-canvas")).toHaveAttribute("data-labels-visible", "false");
    fireEvent.click(screen.getByTestId("topology-more-menu"));
    fireEvent.click(screen.getByTestId("topology-toggle-labels"));
    expect(screen.getByTestId("topology-canvas")).toHaveAttribute("data-labels-visible", "true");
    expect(document.querySelectorAll('[data-testid^="topology-edge-label-"]').length).toBeGreaterThan(0);

    unmount();
    render(<TopologyView assets={RICH_ASSETS} flows={RICH_FLOWS} findings={FINDINGS} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    expect(screen.getByTestId("topology-canvas")).toHaveAttribute("data-labels-visible", "true");
    for (let i = 0; i < 5; i += 1) fireEvent.click(screen.getByTestId("topology-zoom-out"));
    expect(screen.getByTestId("topology-canvas")).toHaveAttribute("data-labels-visible", "false");
    fireEvent.mouseEnter(screen.getByTestId("topology-node-db-core"));
    expect(screen.getByTestId("topology-canvas")).toHaveAttribute("data-labels-visible", "true");
  });
});
