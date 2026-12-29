import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiFetch } from "../../lib/api";
import type { NetworkSimulationResult, NetworkSummary } from "../../lib/network/types";
import { NetworkGraphView } from "./NetworkGraphView";

vi.mock("../../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";

const leafNodes = Array.from({ length: 6 }, (_, index) => ({
  node_key: `leaf${index}`,
  vendor: "CISCO",
  node_type: "ACCESS_SWITCH",
  zone_tier: "USER_LAN",
  name: `access-sw-${index}`,
  cidr: null,
  vlan_id: 130 + index,
  is_entry: false,
  is_crown_jewel: false,
  properties: { _vendor: "CISCO", _zone_tier: "USER_LAN" },
  linked_asset_id: null,
}));

const SUMMARY: NetworkSummary = {
  project_id: PID,
  nodes: {
    total: 10,
    by_vendor: { CISCO: 9, FORTINET: 1 },
    by_type: { WAN_INTERNET: 1, FIREWALL: 1, CORE_SWITCH: 1, SERVER_ZONE: 1, ACCESS_SWITCH: 6 },
    by_zone_tier: { WAN: 2, SERVER_LAN: 2, USER_LAN: 6 },
    entry_points: 1,
    crown_jewels: 1,
    linked_assets: 1,
  },
  links: { total: 9, by_type: { CONNECTED_TO: 8, PERMITS_TRAFFIC: 1 } },
  audit_findings: {
    total: 1,
    by_severity: { Critical: 1 },
    by_rule: { "NET-ANY-ANY-RULE": 1 },
    items: [
      {
        finding_id: "net-1",
        rule_id: "NET-ANY-ANY-RULE",
        category: "Any-Any Rule",
        severity: "Critical",
        title: "Any-Any firewall rule",
        description: "Firewall fw-1 permits any source to any destination.",
        node_key: "fw1",
        node_name: "fw-1",
        node_type: "FIREWALL",
        zone_tier: "WAN",
        vendor: "FORTINET",
        source_key: "fw1",
        target_key: "core",
        edge_type: "PERMITS_TRAFFIC",
        evidence: {},
        recommendation: "Restrict the rule.",
        source: "NETWORK_AUDIT",
      },
    ],
  },
  attack_paths: { total: 1, entry_points: 1, crown_jewel_targets: 1, shortest_length: 3 },
  choke_points: [{ kind: "NODE", node_key: "fw1", name: "fw-1", path_count: 1, path_ids: ["wan->srv"] }],
  graph: {
    nodes: [
      {
        node_key: "wan",
        vendor: "CISCO",
        node_type: "WAN_INTERNET",
        zone_tier: "WAN",
        name: "WAN Edge",
        cidr: "198.18.1.0/24",
        vlan_id: null,
        is_entry: true,
        is_crown_jewel: false,
        properties: { _vendor: "CISCO", _zone_tier: "WAN" },
        linked_asset_id: null,
      },
      {
        node_key: "fw1",
        vendor: "FORTINET",
        node_type: "FIREWALL",
        zone_tier: "WAN",
        name: "fw-1",
        cidr: null,
        vlan_id: null,
        is_entry: false,
        is_crown_jewel: false,
        properties: { _vendor: "FORTINET", _zone_tier: "WAN", legacy_mgmt: ["telnet"] },
        linked_asset_id: null,
      },
      {
        node_key: "core",
        vendor: "CISCO",
        node_type: "CORE_SWITCH",
        zone_tier: "SERVER_LAN",
        name: "core-1",
        cidr: null,
        vlan_id: 110,
        is_entry: false,
        is_crown_jewel: false,
        properties: { _vendor: "CISCO", _zone_tier: "SERVER_LAN" },
        linked_asset_id: null,
      },
      {
        node_key: "srv",
        vendor: "CISCO",
        node_type: "SERVER_ZONE",
        zone_tier: "SERVER_LAN",
        name: "core-db",
        cidr: "172.16.20.0/24",
        vlan_id: 120,
        is_entry: false,
        is_crown_jewel: true,
        properties: { _vendor: "CISCO", _zone_tier: "SERVER_LAN" },
        linked_asset_id: "asset-1",
      },
      ...leafNodes,
    ],
    links: [
      { source_key: "wan", target_key: "fw1", edge_type: "CONNECTED_TO" },
      { source_key: "fw1", target_key: "core", edge_type: "PERMITS_TRAFFIC", properties: { any_source: true, any_destination: true } },
      { source_key: "core", target_key: "srv", edge_type: "CONNECTED_TO" },
      ...leafNodes.map((leaf) => ({ source_key: "core", target_key: leaf.node_key, edge_type: "CONNECTED_TO" })),
    ],
  },
};

const BASELINE: NetworkSimulationResult = {
  project_id: PID,
  entry_keys: ["wan"],
  ignored_entry_keys: [],
  controls: {},
  paths: [
    {
      id: "wan->srv",
      entry_key: "wan",
      entry_name: "WAN Edge",
      target_key: "srv",
      target_name: "core-db",
      length: 3,
      nodes: ["wan", "fw1", "core", "srv"],
      steps: [
        { index: 0, source_key: "wan", target_key: "fw1", edge_type: "CONNECTED_TO", status: "EXPLOITED", blocked_by: [], detected_by: [] },
        { index: 1, source_key: "fw1", target_key: "core", edge_type: "PERMITS_TRAFFIC", status: "EXPLOITED", blocked_by: [], detected_by: [] },
        { index: 2, source_key: "core", target_key: "srv", edge_type: "CONNECTED_TO", status: "EXPLOITED", blocked_by: [], detected_by: [] },
      ],
      status: "EXPLOITED",
      blocked: false,
      blocked_at_step: null,
      blocked_by: [],
      detection_status: "NONE",
      detected_by: [],
      alerted: false,
    },
  ],
  attack_paths: [],
  choke_points: SUMMARY.choke_points,
  audit_findings: SUMMARY.audit_findings.items,
  summary: {
    paths_total: 1,
    exploited: 1,
    blocked: 0,
    detected: 0,
    blocked_by_control: {},
    audit_findings_total: 1,
    crown_jewel_targets: 1,
    entry_points: 1,
    shortest_length: 3,
  },
};
BASELINE.attack_paths = BASELINE.paths;

const DETECTED: NetworkSimulationResult = {
  ...BASELINE,
  controls: { NETFLOW_SIEM: true },
  paths: [
    {
      ...BASELINE.paths[0],
      detection_status: "DETECTED",
      detected_by: ["NETFLOW_SIEM"],
      alerted: true,
      steps: BASELINE.paths[0].steps.map((step) => ({ ...step, detected_by: ["NETFLOW_SIEM"] })),
    },
  ],
  summary: { ...BASELINE.summary, detected: 1 },
};
DETECTED.attack_paths = DETECTED.paths;

const BLOCKED: NetworkSimulationResult = {
  ...BASELINE,
  controls: { NETFLOW_SIEM: true, BLOCK_ANY_ANY_RULES: true },
  paths: [
    {
      ...BASELINE.paths[0],
      status: "BLOCKED",
      blocked: true,
      blocked_at_step: 1,
      blocked_by: ["BLOCK_ANY_ANY_RULES"],
      steps: [
        BASELINE.paths[0].steps[0],
        { ...BASELINE.paths[0].steps[1], status: "BLOCKED", blocked_by: ["BLOCK_ANY_ANY_RULES"] },
        { ...BASELINE.paths[0].steps[2], status: "NOT_REACHED" },
      ],
    },
  ],
  summary: { ...BASELINE.summary, exploited: 0, blocked: 1, blocked_by_control: { BLOCK_ANY_ANY_RULES: 1 } },
};
BLOCKED.attack_paths = BLOCKED.paths;

beforeEach(() => {
  mockedFetch.mockReset();
  mockedFetch.mockImplementation(async (path, options) => {
    if (path === `/projects/${PID}/network/summary?include_graph=true`) return SUMMARY;
    if (path === `/projects/${PID}/network/simulate`) {
      const body = options?.body ? JSON.parse(String(options.body)) : {};
      const overrides = body.what_if_overrides ?? {};
      if (overrides.BLOCK_ANY_ANY_RULES) return BLOCKED;
      if (overrides.NETFLOW_SIEM) return DETECTED;
      return BASELINE;
    }
    throw new Error(`unexpected ${path}`);
  });
});

describe("NetworkGraphView", () => {
  it("renders ELK graph, labels above nodes, findings wrap and incident-only click-to-pin", async () => {
    render(<NetworkGraphView projectId={PID} />);
    const canvas = await screen.findByTestId("network-graph-canvas");
    await waitFor(() => expect(canvas).toHaveAttribute("data-layout-engine", "elk"), { timeout: 10000 });
    await waitFor(() => expect(canvas).toHaveAttribute("data-elk-loading", "false"), { timeout: 10000 });
    expect(screen.getByTestId("network-node-wan")).toBeInTheDocument();
    expect(screen.getByTestId("network-node-fw1")).toBeInTheDocument();
    expect(screen.getByTestId("network-node-srv")).toBeInTheDocument();
    expect(screen.getByTestId("network-insights-nodes")).toHaveTextContent("10");
    expect(screen.getByTestId("network-insights-crown-jewels")).toHaveTextContent("1");
    expect(screen.getByTestId("network-insights-linked-assets")).toHaveTextContent("1");
    const findingTitle = screen.getByTestId("network-finding-title-net-1");
    expect(findingTitle).toHaveAttribute("title", "Any-Any firewall rule");
    expect(findingTitle.className).toContain("line-clamp-2");

    const label = screen.getByTestId("network-edge-label-wan->fw1:CONNECTED_TO");
    const labelSvg = label.closest("svg");
    const nodeButtons = Array.from(canvas.querySelectorAll('button[data-testid^="network-node-"]'));
    const lastNode = nodeButtons[nodeButtons.length - 1];
    expect(labelSvg).not.toBeNull();
    expect(lastNode).toBeDefined();
    expect(lastNode.compareDocumentPosition(labelSvg!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(label).toHaveAttribute("data-label-suppressed", "false");
    expect(label.textContent).toContain("CONNECTED_TO");

    fireEvent.click(screen.getByTestId("network-node-wan"));
    expect(canvas).toHaveAttribute("data-pinned-node", "wan");
    expect(screen.getByTestId("network-edge-wan->fw1:CONNECTED_TO").style.opacity).toBe("1");
    expect(screen.getByTestId("network-edge-fw1->core:PERMITS_TRAFFIC").style.opacity).toBe("0.14");
    expect(screen.getByTestId("network-node-fw1").style.opacity).toBe("1");
    expect(screen.getByTestId("network-node-core").style.opacity).toBe("0.14");

    fireEvent.keyDown(document, { key: "Escape" });
    expect(canvas).toHaveAttribute("data-pinned-node", "");
    expect(screen.getByTestId("network-edge-fw1->core:PERMITS_TRAFFIC").style.opacity).toBe("1");
  });

  it("marks path DETECTED with NETFLOW_SIEM (blocked=0) and BLOCKED with BLOCK_ANY_ANY_RULES", async () => {
    render(<NetworkGraphView projectId={PID} />);
    const canvas = await screen.findByTestId("network-graph-canvas");
    await waitFor(() => expect(canvas).toHaveAttribute("data-layout-engine", "elk"), { timeout: 10000 });
    expect(screen.getByTestId("network-summary-exploited")).toHaveTextContent("1 EXPLOITED");
    expect(screen.getByTestId("network-edge-wan->fw1:CONNECTED_TO")).toHaveAttribute("data-edge-status", "EXPLOITED");

    fireEvent.click(screen.getByTestId("network-control-NETFLOW_SIEM"));
    await waitFor(() => expect(canvas).toHaveAttribute("data-detected-paths", "1"));
    expect(canvas).toHaveAttribute("data-blocked-paths", "0");
    expect(canvas).toHaveAttribute("data-exploited-paths", "1");
    expect(screen.getByTestId("network-summary-detected")).toHaveTextContent("1 DETECTED");
    expect(screen.getByTestId("network-summary-blocked")).toHaveTextContent("0 BLOCKED");
    await waitFor(() => expect(screen.getByTestId("network-edge-wan->fw1:CONNECTED_TO")).toHaveAttribute("data-detected", "true"));
    expect(screen.getByTestId("network-edge-label-wan->fw1:CONNECTED_TO")).toHaveAttribute("data-detected", "true");
    expect(mockedFetch).toHaveBeenCalledWith(
      `/projects/${PID}/network/simulate`,
      expect.objectContaining({ method: "POST", body: JSON.stringify({ what_if_overrides: { NETFLOW_SIEM: true } }) }),
    );

    fireEvent.click(screen.getByTestId("network-control-BLOCK_ANY_ANY_RULES"));
    await waitFor(() => expect(canvas).toHaveAttribute("data-blocked-paths", "1"));
    expect(canvas).toHaveAttribute("data-exploited-paths", "0");
    expect(screen.getByTestId("network-summary-blocked")).toHaveTextContent("1 BLOCKED");
    await waitFor(() => expect(screen.getByTestId("network-edge-wan->fw1:CONNECTED_TO")).toHaveAttribute("data-edge-status", "BLOCKED"));
    expect(screen.getByTestId("network-edge-label-wan->fw1:CONNECTED_TO")).toHaveAttribute("data-edge-status", "BLOCKED");
  });

  it("renders adaptive cluster, expands on click and collapses again", async () => {
    render(<NetworkGraphView projectId={PID} />);
    const canvas = await screen.findByTestId("network-graph-canvas");
    await waitFor(() => expect(canvas).toHaveAttribute("data-layout-engine", "elk"), { timeout: 10000 });
    const clusterButton = canvas.querySelector('button[data-testid^="network-cluster-"]') as HTMLButtonElement;
    expect(clusterButton).not.toBeNull();
    expect(clusterButton.getAttribute("data-node-name")).toBe("+6 Access Switches · CONNECTED_TO");
    expect(canvas.querySelector('button[data-testid="network-node-leaf0"]')).toBeNull();
    const before = Number(canvas.getAttribute("data-node-count"));
    fireEvent.click(clusterButton);
    await waitFor(() => expect(Number(canvas.getAttribute("data-node-count"))).toBeGreaterThan(before), { timeout: 10000 });
    await waitFor(() => expect(canvas).toHaveAttribute("data-elk-loading", "false"), { timeout: 10000 });
    expect(screen.getByTestId("network-node-leaf0")).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("network-collapse-clusters"));
    await waitFor(() => expect(canvas.querySelector('button[data-testid="network-node-leaf0"]')).toBeNull(), { timeout: 10000 });
    await waitFor(() => expect(canvas).toHaveAttribute("data-elk-loading", "false"), { timeout: 10000 });
    expect(canvas.querySelector('button[data-testid^="network-cluster-"]')).not.toBeNull();
  });
});
