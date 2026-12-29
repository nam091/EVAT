import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiFetch } from "../../lib/api";
import type { AdSimulationResult, AdSummary } from "../../lib/ad/types";
import { IdentityGraphView } from "./IdentityGraphView";

vi.mock("../../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";

const SUMMARY: AdSummary = {
  project_id: PID,
  principals: {
    total: 4,
    by_kind: { USER: 1, GROUP: 1, COMPUTER: 2 },
    enabled: 4,
    disabled: 0,
    tier0: 2,
    linked_assets: 1,
  },
  relations: { total: 3, by_type: { GenericAll: 1, AdminTo: 1, MemberOf: 1 }, acl: 1 },
  hygiene_findings: {
    total: 1,
    by_severity: { Critical: 1 },
    by_rule: { "AD-RISKY_ACL": 1 },
    items: [
      {
        finding_id: "ad-1",
        rule_id: "AD-RISKY_ACL",
        category: "ACL & Group Abuse",
        severity: "Critical",
        title: "Risky ACL edge toward Tier-0",
        description: "entry.user has GenericAll over Ops.",
        principal_object_id: "u1",
        principal_name: "entry.user",
        target_object_id: "g1",
        target_name: "Ops",
        evidence: {},
        recommendation: "Remove ACL",
        source: "AD_HYGIENE",
      },
    ],
  },
  attack_paths: { total: 1, entry_points: 1, tier0_targets: 2, shortest_length: 2 },
  choke_points: [{ kind: "NODE", object_id: "g1", name: "Ops", path_count: 1, path_ids: ["u1->dc1"] }],
  graph: {
    nodes: [
      { object_id: "u1", kind: "USER", name: "entry.user", domain: "corp.local", enabled: true, is_tier0: false, properties: {} },
      { object_id: "g1", kind: "GROUP", name: "Ops", domain: "corp.local", enabled: true, is_tier0: true, properties: { admin_count: true } },
      { object_id: "dc1", kind: "COMPUTER", name: "DC-PRIMARY", domain: "corp.local", enabled: true, is_tier0: true, properties: { is_dc: true } },
      { object_id: "c1", kind: "COMPUTER", name: "WS-01", domain: "corp.local", enabled: true, is_tier0: false, properties: { laps_enabled: false } },
    ],
    edges: [
      { source_object_id: "u1", target_object_id: "g1", edge_type: "GenericAll", is_acl: true },
      { source_object_id: "g1", target_object_id: "dc1", edge_type: "AdminTo", is_acl: false },
      { source_object_id: "u1", target_object_id: "c1", edge_type: "MemberOf", is_acl: false },
    ],
  },
};

const BASELINE: AdSimulationResult = {
  project_id: PID,
  entry_object_ids: ["u1"],
  ignored_entry_object_ids: [],
  controls: {},
  paths: [
    {
      id: "u1->dc1",
      entry_object_id: "u1",
      entry_name: "entry.user",
      target_object_id: "dc1",
      target_name: "DC-PRIMARY",
      length: 2,
      nodes: ["u1", "g1", "dc1"],
      steps: [
        { index: 0, source_object_id: "u1", target_object_id: "g1", edge_type: "GenericAll", is_acl: true, status: "EXPLOITED", blocked_by: [], detected_by: [] },
        { index: 1, source_object_id: "g1", target_object_id: "dc1", edge_type: "AdminTo", is_acl: false, status: "EXPLOITED", blocked_by: [], detected_by: [] },
      ],
      status: "EXPLOITED",
      blocked: false,
      blocked_at_step: null,
      blocked_by: [],
      detection_status: "NONE",
      alerted: false,
    },
  ],
  attack_paths: [],
  choke_points: SUMMARY.choke_points,
  hygiene_findings: SUMMARY.hygiene_findings.items,
  summary: { paths_total: 1, exploited: 1, blocked: 0, detected: 0, blocked_by_control: {}, hygiene_findings_total: 1 },
};
BASELINE.attack_paths = BASELINE.paths;

const BLOCKED: AdSimulationResult = {
  ...BASELINE,
  controls: { LAPS: true },
  paths: [
    {
      ...BASELINE.paths[0],
      status: "BLOCKED",
      blocked: true,
      blocked_at_step: 1,
      blocked_by: ["LAPS"],
      steps: [
        { ...BASELINE.paths[0].steps[0] },
        { ...BASELINE.paths[0].steps[1], status: "BLOCKED", blocked_by: ["LAPS"] },
      ],
    },
  ],
  summary: { paths_total: 1, exploited: 0, blocked: 1, detected: 0, blocked_by_control: { LAPS: 1 }, hygiene_findings_total: 1 },
};
BLOCKED.attack_paths = BLOCKED.paths;

beforeEach(() => {
  mockedFetch.mockReset();
  mockedFetch.mockImplementation(async (path, options) => {
    if (path === `/projects/${PID}/ad/summary?include_graph=true`) return SUMMARY;
    if (path === `/projects/${PID}/ad/simulate`) {
      const body = options?.body ? JSON.parse(String(options.body)) : {};
      return body.what_if_overrides?.LAPS ? BLOCKED : BASELINE;
    }
    throw new Error(`unexpected ${path}`);
  });
});

describe("IdentityGraphView AD graph", () => {
  it("renders ELK graph, labels above nodes, and incident-only click-to-pin", async () => {
    render(<IdentityGraphView projectId={PID} />);
    const canvas = await screen.findByTestId("ad-graph-canvas");
    await waitFor(() => expect(canvas).toHaveAttribute("data-layout-engine", "elk"), { timeout: 10000 });
    await waitFor(() => expect(canvas).toHaveAttribute("data-elk-loading", "false"), { timeout: 10000 });
    expect(screen.getByTestId("ad-node-u1")).toBeInTheDocument();
    expect(screen.getByTestId("ad-node-g1")).toBeInTheDocument();
    expect(screen.getByTestId("ad-node-dc1")).toBeInTheDocument();
    const findingTitle = screen.getByTestId("ad-finding-title-ad-1");
    expect(findingTitle).toHaveAttribute("title", "Risky ACL edge toward Tier-0");
    expect(findingTitle.className).toContain("line-clamp-2");

    const label = screen.getByTestId("ad-edge-label-u1->g1:GenericAll");
    const labelSvg = label.closest("svg");
    const nodeButtons = Array.from(canvas.querySelectorAll('button[data-testid^="ad-node-"]'));
    const lastNode = nodeButtons[nodeButtons.length - 1];
    expect(labelSvg).not.toBeNull();
    expect(lastNode).toBeDefined();
    expect(lastNode.compareDocumentPosition(labelSvg!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(label).toHaveAttribute("data-label-suppressed", "false");
    expect(label.textContent).toContain("GenericAll");

    fireEvent.click(screen.getByTestId("ad-node-u1"));
    expect(canvas).toHaveAttribute("data-pinned-node", "u1");
    expect(screen.getByTestId("ad-edge-u1->g1:GenericAll").style.opacity).toBe("1");
    expect(screen.getByTestId("ad-edge-u1->c1:MemberOf").style.opacity).toBe("1");
    expect(screen.getByTestId("ad-edge-g1->dc1:AdminTo").style.opacity).toBe("0.14");
    expect(screen.getByTestId("ad-node-dc1").style.opacity).toBe("0.14");
    expect(screen.getByTestId("ad-node-g1").style.opacity).toBe("1");

    fireEvent.keyDown(document, { key: "Escape" });
    expect(canvas).toHaveAttribute("data-pinned-node", "");
    expect(screen.getByTestId("ad-edge-g1->dc1:AdminTo").style.opacity).toBe("1");
  });

  it("flips path status to BLOCKED when a What-if control is enabled", async () => {
    render(<IdentityGraphView projectId={PID} />);
    const canvas = await screen.findByTestId("ad-graph-canvas");
    await waitFor(() => expect(canvas).toHaveAttribute("data-layout-engine", "elk"), { timeout: 10000 });
    expect(screen.getByTestId("ad-summary-exploited")).toHaveTextContent("1 EXPLOITED");
    expect(screen.getByTestId("ad-edge-u1->g1:GenericAll")).toHaveAttribute("data-edge-status", "EXPLOITED");

    fireEvent.click(screen.getByTestId("ad-whatif-LAPS"));
    await waitFor(() => expect(canvas).toHaveAttribute("data-blocked-paths", "1"));
    expect(canvas).toHaveAttribute("data-exploited-paths", "0");
    expect(screen.getByTestId("ad-summary-blocked")).toHaveTextContent("1 BLOCKED");
    await waitFor(() => expect(screen.getByTestId("ad-edge-u1->g1:GenericAll")).toHaveAttribute("data-edge-status", "BLOCKED"));
    expect(screen.getByTestId("ad-edge-label-u1->g1:GenericAll")).toHaveAttribute("data-edge-status", "BLOCKED");
    expect(mockedFetch).toHaveBeenCalledWith(
      `/projects/${PID}/ad/simulate`,
      expect.objectContaining({ method: "POST", body: JSON.stringify({ what_if_overrides: { LAPS: true } }) }),
    );
  });

  it("renders adaptive critical-entry cluster with path status and expands on click", async () => {
    const leafNodes = Array.from({ length: 6 }, (_, index) => ({
      object_id: `l${index}`,
      kind: "USER" as const,
      name: `leaf.user${index}`,
      domain: "corp.local",
      enabled: true,
      is_tier0: false,
      properties: {},
    }));
    const clusterSummary: AdSummary = {
      ...SUMMARY,
      principals: { ...SUMMARY.principals, total: 9, by_kind: { USER: 7, GROUP: 1, COMPUTER: 1 } },
      relations: { total: 8, by_type: { GenericAll: 1, AdminTo: 1, MemberOf: 6 }, acl: 1 },
      graph: {
        nodes: [
          { object_id: "u1", kind: "USER", name: "entry.user", domain: "corp.local", enabled: true, is_tier0: false, properties: {} },
          { object_id: "g1", kind: "GROUP", name: "Ops", domain: "corp.local", enabled: true, is_tier0: true, properties: { admin_count: true } },
          { object_id: "dc1", kind: "COMPUTER", name: "DC-PRIMARY", domain: "corp.local", enabled: true, is_tier0: true, properties: { is_dc: true } },
          ...leafNodes,
        ],
        edges: [
          { source_object_id: "u1", target_object_id: "g1", edge_type: "GenericAll", is_acl: true },
          { source_object_id: "g1", target_object_id: "dc1", edge_type: "AdminTo", is_acl: false },
          ...leafNodes.map((leaf) => ({
            source_object_id: leaf.object_id,
            target_object_id: "g1",
            edge_type: "MemberOf",
            is_acl: false,
          })),
        ],
      },
    };
    const basePath = BASELINE.paths[0];
    const clusterPaths = [
      basePath,
      ...leafNodes.map((leaf) => ({
        ...basePath,
        id: `${leaf.object_id}->dc1`,
        entry_object_id: leaf.object_id,
        entry_name: leaf.name,
        nodes: [leaf.object_id, "g1", "dc1"],
        steps: [
          { index: 0, source_object_id: leaf.object_id, target_object_id: "g1", edge_type: "MemberOf", is_acl: false, status: "EXPLOITED" as const, blocked_by: [], detected_by: [] },
          { index: 1, source_object_id: "g1", target_object_id: "dc1", edge_type: "AdminTo", is_acl: false, status: "EXPLOITED" as const, blocked_by: [], detected_by: [] },
        ],
      })),
    ];
    const clusterBaseline: AdSimulationResult = {
      ...BASELINE,
      paths: clusterPaths,
      attack_paths: clusterPaths,
      summary: { ...BASELINE.summary, paths_total: clusterPaths.length, exploited: clusterPaths.length },
    };
    mockedFetch.mockImplementation(async (path) => {
      if (path === `/projects/${PID}/ad/summary?include_graph=true`) return clusterSummary;
      if (path === `/projects/${PID}/ad/simulate`) return clusterBaseline;
      throw new Error(`unexpected ${path}`);
    });
    render(<IdentityGraphView projectId={PID} />);
    const canvas = await screen.findByTestId("ad-graph-canvas");
    await waitFor(() => expect(canvas).toHaveAttribute("data-layout-engine", "elk"), { timeout: 10000 });
    const clusterButton = canvas.querySelector('button[data-testid^="ad-cluster-"]') as HTMLButtonElement;
    expect(clusterButton).not.toBeNull();
    expect(clusterButton.getAttribute("data-node-name")).toBe("+6 Users · MemberOf");
    expect(clusterButton.getAttribute("data-path-status")).toBe("EXPLOITED");
    expect(canvas.querySelector('button[data-testid="ad-node-l0"]')).toBeNull();
    const before = Number(canvas.getAttribute("data-node-count"));
    fireEvent.click(clusterButton);
    await waitFor(() => expect(Number(canvas.getAttribute("data-node-count"))).toBeGreaterThan(before), { timeout: 10000 });
    await waitFor(() => expect(canvas).toHaveAttribute("data-elk-loading", "false"), { timeout: 10000 });
    expect(screen.getByTestId("ad-node-l0")).toBeInTheDocument();
  });
});
