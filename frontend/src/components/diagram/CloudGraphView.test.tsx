import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiFetch } from "../../lib/api";
import type { CloudSimulationResult, CloudSummary } from "../../lib/cloud/types";
import { CloudGraphView } from "./CloudGraphView";

vi.mock("../../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";

const leafNodes = Array.from({ length: 6 }, (_, index) => ({
  address: `aws_db_instance.leaf${index}`,
  provider: "AWS",
  resource_type: "aws_db_instance",
  name: `leaf-db-${index}`,
  category: "DATABASE",
  is_public: false,
  is_crown_jewel: true,
  properties: { _provider: "AWS", _is_crown_jewel: true },
}));

const SUMMARY: CloudSummary = {
  project_id: PID,
  resources: {
    total: 10,
    by_provider: { AWS: 9, AZURE: 1 },
    by_category: { NETWORK: 1, SECURITY: 1, DATABASE: 7, OTHER: 1 },
    public: 2,
    crown_jewels: 7,
    linked_assets: 1,
    synthetic: 1,
  },
  relations: { total: 8, by_type: { EXPOSES: 1, ALLOWS_INGRESS: 1, REFERENCES: 6 } },
  posture_findings: {
    total: 1,
    by_severity: { Critical: 1 },
    by_rule: { "CLOUD-PUBLIC-DB": 1 },
    items: [
      {
        finding_id: "cloud-1",
        rule_id: "CLOUD-PUBLIC-DB",
        category: "Public Database",
        severity: "Critical",
        title: "Publicly accessible database",
        description: "Database target-db is exposed to the public internet.",
        resource_address: "aws_db_instance.target",
        resource_name: "target-db",
        resource_category: "DATABASE",
        provider: "AWS",
        target_address: null,
        target_name: null,
        evidence: {},
        recommendation: "Disable public network access.",
        source: "CLOUD_POSTURE",
      },
    ],
  },
  attack_paths: { total: 1, entry_points: 1, crown_jewel_targets: 7, shortest_length: 2 },
  choke_points: [{ kind: "NODE", address: "aws_security_group.edge", name: "edge-sg", path_count: 1, path_ids: ["INTERNET->aws_db_instance.target"] }],
  graph: {
    nodes: [
      { address: "INTERNET", provider: "OTHER", resource_type: "internet", name: "Internet", category: "NETWORK", is_public: true, is_crown_jewel: false, properties: { _synthetic: true } },
      { address: "aws_security_group.edge", provider: "AWS", resource_type: "aws_security_group", name: "edge-sg", category: "SECURITY", is_public: true, is_crown_jewel: false, properties: { _provider: "AWS", _is_public: true, _open_ingress: true } },
      { address: "aws_db_instance.target", provider: "AWS", resource_type: "aws_db_instance", name: "target-db", category: "DATABASE", is_public: true, is_crown_jewel: true, properties: { _provider: "AWS", _is_public: true, _is_crown_jewel: true } },
      { address: "azurerm_resource_group.shared", provider: "AZURE", resource_type: "azurerm_resource_group", name: "shared-rg", category: "OTHER", is_public: false, is_crown_jewel: false, properties: { _provider: "AZURE" } },
      ...leafNodes,
    ],
    edges: [
      { source_address: "INTERNET", target_address: "aws_security_group.edge", edge_type: "EXPOSES" },
      { source_address: "aws_security_group.edge", target_address: "aws_db_instance.target", edge_type: "ALLOWS_INGRESS" },
      ...leafNodes.map((leaf) => ({ source_address: leaf.address, target_address: "azurerm_resource_group.shared", edge_type: "REFERENCES" })),
    ],
  },
};

const BASELINE: CloudSimulationResult = {
  project_id: PID,
  entry_addresses: ["INTERNET"],
  ignored_entry_addresses: [],
  controls: {},
  paths: [
    {
      id: "INTERNET->aws_db_instance.target",
      entry_address: "INTERNET",
      entry_name: "Internet",
      target_address: "aws_db_instance.target",
      target_name: "target-db",
      length: 2,
      nodes: ["INTERNET", "aws_security_group.edge", "aws_db_instance.target"],
      steps: [
        { index: 0, source_address: "INTERNET", target_address: "aws_security_group.edge", edge_type: "EXPOSES", status: "EXPLOITED", blocked_by: [], detected_by: [] },
        { index: 1, source_address: "aws_security_group.edge", target_address: "aws_db_instance.target", edge_type: "ALLOWS_INGRESS", status: "EXPLOITED", blocked_by: [], detected_by: [] },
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
  posture_findings: SUMMARY.posture_findings.items,
  summary: { paths_total: 1, exploited: 1, blocked: 0, detected: 0, blocked_by_control: {}, posture_findings_total: 1 },
};
BASELINE.attack_paths = BASELINE.paths;

const BLOCKED: CloudSimulationResult = {
  ...BASELINE,
  controls: { RESTRICT_PUBLIC_INGRESS: true },
  paths: [
    {
      ...BASELINE.paths[0],
      status: "BLOCKED",
      blocked: true,
      blocked_at_step: 0,
      blocked_by: ["RESTRICT_PUBLIC_INGRESS"],
      steps: [
        { ...BASELINE.paths[0].steps[0], status: "BLOCKED", blocked_by: ["RESTRICT_PUBLIC_INGRESS"] },
        { ...BASELINE.paths[0].steps[1], status: "NOT_REACHED" },
      ],
    },
  ],
  summary: { paths_total: 1, exploited: 0, blocked: 1, detected: 0, blocked_by_control: { RESTRICT_PUBLIC_INGRESS: 1 }, posture_findings_total: 1 },
};
BLOCKED.attack_paths = BLOCKED.paths;

beforeEach(() => {
  mockedFetch.mockReset();
  mockedFetch.mockImplementation(async (path, options) => {
    if (path === `/projects/${PID}/cloud/summary?include_graph=true`) return SUMMARY;
    if (path === `/projects/${PID}/cloud/simulate`) {
      const body = options?.body ? JSON.parse(String(options.body)) : {};
      return body.what_if_overrides?.RESTRICT_PUBLIC_INGRESS ? BLOCKED : BASELINE;
    }
    throw new Error(`unexpected ${path}`);
  });
});

describe("CloudGraphView", () => {
  it("renders ELK graph, labels above nodes, findings wrap and incident-only click-to-pin", async () => {
    render(<CloudGraphView projectId={PID} />);
    const canvas = await screen.findByTestId("cloud-graph-canvas");
    await waitFor(() => expect(canvas).toHaveAttribute("data-layout-engine", "elk"), { timeout: 10000 });
    await waitFor(() => expect(canvas).toHaveAttribute("data-elk-loading", "false"), { timeout: 10000 });
    expect(screen.getByTestId("cloud-node-INTERNET")).toBeInTheDocument();
    expect(screen.getByTestId("cloud-node-aws_security_group.edge")).toBeInTheDocument();
    expect(screen.getByTestId("cloud-node-aws_db_instance.target")).toBeInTheDocument();
    const findingTitle = screen.getByTestId("cloud-finding-title-cloud-1");
    expect(findingTitle).toHaveAttribute("title", "Publicly accessible database");
    expect(findingTitle.className).toContain("line-clamp-2");

    const label = screen.getByTestId("cloud-edge-label-INTERNET->aws_security_group.edge:EXPOSES");
    const labelSvg = label.closest("svg");
    const nodeButtons = Array.from(canvas.querySelectorAll('button[data-testid^="cloud-node-"]'));
    const lastNode = nodeButtons[nodeButtons.length - 1];
    expect(labelSvg).not.toBeNull();
    expect(lastNode).toBeDefined();
    expect(lastNode.compareDocumentPosition(labelSvg!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(label).toHaveAttribute("data-label-suppressed", "false");
    expect(label.textContent).toContain("EXPOSES");

    fireEvent.click(screen.getByTestId("cloud-node-INTERNET"));
    expect(canvas).toHaveAttribute("data-pinned-node", "INTERNET");
    expect(screen.getByTestId("cloud-edge-INTERNET->aws_security_group.edge:EXPOSES").style.opacity).toBe("1");
    expect(screen.getByTestId("cloud-edge-aws_security_group.edge->aws_db_instance.target:ALLOWS_INGRESS").style.opacity).toBe("0.14");
    expect(screen.getByTestId("cloud-node-aws_db_instance.target").style.opacity).toBe("0.14");
    expect(screen.getByTestId("cloud-node-aws_security_group.edge").style.opacity).toBe("1");

    fireEvent.keyDown(document, { key: "Escape" });
    expect(canvas).toHaveAttribute("data-pinned-node", "");
    expect(screen.getByTestId("cloud-edge-aws_security_group.edge->aws_db_instance.target:ALLOWS_INGRESS").style.opacity).toBe("1");
  });

  it("flips path status to BLOCKED when a What-if control is enabled", async () => {
    render(<CloudGraphView projectId={PID} />);
    const canvas = await screen.findByTestId("cloud-graph-canvas");
    await waitFor(() => expect(canvas).toHaveAttribute("data-layout-engine", "elk"), { timeout: 10000 });
    expect(screen.getByTestId("cloud-summary-exploited")).toHaveTextContent("1 EXPLOITED");
    expect(screen.getByTestId("cloud-edge-INTERNET->aws_security_group.edge:EXPOSES")).toHaveAttribute("data-edge-status", "EXPLOITED");

    fireEvent.click(screen.getByTestId("cloud-whatif-RESTRICT_PUBLIC_INGRESS"));
    await waitFor(() => expect(canvas).toHaveAttribute("data-blocked-paths", "1"));
    expect(canvas).toHaveAttribute("data-exploited-paths", "0");
    expect(screen.getByTestId("cloud-summary-blocked")).toHaveTextContent("1 BLOCKED");
    await waitFor(() => expect(screen.getByTestId("cloud-edge-INTERNET->aws_security_group.edge:EXPOSES")).toHaveAttribute("data-edge-status", "BLOCKED"));
    expect(screen.getByTestId("cloud-edge-label-INTERNET->aws_security_group.edge:EXPOSES")).toHaveAttribute("data-edge-status", "BLOCKED");
    expect(mockedFetch).toHaveBeenCalledWith(
      `/projects/${PID}/cloud/simulate`,
      expect.objectContaining({ method: "POST", body: JSON.stringify({ what_if_overrides: { RESTRICT_PUBLIC_INGRESS: true } }) }),
    );
  });

  it("renders adaptive cluster and expands on click", async () => {
    render(<CloudGraphView projectId={PID} />);
    const canvas = await screen.findByTestId("cloud-graph-canvas");
    await waitFor(() => expect(canvas).toHaveAttribute("data-layout-engine", "elk"), { timeout: 10000 });
    const clusterButton = canvas.querySelector('button[data-testid^="cloud-cluster-"]') as HTMLButtonElement;
    expect(clusterButton).not.toBeNull();
    expect(clusterButton.getAttribute("data-node-name")).toBe("+6 Databases · REFERENCES");
    expect(canvas.querySelector('button[data-testid="cloud-node-aws_db_instance.leaf0"]')).toBeNull();
    const before = Number(canvas.getAttribute("data-node-count"));
    fireEvent.click(clusterButton);
    await waitFor(() => expect(Number(canvas.getAttribute("data-node-count"))).toBeGreaterThan(before), { timeout: 10000 });
    await waitFor(() => expect(canvas).toHaveAttribute("data-elk-loading", "false"), { timeout: 10000 });
    expect(screen.getByTestId("cloud-node-aws_db_instance.leaf0")).toBeInTheDocument();
  });
});
