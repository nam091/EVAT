import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

import { TopologyView } from "./TopologyView";
import type { Asset, Flow } from "../../lib/types";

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
    data_class: ["INTERNAL"],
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

describe("TopologyView v4.2.7 incident-only pin and label z-order", () => {
  it("keeps only edges incident to the pinned node focused and dims edges between neighbors", () => {
    const assets = [
      asset({ asset_key: "svc-a", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "svc-b", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "svc-c", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "svc-d", zone: "APP", selectors: { component_type: "service_api" } }),
    ];
    const flows = [
      flow({ flow_key: "svc-a->svc-b:https", source_asset_key: "svc-a", target_asset_key: "svc-b" }),
      flow({ flow_key: "svc-b->svc-c:https", source_asset_key: "svc-b", target_asset_key: "svc-c" }),
      flow({ flow_key: "svc-a->svc-c:https", source_asset_key: "svc-a", target_asset_key: "svc-c" }),
      flow({ flow_key: "svc-c->svc-d:https", source_asset_key: "svc-c", target_asset_key: "svc-d" }),
    ];
    render(<TopologyView assets={assets} flows={flows} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const canvas = screen.getByTestId("topology-canvas");
    fireEvent.click(screen.getByTestId("topology-node-svc-b"));
    expect(canvas).toHaveAttribute("data-pinned-node", "svc-b");
    expect(canvas).toHaveAttribute("data-filter-mode", "all");

    const incidentAB = screen.getByTestId("topology-edge-svc-a->svc-b:https");
    const incidentBC = screen.getByTestId("topology-edge-svc-b->svc-c:https");
    const neighborAC = screen.getByTestId("topology-edge-svc-a->svc-c:https");
    const nonIncidentCD = screen.getByTestId("topology-edge-svc-c->svc-d:https");
    expect(incidentAB.style.opacity).toBe("1");
    expect(incidentBC.style.opacity).toBe("1");
    expect(neighborAC.style.opacity).toBe("0.14");
    expect(nonIncidentCD.style.opacity).toBe("0.14");
    expect(incidentAB).toHaveAttribute("data-source-key", "svc-a");
    expect(incidentAB).toHaveAttribute("data-target-key", "svc-b");
    expect(neighborAC).toHaveAttribute("data-source-key", "svc-a");
    expect(neighborAC).toHaveAttribute("data-target-key", "svc-c");

    expect(screen.getByTestId("topology-node-svc-a").style.opacity).toBe("1");
    expect(screen.getByTestId("topology-node-svc-b").style.opacity).toBe("1");
    expect(screen.getByTestId("topology-node-svc-c").style.opacity).toBe("1");
    expect(screen.getByTestId("topology-node-svc-d").style.opacity).toBe("0.14");

    fireEvent.keyDown(document, { key: "Escape" });
    expect(canvas).toHaveAttribute("data-pinned-node", "");
    expect(screen.getByTestId("topology-edge-svc-a->svc-c:https").style.opacity).toBe("1");
  });

  it("renders edge labels in a layer above node buttons", () => {
    const assets = [
      asset({ asset_key: "svc-a", zone: "APP", selectors: { component_type: "service_api" } }),
      asset({ asset_key: "svc-b", zone: "APP", selectors: { component_type: "service_api" } }),
    ];
    const flows = [flow({ flow_key: "svc-a->svc-b:https", source_asset_key: "svc-a", target_asset_key: "svc-b" })];
    render(<TopologyView assets={assets} flows={flows} findings={[]} selectedAssetKey={null} onSelectAsset={vi.fn()} />);
    const canvas = screen.getByTestId("topology-canvas");
    const label = screen.getByTestId("topology-edge-label-svc-a->svc-b:https");
    const labelSvg = label.closest("svg");
    const nodeButtons = Array.from(canvas.querySelectorAll('button[data-testid^="topology-node-"]'));
    const lastNode = nodeButtons[nodeButtons.length - 1];
    expect(labelSvg).not.toBeNull();
    expect(lastNode).toBeDefined();
    expect(lastNode.compareDocumentPosition(labelSvg!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});
