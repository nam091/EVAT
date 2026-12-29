import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { SimulationToolbar } from "./SimulationToolbar";
import type { SimulationController } from "../../../hooks/useSimulation";
import type { Asset, SimulationResult } from "../../../lib/types";

const PID = "11111111-1111-4111-8111-111111111111";

function asset(asset_key: string, component_type: string): Asset {
  return {
    asset_id: `id-${asset_key}`,
    project_id: PID,
    asset_key,
    owner_team: "Team",
    zone: component_type === "people_actor" ? "EXTERNAL" : "APP",
    selectors: { component_type },
    exposure_flags: {},
    lifecycle_status: "ACTIVE",
    created_at: "2026-12-27T00:00:00Z",
    updated_at: "2026-12-27T00:00:00Z",
  };
}

const ASSETS = [asset("people-customer", "people_actor"), asset("svc-payment-gw", "service_api")];

const RESULT: SimulationResult = {
  entry_asset_id: "id-people-customer",
  entry_asset_key: "people-customer",
  target_asset_id: "id-svc-payment-gw",
  target_asset_key: "svc-payment-gw",
  actor_mode: "COMPROMISED",
  initial_privilege: "STANDARD_USER",
  steps: [
    {
      step_no: 1,
      phase: "ENTRY",
      asset_id: "id-people-customer",
      asset_key: "people-customer",
      flow_id: null,
      flow_key: null,
      risk_id: null,
      mitre_technique: null,
      status: "EXPLOITED",
      privilege_before: "STANDARD_USER",
      privilege_after: "STANDARD_USER",
      condition_trace: [],
      log_message: "Bắt đầu",
    },
  ],
  summary: {
    total_steps: 1,
    exploited_nodes: 1,
    blocked_nodes: 0,
    conditional_nodes: 0,
    peak_privilege: "STANDARD_USER",
    affected_crown_jewels: [],
    target_reached: true,
  },
};

function controller(overrides: Partial<SimulationController> = {}): SimulationController {
  return {
    entryAssetId: "id-people-customer",
    setEntryAssetId: vi.fn(),
    targetAssetId: "id-svc-payment-gw",
    setTargetAssetId: vi.fn(),
    actorMode: "COMPROMISED",
    setActorMode: vi.fn(),
    scenarioName: "",
    setScenarioName: vi.fn(),
    selectedScenarioId: "",
    setSelectedScenarioId: vi.fn(),
    scenarios: [],
    result: null,
    currentStepIndex: 0,
    playing: false,
    setPlaying: vi.fn(),
    speed: 1,
    setSpeed: vi.fn(),
    busy: null,
    autoGenerate: vi.fn().mockResolvedValue(null),
    runSimulation: vi.fn().mockResolvedValue(null),
    runScenario: vi.fn().mockResolvedValue(null),
    saveScenario: vi.fn().mockResolvedValue(null),
    deleteScenario: vi.fn().mockResolvedValue(undefined),
    nextStep: vi.fn(),
    resetSimulation: vi.fn(),
    setWhatIfOpen: vi.fn(),
    whatIfOverrides: {},
    postureLoading: false,
    openPostureCheck: vi.fn(),
    ...overrides,
  } as unknown as SimulationController;
}

describe("SimulationToolbar", () => {
  it("keeps the toolbar sparse and moves secondary options into the more menu", () => {
    render(<SimulationToolbar controller={controller()} assets={ASSETS} canWrite />);
    expect(screen.getByTestId("sim-entry-select")).toBeInTheDocument();
    expect(screen.getByTestId("sim-target-select")).toBeInTheDocument();
    expect(screen.getByTestId("sim-run")).toHaveTextContent("Chạy");
    expect(screen.getByTestId("sim-posture-check")).toBeInTheDocument();
    expect(screen.getByTestId("sim-what-if-toggle")).toBeInTheDocument();
    expect(screen.getByTestId("sim-more-menu")).toBeInTheDocument();
    expect(screen.queryByTestId("sim-actor-select")).not.toBeInTheDocument();
    expect(screen.queryByTestId("sim-speed")).not.toBeInTheDocument();
    expect(screen.queryByTestId("sim-scenario-name")).not.toBeInTheDocument();
    expect(screen.queryByTestId("sim-auto-generate")).not.toBeInTheDocument();
    expect(screen.queryByTestId("sim-next")).not.toBeInTheDocument();
    expect(screen.queryByTestId("sim-reset")).not.toBeInTheDocument();
    const textButtons = screen
      .getAllByRole("button")
      .filter((button) => button.textContent?.trim() && button.getAttribute("data-testid") !== "sim-more-menu");
    expect(textButtons.length).toBeLessThanOrEqual(4);

    fireEvent.click(screen.getByTestId("sim-more-menu"));
    expect(screen.getByTestId("sim-auto-generate")).toBeInTheDocument();
    expect(screen.getByTestId("sim-scenario-select")).toBeInTheDocument();
    expect(screen.getByTestId("sim-scenario-name")).toBeInTheDocument();
    expect(screen.getByTestId("sim-speed")).toBeInTheDocument();
    expect(screen.getByTestId("sim-actor-select")).toBeInTheDocument();
  });

  it("hides actor mode for non-people entries and shows playback controls only after a result", () => {
    const { rerender } = render(
      <SimulationToolbar controller={controller({ entryAssetId: "id-svc-payment-gw" })} assets={ASSETS} canWrite />,
    );
    fireEvent.click(screen.getByTestId("sim-more-menu"));
    expect(screen.queryByTestId("sim-actor-select")).not.toBeInTheDocument();

    rerender(<SimulationToolbar controller={controller({ result: RESULT, currentStepIndex: 0 })} assets={ASSETS} canWrite />);
    expect(screen.getByTestId("sim-next")).toBeInTheDocument();
    expect(screen.getByTestId("sim-reset")).toBeInTheDocument();
    expect(screen.getByTestId("sim-run")).toHaveTextContent("Chạy lại");
  });

  it("runs auto-generate and saves a scenario from the more menu", async () => {
    const autoGenerate = vi.fn().mockResolvedValue(null);
    const saveScenario = vi.fn().mockResolvedValue({ scenario_id: "s1", name: "Kịch bản" });
    render(<SimulationToolbar controller={controller({ autoGenerate, saveScenario })} assets={ASSETS} canWrite />);
    fireEvent.click(screen.getByTestId("sim-more-menu"));
    fireEvent.click(screen.getByTestId("sim-auto-generate"));
    expect(autoGenerate).toHaveBeenCalled();

    fireEvent.click(screen.getByTestId("sim-more-menu"));
    fireEvent.click(screen.getByTestId("sim-save-scenario"));
    expect(saveScenario).toHaveBeenCalled();
  });
});
