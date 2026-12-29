import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ExploitationLogPanel } from "./ExploitationLogPanel";
import { SimulationOverlay } from "./SimulationOverlay";
import { layoutDiagram, routeDiagram } from "../../../lib/diagram";
import type { Asset, Flow, SimulationResult, SimulationStep } from "../../../lib/types";

const PID = "11111111-1111-4111-8111-111111111111";

function asset(asset_key: string, zone: string, component_type: string): Asset {
  return {
    asset_id: `id-${asset_key}`,
    project_id: PID,
    asset_key,
    owner_team: "Team",
    zone,
    selectors: { component_type },
    exposure_flags: {},
    lifecycle_status: "ACTIVE",
    created_at: "2026-12-27T00:00:00Z",
    updated_at: "2026-12-27T00:00:00Z",
  };
}

function flow(flow_key: string, source_asset_key: string, target_asset_key: string): Flow {
  return {
    flow_id: `flow-${flow_key}`,
    project_id: PID,
    flow_key,
    source_asset_key,
    target_asset_key,
    crosses_trust_boundary: true,
    data_class: ["PII"],
    auth_mode: "JWT",
    op_type: "WRITE",
    has_object_id_param: false,
    idempotency_implemented: "UNKNOWN",
    object_level_authz_verified: "UNKNOWN",
    sensitive_logging_masked: "UNKNOWN",
    rate_limit_and_lockout_verified: "UNKNOWN",
    webhook_hmac_and_replay_verified: "UNKNOWN",
    created_at: "2026-12-27T00:00:00Z",
    updated_at: "2026-12-27T00:00:00Z",
  };
}

const ASSETS = [
  asset("people-customer", "EXTERNAL", "people_actor"),
  asset("ing-public", "DMZ", "ingress_gateway"),
  asset("db-core", "DATA", "database"),
];
const FLOWS = [
  flow("people-customer->ing-public:https", "people-customer", "ing-public"),
  flow("ing-public->db-core:https", "ing-public", "db-core"),
];

const STEPS: SimulationStep[] = [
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
    log_message: "Bắt đầu mô phỏng từ people-customer",
  },
  {
    step_no: 2,
    phase: "FLOW_TRAVERSE",
    asset_id: null,
    asset_key: null,
    flow_id: "flow-people-customer->ing-public:https",
    flow_key: "people-customer->ing-public:https",
    risk_id: "risk-1",
    mitre_technique: "T1021",
    status: "CONDITIONAL",
    privilege_before: "STANDARD_USER",
    privilege_after: "STANDARD_USER",
    condition_trace: ["Cờ phơi nhiễm has_mfa: chưa rõ"],
    log_message: "Luồng cần xác minh trước khi kết luận.",
  },
  {
    step_no: 3,
    phase: "NODE_EXPLOIT",
    asset_id: "id-ing-public",
    asset_key: "ing-public",
    flow_id: null,
    flow_key: null,
    risk_id: "risk-2",
    mitre_technique: "T1190",
    status: "BLOCKED",
    privilege_before: "STANDARD_USER",
    privilege_after: "STANDARD_USER",
    condition_trace: ["Cờ phơi nhiễm is_public_ingress = Tắt (cần Bật) → TRƯỢT"],
    log_message: "WAF đã chặn payload khai thác.",
  },
  {
    step_no: 4,
    phase: "FLOW_TRAVERSE",
    asset_id: null,
    asset_key: null,
    flow_id: "flow-ing-public->db-core:https",
    flow_key: "ing-public->db-core:https",
    risk_id: "risk-3",
    mitre_technique: "T1190",
    status: "EXPLOITED",
    privilege_before: "STANDARD_USER",
    privilege_after: "OPERATOR",
    condition_trace: [],
    log_message: "Kẻ tấn công đi qua luồng tới db-core.",
  },
];

const RESULT: SimulationResult = {
  entry_asset_id: "id-people-customer",
  entry_asset_key: "people-customer",
  target_asset_id: "id-db-core",
  target_asset_key: "db-core",
  actor_mode: "COMPROMISED",
  initial_privilege: "STANDARD_USER",
  steps: STEPS,
  summary: {
    total_steps: 4,
    exploited_nodes: 2,
    blocked_nodes: 1,
    conditional_nodes: 1,
    peak_privilege: "OPERATOR",
    affected_crown_jewels: ["db-core"],
    target_reached: true,
  },
};

const originalMatchMedia = window.matchMedia;

afterEach(() => {
  window.matchMedia = originalMatchMedia;
});

describe("SimulationOverlay", () => {
  it("renders exploited red rings, emerald blocked shields and conditional amber markers", () => {
    const layout = layoutDiagram(ASSETS, FLOWS, "svg");
    const edges = routeDiagram(layout).edges;
    render(<SimulationOverlay layout={layout} edges={edges} result={RESULT} currentStepIndex={2} highlightStepNo={3} whatIf />);
    const overlay = screen.getByTestId("simulation-overlay");
    expect(overlay).toHaveAttribute("data-what-if", "true");
    expect(overlay).toHaveAttribute("data-current-step", "3");
    expect(screen.getByTestId("sim-node-people-customer")).toHaveAttribute("data-status", "EXPLOITED");
    expect(screen.getByTestId("sim-node-ing-public")).toHaveAttribute("data-status", "BLOCKED");
    expect(screen.getByTestId("sim-node-ing-public").querySelector('[data-testid="sim-shield"]')).toBeInTheDocument();
    expect(screen.getByTestId("sim-node-ing-public").querySelector('[data-testid="sim-shield"] path')?.getAttribute("fill")).toBe("#059669");
    expect(screen.getByTestId("sim-flow-people-customer->ing-public:https")).toHaveAttribute("data-status", "CONDITIONAL");
    expect(screen.getByTestId("sim-flow-people-customer->ing-public:https").querySelector('[data-testid="sim-conditional"]')).toBeInTheDocument();
    expect(screen.getByTestId("simulation-current-marker")).toHaveAttribute("data-step-no", "3");
    expect(screen.queryByTestId("sim-flow-ing-public->db-core:https")).not.toBeInTheDocument();
  });

  it("renders privilege escalation pill and respects prefers-reduced-motion", () => {
    window.matchMedia = vi.fn().mockReturnValue({
      matches: true,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    }) as unknown as typeof window.matchMedia;
    const layout = layoutDiagram(ASSETS, FLOWS, "svg");
    const edges = routeDiagram(layout).edges;
    const result: SimulationResult = {
      ...RESULT,
      steps: [
        ...STEPS,
        {
          step_no: 5,
          phase: "PRIVILEGE_ESCALATION",
          asset_id: "id-db-core",
          asset_key: "db-core",
          flow_id: null,
          flow_key: null,
          risk_id: "risk-4",
          mitre_technique: "T1190",
          status: "EXPLOITED",
          privilege_before: "OPERATOR",
          privilege_after: "PRIVILEGED_ADMIN",
          condition_trace: [],
          log_message: "Leo thang đặc quyền tại db-core",
        },
      ],
    };
    render(<SimulationOverlay layout={layout} edges={edges} result={result} currentStepIndex={4} />);
    const overlay = screen.getByTestId("simulation-overlay");
    expect(overlay).toHaveAttribute("data-reduced-motion", "true");
    expect(screen.getByTestId("sim-escalation-db-core")).toHaveTextContent("Vận hành → Quản trị đặc quyền");
    expect(overlay.querySelector(".sim-flow-pulse")).toBeNull();
    expect(overlay.querySelector(".sim-node-pulse")).toBeNull();
  });

  it("renders nothing without a result", () => {
    const layout = layoutDiagram(ASSETS, FLOWS, "svg");
    const edges = routeDiagram(layout).edges;
    render(<SimulationOverlay layout={layout} edges={edges} result={null} currentStepIndex={0} />);
    expect(screen.queryByTestId("simulation-overlay")).not.toBeInTheDocument();
  });
});

describe("ExploitationLogPanel", () => {
  it("shows only visible steps, summary, what-if label and selects a step on click", () => {
    const onSelectStep = vi.fn();
    const { rerender } = render(<ExploitationLogPanel steps={STEPS} currentStepIndex={1} onSelectStep={onSelectStep} summary={RESULT.summary} whatIf />);
    expect(screen.getByTestId("exploitation-log")).toHaveAttribute("data-what-if", "true");
    expect(screen.getByTestId("exploitation-log-summary")).toHaveTextContent("1 khai thác");
    expect(screen.getByTestId("exploitation-log-summary")).toHaveTextContent("0 bị chặn");
    expect(screen.getByTestId("exploitation-log-summary")).toHaveTextContent("1 cần xác minh");
    expect(screen.getByTestId("exploitation-log-summary")).toHaveTextContent("db-core");
    expect(screen.getByTestId("log-step-1")).toBeInTheDocument();
    expect(screen.getByTestId("log-step-2")).toBeInTheDocument();
    expect(screen.queryByTestId("log-step-3")).not.toBeInTheDocument();
    expect(screen.getByTestId("log-step-2")).toHaveAttribute("data-active", "true");
    expect(screen.getByTestId("log-step-2")).toHaveTextContent("Cần xác minh");
    expect(screen.getByTestId("log-step-2")).toHaveTextContent("Chi tiết điều kiện");
    fireEvent.click(screen.getByTestId("log-step-1"));
    expect(onSelectStep).toHaveBeenCalledWith(0);

    rerender(<ExploitationLogPanel steps={STEPS} currentStepIndex={3} onSelectStep={onSelectStep} summary={RESULT.summary} whatIf />);
    expect(screen.getByTestId("exploitation-log-summary")).toHaveTextContent("2 khai thác");
    expect(screen.getByTestId("exploitation-log-summary")).toHaveTextContent("1 bị chặn");
    expect(screen.getByTestId("exploitation-log-summary")).toHaveTextContent("1 cần xác minh");
    expect(screen.getByTestId("log-step-3")).toHaveTextContent("Bị chặn");
    expect(screen.getByTestId("log-step-3").querySelector(".sev-pass")).not.toBeNull();
  });

  it("renders an empty state before simulation", () => {
    render(<ExploitationLogPanel steps={[]} currentStepIndex={0} onSelectStep={vi.fn()} />);
    expect(screen.getByText("Chạy mô phỏng để xem nhật ký khai thác.")).toBeInTheDocument();
  });

  it("collapses to a compact header and toggles back", () => {
    const onToggleCollapsed = vi.fn();
    const { rerender } = render(
      <ExploitationLogPanel steps={STEPS} currentStepIndex={3} onSelectStep={vi.fn()} summary={RESULT.summary} collapsible collapsed onToggleCollapsed={onToggleCollapsed} />,
    );
    expect(screen.getByTestId("exploitation-log")).toHaveAttribute("data-collapsed", "true");
    expect(screen.queryByTestId("exploitation-log-summary")).not.toBeInTheDocument();
    expect(screen.queryByTestId("log-step-1")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("exploitation-log-toggle"));
    expect(onToggleCollapsed).toHaveBeenCalled();
    rerender(<ExploitationLogPanel steps={STEPS} currentStepIndex={3} onSelectStep={vi.fn()} summary={RESULT.summary} collapsible collapsed={false} onToggleCollapsed={onToggleCollapsed} />);
    expect(screen.getByTestId("exploitation-log-summary")).toBeInTheDocument();
  });
});
