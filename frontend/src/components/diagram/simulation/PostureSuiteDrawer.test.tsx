import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { PostureSuiteDrawer } from "./PostureSuiteDrawer";
import type { SimulationController } from "../../../hooks/useSimulation";
import type { PostureCheckResponse } from "../../../lib/simulation/types";

const POSTURE: PostureCheckResponse = {
  generated_at: "2026-12-27T00:00:00Z",
  confidence: {
    score: 72,
    reasons: ["1/3 luồng cắt Zone chưa xác minh", "2 tài sản VA chưa ánh xạ vào sơ đồ (Shadow Assets)"],
    drift_warnings: ["registry.local/legacy · 3 findings chưa ánh xạ"],
    components: { flag_evidence: { verified: 4, total: 5, penalty: 4 } },
  },
  toxic_combinations: [
    {
      id: "TC-04",
      group: "TOXIC_COMBINATIONS",
      title: "Public Ingress + CVE Critical/High + thiếu NetPol/Root",
      status: "FAIL",
      detail: "Tổ hợp độc hại tại: ing-public.",
      evidence: { assets: ["ing-public"] },
      replay_params: null,
    },
    {
      id: "TC-01",
      group: "TOXIC_COMBINATIONS",
      title: "Không có luồng trực tiếp EXTERNAL → DATA",
      status: "PASS",
      detail: "Không có luồng trực tiếp EXTERNAL → DATA.",
      evidence: {},
      replay_params: null,
    },
  ],
  dynamic_playbooks: [
    {
      id: "PB-01",
      group: "DYNAMIC_PLAYBOOKS",
      title: "External → Crown Jewel",
      status: "FAIL",
      detail: "1 đường tấn công thành công; ví dụ ext-user → db-core.",
      evidence: {},
      replay_params: { entry_asset_id: "id-ext", target_asset_id: "id-db", actor_mode: "COMPROMISED" },
    },
    {
      id: "PB-02",
      group: "DYNAMIC_PLAYBOOKS",
      title: "Phishing → Privilege Escalation",
      status: "NEEDS_CHECK",
      detail: "Có đường đi cần xác minh thêm trước khi kết luận.",
      evidence: {},
      replay_params: null,
    },
  ],
  blast_radius: [
    { asset_id: "id-ing", asset_key: "ing-public", zone: "DMZ", reached_assets: 3, total_assets: 4, percent: 75, crown_jewels_reached: 1, crown_jewel_keys: ["db-core"] },
  ],
  blast_radius_total: 1,
  choke_points: [
    { asset_id: "id-db", asset_key: "db-core", path_count: 2, cut_count: 2, recommendation: "Phân đoạn và kiểm soát truy cập dữ liệu" },
  ],
  summary: { total_checks: 4, passed: 1, failed: 2, needs_check: 1 },
};

function controller(overrides: Partial<SimulationController> = {}): SimulationController {
  return {
    posture: POSTURE,
    postureLoading: false,
    postureOpen: true,
    setPostureOpen: vi.fn(),
    runPostureCheck: vi.fn(),
    openPostureCheck: vi.fn(),
    replayPlaybook: vi.fn(),
    ...overrides,
  } as unknown as SimulationController;
}

describe("PostureSuiteDrawer", () => {
  it("renders confidence, drift, choke points, blast radius and PASS/FAIL/NEEDS_CHECK checks", () => {
    render(<PostureSuiteDrawer open onClose={vi.fn()} controller={controller()} />);
    expect(screen.getByTestId("posture-suite-drawer")).toBeInTheDocument();
    expect(screen.getByTestId("posture-confidence-score")).toHaveTextContent("72%");
    expect(screen.getByTestId("posture-confidence-reasons")).toHaveTextContent("1/3 luồng cắt Zone chưa xác minh");
    expect(screen.getByTestId("posture-verified-ingest")).toHaveTextContent("Đã xác thực từ Ingest");
    expect(screen.getByTestId("posture-verified-ingest")).toHaveTextContent("4/5");
    expect(screen.getByTestId("posture-drift-warnings")).toHaveTextContent("registry.local/legacy");
    expect(screen.getByTestId("posture-choke-db-core")).toHaveTextContent("2 đường tấn công");
    expect(screen.getByTestId("posture-blast-radius")).toHaveTextContent("ing-public");
    expect(screen.getByTestId("posture-blast-radius")).toHaveTextContent("75%");
    expect(screen.getByTestId("posture-status-TC-04")).toHaveTextContent("FAIL");
    expect(screen.getByTestId("posture-status-TC-01")).toHaveTextContent("PASS");
    expect(screen.getByTestId("posture-status-PB-02")).toHaveTextContent("NEEDS_CHECK");
    expect(screen.getByTestId("posture-replay-PB-01")).toBeInTheDocument();
    expect(screen.queryByTestId("posture-replay-TC-04")).not.toBeInTheDocument();
  });

  it("replays a failing playbook and refreshes on demand", async () => {
    const replayPlaybook = vi.fn().mockResolvedValue(null);
    const runPostureCheck = vi.fn().mockResolvedValue(POSTURE);
    render(<PostureSuiteDrawer open onClose={vi.fn()} controller={controller({ replayPlaybook, runPostureCheck })} />);
    fireEvent.click(screen.getByTestId("posture-replay-PB-01"));
    await waitFor(() =>
      expect(replayPlaybook).toHaveBeenCalledWith({ entry_asset_id: "id-ext", target_asset_id: "id-db", actor_mode: "COMPROMISED" }),
    );
    fireEvent.click(screen.getByTestId("posture-refresh"));
    await waitFor(() => expect(runPostureCheck).toHaveBeenCalled());
  });

  it("shows loading and empty states", () => {
    const { rerender } = render(
      <PostureSuiteDrawer open onClose={vi.fn()} controller={controller({ posture: null, postureLoading: true })} />,
    );
    expect(screen.getByTestId("posture-loading")).toBeInTheDocument();
    rerender(<PostureSuiteDrawer open onClose={vi.fn()} controller={controller({ posture: null, postureLoading: false })} />);
    expect(screen.getByText(/Chưa có kết quả kiểm tra chuẩn/)).toBeInTheDocument();
  });
});
