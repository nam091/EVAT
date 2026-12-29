import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { IngestJobContextValue } from "../../contexts/IngestJobContext";
import type { IngestJob } from "../../lib/types";
import { IngestProgressWidget } from "./IngestProgressWidget";

const state = vi.hoisted(() => ({
  value: null as unknown as IngestJobContextValue,
}));

vi.mock("../../contexts/IngestJobContext", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../contexts/IngestJobContext")>();
  return {
    ...actual,
    useIngestJobs: () => state.value,
  };
});

const PID = "11111111-1111-4111-8111-111111111111";

function job(overrides: Partial<IngestJob> = {}): IngestJob {
  return {
    job_id: "job-1",
    tenant_id: "tenant-a",
    project_id: PID,
    created_by: "user-va-lead",
    job_type: "VA_MULTI",
    status: "RUNNING",
    files_total: 5,
    files_done: 1,
    current_file: "scan-2.nessus",
    bytes_total: 10 * 1024 * 1024,
    records_processed: 1450,
    findings_created: 120,
    findings_updated: 0,
    compliance_processed: 90,
    unmapped_groups: 1,
    error_message: null,
    created_at: "2026-12-27T00:00:00Z",
    updated_at: "2026-12-27T00:00:00Z",
    finished_at: null,
    ...overrides,
  };
}

function context(overrides: Partial<IngestJobContextValue> = {}): IngestJobContextValue {
  return {
    job: job(),
    upload: null,
    phase: "processing",
    error: null,
    refreshVersion: {},
    isBusy: true,
    startVaJob: vi.fn().mockResolvedValue(true),
    cancelJob: vi.fn().mockResolvedValue(undefined),
    dismissJob: vi.fn(),
    ...overrides,
  };
}

beforeEach(() => {
  state.value = context();
});

describe("IngestProgressWidget", () => {
  it("shows the expanded processing phase, progress bar and Hủy button", () => {
    const cancelJob = vi.fn().mockResolvedValue(undefined);
    state.value = context({ cancelJob });
    render(<IngestProgressWidget />);
    expect(screen.getByTestId("ingest-progress-widget")).toBeInTheDocument();
    expect(screen.getByTestId("ingest-progress-phase")).toHaveTextContent("Đang xử lý file 2/5 · 1.450 bản ghi");
    expect(screen.getByTestId("ingest-progress-percent")).toHaveTextContent("30%");
    expect(screen.getByTestId("ingest-progress-bar").firstElementChild).toHaveStyle({ width: "30%" });
    fireEvent.click(screen.getByTestId("ingest-widget-cancel"));
    expect(cancelJob).toHaveBeenCalledTimes(1);
  });

  it("collapses to the pill 'Đang nạp VA · 60%' and expands again", () => {
    state.value = context({
      job: job({ files_total: 5, files_done: 3, current_file: null }),
    });
    render(<IngestProgressWidget />);
    fireEvent.click(screen.getByTestId("ingest-widget-collapse"));
    expect(screen.getByTestId("ingest-progress-pill")).toHaveTextContent("Đang nạp VA · 60%");
    fireEvent.click(screen.getByTestId("ingest-progress-pill"));
    expect(screen.getByTestId("ingest-progress-widget")).toBeInTheDocument();
  });

  it("shows upload progress and aborts via Hủy", () => {
    const cancelJob = vi.fn().mockResolvedValue(undefined);
    state.value = context({
      job: null,
      upload: { projectId: PID, filesTotal: 2, bytesTotal: 2048, progress: 62 },
      phase: "uploading",
      cancelJob,
    });
    render(<IngestProgressWidget />);
    expect(screen.getByTestId("ingest-progress-phase")).toHaveTextContent("Đang tải lên · 62%");
    expect(screen.getByTestId("ingest-progress-percent")).toHaveTextContent("62%");
    fireEvent.click(screen.getByTestId("ingest-widget-cancel"));
    expect(cancelJob).toHaveBeenCalledTimes(1);
  });

  it("shows a dismiss button after completion", () => {
    const dismissJob = vi.fn();
    state.value = context({
      job: job({ status: "COMPLETED", files_done: 5, current_file: null, records_processed: 2000 }),
      phase: "completed",
      isBusy: false,
      dismissJob,
    });
    render(<IngestProgressWidget />);
    expect(screen.getByTestId("ingest-progress-phase")).toHaveTextContent("Hoàn tất · 2.000 bản ghi");
    expect(screen.queryByTestId("ingest-widget-cancel")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("ingest-widget-dismiss"));
    expect(dismissJob).toHaveBeenCalledTimes(1);
  });
});
