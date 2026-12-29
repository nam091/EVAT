import { act, renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiFetch } from "../lib/api";
import { useToastStore } from "../stores/toast";
import { useDiagramRegistry } from "./useDiagramRegistry";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const ingestSpies = vi.hoisted(() => ({
  startVaJob: vi.fn(),
  cancelJob: vi.fn(),
  dismissJob: vi.fn(),
}));

vi.mock("../contexts/IngestJobContext", () => ({
  useIngestJobs: () => ({
    job: null,
    upload: null,
    phase: "idle",
    error: null,
    refreshVersion: {},
    isBusy: false,
    startVaJob: ingestSpies.startVaJob,
    cancelJob: ingestSpies.cancelJob,
    dismissJob: ingestSpies.dismissJob,
  }),
}));

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";

beforeEach(() => {
  mockedFetch.mockReset();
  ingestSpies.startVaJob.mockReset();
  ingestSpies.cancelJob.mockReset();
  ingestSpies.dismissJob.mockReset();
  useToastStore.setState({ toasts: [] });
});

describe("useDiagramRegistry VA multi-file jobs", () => {
  it("starts a background job with all selected files via the ingest context", async () => {
    mockedFetch.mockImplementation(async (path) => {
      if (
        path === `/projects/${PID}/assets` ||
        path === `/projects/${PID}/flows` ||
        path === `/projects/${PID}/findings` ||
        path === `/projects/${PID}/diagrams`
      ) {
        return [];
      }
      throw new Error(`unexpected ${path}`);
    });
    ingestSpies.startVaJob.mockResolvedValue(true);
    const { result } = renderHook(() => useDiagramRegistry(PID));
    await waitFor(() => expect(result.current.loading).toBe(false));
    const first = new File(["<NessusClientData_v2/>"], "scan.nessus", { type: "application/xml" });
    const second = new File(["cve_id,severity\nCVE-2026-1,High\n"], "findings.csv", { type: "text/csv" });
    act(() => result.current.setVaFiles([first, second]));
    await act(async () => {
      await result.current.ingestVa();
    });
    expect(ingestSpies.startVaJob).toHaveBeenCalledWith(PID, [first, second]);
  });

  it("shows a toast and does not start a job when no files are selected", async () => {
    mockedFetch.mockResolvedValue([]);
    const { result } = renderHook(() => useDiagramRegistry(PID));
    await waitFor(() => expect(result.current.loading).toBe(false));
    await act(async () => {
      await result.current.ingestVa();
    });
    expect(ingestSpies.startVaJob).not.toHaveBeenCalled();
    expect(useToastStore.getState().toasts.at(-1)?.title).toBe("Thiếu file VA");
  });
});
