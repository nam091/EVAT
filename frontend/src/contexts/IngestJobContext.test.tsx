import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiFetch } from "../lib/api";
import type { IngestJob } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useToastStore } from "../stores/toast";
import {
  INGEST_POLL_INTERVAL_MS,
  IngestJobProvider,
  useIngestJobs,
  type IngestJobContextValue,
} from "./IngestJobContext";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";
const JOB_ID = "22222222-2222-4222-8222-222222222222";

class MockXMLHttpRequest {
  static instances: MockXMLHttpRequest[] = [];
  method = "";
  url = "";
  headers: Record<string, string> = {};
  upload: { onprogress: ((event: ProgressEvent) => void) | null } = { onprogress: null };
  status = 0;
  statusText = "";
  responseText = "";
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onabort: (() => void) | null = null;
  aborted = false;
  body: FormData | null = null;

  constructor() {
    MockXMLHttpRequest.instances.push(this);
  }

  open(method: string, url: string) {
    this.method = method;
    this.url = url;
  }

  setRequestHeader(name: string, value: string) {
    this.headers[name] = value;
  }

  send(body: FormData) {
    this.body = body;
  }

  abort() {
    this.aborted = true;
    this.onabort?.();
  }

  progress(loaded: number, total: number) {
    this.upload.onprogress?.({ lengthComputable: true, loaded, total } as ProgressEvent);
  }

  respond(status: number, payload: unknown) {
    this.status = status;
    this.statusText = status === 202 ? "Accepted" : "Error";
    this.responseText = JSON.stringify(payload);
    this.onload?.();
  }
}

function job(overrides: Partial<IngestJob> = {}): IngestJob {
  return {
    job_id: JOB_ID,
    tenant_id: "tenant-a",
    project_id: PID,
    created_by: "user-va-lead",
    job_type: "VA_MULTI",
    status: "QUEUED",
    files_total: 2,
    files_done: 0,
    current_file: null,
    bytes_total: 1024,
    records_processed: 0,
    findings_created: 0,
    findings_updated: 0,
    compliance_processed: 0,
    unmapped_groups: 0,
    error_message: null,
    created_at: "2026-12-27T00:00:00Z",
    updated_at: "2026-12-27T00:00:00Z",
    finished_at: null,
    ...overrides,
  };
}

let captured: IngestJobContextValue | null = null;

function Probe({ route }: { route: string }) {
  captured = useIngestJobs();
  return (
    <div
      data-testid="probe"
      data-route={route}
      data-job={captured.job?.job_id ?? ""}
      data-phase={captured.phase}
      data-refresh={captured.refreshVersion[PID] ?? 0}
    />
  );
}

beforeEach(() => {
  MockXMLHttpRequest.instances = [];
  captured = null;
  mockedFetch.mockReset();
  useToastStore.setState({ toasts: [] });
  useAuthStore.setState({
    status: "authenticated",
    tokens: { access_token: "test-token", expires_at: Date.now() + 3_600_000 },
    me: null,
    error: null,
  });
  vi.stubGlobal("XMLHttpRequest", MockXMLHttpRequest);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("IngestJobContext", () => {
  it("uploads via XHR with progress, keeps polling across route changes and refreshes on completion", async () => {
    vi.useFakeTimers();
    mockedFetch.mockResolvedValueOnce(
      job({ status: "COMPLETED", files_done: 2, records_processed: 4, findings_created: 3, finished_at: "2026-12-27T00:01:00Z" }),
    );
    const { rerender } = render(
      <IngestJobProvider>
        <Probe route="diagram" />
      </IngestJobProvider>,
    );
    const file = new File(["<NessusClientData_v2/>"], "scan.nessus", { type: "application/xml" });
    let startPromise: Promise<boolean> = Promise.resolve(false);
    act(() => {
      startPromise = captured!.startVaJob(PID, [file]);
    });
    await act(async () => {
      await Promise.resolve();
    });
    const xhr = MockXMLHttpRequest.instances[0];
    expect(xhr.method).toBe("POST");
    expect(xhr.url).toBe(`/api/v1/projects/${PID}/ingest/va/jobs`);
    expect(xhr.headers.Authorization).toBe("Bearer test-token");
    expect(xhr.body).toBeInstanceOf(FormData);
    expect((xhr.body as FormData).getAll("files[]")).toHaveLength(1);

    act(() => xhr.progress(50, 100));
    expect(captured!.upload?.progress).toBe(50);
    expect(captured!.phase).toBe("uploading");

    await act(async () => {
      xhr.respond(202, job());
      await startPromise;
    });
    expect(captured!.job?.job_id).toBe(JOB_ID);
    expect(captured!.phase).toBe("processing");

    rerender(
      <IngestJobProvider>
        <Probe route="findings" />
      </IngestJobProvider>,
    );
    expect(screen.getByTestId("probe")).toHaveAttribute("data-route", "findings");
    expect(screen.getByTestId("probe")).toHaveAttribute("data-job", JOB_ID);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(INGEST_POLL_INTERVAL_MS);
    });
    expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/ingest/va/jobs/${JOB_ID}`);
    expect(captured!.job?.status).toBe("COMPLETED");
    expect(captured!.phase).toBe("completed");
    expect(captured!.refreshVersion[PID]).toBe(1);
    expect(useToastStore.getState().toasts.at(-1)?.title).toBe("Nạp VA hoàn tất");
  });

  it("aborts the XHR upload when cancelled before the job is created", async () => {
    render(
      <IngestJobProvider>
        <Probe route="diagram" />
      </IngestJobProvider>,
    );
    const file = new File(["data"], "scan.csv", { type: "text/csv" });
    act(() => {
      void captured!.startVaJob(PID, [file]);
    });
    await act(async () => {
      await Promise.resolve();
    });
    const xhr = MockXMLHttpRequest.instances[0];
    await act(async () => {
      await captured!.cancelJob();
    });
    expect(xhr.aborted).toBe(true);
    expect(captured!.upload).toBeNull();
    expect(captured!.job).toBeNull();
    expect(useToastStore.getState().toasts.at(-1)?.title).toBe("Đã hủy tải lên");
  });

  it("requests server cancellation and polls until CANCELLED", async () => {
    vi.useFakeTimers();
    mockedFetch.mockResolvedValueOnce(job({ status: "CANCELLING" }));
    mockedFetch.mockResolvedValueOnce(job({ status: "CANCELLED", records_processed: 500, finished_at: "2026-12-27T00:02:00Z" }));
    render(
      <IngestJobProvider>
        <Probe route="diagram" />
      </IngestJobProvider>,
    );
    const file = new File(["data"], "scan.csv", { type: "text/csv" });
    let startPromise: Promise<boolean> = Promise.resolve(false);
    act(() => {
      startPromise = captured!.startVaJob(PID, [file]);
    });
    await act(async () => {
      await Promise.resolve();
    });
    const xhr = MockXMLHttpRequest.instances[0];
    await act(async () => {
      xhr.respond(202, job({ status: "RUNNING", current_file: "scan.csv" }));
      await startPromise;
    });
    await act(async () => {
      await captured!.cancelJob();
    });
    expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}/ingest/va/jobs/${JOB_ID}/cancel`, { method: "POST" });
    expect(captured!.job?.status).toBe("CANCELLING");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(INGEST_POLL_INTERVAL_MS);
    });
    expect(captured!.job?.status).toBe("CANCELLED");
    expect(captured!.refreshVersion[PID]).toBe(1);
  });
});
