import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";

import { API_BASE, apiFetch, errorMessage } from "../lib/api";
import type { IngestJob, IngestJobStatus } from "../lib/types";
import { ensureFreshToken, useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";

export const INGEST_POLL_INTERVAL_MS = 1500;

export type IngestPhase = "idle" | "uploading" | "processing" | "completed" | "cancelled" | "failed";

export interface IngestUploadState {
  projectId: string;
  filesTotal: number;
  bytesTotal: number;
  progress: number;
}

export interface IngestJobContextValue {
  job: IngestJob | null;
  upload: IngestUploadState | null;
  phase: IngestPhase;
  error: string | null;
  refreshVersion: Record<string, number>;
  isBusy: boolean;
  startVaJob: (projectId: string, files: File[]) => Promise<boolean>;
  cancelJob: () => Promise<void>;
  dismissJob: () => void;
}

export function isTerminalIngestStatus(status: IngestJobStatus): boolean {
  return status === "COMPLETED" || status === "CANCELLED" || status === "FAILED";
}

export function ingestJobPercent(job: IngestJob): number {
  if (job.status === "COMPLETED") return 100;
  if (job.files_total <= 0) return 0;
  const inFlight = job.current_file && job.files_done < job.files_total ? 0.5 : 0;
  const fraction = (job.files_done + inFlight) / job.files_total;
  return Math.max(0, Math.min(job.status === "RUNNING" || job.status === "CANCELLING" ? 99 : 100, Math.round(fraction * 100)));
}

const DEFAULT_CONTEXT: IngestJobContextValue = {
  job: null,
  upload: null,
  phase: "idle",
  error: null,
  refreshVersion: {},
  isBusy: false,
  startVaJob: async () => false,
  cancelJob: async () => undefined,
  dismissJob: () => undefined,
};

const IngestJobContext = createContext<IngestJobContextValue>(DEFAULT_CONTEXT);

export function useIngestJobs(): IngestJobContextValue {
  return useContext(IngestJobContext);
}

export function IngestJobProvider({ children }: { children: ReactNode }) {
  const [job, setJob] = useState<IngestJob | null>(null);
  const [upload, setUpload] = useState<IngestUploadState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshVersion, setRefreshVersion] = useState<Record<string, number>>({});

  const xhrRef = useRef<XMLHttpRequest | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const pollFailuresRef = useRef(0);
  const mountedRef = useRef(true);
  const jobRef = useRef<IngestJob | null>(null);
  const pollRef = useRef<(projectId: string, jobId: string) => Promise<void>>(async () => undefined);

  useEffect(() => {
    jobRef.current = job;
  }, [job]);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const schedulePoll = useCallback(
    (projectId: string, jobId: string) => {
      stopPolling();
      pollTimerRef.current = window.setTimeout(() => {
        pollTimerRef.current = null;
        void pollRef.current(projectId, jobId);
      }, INGEST_POLL_INTERVAL_MS);
    },
    [stopPolling],
  );

  const pollOnce = useCallback(
    async (projectId: string, jobId: string) => {
      try {
        const next = await apiFetch<IngestJob>(`/projects/${projectId}/ingest/va/jobs/${jobId}`);
        if (!mountedRef.current) return;
        pollFailuresRef.current = 0;
        jobRef.current = next;
        setJob(next);
        if (isTerminalIngestStatus(next.status)) {
          stopPolling();
          setRefreshVersion((previous) => ({
            ...previous,
            [projectId]: (previous[projectId] ?? 0) + 1,
          }));
          if (next.status === "COMPLETED") {
            toast(
              "success",
              "Nạp VA hoàn tất",
              `${next.records_processed} bản ghi · +${next.findings_created} finding mới, ${next.findings_updated} cập nhật`,
            );
          } else if (next.status === "CANCELLED") {
            toast("info", "Đã hủy nạp VA", `${next.records_processed} bản ghi đã xử lý`);
          } else {
            toast("error", "Nạp VA thất bại", next.error_message ?? "Lỗi không xác định");
          }
          return;
        }
        schedulePoll(projectId, jobId);
      } catch (err) {
        if (!mountedRef.current) return;
        pollFailuresRef.current += 1;
        if (pollFailuresRef.current >= 3) {
          stopPolling();
          const message = errorMessage(err);
          setError(message);
          toast("error", "Mất kết nối theo dõi job VA", message);
          return;
        }
        schedulePoll(projectId, jobId);
      }
    },
    [schedulePoll, stopPolling],
  );

  useEffect(() => {
    pollRef.current = pollOnce;
  }, [pollOnce]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      stopPolling();
      if (xhrRef.current) {
        xhrRef.current.abort();
        xhrRef.current = null;
      }
    };
  }, [stopPolling]);

  const startVaJob = useCallback(
    async (projectId: string, files: File[]): Promise<boolean> => {
      if (files.length === 0) {
        toast("error", "Thiếu file VA", "Chọn ít nhất một file .csv hoặc .nessus.");
        return false;
      }
      if (xhrRef.current || (jobRef.current && !isTerminalIngestStatus(jobRef.current.status))) {
        toast("error", "Đang có job nạp VA", "Chờ job hiện tại hoàn tất hoặc hủy trước khi nạp tiếp.");
        return false;
      }
      stopPolling();
      pollFailuresRef.current = 0;
      setError(null);
      setJob(null);
      jobRef.current = null;
      const totalBytes = files.reduce((sum, file) => sum + file.size, 0);
      setUpload({ projectId, filesTotal: files.length, bytesTotal: totalBytes, progress: 0 });
      let token: string | null = null;
      try {
        token = (await ensureFreshToken()) ?? useAuthStore.getState().tokens?.access_token ?? null;
      } catch {
        token = useAuthStore.getState().tokens?.access_token ?? null;
      }
      return new Promise<boolean>((resolve) => {
        const xhr = new XMLHttpRequest();
        xhrRef.current = xhr;
        xhr.open("POST", `${API_BASE}/projects/${projectId}/ingest/va/jobs`);
        if (token) xhr.setRequestHeader("Authorization", `Bearer ${token}`);
        xhr.upload.onprogress = (event) => {
          if (!mountedRef.current) return;
          if (event.lengthComputable && event.total > 0) {
            const progress = Math.min(100, Math.round((event.loaded / event.total) * 100));
            setUpload((previous) => (previous ? { ...previous, progress } : previous));
          }
        };
        xhr.onload = () => {
          xhrRef.current = null;
          if (!mountedRef.current) {
            resolve(false);
            return;
          }
          if (xhr.status === 202) {
            try {
              const created = JSON.parse(xhr.responseText) as IngestJob;
              setUpload(null);
              setJob(created);
              jobRef.current = created;
              pollFailuresRef.current = 0;
              schedulePoll(projectId, created.job_id);
              resolve(true);
            } catch {
              setUpload(null);
              const message = "Phản hồi job VA không hợp lệ";
              setError(message);
              toast("error", "Nạp VA thất bại", message);
              resolve(false);
            }
            return;
          }
          let detail = xhr.statusText || `HTTP ${xhr.status}`;
          try {
            const data = JSON.parse(xhr.responseText) as { detail?: unknown };
            if (typeof data.detail === "string") detail = data.detail;
          } catch {
            // non-JSON error body
          }
          setUpload(null);
          setError(detail);
          toast("error", "Nạp VA thất bại", detail);
          resolve(false);
        };
        xhr.onerror = () => {
          xhrRef.current = null;
          if (!mountedRef.current) {
            resolve(false);
            return;
          }
          setUpload(null);
          const message = "Không kết nối được máy chủ";
          setError(message);
          toast("error", "Nạp VA thất bại", message);
          resolve(false);
        };
        xhr.onabort = () => {
          xhrRef.current = null;
          if (!mountedRef.current) {
            resolve(false);
            return;
          }
          setUpload(null);
          setError(null);
          resolve(false);
        };
        const form = new FormData();
        files.forEach((file) => form.append("files[]", file, file.name));
        xhr.send(form);
      });
    },
    [schedulePoll, stopPolling],
  );

  const cancelJob = useCallback(async () => {
    if (xhrRef.current) {
      xhrRef.current.abort();
      xhrRef.current = null;
      setUpload(null);
      setError(null);
      toast("info", "Đã hủy tải lên", "Không có job nào được tạo.");
      return;
    }
    const current = jobRef.current;
    if (!current || isTerminalIngestStatus(current.status)) return;
    try {
      const updated = await apiFetch<IngestJob>(`/projects/${current.project_id}/ingest/va/jobs/${current.job_id}/cancel`, {
        method: "POST",
      });
      if (!mountedRef.current) return;
      jobRef.current = updated;
      setJob(updated);
      if (updated.status === "CANCELLED") {
        stopPolling();
        setRefreshVersion((previous) => ({
          ...previous,
          [updated.project_id]: (previous[updated.project_id] ?? 0) + 1,
        }));
        toast("info", "Đã hủy nạp VA", `${updated.records_processed} bản ghi đã xử lý`);
      } else if (pollTimerRef.current === null) {
        schedulePoll(updated.project_id, updated.job_id);
      }
    } catch (err) {
      toast("error", "Không hủy được job VA", errorMessage(err));
    }
  }, [schedulePoll, stopPolling]);

  const dismissJob = useCallback(() => {
    const current = jobRef.current;
    if (current && !isTerminalIngestStatus(current.status)) return;
    jobRef.current = null;
    setJob(null);
    setError(null);
  }, []);

  const phase: IngestPhase = upload
    ? "uploading"
    : job
      ? job.status === "COMPLETED"
        ? "completed"
        : job.status === "CANCELLED"
          ? "cancelled"
          : job.status === "FAILED"
            ? "failed"
            : "processing"
      : error
        ? "failed"
        : "idle";
  const isBusy = Boolean(upload) || Boolean(job && !isTerminalIngestStatus(job.status));

  const value = useMemo<IngestJobContextValue>(
    () => ({
      job,
      upload,
      phase,
      error,
      refreshVersion,
      isBusy,
      startVaJob,
      cancelJob,
      dismissJob,
    }),
    [job, upload, phase, error, refreshVersion, isBusy, startVaJob, cancelJob, dismissJob],
  );

  return <IngestJobContext.Provider value={value}>{children}</IngestJobContext.Provider>;
}
