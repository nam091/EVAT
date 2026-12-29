import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronUp, Loader2, UploadCloud, XCircle } from "lucide-react";

import { Button } from "../ui";
import { ingestJobPercent, isTerminalIngestStatus, useIngestJobs } from "../../contexts/IngestJobContext";
import { formatBytes } from "../../lib/format";

export function IngestProgressWidget() {
  const { job, upload, cancelJob, dismissJob } = useIngestJobs();
  const [expanded, setExpanded] = useState(true);

  useEffect(() => {
    if (job?.job_id || upload) setExpanded(true);
  }, [job?.job_id, Boolean(upload)]);

  if (!job && !upload) return null;

  const active = Boolean(upload) || Boolean(job && !isTerminalIngestStatus(job.status));
  const percent = upload ? upload.progress : job ? ingestJobPercent(job) : 0;
  const status = upload ? "uploading" : job?.status ?? "QUEUED";

  const title = upload
    ? "Đang nạp VA"
    : status === "COMPLETED"
      ? "Đã nạp VA"
      : status === "CANCELLED"
        ? "Đã hủy nạp VA"
        : status === "FAILED"
          ? "Nạp VA thất bại"
          : "Đang nạp VA";

  const pillLabel = active ? `Đang nạp VA · ${percent}%` : `${title} · ${percent}%`;

  const phaseText = upload
    ? `Đang tải lên · ${upload.progress}%`
    : !job
      ? ""
      : job.status === "QUEUED"
        ? "Đang chờ xử lý…"
        : job.status === "RUNNING"
          ? `Đang xử lý file ${Math.min(job.files_done + 1, Math.max(1, job.files_total))}/${job.files_total} · ${job.records_processed.toLocaleString("vi-VN")} bản ghi`
          : job.status === "CANCELLING"
            ? "Đang hủy…"
            : job.status === "COMPLETED"
              ? `Hoàn tất · ${job.records_processed.toLocaleString("vi-VN")} bản ghi · +${job.findings_created} finding`
              : job.status === "CANCELLED"
                ? `Đã hủy · ${job.records_processed.toLocaleString("vi-VN")} bản ghi đã xử lý`
                : `Thất bại · ${job.error_message ?? "Lỗi không xác định"}`;

  const detailText = upload
    ? `${upload.filesTotal} file · ${formatBytes(upload.bytesTotal)}`
    : job
      ? `${job.current_file ?? `${job.files_done}/${job.files_total} file`} · ${formatBytes(job.bytes_total)}`
      : "";

  if (!expanded) {
    return (
      <button
        type="button"
        data-testid="ingest-progress-pill"
        onClick={() => setExpanded(true)}
        className="fixed bottom-4 right-4 z-[55] inline-flex items-center gap-2 rounded-full border border-subtle bg-surface px-3 py-1.5 text-body font-medium text-ink shadow-lg transition-colors hover:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      >
        {active ? (
          <Loader2 size={14} strokeWidth={1.75} className="animate-spin text-primary" />
        ) : status === "COMPLETED" ? (
          <CheckCircle2 size={14} strokeWidth={1.75} className="text-pass" />
        ) : status === "CANCELLED" ? (
          <XCircle size={14} strokeWidth={1.75} className="text-muted" />
        ) : (
          <AlertTriangle size={14} strokeWidth={1.75} className="text-danger" />
        )}
        <span className="tabular-nums">{pillLabel}</span>
        <ChevronUp size={13} strokeWidth={1.75} className="text-muted" />
      </button>
    );
  }

  return (
    <section
      data-testid="ingest-progress-widget"
      aria-live="polite"
      className="fixed bottom-4 right-4 z-[55] w-[min(340px,calc(100vw-2rem))] space-y-2 rounded-card border border-subtle bg-surface p-3 shadow-lg"
    >
      <header className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          {active ? (
            <Loader2 size={16} strokeWidth={1.75} className="shrink-0 animate-spin text-primary" />
          ) : status === "COMPLETED" ? (
            <CheckCircle2 size={16} strokeWidth={1.75} className="shrink-0 text-pass" />
          ) : status === "CANCELLED" ? (
            <XCircle size={16} strokeWidth={1.75} className="shrink-0 text-muted" />
          ) : (
            <AlertTriangle size={16} strokeWidth={1.75} className="shrink-0 text-danger" />
          )}
          <div className="min-w-0">
            <p className="truncate text-body font-semibold text-ink">{title}</p>
            <p className="text-badge text-muted">{detailText}</p>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <span className="text-card-title font-semibold tabular-nums text-ink" data-testid="ingest-progress-percent">
            {percent}%
          </span>
          <button
            type="button"
            data-testid="ingest-widget-collapse"
            aria-label="Thu gọn tiến độ"
            onClick={() => setExpanded(false)}
            className="rounded-md p-1 text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <ChevronDown size={14} strokeWidth={1.75} />
          </button>
        </div>
      </header>

      <div className="h-2 overflow-hidden rounded-full bg-canvas" data-testid="ingest-progress-bar">
        <div
          className={`h-full rounded-full transition-[width] duration-300 ${status === "FAILED" ? "bg-danger" : status === "COMPLETED" ? "bg-pass" : "bg-primary"}`}
          style={{ width: `${Math.max(0, Math.min(100, percent))}%` }}
        />
      </div>

      <p className="text-badge text-muted" data-testid="ingest-progress-phase">
        {phaseText}
      </p>

      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1 text-badge text-muted">
          <UploadCloud size={12} strokeWidth={1.75} />
          {job ? `${job.files_done}/${job.files_total} file` : `${upload?.filesTotal ?? 0} file`}
        </span>
        {active ? (
          <Button
            variant="danger"
            size="sm"
            data-testid="ingest-widget-cancel"
            loading={job?.status === "CANCELLING"}
            onClick={() => void cancelJob()}
          >
            Hủy
          </Button>
        ) : (
          <Button variant="secondary" size="sm" data-testid="ingest-widget-dismiss" onClick={dismissJob}>
            Đóng
          </Button>
        )}
      </div>
    </section>
  );
}
