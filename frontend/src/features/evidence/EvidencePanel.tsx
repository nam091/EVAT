import { useCallback, useEffect, useRef, useState, type DragEvent } from "react";
import { FileImage, FileText, Image as ImageIcon, Paperclip, Trash2, Upload, X } from "lucide-react";
import { api, errorMessage } from "../../lib/api";
import { formatBytes, formatDateTime } from "../../lib/format";
import type { EvidenceAttachment } from "../../lib/types";
import { toast } from "../../stores/toast";
import { Button, ConfirmDialog, ErrorBanner, InfoNote, Modal } from "../../components/ui";

const MAX_BYTES = 10 * 1024 * 1024;
const ACCEPT = ".png,.jpg,.jpeg,.webp,.txt,.log,.json,.csv,.pdf";

function isImage(item: EvidenceAttachment): boolean {
  return item.content_type.startsWith("image/");
}

function EvidenceThumb({
  projectId,
  item,
  onOpen,
}: {
  projectId: string;
  item: EvidenceAttachment;
  onOpen: (item: EvidenceAttachment) => void;
}) {
  const [url, setUrl] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!isImage(item)) return;
    let active = true;
    let objectUrl: string | null = null;
    api.evidences
      .blob(projectId, item.id)
      .then((blob) => {
        if (!active) return;
        objectUrl = URL.createObjectURL(blob);
        setUrl(objectUrl);
      })
      .catch(() => {
        if (active) setFailed(true);
      });
    return () => {
      active = false;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [projectId, item.id, item.content_type]);
  return (
    <button
      type="button"
      onClick={() => onOpen(item)}
      data-testid={`evidence-open-${item.id}`}
      className="flex h-12 w-12 shrink-0 items-center justify-center overflow-hidden rounded-lg border border-subtle bg-canvas text-muted transition-colors hover:border-primary/50"
      aria-label={`Xem bằng chứng ${item.filename}`}
    >
      {url ? (
        <img src={url} alt={item.filename} className="h-full w-full object-cover" />
      ) : isImage(item) && !failed ? (
        <ImageIcon className="h-4 w-4 animate-pulse" aria-hidden />
      ) : item.content_type === "application/pdf" ? (
        <FileText className="h-4 w-4" aria-hidden />
      ) : (
        <FileImage className="h-4 w-4" aria-hidden />
      )}
    </button>
  );
}

function EvidenceLightbox({
  projectId,
  item,
  onClose,
}: {
  projectId: string;
  item: EvidenceAttachment;
  onClose: () => void;
}) {
  const [url, setUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let active = true;
    let objectUrl: string | null = null;
    setLoading(true);
    setError(null);
    api.evidences
      .blob(projectId, item.id)
      .then((blob) => {
        if (!active) return;
        objectUrl = URL.createObjectURL(blob);
        setUrl(objectUrl);
        setLoading(false);
      })
      .catch((err) => {
        if (!active) return;
        setError(errorMessage(err));
        setLoading(false);
      });
    return () => {
      active = false;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [projectId, item.id]);
  const download = () => {
    if (!url) return;
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = item.filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  };
  return (
    <Modal
      open
      onClose={onClose}
      title={item.filename}
      subtitle={`${formatBytes(item.size_bytes)} · ${formatDateTime(item.created_at)} · SHA-256 ${item.sha256.slice(0, 16)}…`}
      size="xl"
      footer={
        <>
          <Button variant="secondary" onClick={download} disabled={!url}>
            Tải xuống
          </Button>
          <Button variant="primary" onClick={onClose} icon={<X className="h-4 w-4" />}>
            Đóng
          </Button>
        </>
      }
    >
      <div data-testid="evidence-lightbox" className="space-y-3">
        {loading ? <p className="py-8 text-center text-xs text-muted">Đang tải bằng chứng…</p> : null}
        {error ? <ErrorBanner message={error} /> : null}
        {url && isImage(item) ? (
          <img src={url} alt={item.filename} className="mx-auto max-h-[62vh] max-w-full rounded-lg border border-subtle object-contain" />
        ) : null}
        {url && !isImage(item) ? (
          <div className="rounded-lg border border-subtle bg-canvas/60 p-4 text-xs text-ink">
            <p className="font-medium">{item.filename}</p>
            <p className="mt-1 text-muted">Loại tệp: {item.content_type}. Bấm “Tải xuống” để mở bằng ứng dụng trên máy.</p>
          </div>
        ) : null}
      </div>
    </Modal>
  );
}

export function EvidencePanel({
  projectId,
  findingRefId,
  strideAssessmentId,
  initialEvidences,
  canWrite,
  finalized = false,
  title = "Bằng chứng đính kèm (ảnh / log)",
  onChanged,
}: {
  projectId: string;
  findingRefId?: string;
  strideAssessmentId?: string | null;
  initialEvidences?: EvidenceAttachment[];
  canWrite: boolean;
  finalized?: boolean;
  title?: string;
  onChanged?: () => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [items, setItems] = useState<EvidenceAttachment[]>(initialEvidences ?? []);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [viewing, setViewing] = useState<EvidenceAttachment | null>(null);
  const [deleting, setDeleting] = useState<EvidenceAttachment | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const readOnly = !canWrite || finalized;
  const hasTarget = Boolean(findingRefId || strideAssessmentId);

  const load = useCallback(async () => {
    if (!findingRefId && !strideAssessmentId) {
      setItems(initialEvidences ?? []);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await api.evidences.list(projectId, {
        finding_ref_id: findingRefId,
        stride_assessment_id: strideAssessmentId ?? undefined,
      });
      setItems(res.evidences);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [projectId, findingRefId, strideAssessmentId, initialEvidences]);

  useEffect(() => {
    void load();
  }, [load]);

  const pickFile = (candidate: File | null | undefined) => {
    if (!candidate) return;
    setError(null);
    if (candidate.size > MAX_BYTES) {
      setError("Tệp bằng chứng vượt quá giới hạn 10 MB.");
      setFile(null);
      return;
    }
    setFile(candidate);
  };

  const onDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragActive(false);
    if (readOnly) return;
    pickFile(event.dataTransfer.files?.[0]);
  };

  const upload = async () => {
    if (!file || !hasTarget || readOnly) return;
    setUploading(true);
    setError(null);
    try {
      const target = findingRefId
        ? { finding_ref_id: findingRefId }
        : { stride_assessment_id: strideAssessmentId ?? undefined };
      const created = await api.evidences.upload(projectId, file, target);
      toast.success("Đã tải bằng chứng", `${created.filename} · ${formatBytes(created.size_bytes)}`);
      setFile(null);
      if (inputRef.current) inputRef.current.value = "";
      await load();
      onChanged?.();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setUploading(false);
    }
  };

  const remove = async () => {
    if (!deleting) return;
    setDeleteBusy(true);
    try {
      await api.evidences.remove(projectId, deleting.id);
      toast.success("Đã xóa bằng chứng", deleting.filename);
      setDeleting(null);
      await load();
      onChanged?.();
    } catch (err) {
      toast.error("Không xóa được bằng chứng", errorMessage(err));
      setDeleting(null);
    } finally {
      setDeleteBusy(false);
    }
  };

  return (
    <section data-testid="evidence-panel">
      <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">
        <Paperclip className="h-3.5 w-3.5" aria-hidden />
        {title} ({items.length})
      </h3>
      {!hasTarget ? (
        <InfoNote>Lưu đánh giá thủ công trước để tạo bản ghi đánh giá STRIDE, sau đó mới có thể gắn bằng chứng đính kèm.</InfoNote>
      ) : (
        <div className="space-y-2.5">
          {readOnly ? (
            <InfoNote>{finalized ? "Dự án đã FINALIZED — bằng chứng chỉ đọc." : "Vai trò hiện tại chỉ được xem bằng chứng."}</InfoNote>
          ) : (
            <div
              data-testid="evidence-dropzone"
              onDragOver={(event) => {
                event.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={onDrop}
              className={[
                "rounded-lg border border-dashed px-3 py-3 transition-colors",
                dragActive ? "border-primary bg-primary/5" : "border-subtle bg-canvas/40",
              ].join(" ")}
            >
              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={inputRef}
                  type="file"
                  accept={ACCEPT}
                  data-testid="evidence-file-input"
                  className="sr-only"
                  onChange={(event) => pickFile(event.target.files?.[0])}
                />
                <Button variant="secondary" size="sm" icon={<Upload className="h-3.5 w-3.5" />} onClick={() => inputRef.current?.click()}>
                  Chọn tệp
                </Button>
                <span className="min-w-0 flex-1 truncate text-[11px] text-muted">
                  {file ? `${file.name} · ${formatBytes(file.size)}` : "PNG, JPG, WEBP, PDF, TXT, LOG, JSON, CSV — tối đa 10 MB"}
                </span>
                <Button
                  variant="primary"
                  size="sm"
                  loading={uploading}
                  disabled={!file}
                  onClick={() => void upload()}
                  data-testid="evidence-upload-button"
                >
                  Tải bằng chứng
                </Button>
              </div>
              <p className="mt-1.5 text-[10px] text-muted">Có thể kéo thả tệp vào khung này. Nội dung được kiểm tra magic bytes và lưu ngoài CSDL.</p>
            </div>
          )}
          {error ? <ErrorBanner message={error} /> : null}
          {loading && items.length === 0 ? (
            <p className="py-2 text-xs text-muted">Đang tải bằng chứng…</p>
          ) : items.length === 0 ? (
            <p className="rounded-lg border border-dashed border-subtle px-3 py-3 text-center text-[11px] text-muted">Chưa có bằng chứng đính kèm.</p>
          ) : (
            <ul className="space-y-1.5" data-testid="evidence-list">
              {items.map((item) => (
                <li
                  key={item.id}
                  data-testid={`evidence-item-${item.id}`}
                  className="flex items-center gap-2.5 rounded-lg border border-subtle bg-surface px-2.5 py-2"
                >
                  <EvidenceThumb projectId={projectId} item={item} onOpen={setViewing} />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-[12px] font-medium text-ink" title={item.filename}>
                      {item.filename}
                    </p>
                    <p className="mt-0.5 truncate text-[10px] text-muted">
                      {formatBytes(item.size_bytes)} · {formatDateTime(item.created_at)} · SHA-256 {item.sha256.slice(0, 12)}…
                    </p>
                  </div>
                  <Button variant="secondary" size="sm" onClick={() => setViewing(item)} data-testid={`evidence-view-${item.id}`}>
                    Xem
                  </Button>
                  {!readOnly ? (
                    <Button
                      variant="ghost"
                      size="sm"
                      icon={<Trash2 className="h-3.5 w-3.5" />}
                      onClick={() => setDeleting(item)}
                      data-testid={`evidence-delete-${item.id}`}
                      aria-label={`Xóa bằng chứng ${item.filename}`}
                    >
                      Xóa
                    </Button>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      {viewing ? <EvidenceLightbox projectId={projectId} item={viewing} onClose={() => setViewing(null)} /> : null}
      <ConfirmDialog
        open={Boolean(deleting)}
        onClose={() => (deleteBusy ? undefined : setDeleting(null))}
        onConfirm={() => void remove()}
        title="Xóa bằng chứng đính kèm?"
        message={<p>Tệp <strong>{deleting?.filename}</strong> sẽ bị xóa khỏi ổ đĩa và bản ghi bằng chứng sẽ bị xóa khỏi CSDL.</p>}
        confirmLabel="Xóa bằng chứng"
        danger
        busy={deleteBusy}
      />
    </section>
  );
}
