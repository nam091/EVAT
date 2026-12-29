import { useMemo, useState } from "react";
import { CheckSquare, Layers, ShieldCheck, X } from "lucide-react";
import { api, errorMessage } from "../../lib/api";
import { CONTROL_LABELS, VERIFICATION_STATUS_LABELS } from "../../lib/format";
import type { BulkVerificationResponse, CompensatingControl, FindingView, Project, VerificationStatus } from "../../lib/types";
import { toast } from "../../stores/toast";
import { Badge, Button, ErrorBanner, Modal, Select } from "../../components/ui";

const BULK_STATUSES: VerificationStatus[] = ["CONFIRMED", "MITIGATED_BY_CONTROL", "FALSE_POSITIVE", "NOT_APPLICABLE", "UNVERIFIED"];

export function BulkVerifyBar({
  project,
  selected,
  allFiltered,
  canWrite,
  onSelectRefs,
  onClear,
  onDone,
}: {
  project: Project;
  selected: FindingView[];
  allFiltered: FindingView[];
  canWrite: boolean;
  onSelectRefs: (refs: string[]) => void;
  onClear: () => void;
  onDone: () => Promise<void> | void;
}) {
  const [open, setOpen] = useState(false);
  const [status, setStatus] = useState<VerificationStatus>("CONFIRMED");
  const [control, setControl] = useState<CompensatingControl | "">("");
  const [note, setNote] = useState("");
  const [evidenceRef, setEvidenceRef] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<BulkVerificationResponse | null>(null);
  const finalized = project.status === "FINALIZED";
  const readOnly = !canWrite || finalized;

  const selectedCves = useMemo(() => {
    const values = new Set<string>();
    for (const finding of selected) {
      for (const token of String(finding.cve ?? "").split(",")) {
        const value = token.trim().toUpperCase();
        if (value) values.add(value);
      }
    }
    return Array.from(values);
  }, [selected]);

  const selectSameCve = () => {
    if (selectedCves.length === 0) return;
    const refs = new Set(selected.map((item) => item.finding_ref_id));
    for (const finding of allFiltered) {
      const cves = String(finding.cve ?? "")
        .split(",")
        .map((token) => token.trim().toUpperCase())
        .filter(Boolean);
      if (cves.some((cve) => selectedCves.includes(cve))) refs.add(finding.finding_ref_id);
    }
    onSelectRefs(Array.from(refs));
  };

  const resetModal = () => {
    setStatus("CONFIRMED");
    setControl("");
    setNote("");
    setEvidenceRef("");
    setError(null);
    setResult(null);
  };

  const closeModal = () => {
    if (saving) return;
    const completed = Boolean(result);
    setOpen(false);
    resetModal();
    if (completed) onClear();
  };

  const submit = async () => {
    if (readOnly) return;
    if (note.trim().length < 3) {
      setError("Bắt buộc nhập ghi chú bằng chứng (tối thiểu 3 ký tự) cho cả lô.");
      return;
    }
    if (status === "MITIGATED_BY_CONTROL" && !control) {
      setError("Khi chọn MITIGATED_BY_CONTROL bắt buộc phải chỉ định loại kiểm soát bù.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const res = await api.findings.bulk(project.id, {
        finding_ref_ids: selected.map((item) => item.finding_ref_id),
        status,
        evidence_note: note.trim(),
        compensating_control_type: status === "MITIGATED_BY_CONTROL" ? (control as CompensatingControl) : null,
        evidence_ref: evidenceRef.trim() || null,
      });
      setResult(res);
      toast.success(
        "Đã xác minh hàng loạt",
        `${res.total} phát hiện · tạo mới ${res.created_count} · cập nhật ${res.updated_count}`,
      );
      await onDone();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <div
        data-testid="bulk-verify-bar"
        className="fixed bottom-5 left-1/2 z-30 flex max-w-[calc(100vw-32px)] -translate-x-1/2 flex-wrap items-center gap-2 rounded-xl border border-subtle bg-surface px-3 py-2 shadow-2xl"
      >
        <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-ink">
          <CheckSquare className="h-3.5 w-3.5 text-primary" aria-hidden />
          Đã chọn {selected.length} phát hiện
        </span>
        {selectedCves.slice(0, 3).map((cve) => (
          <Badge key={cve} tone="primary" className="font-mono">
            {cve}
          </Badge>
        ))}
        {selectedCves.length > 0 && !readOnly ? (
          <Button variant="secondary" size="sm" icon={<Layers className="h-3.5 w-3.5" />} onClick={selectSameCve} data-testid="bulk-select-same-cve">
            Chọn tất cả cùng CVE
          </Button>
        ) : null}
        {!readOnly ? (
          <Button
            variant="primary"
            size="sm"
            icon={<ShieldCheck className="h-3.5 w-3.5" />}
            onClick={() => {
              resetModal();
              setOpen(true);
            }}
            data-testid="bulk-open-modal"
          >
            Xác minh hàng loạt
          </Button>
        ) : null}
        <Button variant="ghost" size="sm" icon={<X className="h-3.5 w-3.5" />} onClick={onClear} data-testid="bulk-clear">
          Bỏ chọn
        </Button>
      </div>

      <Modal
        open={open}
        onClose={closeModal}
        title={`Xác minh hàng loạt ${selected.length} phát hiện`}
        subtitle="Áp dụng cùng một trạng thái, ghi chú bằng chứng và kiểm soát bù cho toàn bộ phát hiện đã chọn (all-or-nothing)."
        size="lg"
        footer={
          result ? (
            <Button variant="primary" onClick={closeModal}>
              Đóng
            </Button>
          ) : (
            <>
              <Button variant="secondary" onClick={closeModal} disabled={saving}>
                Hủy
              </Button>
              <Button variant="primary" loading={saving} onClick={() => void submit()} data-testid="bulk-submit">
                Ghi nhận cho {selected.length} phát hiện
              </Button>
            </>
          )
        }
      >
        <div className="space-y-4" data-testid="bulk-modal">
          {result ? (
            <div className="space-y-3" data-testid="bulk-result">
              <div className="rounded-lg border border-pass/35 bg-pass/5 px-3 py-3 text-xs">
                <p className="font-semibold text-ink">{result.feedback.message}</p>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  <Badge tone="pass">Tổng {result.total}</Badge>
                  <Badge tone="neutral">Tạo mới {result.created_count}</Badge>
                  <Badge tone="neutral">Cập nhật {result.updated_count}</Badge>
                  <Badge tone="neutral">Đường tấn công {result.feedback.paths_before} → {result.feedback.paths_after}</Badge>
                  {result.feedback.bypass_warning ? <Badge tone="medium">Nguy cơ đường vòng</Badge> : null}
                </div>
              </div>
              <div className="max-h-[40vh] space-y-1.5 overflow-y-auto">
                {result.findings.map((finding) => (
                  <div key={finding.finding_ref_id} className="flex items-center justify-between gap-2 rounded-md border border-subtle bg-canvas/40 px-2.5 py-1.5 text-[11px]">
                    <span className="min-w-0 truncate text-ink" title={finding.title}>
                      {finding.title}
                    </span>
                    <Badge tone="neutral">{VERIFICATION_STATUS_LABELS[finding.verification_status]}</Badge>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <>
              <div className="rounded-lg border border-subtle bg-canvas/40 px-3 py-2">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">Phát hiện áp dụng ({selected.length})</p>
                <ul className="mt-1.5 max-h-[120px] space-y-1 overflow-y-auto text-[11px] text-ink/90">
                  {selected.slice(0, 40).map((finding) => (
                    <li key={finding.finding_ref_id} className="flex items-center gap-1.5">
                      <span className="font-mono text-[10px] text-muted">{finding.vuln_id}</span>
                      <span className="truncate">{finding.title}</span>
                    </li>
                  ))}
                </ul>
                {selected.length > 40 ? <p className="mt-1 text-[10px] text-muted">… và {selected.length - 40} phát hiện khác</p> : null}
              </div>
              {error ? <ErrorBanner message={error} /> : null}
              <div>
                <label htmlFor="bulk-status" className="evat-label">
                  Trạng thái xác minh <span className="text-danger">*</span>
                </label>
                <Select id="bulk-status" data-testid="bulk-status" value={status} onChange={(event) => setStatus(event.target.value as VerificationStatus)}>
                  {BULK_STATUSES.map((item) => (
                    <option key={item} value={item}>
                      {VERIFICATION_STATUS_LABELS[item]}
                    </option>
                  ))}
                </Select>
              </div>
              {status === "MITIGATED_BY_CONTROL" ? (
                <div>
                  <label htmlFor="bulk-control" className="evat-label">
                    Loại kiểm soát bù <span className="text-danger">*</span>
                  </label>
                  <Select
                    id="bulk-control"
                    data-testid="bulk-control"
                    value={control}
                    onChange={(event) => setControl(event.target.value as CompensatingControl | "")}
                  >
                    <option value="">— Chọn loại kiểm soát —</option>
                    {(Object.keys(CONTROL_LABELS) as CompensatingControl[]).map((key) => (
                      <option key={key} value={key}>
                        {CONTROL_LABELS[key]}
                      </option>
                    ))}
                  </Select>
                </div>
              ) : null}
              <div>
                <label htmlFor="bulk-note" className="evat-label">
                  Ghi chú bằng chứng chung <span className="text-danger">*</span>
                </label>
                <textarea
                  id="bulk-note"
                  data-testid="bulk-note"
                  className="evat-input min-h-[84px] resize-y"
                  placeholder="Mô tả bằng chứng áp dụng cho cả lô (tối thiểu 3 ký tự)…"
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                  maxLength={4000}
                />
              </div>
              <div>
                <label htmlFor="bulk-evidence-ref" className="evat-label">
                  Mã tham chiếu bằng chứng (tùy chọn)
                </label>
                <input
                  id="bulk-evidence-ref"
                  data-testid="bulk-evidence-ref"
                  className="evat-input"
                  placeholder="vd: ticket, đường dẫn biên bản, mã bằng chứng…"
                  value={evidenceRef}
                  onChange={(event) => setEvidenceRef(event.target.value)}
                  maxLength={200}
                />
              </div>
            </>
          )}
        </div>
      </Modal>
    </>
  );
}
