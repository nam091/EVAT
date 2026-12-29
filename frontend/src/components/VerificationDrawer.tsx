import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import {
  CONTROL_LABELS,
  DOMAIN_LABELS,
  EXPOSURE_LABELS,
  SEVERITY_LABELS,
  STRIDE_LABELS,
  STRIDE_NAMES_VI,
  VERIFICATION_STATUS_LABELS,
  formatDateTime,
  severityLabel,
} from "../lib/format";
import type {
  CompensatingControl,
  Feedback,
  FindingView,
  Project,
  ResidualSeverity,
  VerificationStatus,
} from "../lib/types";
import { toast } from "../stores/toast";
import { EvidencePanel } from "../features/evidence";
import {
  Badge,
  Button,
  ConfirmDialog,
  Drawer,
  ErrorBanner,
  InfoNote,
  Select,
  SeverityBadge,
  VerificationBadge,
} from "./ui";

const STATUS_OPTIONS: { value: VerificationStatus; hint: string }[] = [
  { value: "CONFIRMED", hint: "Lỗ hổng tồn tại theo bằng chứng — giữ nguyên mức gốc." },
  { value: "MITIGATED_BY_CONTROL", hint: "Có kiểm soát bù thực tế — bắt buộc chọn loại kiểm soát." },
  { value: "FALSE_POSITIVE", hint: "Bằng chứng cho thấy đây không phải lỗ hổng thực." },
  { value: "NOT_APPLICABLE", hint: "Không áp dụng cho ngữ cảnh của tài sản." },
  { value: "UNVERIFIED", hint: "Chưa có kết luận — giữ nguyên mức gốc và chờ xác minh." },
];

const FLAG_LABELS: Record<string, string> = {
  critical_cve: "CVE nghiêm trọng",
  privileged: "privileged",
  host_network: "hostNetwork",
  host_pid: "hostPID",
  host_ipc: "hostIPC",
  host_path: "hostPath",
  any_any: "any-any",
  dcsync: "DCSync",
  cleartext_secret: "cleartext_secret",
  exposed_admin_port: "Cổng quản trị mở",
};

function flagEntries(flags: Record<string, unknown>): { key: string; label: string; value: string }[] {
  return Object.entries(flags || {})
    .filter(([, value]) => value !== false && value !== null && value !== undefined && value !== "")
    .map(([key, value]) => ({
      key,
      label: FLAG_LABELS[key] ?? key,
      value: value === true ? "" : String(value),
    }));
}

function EvidenceView({ evidence }: { evidence: Record<string, unknown> }) {
  const entries = Object.entries(evidence || {}).filter(([, value]) => value !== null && value !== undefined && value !== "");
  if (entries.length === 0) {
    return <p className="text-xs text-muted">Không có dữ liệu bằng chứng thô đi kèm phát hiện này.</p>;
  }
  return (
    <dl className="grid gap-1.5 rounded-lg border border-subtle bg-canvas/50 p-3 text-[11px]">
      {entries.map(([key, value]) => (
        <div key={key} className="grid grid-cols-[128px_1fr] gap-2">
          <dt className="truncate font-mono text-muted" title={key}>
            {key}
          </dt>
          <dd className="min-w-0 break-words font-mono text-ink">
            {typeof value === "object" ? JSON.stringify(value) : String(value)}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return <h3 className="mb-2 text-[11px] font-bold uppercase tracking-wider text-muted">{children}</h3>;
}

export function VerificationDrawer({
  project,
  finding,
  canWrite,
  onClose,
  onSaved,
}: {
  project: Project;
  finding: FindingView;
  canWrite: boolean;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const existing = finding.verification;
  const readOnly = !canWrite || project.status === "FINALIZED";
  const [status, setStatus] = useState<VerificationStatus>(existing?.status ?? "CONFIRMED");
  const [control, setControl] = useState<CompensatingControl | "">(existing?.compensating_control_type ?? "");
  const [note, setNote] = useState(existing?.evidence_note ?? "");
  const [preview, setPreview] = useState<{ residual_severity: ResidualSeverity; effective_exposure: string } | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    let cancelled = false;
    if (status === "MITIGATED_BY_CONTROL" && !control) {
      setPreview(null);
      setPreviewError("Chọn loại kiểm soát bù để xem tồn dư dự kiến.");
      return;
    }
    setPreviewError(null);
    setPreviewLoading(true);
    const timer = window.setTimeout(() => {
      api.findings
        .preview(project.id, {
          original_severity: finding.original_severity,
          status,
          compensating_control_type: status === "MITIGATED_BY_CONTROL" ? (control as CompensatingControl) : null,
          lateral_movement_warning: finding.lateral_movement_warning,
        })
        .then((res) => {
          if (!cancelled) {
            setPreview({ residual_severity: res.residual_severity as ResidualSeverity, effective_exposure: res.effective_exposure });
            setPreviewLoading(false);
          }
        })
        .catch((err) => {
          if (!cancelled) {
            setPreview(null);
            setPreviewError(errorMessage(err));
            setPreviewLoading(false);
          }
        });
    }, 160);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [project.id, finding.original_severity, finding.lateral_movement_warning, status, control]);

  const save = async () => {
    if (note.trim().length < 3) {
      setError("Bắt buộc nhập ghi chú bằng chứng (tối thiểu 3 ký tự).");
      return;
    }
    if (status === "MITIGATED_BY_CONTROL" && !control) {
      setError("Khi chọn MITIGATED_BY_CONTROL bắt buộc phải chỉ định loại kiểm soát bù.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const res = await api.findings.upsert(project.id, {
        finding_ref_id: finding.finding_ref_id,
        status,
        evidence_note: note.trim(),
        compensating_control_type: status === "MITIGATED_BY_CONTROL" ? (control as CompensatingControl) : null,
        original_severity: finding.original_severity,
      });
      setFeedback(res.feedback);
      setNote(res.verification.evidence_note);
      toast.success("Đã ghi nhận xác minh", res.feedback.message);
      await onSaved();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const remove = async () => {
    if (!existing) return;
    setDeleting(true);
    try {
      const res = await api.findings.remove(project.id, existing.id);
      toast.success("Đã xóa bản ghi xác minh", res.feedback.message);
      setConfirmDelete(false);
      await onSaved();
      onClose();
    } catch (err) {
      toast.error("Không xóa được xác minh", errorMessage(err));
      setConfirmDelete(false);
    } finally {
      setDeleting(false);
    }
  };

  const flags = flagEntries(finding.structured_flags);

  return (
    <>
      <Drawer
        open
        onClose={onClose}
        testId="verify-drawer"
        widthClass="w-full max-w-[540px]"
        title={finding.title}
        subtitle={
          <span className="flex flex-wrap items-center gap-1.5">
            <span className="font-medium text-ink">{finding.asset_name}</span>
            <span>·</span>
            <span>{DOMAIN_LABELS[finding.source_domain] ?? finding.source_domain}</span>
          </span>
        }
        footer={
          readOnly ? (
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] text-muted">
                {project.status === "FINALIZED" ? "Dự án đã FINALIZED — chỉ đọc." : "Vai trò của bạn chỉ được xem dữ liệu."}
              </span>
              <Button variant="secondary" onClick={onClose}>
                Đóng
              </Button>
            </div>
          ) : (
            <div className="flex items-center justify-between gap-2">
              <div>
                {existing ? (
                  <Button variant="danger" size="sm" icon={<Trash2 className="h-3.5 w-3.5" />} onClick={() => setConfirmDelete(true)} data-testid="verify-delete">
                    Xóa xác minh
                  </Button>
                ) : null}
              </div>
              <div className="flex items-center gap-2">
                <Button variant="secondary" onClick={onClose} disabled={saving}>
                  Đóng
                </Button>
                <Button variant="primary" loading={saving} icon={<ShieldCheck className="h-4 w-4" />} onClick={() => void save()} data-testid="verify-save">
                  {existing ? "Lưu xác minh" : "Ghi nhận xác minh"}
                </Button>
              </div>
            </div>
          )
        }
      >
        <div className="space-y-5">
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={finding.original_severity} />
            <VerificationBadge status={finding.verification_status} />
            {finding.cve ? <Badge tone="primary" className="font-mono">{finding.cve}</Badge> : null}
            <Badge tone="neutral" className="font-mono">{finding.vuln_id}</Badge>
            {finding.cvss_score !== null ? <Badge tone="neutral">CVSS {finding.cvss_score.toFixed(1)}</Badge> : null}
            {finding.port ? (
              <Badge tone="neutral" className="font-mono">
                {finding.protocol ? `${finding.protocol}/` : ""}
                {finding.port}
              </Badge>
            ) : null}
            {finding.lateral_movement_warning ? (
              <Badge tone="medium" title="Cờ cấu trúc cho phép di chuyển ngang — giới hạn hiệu lực kiểm soát bù">
                <ShieldAlert className="h-3 w-3" aria-hidden />
                Cảnh báo di chuyển ngang
              </Badge>
            ) : null}
          </div>

          {finding.description ? <p className="text-[13px] leading-relaxed text-ink/90">{finding.description}</p> : null}

          {finding.recommendation ? (
            <InfoNote tone="primary">
              <p className="font-semibold text-ink">Khuyến nghị</p>
              <p className="mt-1 whitespace-pre-line">{finding.recommendation}</p>
            </InfoNote>
          ) : null}

          {finding.required_evidence_hint ? (
            <InfoNote tone="warning">
              <p className="font-semibold text-ink">Bằng chứng cần thu thập</p>
              <p className="mt-1">{finding.required_evidence_hint}</p>
            </InfoNote>
          ) : null}

          <div>
            <SectionTitle>Nhãn STRIDE &amp; cờ cấu trúc</SectionTitle>
            <div className="flex flex-wrap items-center gap-1.5">
              {finding.stride_labels.length > 0 ? (
                finding.stride_labels.map((label) => (
                  <Badge key={label} tone="primary" title={`${STRIDE_LABELS[label]} — ${STRIDE_NAMES_VI[label]}`}>
                    {label} · {STRIDE_NAMES_VI[label] ?? STRIDE_LABELS[label]}
                  </Badge>
                ))
              ) : (
                <span className="text-[11px] text-muted">Chưa gán nhãn STRIDE cho phát hiện này.</span>
              )}
              {flags.map((flag) => (
                <Badge key={flag.key} tone="low" className="font-mono" title={flag.key}>
                  {flag.label}
                  {flag.value ? `: ${flag.value}` : ""}
                </Badge>
              ))}
            </div>
          </div>

          <div>
            <SectionTitle>Bằng chứng thô</SectionTitle>
            <EvidenceView evidence={finding.evidence} />
          </div>

          <div className="border-t border-subtle pt-4">
            <EvidencePanel
              projectId={project.id}
              findingRefId={finding.finding_ref_id}
              canWrite={!readOnly}
              finalized={project.status === "FINALIZED"}
              onChanged={() => void onSaved()}
            />
          </div>

          {existing ? (
            <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2.5 text-[11px] text-muted">
              <p>
                Xác minh gần nhất: <strong className="text-ink">{formatDateTime(existing.updated_at ?? existing.created_at)}</strong>
                {existing.compensating_control_type ? (
                  <>
                    {" "}
                    · Kiểm soát: <strong className="text-ink">{CONTROL_LABELS[existing.compensating_control_type]}</strong>
                  </>
                ) : null}
              </p>
              <p className="mt-1">
                Mức gốc từ CSDL: <strong className="text-ink">{severityLabel(existing.original_severity)}</strong> · Tồn dư:{" "}
                <strong className="text-ink">{existing.residual_severity === "NONE" ? "Đã xử lý" : severityLabel(existing.residual_severity)}</strong> · Phơi nhiễm hiệu lực:{" "}
                <strong className="text-ink">{EXPOSURE_LABELS[existing.effective_exposure]}</strong>
              </p>
            </div>
          ) : null}

          <div className="border-t border-subtle pt-4">
            <SectionTitle>{readOnly ? "Kết quả xác minh (chỉ đọc)" : "Ghi nhận xác minh"}</SectionTitle>

            {readOnly ? (
              existing ? (
                <div className="space-y-2 text-[13px]">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <VerificationBadge status={existing.status} />
                    <SeverityBadge severity={existing.residual_severity} />
                    <Badge tone="neutral">{EXPOSURE_LABELS[existing.effective_exposure]}</Badge>
                    {existing.compensating_control_type ? <Badge tone="neutral">{CONTROL_LABELS[existing.compensating_control_type]}</Badge> : null}
                  </div>
                  <div className="rounded-lg border border-subtle bg-canvas/50 p-3 text-xs leading-relaxed text-ink/90 whitespace-pre-wrap">{existing.evidence_note}</div>
                </div>
              ) : (
                <InfoNote>Phát hiện này chưa được xác minh. Cần kỹ sư VA hoặc trưởng nhóm VA ghi nhận bằng chứng.</InfoNote>
              )
            ) : (
              <div className="space-y-4">
                <fieldset>
                  <legend className="evat-label">Trạng thái xác minh</legend>
                  <div className="space-y-1.5">
                    {STATUS_OPTIONS.map((option) => {
                      const selected = status === option.value;
                      return (
                        <label
                          key={option.value}
                          data-testid={`verify-status-${option.value}`}
                          className={[
                            "flex cursor-pointer items-start gap-2.5 rounded-lg border px-3 py-2 transition-colors",
                            selected ? "border-primary bg-primary/5 ring-1 ring-primary/25" : "border-subtle bg-surface hover:border-primary/40",
                          ].join(" ")}
                        >
                          <input
                            type="radio"
                            name={`verify-status-${finding.finding_ref_id}`}
                            className="mt-0.5 h-3.5 w-3.5 accent-[var(--primary)]"
                            checked={selected}
                            onChange={() => setStatus(option.value)}
                          />
                          <span className="min-w-0">
                            <span className="block text-[13px] font-medium text-ink">{VERIFICATION_STATUS_LABELS[option.value]}</span>
                            <span className="mt-0.5 block text-[11px] leading-snug text-muted">{option.hint}</span>
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </fieldset>

                {status === "MITIGATED_BY_CONTROL" ? (
                  <div>
                    <label htmlFor="verify-control" className="evat-label">
                      Loại kiểm soát bù <span className="text-danger">*</span>
                    </label>
                    <Select
                      id="verify-control"
                      data-testid="verify-control"
                      value={control}
                      onChange={(e) => setControl(e.target.value as CompensatingControl | "")}
                    >
                      <option value="">— Chọn loại kiểm soát —</option>
                      {(Object.keys(CONTROL_LABELS) as CompensatingControl[]).map((key) => (
                        <option key={key} value={key}>
                          {CONTROL_LABELS[key]}
                        </option>
                      ))}
                    </Select>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-muted">
                      Phân vùng cách ly / K8s NetworkPolicy (kiểm soát mạnh): giảm tối đa 2 bậc, còn 1 bậc nếu có cảnh báo di chuyển ngang. Firewall vành đai, WAF, mTLS, INTERNAL_ONLY, Khác: giảm tối đa 1 bậc, không giảm nếu có cảnh báo di chuyển ngang.
                    </p>
                  </div>
                ) : null}

                {finding.lateral_movement_warning ? (
                  <InfoNote tone="warning" className="flex items-start gap-2">
                    <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warn" aria-hidden />
                    <span>
                      Phát hiện mang cờ cấu trúc cho phép di chuyển ngang (vd: CVE nghiêm trọng, privileged, hostNetwork, any-any, DCSync, bí mật dạng rõ). Cảnh báo này được giữ nguyên khi chỉnh sửa và làm giảm hiệu lực của kiểm soát bù.
                    </span>
                  </InfoNote>
                ) : null}

                <div>
                  <label htmlFor="verify-note" className="evat-label">
                    Ghi chú bằng chứng <span className="text-danger">*</span>
                  </label>
                  <textarea
                    id="verify-note"
                    data-testid="verify-note"
                    className="evat-input min-h-[92px] resize-y"
                    placeholder="Mô tả bằng chứng cụ thể: log, cấu hình, lệnh kiểm tra, người thực hiện, thời điểm…"
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    maxLength={4000}
                  />
                  <div className="mt-1 flex items-center justify-between text-[11px] text-muted">
                    <span>Tối thiểu 3 ký tự, bắt buộc cho mọi trạng thái.</span>
                    <span className="tabular-nums">{note.length}/4000</span>
                  </div>
                </div>

                <div className="rounded-lg border border-subtle bg-canvas/60 px-3 py-2.5" data-testid="verify-preview">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-muted">Tồn dư dự kiến</p>
                  {previewLoading ? (
                    <p className="mt-1.5 text-xs text-muted">Đang tính theo ma trận tồn dư…</p>
                  ) : preview ? (
                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                      <SeverityBadge severity={preview.residual_severity} />
                      <Badge tone="neutral">Phơi nhiễm: {EXPOSURE_LABELS[preview.effective_exposure as keyof typeof EXPOSURE_LABELS] ?? preview.effective_exposure}</Badge>
                      <span className="text-[11px] text-muted">
                        từ mức gốc {SEVERITY_LABELS[finding.original_severity]}
                        {finding.lateral_movement_warning ? " · có cảnh báo di chuyển ngang" : ""}
                      </span>
                    </div>
                  ) : previewError ? (
                    <p className="mt-1.5 text-xs text-warn">{previewError}</p>
                  ) : (
                    <p className="mt-1.5 text-xs text-muted">—</p>
                  )}
                </div>

                {error ? <ErrorBanner message={error} /> : null}

                {feedback ? (
                  <div
                    data-testid="verify-feedback"
                    className={[
                      "rounded-lg border px-3 py-3 text-xs leading-relaxed",
                      feedback.bypass_warning ? "border-warn/40 bg-warn/10" : "border-pass/35 bg-pass/5",
                    ].join(" ")}
                  >
                    <div className="flex items-start gap-2">
                      {feedback.bypass_warning ? (
                        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
                      ) : (
                        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-pass" aria-hidden />
                      )}
                      <div className="min-w-0">
                        <p className="font-semibold text-ink">{feedback.message}</p>
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          <Badge tone="neutral">Đường tấn công: {feedback.paths_before} → {feedback.paths_after}</Badge>
                          <Badge tone={feedback.eliminated_count > 0 ? "pass" : "neutral"}>Đã triệt tiêu {feedback.eliminated_count}</Badge>
                          {feedback.bypass_detected ? <Badge tone="high">Còn đường sống sót</Badge> : <Badge tone="pass">Không còn đường tấn công</Badge>}
                          {feedback.bypass_warning ? <Badge tone="medium">Nguy cơ đường vòng do di chuyển ngang</Badge> : null}
                        </div>
                        {feedback.new_path_hashes.length > 0 ? (
                          <p className="mt-2 text-[11px] text-warn">Xuất hiện {feedback.new_path_hashes.length} đường tấn công mới sau thay đổi.</p>
                        ) : null}
                      </div>
                    </div>
                  </div>
                ) : null}
              </div>
            )}
          </div>
        </div>
      </Drawer>

      <ConfirmDialog
        open={confirmDelete}
        onClose={() => (deleting ? undefined : setConfirmDelete(false))}
        onConfirm={() => void remove()}
        title="Xóa bản ghi xác minh?"
        message={
          <p>
            Phát hiện sẽ trở về trạng thái <strong>Chưa xác minh</strong> với mức gốc <strong>{severityLabel(finding.original_severity)}</strong>. Các đường tấn công sẽ được tính lại.
          </p>
        }
        confirmLabel="Xóa xác minh"
        danger
        busy={deleting}
      />
    </>
  );
}
