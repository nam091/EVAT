import { useCallback, useEffect, useMemo, useState } from "react";
import { CheckCircle2, Pencil, Plus, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";

import { Badge, Button, Card, CardBody } from "../components/ui";
import { apiFetch, errorMessage } from "../lib/api";
import { formatDateTime } from "../lib/format";
import type {
  CompensatingControlType,
  Finding,
  VerificationOut,
  VerificationSeverity,
  VerificationSourceDomain,
  VerificationStatus,
  VerificationSummary,
  VerificationUpsertPayload,
} from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";

const SOURCE_DOMAINS: VerificationSourceDomain[] = ["VA", "NETWORK", "AD", "CLOUD", "K8S"];
const STATUSES: VerificationStatus[] = [
  "UNVERIFIED",
  "CONFIRMED",
  "MITIGATED_BY_CONTROL",
  "FALSE_POSITIVE",
  "NOT_APPLICABLE",
];
const CONTROLS: CompensatingControlType[] = [
  "PERIMETER_FIREWALL",
  "WAF",
  "K8S_NETWORK_POLICY",
  "MTLS_AUTH",
  "INTERNAL_ONLY",
  "SEGMENTATION",
  "OTHER",
];
const SEVERITIES: VerificationSeverity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

const STATUS_LABELS: Record<VerificationStatus, string> = {
  UNVERIFIED: "Chưa xác minh",
  CONFIRMED: "Đã xác nhận",
  MITIGATED_BY_CONTROL: "Giảm thiểu bằng kiểm soát",
  FALSE_POSITIVE: "Dương tính giả",
  NOT_APPLICABLE: "Không áp dụng",
};

const SEVERITY_CLASSES: Record<string, string> = {
  CRITICAL: "border-danger bg-danger-tint text-danger",
  HIGH: "border-danger bg-danger-tint text-danger",
  MEDIUM: "border-subtle bg-canvas text-ink",
  LOW: "border-subtle bg-canvas text-muted",
  INFO: "border-subtle bg-canvas text-muted",
};

function severityTone(value: string) {
  return SEVERITY_CLASSES[value] ?? "border-subtle bg-canvas text-muted";
}

function emptySummary(): VerificationSummary {
  return {
    total: 0,
    by_status: {},
    by_source_domain: {},
    by_residual_severity: {},
    by_effective_exposure: {},
    lateral_movement_warnings: 0,
  };
}

export function VerificationsPage({ projectId }: { projectId: string }) {
  const me = useAuthStore((state) => state.me);
  const canWrite = me?.permissions.write_project_data === true;

  const [items, setItems] = useState<VerificationOut[]>([]);
  const [summary, setSummary] = useState<VerificationSummary>(emptySummary);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);

  const [sourceDomain, setSourceDomain] = useState<VerificationSourceDomain>("VA");
  const [findingRef, setFindingRef] = useState("");
  const [originalSeverity, setOriginalSeverity] = useState<VerificationSeverity>("HIGH");
  const [status, setStatus] = useState<VerificationStatus>("UNVERIFIED");
  const [control, setControl] = useState<CompensatingControlType | "">("");
  const [evidenceNote, setEvidenceNote] = useState("");
  const [evidenceRef, setEvidenceRef] = useState("");
  const [lateralRisk, setLateralRisk] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [list, sum] = await Promise.all([
        apiFetch<VerificationOut[]>(`/projects/${projectId}/verifications`),
        apiFetch<VerificationSummary>(`/projects/${projectId}/verifications/summary`),
      ]);
      setItems(list);
      setSummary(sum);
    } catch (err) {
      toast("error", "Không tải được dữ liệu xác minh", errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    let cancelled = false;
    apiFetch<Finding[]>(`/projects/${projectId}/findings`)
      .then((list) => {
        if (!cancelled) setFindings(list);
      })
      .catch(() => {
        if (!cancelled) setFindings([]);
      });
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  const vaFindings = useMemo(
    () => findings.filter((finding) => finding.jira_tag === "VA-CVE" || finding.jira_tag === "COMPLIANCE"),
    [findings],
  );

  const resetForm = () => {
    setEditingId(null);
    setSourceDomain("VA");
    setFindingRef("");
    setOriginalSeverity("HIGH");
    setStatus("UNVERIFIED");
    setControl("");
    setEvidenceNote("");
    setEvidenceRef("");
    setLateralRisk(false);
    setError(null);
  };

  const startEdit = (row: VerificationOut) => {
    setEditingId(row.id);
    setSourceDomain(row.source_domain);
    setFindingRef(row.finding_ref_id);
    setOriginalSeverity(row.original_severity);
    setStatus(row.verification_status);
    setControl(row.compensating_control_type ?? "");
    setEvidenceNote(row.evidence_note);
    setEvidenceRef(row.evidence_ref ?? "");
    setLateralRisk(false);
    setError(null);
  };

  const pickVaFinding = (findingId: string) => {
    setFindingRef(findingId);
    const finding = vaFindings.find((item) => item.finding_id === findingId);
    if (finding) {
      const upper = finding.severity.toUpperCase();
      if ((SEVERITIES as string[]).includes(upper)) {
        setOriginalSeverity(upper as VerificationSeverity);
      }
    }
  };

  const handleSubmit = async () => {
    const ref = findingRef.trim();
    if (!ref) {
      setError("Vui lòng nhập finding_ref_id hoặc chọn finding VA.");
      return;
    }
    if (status === "MITIGATED_BY_CONTROL" && !control) {
      setError("Giảm thiểu bằng kiểm soát bắt buộc chọn compensating_control_type.");
      return;
    }
    if ((status === "MITIGATED_BY_CONTROL" || status === "FALSE_POSITIVE") && !evidenceNote.trim()) {
      setError("Trạng thái này bắt buộc có evidence_note (bằng chứng xác minh).");
      return;
    }
    setSaving(true);
    setError(null);
    const payload: VerificationUpsertPayload = {
      source_domain: sourceDomain,
      finding_ref_id: ref,
      original_severity: originalSeverity,
      verification_status: status,
      compensating_control_type: control || null,
      evidence_note: evidenceNote.trim(),
      evidence_ref: evidenceRef.trim() || null,
      finding_context: lateralRisk ? { is_privileged_or_critical_lateral: true } : {},
    };
    try {
      if (editingId) {
        await apiFetch<VerificationOut>(`/projects/${projectId}/verifications/${editingId}`, {
          method: "PATCH",
          body: JSON.stringify(payload),
        });
        toast("success", "Đã cập nhật xác minh", `${sourceDomain} · ${ref}`);
      } else {
        const saved = await apiFetch<VerificationOut>(`/projects/${projectId}/verifications`, {
          method: "POST",
          body: JSON.stringify(payload),
        });
        toast(
          "success",
          "Đã ghi xác minh",
          `${saved.original_severity} → ${saved.residual_severity} · ${saved.effective_exposure}`,
        );
      }
      resetForm();
      await load();
    } catch (err) {
      const message = errorMessage(err);
      setError(message);
      toast("error", "Không lưu được xác minh", message);
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (row: VerificationOut) => {
    try {
      await apiFetch<void>(`/projects/${projectId}/verifications/${row.id}`, { method: "DELETE" });
      toast("success", "Đã xóa xác minh", `${row.source_domain} · ${row.finding_ref_id}`);
      if (editingId === row.id) resetForm();
      await load();
    } catch (err) {
      toast("error", "Không xóa được xác minh", errorMessage(err));
    }
  };

  return (
    <div className="space-y-4" data-testid="verifications-page">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-page-title font-semibold">
            <ShieldCheck size={20} strokeWidth={1.75} className="text-primary" /> Xác minh bằng chứng &amp; Rủi ro tồn dư
          </h1>
          <p className="mt-1 text-body text-muted">
            Overlay xác minh dùng chung cho VA, Network, AD, Cloud và K8S. Severity gốc được giữ nguyên; engine tất định tính residual severity và effective exposure.
          </p>
        </div>
        <Button size="sm" variant="secondary" icon={<RefreshCw size={14} strokeWidth={1.75} />} onClick={() => void load()} loading={loading}>
          Tải lại
        </Button>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4" data-testid="verification-summary">
        <Card>
          <CardBody>
            <p className="text-badge text-muted">Tổng overlay</p>
            <p className="mt-1 text-page-title font-semibold tabular-nums" data-testid="verification-summary-total">
              {summary.total}
            </p>
          </CardBody>
        </Card>
        <Card>
          <CardBody>
            <p className="text-badge text-muted">Đã xác nhận / giảm thiểu</p>
            <p className="mt-1 text-page-title font-semibold tabular-nums" data-testid="verification-summary-verified">
              {(summary.by_status.CONFIRMED ?? 0) + (summary.by_status.MITIGATED_BY_CONTROL ?? 0)}
            </p>
          </CardBody>
        </Card>
        <Card>
          <CardBody>
            <p className="text-badge text-muted">Dương tính giả / không áp dụng</p>
            <p className="mt-1 text-page-title font-semibold tabular-nums" data-testid="verification-summary-dismissed">
              {(summary.by_status.FALSE_POSITIVE ?? 0) + (summary.by_status.NOT_APPLICABLE ?? 0)}
            </p>
          </CardBody>
        </Card>
        <Card>
          <CardBody>
            <p className="text-badge text-muted">Cảnh báo lateral movement</p>
            <p className="mt-1 text-page-title font-semibold tabular-nums" data-testid="verification-summary-lateral">
              {summary.lateral_movement_warnings}
            </p>
          </CardBody>
        </Card>
      </div>

      {canWrite ? (
        <Card>
          <CardBody>
            <div className="mb-3 flex items-center justify-between gap-2">
              <h2 className="text-card-title font-semibold" data-testid="verification-form-title">
                {editingId ? "Sửa xác minh" : "Ghi xác minh mới"}
              </h2>
              {editingId ? (
                <Button size="sm" variant="ghost" onClick={resetForm}>
                  Hủy sửa
                </Button>
              ) : null}
            </div>
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3" data-testid="verification-form">
              <label className="block text-badge text-muted">
                <span className="font-semibold">source_domain</span>
                <select
                  data-testid="verification-source-domain"
                  value={sourceDomain}
                  onChange={(event) => setSourceDomain(event.target.value as VerificationSourceDomain)}
                  className="mt-1 block w-full rounded-md border border-subtle bg-surface px-2 py-1.5 text-body text-ink"
                >
                  {SOURCE_DOMAINS.map((domain) => (
                    <option key={domain} value={domain}>
                      {domain}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block text-badge text-muted">
                <span className="font-semibold">finding_ref_id</span>
                <input
                  data-testid="verification-finding-ref"
                  value={findingRef}
                  onChange={(event) => setFindingRef(event.target.value)}
                  placeholder="UUID / fingerprint / CVE / finding id"
                  className="mt-1 block w-full rounded-md border border-subtle bg-surface px-2 py-1.5 text-body text-ink"
                />
              </label>

              {sourceDomain === "VA" && vaFindings.length > 0 ? (
                <label className="block text-badge text-muted">
                  <span className="font-semibold">Chọn nhanh finding VA</span>
                  <select
                    data-testid="verification-va-finding-select"
                    value={vaFindings.some((finding) => finding.finding_id === findingRef) ? findingRef : ""}
                    onChange={(event) => pickVaFinding(event.target.value)}
                    className="mt-1 block w-full rounded-md border border-subtle bg-surface px-2 py-1.5 text-body text-ink"
                  >
                    <option value="">— Tự nhập finding_ref_id —</option>
                    {vaFindings.map((finding) => (
                      <option key={finding.finding_id} value={finding.finding_id}>
                        {finding.severity} · {finding.rule_id ?? finding.jira_tag} · {finding.title}
                      </option>
                    ))}
                  </select>
                </label>
              ) : null}

              <label className="block text-badge text-muted">
                <span className="font-semibold">original_severity</span>
                <select
                  data-testid="verification-original-severity"
                  value={originalSeverity}
                  onChange={(event) => setOriginalSeverity(event.target.value as VerificationSeverity)}
                  className="mt-1 block w-full rounded-md border border-subtle bg-surface px-2 py-1.5 text-body text-ink"
                >
                  {SEVERITIES.map((severity) => (
                    <option key={severity} value={severity}>
                      {severity}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block text-badge text-muted">
                <span className="font-semibold">verification_status</span>
                <select
                  data-testid="verification-status"
                  value={status}
                  onChange={(event) => setStatus(event.target.value as VerificationStatus)}
                  className="mt-1 block w-full rounded-md border border-subtle bg-surface px-2 py-1.5 text-body text-ink"
                >
                  {STATUSES.map((value) => (
                    <option key={value} value={value}>
                      {STATUS_LABELS[value]} ({value})
                    </option>
                  ))}
                </select>
              </label>

              <label className="block text-badge text-muted">
                <span className="font-semibold">compensating_control_type</span>
                <select
                  data-testid="verification-control"
                  value={control}
                  onChange={(event) => setControl(event.target.value as CompensatingControlType | "")}
                  className="mt-1 block w-full rounded-md border border-subtle bg-surface px-2 py-1.5 text-body text-ink"
                >
                  <option value="">— Không chọn —</option>
                  {CONTROLS.map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block text-badge text-muted md:col-span-2">
                <span className="font-semibold">evidence_note</span>
                <textarea
                  data-testid="verification-evidence-note"
                  value={evidenceNote}
                  onChange={(event) => setEvidenceNote(event.target.value)}
                  rows={2}
                  placeholder="Mô tả bằng chứng xác minh (bắt buộc với MITIGATED_BY_CONTROL và FALSE_POSITIVE)"
                  className="mt-1 block w-full rounded-md border border-subtle bg-surface px-2 py-1.5 text-body text-ink"
                />
              </label>

              <label className="block text-badge text-muted">
                <span className="font-semibold">evidence_ref</span>
                <input
                  data-testid="verification-evidence-ref"
                  value={evidenceRef}
                  onChange={(event) => setEvidenceRef(event.target.value)}
                  placeholder="Ticket / rule ID / audit log reference"
                  className="mt-1 block w-full rounded-md border border-subtle bg-surface px-2 py-1.5 text-body text-ink"
                />
              </label>

              <label className="flex items-start gap-2 text-badge text-muted md:col-span-2 xl:col-span-3">
                <input
                  type="checkbox"
                  data-testid="verification-lateral-context"
                  checked={lateralRisk}
                  onChange={(event) => setLateralRisk(event.target.checked)}
                  className="mt-0.5"
                />
                <span>
                  Dấu hiệu đặc quyền cao / khai thác nội bộ (privileged, any-any, dcsync, cleartext-secret, critical CVE) — bật để engine giữ cảnh báo lateral movement.
                </span>
              </label>
            </div>

            {error ? (
              <p className="mt-3 rounded-md border border-danger bg-danger-tint px-3 py-2 text-body text-danger" data-testid="verification-error">
                {error}
              </p>
            ) : null}

            <div className="mt-3 flex items-center gap-2">
              <Button
                variant="primary"
                size="sm"
                data-testid="verification-submit"
                loading={saving}
                onClick={() => void handleSubmit()}
                icon={editingId ? <Pencil size={14} strokeWidth={1.75} /> : <Plus size={14} strokeWidth={1.75} />}
              >
                {editingId ? "Lưu thay đổi" : "Lưu xác minh"}
              </Button>
              <span className="text-badge text-muted">
                Engine tự tính residual_severity, effective_exposure và lateral_movement_warning.
              </span>
            </div>
          </CardBody>
        </Card>
      ) : (
        <p className="rounded-md border border-subtle bg-surface px-3 py-2 text-body text-muted" data-testid="verification-readonly-note">
          Vai trò DEV_INFRA chỉ được xem overlay xác minh; ghi xác minh yêu cầu VA_LEAD hoặc VA_ENGINEER.
        </p>
      )}

      <Card>
        <CardBody>
          <h2 className="mb-2 text-card-title font-semibold">Danh sách overlay (3 lớp rủi ro)</h2>
          {loading ? (
            <p className="py-6 text-center text-body text-muted" data-testid="verifications-loading">
              Đang tải…
            </p>
          ) : items.length === 0 ? (
            <p className="py-6 text-center text-body text-muted" data-testid="verifications-empty">
              Chưa có overlay xác minh nào cho dự án này.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[900px] text-left text-body" data-testid="verifications-table">
                <thead>
                  <tr className="border-b border-subtle text-badge text-muted">
                    <th className="px-2 py-2 font-semibold">Nguồn / Finding</th>
                    <th className="px-2 py-2 font-semibold">Lớp 1 · Gốc</th>
                    <th className="px-2 py-2 font-semibold">Lớp 2 · Xác minh &amp; bằng chứng</th>
                    <th className="px-2 py-2 font-semibold">Lớp 3 · Tồn dư</th>
                    <th className="px-2 py-2 font-semibold">Người xác minh</th>
                    {canWrite ? <th className="px-2 py-2 font-semibold">Hành động</th> : null}
                  </tr>
                </thead>
                <tbody>
                  {items.map((row) => (
                    <tr key={row.id} className="border-b border-subtle align-top" data-testid={`verification-row-${row.id}`}>
                      <td className="px-2 py-2">
                        <Badge tone="neutral">{row.source_domain}</Badge>
                        <p className="mt-1 break-all font-mono text-badge text-ink">{row.finding_ref_id}</p>
                      </td>
                      <td className="px-2 py-2">
                        <span className={`inline-flex rounded-md border px-2 py-0.5 text-badge font-semibold ${severityTone(row.original_severity)}`}>
                          {row.original_severity}
                        </span>
                      </td>
                      <td className="px-2 py-2">
                        <p className="font-semibold" data-testid={`verification-status-${row.id}`}>
                          {row.verification_status}
                        </p>
                        {row.compensating_control_type ? (
                          <p className="mt-0.5 text-badge text-muted">Control: {row.compensating_control_type}</p>
                        ) : null}
                        {row.evidence_note ? <p className="mt-1 max-w-md break-words text-badge text-ink">{row.evidence_note}</p> : null}
                        {row.evidence_ref ? <p className="mt-0.5 break-all text-badge text-muted">Ref: {row.evidence_ref}</p> : null}
                      </td>
                      <td className="px-2 py-2">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 text-badge font-semibold ${severityTone(row.residual_severity)}`}
                          data-testid={`verification-residual-${row.id}`}
                        >
                          {row.residual_severity}
                        </span>
                        <p className="mt-1 text-badge text-muted">Exposure: {row.effective_exposure}</p>
                        {row.lateral_movement_warning ? (
                          <p className="mt-1 inline-flex items-center gap-1 rounded-md border border-danger bg-danger-tint px-1.5 py-0.5 text-badge font-semibold text-danger" data-testid={`verification-lateral-${row.id}`}>
                            ⚠ Lateral movement warning
                          </p>
                        ) : null}
                      </td>
                      <td className="px-2 py-2 text-badge text-muted">
                        <p className="text-ink">{row.verified_by ?? "—"}</p>
                        <p>{row.verified_at ? formatDateTime(row.verified_at) : "—"}</p>
                      </td>
                      {canWrite ? (
                        <td className="px-2 py-2">
                          <div className="flex items-center gap-1">
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid={`verification-edit-${row.id}`}
                              aria-label={`Sửa xác minh ${row.finding_ref_id}`}
                              icon={<Pencil size={13} strokeWidth={1.75} />}
                              onClick={() => startEdit(row)}
                            />
                            <Button
                              size="sm"
                              variant="danger"
                              data-testid={`verification-delete-${row.id}`}
                              aria-label={`Xóa xác minh ${row.finding_ref_id}`}
                              icon={<Trash2 size={13} strokeWidth={1.75} />}
                              onClick={() => void handleDelete(row)}
                            />
                          </div>
                        </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>

      <p className="flex items-center gap-1.5 text-badge text-muted">
        <CheckCircle2 size={13} strokeWidth={1.75} className="text-primary" />
        Overlay không sửa severity gốc; mọi thay đổi được ghi audit log.
      </p>
    </div>
  );
}
