import { forwardRef, useCallback, useEffect, useImperativeHandle, useState } from "react";
import { Lock, ShieldCheck, Sparkles } from "lucide-react";

import { SeverityBadge } from "../components/SeverityBadge";
import { Badge, Button, Card, CardBody, CardHeader, DataTable, Drawer, Modal, MoreMenu, type Column } from "../components/ui";
import { ApiError, apiFetch, errorMessage } from "../lib/api";
import { formatDateTime, shortHash } from "../lib/format";
import type {
  AiAcceptResponse,
  AiAnalyzeResponse,
  AiDismissResponse,
  AiGuardrailViolation,
  AiPreviewResponse,
  AiProposal,
} from "../lib/types";
import { useProjectStore } from "../stores/project";
import { toast } from "../stores/toast";

const STATUS_TONE: Record<AiProposal["status"], "medium" | "pass" | "neutral"> = {
  PENDING_REVIEW: "medium",
  ACCEPTED: "pass",
  DISMISSED: "neutral",
};

const STATUS_LABEL: Record<AiProposal["status"], string> = {
  PENDING_REVIEW: "Chờ duyệt",
  ACCEPTED: "Đã chấp nhận",
  DISMISSED: "Đã bỏ qua",
};

function guardrailViolations(error: unknown): AiGuardrailViolation[] | null {
  if (!(error instanceof ApiError) || error.status !== 422) return null;
  const detail = error.detail as { code?: string; violations?: AiGuardrailViolation[] } | null;
  if (!detail || detail.code !== "guardrail_violation" || !Array.isArray(detail.violations)) return null;
  return detail.violations;
}

export interface AiAdvisoryPanelHandle {
  openPreview: () => void;
  reload: () => Promise<void>;
}

export const AiAdvisoryPanel = forwardRef<
  AiAdvisoryPanelHandle,
  { projectId: string; onCounts?: (pending: number) => void }
>(function AiAdvisoryPanel({ projectId, onCounts }, ref) {
  const project = useProjectStore((state) => state.projects.find((p) => p.project_id === projectId));
  const aiPolicy = project?.ai_policy ?? "DISABLED";
  const aiEnabled = aiPolicy === "CLOUD_ZDR";

  const [proposals, setProposals] = useState<AiProposal[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  const [previewOpen, setPreviewOpen] = useState(false);
  const [preview, setPreview] = useState<AiPreviewResponse | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [violations, setViolations] = useState<AiGuardrailViolation[] | null>(null);
  const [analyzing, setAnalyzing] = useState(false);

  const [detail, setDetail] = useState<AiProposal | null>(null);
  const [dismissTarget, setDismissTarget] = useState<AiProposal | null>(null);
  const [dismissReason, setDismissReason] = useState("");
  const [dismissing, setDismissing] = useState(false);

  const reportPending = useCallback(
    (list: AiProposal[]) => {
      onCounts?.(list.filter((p) => p.status === "PENDING_REVIEW").length);
    },
    [onCounts],
  );

  const loadProposals = useCallback(async () => {
    if (!aiEnabled) {
      setProposals([]);
      setLoading(false);
      reportPending([]);
      return;
    }
    setLoading(true);
    try {
      const list = await apiFetch<AiProposal[]>(`/projects/${projectId}/ai/proposals`);
      setProposals(list);
      reportPending(list);
      setDetail((current) => (current ? list.find((p) => p.proposal_id === current.proposal_id) ?? null : null));
    } catch (err) {
      toast("error", "Không tải được đề xuất AI", errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [projectId, aiEnabled, reportPending]);

  useEffect(() => {
    void loadProposals();
  }, [loadProposals]);

  const fetchPreview = useCallback(async () => {
    setPreviewLoading(true);
    setPreviewError(null);
    setViolations(null);
    setPreview(null);
    try {
      const result = await apiFetch<AiPreviewResponse>(`/projects/${projectId}/ai/preview`, { method: "POST" });
      setPreview(result);
    } catch (err) {
      const blocked = guardrailViolations(err);
      if (blocked) {
        setViolations(blocked);
        setPreviewError("Guardrail chặn payload — không có dữ liệu nào được gửi tới Cloud AI.");
      } else {
        setPreviewError(errorMessage(err));
      }
    } finally {
      setPreviewLoading(false);
    }
  }, [projectId]);

  const openPreview = useCallback(() => {
    if (!aiEnabled) return;
    setPreviewOpen(true);
    void fetchPreview();
  }, [aiEnabled, fetchPreview]);

  useImperativeHandle(ref, () => ({ openPreview, reload: loadProposals }), [openPreview, loadProposals]);

  const handleAnalyze = async () => {
    if (!preview || !preview.guardrail.ok) return;
    setAnalyzing(true);
    try {
      const result = await apiFetch<AiAnalyzeResponse>(`/projects/${projectId}/ai/analyze`, {
        method: "POST",
        body: JSON.stringify({ confirm_token: preview.confirm_token }),
      });
      toast(
        "success",
        "Phân tích Cloud AI hoàn tất",
        `${result.grounded_count}/${result.proposed_count} đề xuất hợp lệ · ${result.dropped_count} bị loại`,
      );
      setPreviewOpen(false);
      setPreview(null);
      await loadProposals();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        toast("error", "Payload đã thay đổi", "Dữ liệu dự án thay đổi sau preview — đang tạo lại Pre-flight Preview.");
        await fetchPreview();
      } else {
        const blocked = guardrailViolations(err);
        if (blocked) {
          setViolations(blocked);
          setPreviewError("Guardrail chặn payload — không có dữ liệu nào được gửi tới Cloud AI.");
        } else {
          toast("error", "Phân tích Cloud AI thất bại", errorMessage(err));
        }
      }
    } finally {
      setAnalyzing(false);
    }
  };

  const handleAccept = async (proposal: AiProposal) => {
    setBusyId(proposal.proposal_id);
    try {
      const result = await apiFetch<AiAcceptResponse>(`/projects/${projectId}/ai/proposals/${proposal.proposal_id}/accept`, {
        method: "POST",
      });
      toast(
        "success",
        result.finding_created ? "Đã tạo finding TM-Design" : "Đã liên kết finding TM-Design hiện có",
        `${result.finding.rule_id} · ${result.finding.target_key} · fingerprint ${shortHash(result.finding.fingerprint, 16)}`,
      );
      const next = proposals.map((p) => (p.proposal_id === result.proposal.proposal_id ? result.proposal : p));
      setProposals(next);
      reportPending(next);
      setDetail((current) => (current && current.proposal_id === result.proposal.proposal_id ? result.proposal : current));
    } catch (err) {
      toast("error", "Không thể chấp nhận đề xuất", errorMessage(err));
      await loadProposals();
    } finally {
      setBusyId(null);
    }
  };

  const openDismiss = (proposal: AiProposal) => {
    setDismissTarget(proposal);
    setDismissReason("");
  };

  const handleDismiss = async () => {
    if (!dismissTarget) return;
    const reason = dismissReason.trim();
    if (!reason) return;
    setDismissing(true);
    try {
      const result = await apiFetch<AiDismissResponse>(
        `/projects/${projectId}/ai/proposals/${dismissTarget.proposal_id}/dismiss`,
        { method: "POST", body: JSON.stringify({ reason }) },
      );
      toast("success", "Đã bỏ qua đề xuất (False Positive)", result.proposal.title);
      const next = proposals.map((p) => (p.proposal_id === result.proposal.proposal_id ? result.proposal : p));
      setProposals(next);
      reportPending(next);
      setDetail((current) => (current && current.proposal_id === result.proposal.proposal_id ? result.proposal : current));
      setDismissTarget(null);
      setDismissReason("");
    } catch (err) {
      toast("error", "Không thể bỏ qua đề xuất", errorMessage(err));
      await loadProposals();
    } finally {
      setDismissing(false);
    }
  };

  const columns: Column<AiProposal>[] = [
    {
      key: "advisory",
      header: "Nguồn",
      className: "whitespace-nowrap",
      render: () => <Badge tone="advisory">AI ADVISORY</Badge>,
    },
    {
      key: "title",
      header: "Đề xuất",
      render: (row) => (
        <div className="min-w-56">
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={row.severity} />
            <p className="font-medium">{row.title}</p>
          </div>
          <p className="mt-0.5 font-mono text-[11px] text-muted">
            {row.target_kind} · {row.target_id} · {row.evidence_flag}
          </p>
        </div>
      ),
    },
    {
      key: "status",
      header: "Trạng thái",
      className: "whitespace-nowrap",
      render: (row) => (
        <div className="flex flex-col gap-1">
          <Badge tone={STATUS_TONE[row.status]}>{STATUS_LABEL[row.status]}</Badge>
          {row.finding_id ? <span className="font-mono text-[11px] text-muted">finding {shortHash(row.finding_id, 8)}</span> : null}
        </div>
      ),
    },
    {
      key: "actions",
      header: "",
      className: "whitespace-nowrap",
      render: (row) =>
        row.status === "PENDING_REVIEW" ? (
          <div className="flex items-center gap-1.5" onClick={(event) => event.stopPropagation()}>
            <Button
              size="sm"
              variant="primary"
              data-testid="ai-accept"
              loading={busyId === row.proposal_id}
              onClick={() => void handleAccept(row)}
            >
              Chấp nhận
            </Button>
            <MoreMenu
              testId={`ai-row-more-${shortHash(row.proposal_id, 8)}`}
              panelTestId={`ai-row-more-panel-${shortHash(row.proposal_id, 8)}`}
              items={[
                {
                  key: "dismiss",
                  label: "Bỏ qua (False Positive)",
                  testId: "ai-dismiss",
                  disabled: busyId === row.proposal_id,
                  onClick: () => openDismiss(row),
                },
              ]}
            />
          </div>
        ) : (
          <span className="text-badge text-muted">{row.reviewed_by ?? "—"}</span>
        ),
    },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <span data-testid="ai-policy-badge">
          <Badge tone={aiEnabled ? "advisory" : "neutral"} title="Chính sách AI của dự án">
            {aiEnabled ? <Sparkles size={12} strokeWidth={1.75} /> : <Lock size={12} strokeWidth={1.75} />}
            ai_policy: {aiPolicy}
          </Badge>
        </span>
      </div>

      {!aiEnabled ? (
        <Card>
          <CardBody>
            <div className="flex items-center gap-2 text-body" data-testid="ai-policy-locked">
              <Lock size={16} strokeWidth={1.75} className="shrink-0 text-muted" />
              <span>AI đang tắt theo chính sách dự án (ai_policy = DISABLED).</span>
            </div>
          </CardBody>
        </Card>
      ) : (
        <Card>
          <CardHeader title="Đề xuất AI" actions={<Badge tone="advisory">AI ADVISORY</Badge>} />
          <CardBody className="p-0">
            <DataTable
              columns={columns}
              rows={proposals}
              rowKey={(row) => row.proposal_id}
              loading={loading}
              onRowClick={(row) => setDetail(row)}
              empty="Chưa có đề xuất AI nào"
            />
          </CardBody>
        </Card>
      )}

      <Drawer
        open={previewOpen}
        onClose={() => setPreviewOpen(false)}
        title="Pre-flight AI Preview"
        width="xl"
        footer={
          <>
            <Button onClick={() => setPreviewOpen(false)}>Hủy</Button>
            <Button
              variant="primary"
              data-testid="ai-analyze"
              loading={analyzing}
              disabled={!aiEnabled || !preview || !preview.guardrail.ok || previewLoading}
              onClick={() => void handleAnalyze()}
              icon={<ShieldCheck size={14} strokeWidth={1.75} />}
            >
              Xác nhận &amp; Phân tích (Cloud AI)
            </Button>
          </>
        }
      >
        <div className="space-y-4" data-testid="ai-preview-drawer">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={aiEnabled ? "advisory" : "neutral"}>
              {aiEnabled ? <Sparkles size={12} strokeWidth={1.75} /> : <Lock size={12} strokeWidth={1.75} />}
              ai_policy: {aiPolicy}
            </Badge>
            {preview ? <Badge tone="pass">guardrail: PASS</Badge> : null}
            {preview ? (
              <Badge tone="neutral">
                {preview.counts.nodes} nodes · {preview.counts.flows} flows
              </Badge>
            ) : null}
          </div>

          {!aiEnabled ? (
            <div className="rounded-md border border-subtle bg-canvas p-3 text-body text-muted" data-testid="ai-preview-locked">
              AI đang tắt theo chính sách dự án (ai_policy = DISABLED).
            </div>
          ) : previewLoading ? (
            <p className="text-body text-muted">Đang tạo Pre-flight Preview…</p>
          ) : previewError ? (
            <div className="space-y-2 rounded-md border border-subtle bg-canvas p-3" data-testid="ai-preview-error">
              <p className="text-body font-medium text-high">{previewError}</p>
              {violations ? (
                <ul className="space-y-1">
                  {violations.map((violation, index) => (
                    <li key={`${violation.rule}-${violation.field}-${index}`} className="flex flex-wrap items-center gap-2 text-body">
                      <Badge tone="critical">{violation.rule}</Badge>
                      <span className="font-mono text-[11px] text-muted">{violation.field}</span>
                      <span className="font-mono text-[11px]">{violation.preview}</span>
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : preview ? (
            <>
              <div>
                <p className="text-badge font-semibold uppercase tracking-wide text-muted">payload_sha256</p>
                <p className="mt-0.5 break-all font-mono text-[11px]" data-testid="ai-payload-sha256">
                  {preview.payload_sha256}
                </p>
              </div>

              <div>
                <p className="text-badge font-semibold uppercase tracking-wide text-muted">Guardrail result</p>
                <div className="mt-1 flex flex-wrap items-center gap-1.5" data-testid="ai-guardrail-result">
                  <Badge tone="pass">PASS</Badge>
                  {preview.guardrail.checks.map((check) => (
                    <Badge key={check} tone="neutral">
                      {check}
                    </Badge>
                  ))}
                </div>
              </div>

              <div>
                <p className="text-badge font-semibold uppercase tracking-wide text-muted">Payload gửi Cloud AI</p>
                <pre
                  data-testid="ai-preview-json"
                  className="mt-1 max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-md border border-subtle bg-canvas p-3 font-mono text-[12px]"
                >
                  {JSON.stringify(preview.payload, null, 2)}
                </pre>
              </div>
            </>
          ) : null}
        </div>
      </Drawer>

      <Drawer
        open={detail !== null}
        onClose={() => setDetail(null)}
        title={detail ? detail.title : "Đề xuất AI"}
        width="lg"
        footer={
          detail && detail.status === "PENDING_REVIEW" ? (
            <>
              <Button variant="secondary" onClick={() => openDismiss(detail)}>
                Bỏ qua
              </Button>
              <Button variant="primary" loading={busyId === detail.proposal_id} onClick={() => void handleAccept(detail)}>
                Chấp nhận (tạo TM-Design)
              </Button>
            </>
          ) : (
            <Button onClick={() => setDetail(null)}>Đóng</Button>
          )
        }
      >
        {detail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="advisory">AI ADVISORY</Badge>
              <SeverityBadge severity={detail.severity} />
              <Badge tone={STATUS_TONE[detail.status]}>{STATUS_LABEL[detail.status]}</Badge>
              <Badge tone="neutral">{detail.target_kind}</Badge>
            </div>
            <dl className="grid grid-cols-1 gap-2 text-body sm:grid-cols-2">
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Target</dt>
                <dd className="break-all font-mono text-[12px]">{detail.target_id}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Evidence flag</dt>
                <dd className="break-all font-mono text-[12px]">{detail.evidence_flag}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Model</dt>
                <dd className="font-mono text-[12px]">{detail.model ?? "—"}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">payload_sha256</dt>
                <dd className="break-all font-mono text-[11px]">{detail.payload_sha256}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Tạo bởi</dt>
                <dd className="font-mono text-[12px]">{detail.created_by}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Tạo lúc</dt>
                <dd>{formatDateTime(detail.created_at)}</dd>
              </div>
              {detail.reviewed_by ? (
                <div>
                  <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Người duyệt</dt>
                  <dd className="font-mono text-[12px]">
                    {detail.reviewed_by} · {formatDateTime(detail.reviewed_at)}
                  </dd>
                </div>
              ) : null}
              {detail.finding_id ? (
                <div>
                  <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Finding TM-Design</dt>
                  <dd className="break-all font-mono text-[11px]">{detail.finding_id}</dd>
                </div>
              ) : null}
            </dl>
            <div>
              <p className="text-badge font-semibold uppercase tracking-wide text-muted">Rationale</p>
              <p className="mt-1 whitespace-pre-wrap rounded-md border border-subtle bg-canvas p-2 text-body">{detail.rationale}</p>
            </div>
            <div>
              <p className="text-badge font-semibold uppercase tracking-wide text-muted">Recommendation</p>
              <p className="mt-1 whitespace-pre-wrap rounded-md border border-subtle bg-canvas p-2 text-body">{detail.recommendation}</p>
            </div>
            {detail.dismiss_reason ? (
              <div>
                <p className="text-badge font-semibold uppercase tracking-wide text-muted">Lý do bỏ qua (False Positive)</p>
                <p className="mt-1 whitespace-pre-wrap rounded-md border border-subtle bg-canvas p-2 text-body">{detail.dismiss_reason}</p>
              </div>
            ) : null}
          </div>
        ) : null}
      </Drawer>

      <Modal
        open={dismissTarget !== null}
        onClose={() => setDismissTarget(null)}
        title="Bỏ qua đề xuất AI (False Positive)"
        size="md"
        footer={
          <>
            <Button onClick={() => setDismissTarget(null)}>Hủy</Button>
            <Button
              variant="danger"
              data-testid="ai-dismiss-confirm"
              loading={dismissing}
              disabled={dismissReason.trim().length === 0}
              onClick={() => void handleDismiss()}
            >
              Bỏ qua (False Positive)
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <p className="text-body">
            Đề xuất: <span className="font-medium">{dismissTarget?.title}</span>
          </p>
          <label className="flex flex-col gap-1 text-body">
            <span className="text-badge font-semibold uppercase tracking-wide text-muted">Lý do (bắt buộc)</span>
            <textarea
              data-testid="ai-dismiss-reason"
              value={dismissReason}
              onChange={(event) => setDismissReason(event.target.value)}
              rows={3}
              placeholder="Ví dụ: False positive — kiểm soát bù đã được xác minh…"
              className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            />
          </label>
        </div>
      </Modal>
    </div>
  );
});
