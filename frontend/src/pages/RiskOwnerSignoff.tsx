import { useCallback, useEffect, useState } from "react";
import { Copy, FileSignature, Plus, RefreshCw, ShieldCheck } from "lucide-react";

import { JsonBlock } from "../components/JsonBlock";
import { Badge, Button, Card, CardBody, DataTable, Modal, MoreMenu, Select, type Column } from "../components/ui";
import { apiFetch, errorMessage } from "../lib/api";
import { formatDateTime, shortHash } from "../lib/format";
import type { Finding, Snapshot, SnapshotDetail } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";

export function RiskOwnerSignoff({ projectId }: { projectId: string }) {
  const me = useAuthStore((state) => state.me);
  const canApprove = me?.permissions.approve_risk_acceptance === true;
  const [findings, setFindings] = useState<Finding[]>([]);
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [loading, setLoading] = useState(true);
  const [approveOpen, setApproveOpen] = useState(false);
  const [selectedFindingId, setSelectedFindingId] = useState("");
  const [externalApprover, setExternalApprover] = useState("");
  const [approvalReference, setApprovalReference] = useState("");
  const [reviewDate, setReviewDate] = useState("");
  const [justification, setJustification] = useState("");
  const [approving, setApproving] = useState(false);
  const [detail, setDetail] = useState<SnapshotDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [findingList, snapshotList] = await Promise.all([
        apiFetch<Finding[]>(`/projects/${projectId}/findings`),
        apiFetch<Snapshot[]>(`/projects/${projectId}/snapshots`),
      ]);
      setFindings(findingList);
      setSnapshots(snapshotList);
      setSelectedFindingId((current) => current || findingList.find((f) => f.status !== "OBSOLETE")?.finding_id || "");
    } catch (err) {
      toast("error", "Không tải được dữ liệu Risk Acceptance", errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void load();
  }, [load]);

  const openApprove = () => {
    setApproveOpen(true);
    setExternalApprover("");
    setApprovalReference("");
    setReviewDate("");
    setJustification("");
  };

  const handleApprove = async () => {
    if (!selectedFindingId) {
      toast("error", "Chưa chọn finding", "Chọn finding cần phê duyệt.");
      return;
    }
    if (!externalApprover.trim()) {
      toast("error", "Thiếu người phê duyệt", "Nhập Người phê duyệt.");
      return;
    }
    if (!approvalReference.trim()) {
      toast("error", "Thiếu chứng từ", "Nhập Chứng từ xác nhận.");
      return;
    }
    if (!reviewDate) {
      toast("error", "Thiếu ngày rà soát", "Chọn Ngày rà soát lại.");
      return;
    }
    if (justification.trim().length < 10) {
      toast("error", "Lý do quá ngắn", "Nhập Lý do chấp nhận tối thiểu 10 ký tự.");
      return;
    }
    setApproving(true);
    try {
      const snapshot = await apiFetch<Snapshot>(`/projects/${projectId}/findings/${selectedFindingId}/risk-acceptance`, {
        method: "POST",
        body: JSON.stringify({
          review_date: reviewDate,
          external_approver_name: externalApprover.trim(),
          approval_reference: approvalReference.trim(),
          justification: justification.trim(),
        }),
      });
      toast(
        "success",
        "Đã phê duyệt Risk Acceptance",
        `Snapshot ${shortHash(snapshot.snapshot_id, 8)} đã được tạo`,
      );
      setApproveOpen(false);
      await load();
    } catch (err) {
      toast("error", "Không phê duyệt được", errorMessage(err));
    } finally {
      setApproving(false);
    }
  };

  const openDetail = async (snapshotId: string) => {
    setDetailLoading(true);
    try {
      const data = await apiFetch<SnapshotDetail>(`/projects/${projectId}/snapshots/${snapshotId}`);
      setDetail(data);
    } catch (err) {
      toast("error", "Không tải được snapshot", errorMessage(err));
    } finally {
      setDetailLoading(false);
    }
  };

  const copySnapshotId = async (snapshotId: string) => {
    try {
      await navigator.clipboard.writeText(snapshotId);
      toast("success", "Đã copy mã Snapshot", shortHash(snapshotId, 8));
    } catch {
      toast("error", "Không copy được", "Trình duyệt chặn clipboard.");
    }
  };

  const snapshotColumns: Column<Snapshot>[] = [
    {
      key: "snapshot_id",
      header: "Mã Snapshot",
      className: "whitespace-nowrap",
      render: (row) => <span className="whitespace-nowrap font-mono text-[12px]">{shortHash(row.snapshot_id, 8)}</span>,
    },
    {
      key: "finding_id",
      header: "Finding",
      className: "whitespace-nowrap",
      render: (row) => <span className="whitespace-nowrap font-mono text-[12px]">{shortHash(row.finding_id, 8)}</span>,
    },
    {
      key: "external_approver_name",
      header: "Người phê duyệt",
      className: "whitespace-nowrap",
      render: (row) => <span className="whitespace-nowrap">{row.external_approver_name ?? "—"}</span>,
    },
    {
      key: "approval_reference",
      header: "Chứng từ",
      render: (row) => (
        <span className="block max-w-[180px] truncate font-mono text-[12px]" title={row.approval_reference ?? undefined}>
          {row.approval_reference ?? "—"}
        </span>
      ),
    },
    {
      key: "review_date",
      header: "Ngày rà soát",
      className: "whitespace-nowrap",
      render: (row) => <span className="whitespace-nowrap tabular-nums">{row.review_date}</span>,
    },
    {
      key: "approved_at",
      header: "Thời gian ký",
      className: "whitespace-nowrap",
      render: (row) => <span className="whitespace-nowrap tabular-nums">{formatDateTime(row.approved_at)}</span>,
    },
    {
      key: "actions",
      header: "Thao tác",
      className: "whitespace-nowrap",
      render: (row) => (
        <div className="flex items-center gap-1.5" onClick={(event) => event.stopPropagation()}>
          <Button size="sm" variant="primary" onClick={() => void openDetail(row.snapshot_id)} loading={detailLoading}>
            Xem
          </Button>
          <MoreMenu
            testId={`snapshot-row-more-${shortHash(row.snapshot_id, 8)}`}
            panelTestId={`snapshot-row-more-panel-${shortHash(row.snapshot_id, 8)}`}
            items={[
              {
                key: "copy",
                label: "Copy mã Snapshot",
                icon: <Copy size={14} strokeWidth={1.75} />,
                testId: "copy-snapshot",
                onClick: () => void copySnapshotId(row.snapshot_id),
              },
            ]}
          />
        </div>
      ),
    },
  ];

  const bundle = detail?.bundle as
    | {
        schema?: string;
        project?: { name?: string };
        justification?: string;
        external_approver_name?: string;
        approval_reference?: string;
        recorded_by?: string;
        assets?: unknown[];
        flows?: unknown[];
        findings?: unknown[];
      }
    | undefined;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[22px] font-semibold">Risk Acceptance</h1>
        <div className="flex items-center gap-2">
          {!canApprove ? (
            <span data-testid="risk-acceptance-readonly" title={`Vai trò ${me?.role ?? ""} chỉ xem`}>
              <Badge tone="neutral">Chỉ xem</Badge>
            </span>
          ) : null}
          {canApprove ? (
            <Button
              size="sm"
              variant="primary"
              data-testid="risk-acceptance-new"
              icon={<Plus size={14} strokeWidth={1.75} />}
              onClick={openApprove}
            >
              Tạo đề xuất
            </Button>
          ) : null}
          <MoreMenu
            testId="risk-acceptance-more-menu"
            panelTestId="risk-acceptance-more-panel"
            items={[
              {
                key: "refresh",
                label: "Làm mới",
                icon: <RefreshCw size={14} strokeWidth={1.75} />,
                testId: "risk-acceptance-refresh",
                loading: loading,
                onClick: () => void load(),
              },
            ]}
          />
        </div>
      </div>

      <Card>
        <CardBody className="p-0">
          <DataTable
            columns={snapshotColumns}
            rows={snapshots}
            rowKey={(row) => row.snapshot_id}
            loading={loading}
            empty="Chưa có snapshot nào được ký duyệt"
          />
        </CardBody>
      </Card>

      <Modal
        open={approveOpen}
        onClose={() => setApproveOpen(false)}
        title="Phê duyệt Risk Acceptance"
        size="lg"
        footer={
          <>
            <Button onClick={() => setApproveOpen(false)}>Hủy</Button>
            <Button
              variant="primary"
              loading={approving}
              data-testid="approve-risk-acceptance"
              icon={<FileSignature size={15} strokeWidth={1.75} />}
              onClick={() => void handleApprove()}
            >
              Phê duyệt &amp; Sinh Snapshot
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Select
            label="Finding"
            value={selectedFindingId}
            onChange={(event) => setSelectedFindingId(event.target.value)}
            options={
              findings.length > 0
                ? findings.map((f) => ({
                    value: f.finding_id,
                    label: `[${f.severity}] ${f.title} — ${f.status} (${f.jira_tag})`,
                  }))
                : [{ value: "", label: "Chưa có finding" }]
            }
          />
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex flex-col gap-1 text-body">
              <span className="text-badge font-semibold uppercase tracking-wide text-muted">Người phê duyệt *</span>
              <input
                value={externalApprover}
                onChange={(event) => setExternalApprover(event.target.value)}
                data-testid="external-approver-input"
                placeholder="VD: Nguyen Van A — CISO"
                className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              />
            </label>
            <label className="flex flex-col gap-1 text-body">
              <span className="text-badge font-semibold uppercase tracking-wide text-muted">Chứng từ xác nhận *</span>
              <input
                value={approvalReference}
                onChange={(event) => setApprovalReference(event.target.value)}
                data-testid="approval-reference-input"
                placeholder="VD: BB-2026-001"
                className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              />
            </label>
          </div>
          <div className="grid gap-3 sm:grid-cols-[200px_minmax(0,1fr)]">
            <label className="flex flex-col gap-1 text-body">
              <span className="text-badge font-semibold uppercase tracking-wide text-muted">Ngày rà soát lại *</span>
              <input
                type="date"
                value={reviewDate}
                onChange={(event) => setReviewDate(event.target.value)}
                data-testid="review-date-input"
                className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              />
            </label>
            <label className="flex flex-col gap-1 text-body">
              <span className="text-badge font-semibold uppercase tracking-wide text-muted">Lý do chấp nhận *</span>
              <textarea
                value={justification}
                onChange={(event) => setJustification(event.target.value)}
                rows={2}
                data-testid="justification-input"
                placeholder="Biện pháp bù trừ, thời hạn rà soát lại…"
                className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              />
            </label>
          </div>
        </div>
      </Modal>

      <Modal
        open={detail !== null}
        onClose={() => setDetail(null)}
        title="Chi tiết Snapshot"
        size="xl"
        footer={<Button onClick={() => setDetail(null)}>Đóng</Button>}
      >
        {detail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={detail.hash_verified ? "pass" : "critical"}>
                <ShieldCheck size={12} strokeWidth={1.75} /> {detail.hash_verified ? "Hash verified" : "Hash mismatch"}
              </Badge>
              <Badge tone="neutral">schema: {bundle?.schema ?? "—"}</Badge>
              <span className="font-mono text-[11px] break-all">{detail.frozen_payload_hash}</span>
            </div>
            <dl className="grid grid-cols-1 gap-2 text-body sm:grid-cols-2">
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">snapshot_id</dt>
                <dd className="font-mono text-[11px] break-all">{detail.snapshot_id}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">approved_by</dt>
                <dd className="font-mono text-[12px]">{detail.approved_by}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">recorded_by</dt>
                <dd className="font-mono text-[12px]">{detail.recorded_by ?? "—"}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Người phê duyệt</dt>
                <dd>{detail.external_approver_name ?? "—"}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Chứng từ</dt>
                <dd className="break-all">{detail.approval_reference ?? "—"}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Thời gian ký</dt>
                <dd>{formatDateTime(detail.approved_at)}</dd>
              </div>
              <div>
                <dt className="text-badge font-semibold uppercase tracking-wide text-muted">Ngày rà soát</dt>
                <dd>{detail.review_date}</dd>
              </div>
            </dl>

            <div className="word-page rounded-card border border-subtle p-5" data-testid="word-page">
              <h3 className="text-card-title font-bold">SAC Threat Modeling &amp; VA — Snapshot Report Preview</h3>
              <p className="mt-2 text-body">Dự án: {bundle?.project?.name ?? "—"}</p>
              <p className="text-body">Người ký (VA_LEAD): {detail.approved_by}</p>
              <p className="text-body">recorded_by: {detail.recorded_by ?? bundle?.recorded_by ?? "—"}</p>
              <p className="text-body">Người phê duyệt: {detail.external_approver_name ?? bundle?.external_approver_name ?? "—"}</p>
              <p className="text-body">Chứng từ: {detail.approval_reference ?? bundle?.approval_reference ?? "—"}</p>
              <p className="text-body">Ngày rà soát lại: {detail.review_date}</p>
              <p className="text-body">Lý do chấp nhận: {bundle?.justification ?? "—"}</p>
              <p className="mt-2 text-body">
                Assets: {bundle?.assets?.length ?? 0} · Flows: {bundle?.flows?.length ?? 0} · Findings: {bundle?.findings?.length ?? 0}
              </p>
              <p className="mt-2 font-mono text-[11px] break-all">SHA-256: {detail.frozen_payload_hash}</p>
            </div>

            <details className="text-body">
              <summary className="cursor-pointer font-semibold">Frozen bundle (JSON)</summary>
              <div className="mt-2">
                <JsonBlock value={detail.bundle} />
              </div>
            </details>
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
