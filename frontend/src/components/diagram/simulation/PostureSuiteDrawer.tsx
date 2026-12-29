import { AlertTriangle, CheckCircle2, Play, RefreshCw, ShieldCheck, XCircle } from "lucide-react";

import { Badge, Button, Drawer } from "../../ui";
import { POSTURE_GROUP_LABELS, POSTURE_STATUS_LABELS } from "../../../lib/simulation/conditionLabels";
import type { PostureCheck } from "../../../lib/simulation/types";
import type { SimulationController } from "../../../hooks/useSimulation";

const STATUS_TONE: Record<string, "pass" | "critical" | "medium"> = {
  PASS: "pass",
  FAIL: "critical",
  NEEDS_CHECK: "medium",
};

function StatusIcon({ status }: { status: string }) {
  if (status === "PASS") return <CheckCircle2 size={14} strokeWidth={1.75} className="text-pass" />;
  if (status === "FAIL") return <XCircle size={14} strokeWidth={1.75} className="text-danger" />;
  return <AlertTriangle size={14} strokeWidth={1.75} className="text-[#d97706]" />;
}

function CheckRow({ check, onReplay }: { check: PostureCheck; onReplay: (check: PostureCheck) => void }) {
  return (
    <article className="space-y-1.5 rounded-card border border-subtle bg-surface p-2.5" data-testid={`posture-check-${check.id}`}>
      <div className="flex flex-wrap items-center gap-1.5">
        <StatusIcon status={check.status} />
        <span className="font-mono text-[10.5px] font-semibold text-muted">{check.id}</span>
        <span className="min-w-0 flex-1 text-body font-semibold text-ink">{check.title}</span>
        <span data-testid={`posture-status-${check.id}`}>
          <Badge tone={STATUS_TONE[check.status] ?? "neutral"}>{check.status}</Badge>
        </span>
      </div>
      <p className="text-[11.5px] text-muted">{check.detail}</p>
      {check.status === "FAIL" && check.replay_params ? (
        <Button
          size="sm"
          variant="secondary"
          data-testid={`posture-replay-${check.id}`}
          icon={<Play size={12} strokeWidth={1.75} />}
          onClick={() => onReplay(check)}
        >
          Xem hoạt ảnh
        </Button>
      ) : null}
    </article>
  );
}

export interface PostureSuiteDrawerProps {
  open: boolean;
  onClose: () => void;
  controller: SimulationController;
}

export function PostureSuiteDrawer({ open, onClose, controller }: PostureSuiteDrawerProps) {
  const { posture, postureLoading, runPostureCheck, replayPlaybook } = controller;
  const handleReplay = (check: PostureCheck) => {
    if (check.replay_params) void replayPlaybook(check.replay_params);
  };
  const checks = posture ? [...posture.toxic_combinations, ...posture.dynamic_playbooks] : [];
  const flagEvidence = posture?.confidence.components.flag_evidence;

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title="Kiểm tra chuẩn — Posture Suite"
      width="xl"
      footer={
        <>
          <Button onClick={onClose}>Đóng</Button>
          <Button
            variant="primary"
            data-testid="posture-refresh"
            loading={postureLoading}
            icon={<RefreshCw size={14} strokeWidth={1.75} />}
            onClick={() => void runPostureCheck()}
          >
            Chạy lại
          </Button>
        </>
      }
    >
      <div className="space-y-4" data-testid="posture-suite-drawer">
        {!posture && postureLoading ? (
          <p className="py-8 text-center text-body text-muted" data-testid="posture-loading">
            Đang đánh giá mô hình và chạy kịch bản động…
          </p>
        ) : null}
        {!posture && !postureLoading ? (
          <div className="space-y-3 rounded-card border border-dashed border-subtle bg-canvas p-5 text-center">
            <ShieldCheck size={24} strokeWidth={1.75} className="mx-auto text-muted" />
            <p className="text-body text-muted">Chưa có kết quả kiểm tra chuẩn. Bấm “Chạy lại” để đánh giá sơ đồ hiện tại.</p>
          </div>
        ) : null}
        {posture ? (
          <>
            <section className="space-y-2 rounded-card border border-subtle bg-canvas p-3" data-testid="posture-confidence">
              <div className="flex flex-wrap items-end justify-between gap-2">
                <div>
                  <p className="text-badge font-semibold uppercase tracking-wide text-muted">Độ tin cậy mô hình</p>
                  <p className="text-[11.5px] text-muted">Tính từ luồng đã xác minh, bằng chứng cờ, kiểm soát định danh và Shadow Assets.</p>
                </div>
                <span className="text-page-title font-semibold tabular-nums text-ink" data-testid="posture-confidence-score">
                  {posture.confidence.score}%
                </span>
              </div>
              <div className="h-2 overflow-hidden rounded-full bg-surface">
                <div
                  className="h-full rounded-full bg-primary transition-[width] duration-300"
                  style={{ width: `${Math.max(0, Math.min(100, posture.confidence.score))}%` }}
                />
              </div>
              <div className="flex flex-wrap gap-1.5 text-[10.5px]">
                <span className="rounded-md bg-pass-tint px-1.5 py-0.5 font-semibold text-pass">{posture.summary.passed} đạt</span>
                <span className="rounded-md bg-danger-tint px-1.5 py-0.5 font-semibold text-danger">{posture.summary.failed} không đạt</span>
                <span className="rounded-md bg-[#fef3c7] px-1.5 py-0.5 font-semibold text-[#92400e]">{posture.summary.needs_check} cần xem xét</span>
                <span className="rounded-md bg-surface px-1.5 py-0.5 font-medium text-muted">{posture.summary.total_checks} kiểm tra</span>
              </div>
              {posture.confidence.reasons.length > 0 ? (
                <ul className="space-y-0.5 pl-4 text-[11.5px] text-muted" data-testid="posture-confidence-reasons">
                  {posture.confidence.reasons.map((reason, index) => (
                    <li key={index} className="list-disc">
                      {reason}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-[11.5px] text-pass">Không có lý do trừ điểm độ tin cậy.</p>
              )}
              <div
                data-testid="posture-verified-ingest"
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-pass bg-pass-tint px-2 py-1.5 text-[11.5px] text-pass"
              >
                <span className="font-semibold">Đã xác thực từ Ingest</span>
                <span className="font-mono tabular-nums">
                  {flagEvidence?.verified ?? 0}/{flagEvidence?.total ?? 0} cờ phơi nhiễm được xác thực từ ingest
                </span>
              </div>
            </section>

            <section className="space-y-2" data-testid="posture-drift-warnings">
              <h3 className="text-card-title font-semibold">Cảnh báo Drift / Shadow Assets</h3>
              {posture.confidence.drift_warnings.length === 0 ? (
                <p className="border-y border-subtle py-2 text-body text-muted">Không có cảnh báo Drift / Shadow Assets.</p>
              ) : (
                <ul className="space-y-1">
                  {posture.confidence.drift_warnings.map((warning, index) => (
                    <li key={index} className="flex items-start gap-1.5 rounded-md border border-[#fde68a] bg-[#fffbeb] px-2 py-1.5 text-[11.5px] text-[#92400e]">
                      <AlertTriangle size={13} strokeWidth={1.75} className="mt-0.5 shrink-0" />
                      <span>{warning}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="space-y-2" data-testid="posture-choke-points">
              <h3 className="text-card-title font-semibold">Top Choke Points</h3>
              {posture.choke_points.length === 0 ? (
                <p className="border-y border-subtle py-2 text-body text-muted">Không có điểm nút cổ chai từ các kịch bản FAIL.</p>
              ) : (
                <div className="grid gap-2 sm:grid-cols-3">
                  {posture.choke_points.map((point) => (
                    <article key={point.asset_key} className="space-y-1 rounded-card border border-subtle bg-surface p-2.5" data-testid={`posture-choke-${point.asset_key}`}>
                      <p className="truncate font-mono text-[11.5px] font-semibold text-ink" title={point.asset_key}>
                        {point.asset_key}
                      </p>
                      <p className="text-[11px] text-muted">
                        {point.path_count} đường tấn công · chặt đứt {point.cut_count}
                      </p>
                      <p className="text-[11px] font-medium text-primary">{point.recommendation}</p>
                    </article>
                  ))}
                </div>
              )}
            </section>

            <section className="space-y-2" data-testid="posture-blast-radius">
              <h3 className="text-card-title font-semibold">Blast Radius (Assume Breach)</h3>
              {posture.blast_radius.length === 0 ? (
                <p className="border-y border-subtle py-2 text-body text-muted">Chưa có node DMZ/APP để tính bán kính ảnh hưởng.</p>
              ) : (
                <div className="overflow-x-auto border-y border-subtle">
                  <table className="w-full border-collapse text-[11.5px]">
                    <thead>
                      <tr className="text-left text-badge uppercase tracking-wide text-muted">
                        <th className="py-1.5 pr-2 font-semibold">Node</th>
                        <th className="py-1.5 pr-2 font-semibold">Zone</th>
                        <th className="py-1.5 pr-2 font-semibold">Tài sản bị lan tới</th>
                        <th className="py-1.5 pr-2 font-semibold">%</th>
                        <th className="py-1.5 pr-2 font-semibold">Crown Jewel</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-subtle">
                      {posture.blast_radius.map((row) => (
                        <tr key={row.asset_key}>
                          <td className="py-1.5 pr-2 font-mono text-[11px] font-medium text-ink">{row.asset_key}</td>
                          <td className="py-1.5 pr-2 text-muted">{row.zone}</td>
                          <td className="py-1.5 pr-2 tabular-nums text-ink">
                            {row.reached_assets}/{row.total_assets}
                          </td>
                          <td className="py-1.5 pr-2 tabular-nums font-semibold text-ink">{row.percent}%</td>
                          <td className="py-1.5 pr-2 text-muted">{row.crown_jewel_keys.join(", ") || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {posture.blast_radius_total > posture.blast_radius.length ? (
                <p className="text-[11px] text-muted">Hiển thị top {posture.blast_radius.length}/{posture.blast_radius_total} node DMZ/APP theo bán kính ảnh hưởng.</p>
              ) : null}
            </section>

            <section className="space-y-2" data-testid="posture-toxic-checks">
              <h3 className="text-card-title font-semibold">{POSTURE_GROUP_LABELS.TOXIC_COMBINATIONS}</h3>
              <div className="space-y-2">
                {posture.toxic_combinations.map((check) => (
                  <CheckRow key={check.id} check={check} onReplay={handleReplay} />
                ))}
              </div>
            </section>

            <section className="space-y-2" data-testid="posture-playbook-checks">
              <h3 className="text-card-title font-semibold">{POSTURE_GROUP_LABELS.DYNAMIC_PLAYBOOKS}</h3>
              <div className="space-y-2">
                {posture.dynamic_playbooks.map((check) => (
                  <CheckRow key={check.id} check={check} onReplay={handleReplay} />
                ))}
              </div>
            </section>

            <p className="text-[11px] text-muted">
              Tổng {checks.length} kiểm tra · trạng thái {POSTURE_STATUS_LABELS.PASS}/{POSTURE_STATUS_LABELS.FAIL}/{POSTURE_STATUS_LABELS.NEEDS_CHECK}. Thử nghiệm chỉ đọc, không thay đổi dữ liệu dự án.
            </p>
          </>
        ) : null}
      </div>
    </Drawer>
  );
}
