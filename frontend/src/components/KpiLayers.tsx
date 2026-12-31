import { AlertTriangle, CheckCircle2, ShieldAlert, TrendingDown } from "lucide-react";
import type { ResidualSeverity, Severity, VerificationSummary, VerificationStatus } from "../lib/types";
import { SEVERITY_LABELS, VERIFICATION_STATUS_LABELS } from "../lib/format";
import { AnimatedNumber, Badge, Card } from "./ui";

const ORIGINAL_ORDER: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const RESIDUAL_ORDER: ResidualSeverity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "NONE"];
const STATUS_ORDER: VerificationStatus[] = ["UNVERIFIED", "CONFIRMED", "MITIGATED_BY_CONTROL", "FALSE_POSITIVE", "NOT_APPLICABLE"];

const BAR_COLORS: Record<string, string> = {
  CRITICAL: "var(--sev-critical-bg)",
  HIGH: "var(--sev-high-bg)",
  MEDIUM: "var(--sev-medium-bg)",
  LOW: "var(--sev-low-border)",
  INFO: "var(--sev-pass-border)",
  NONE: "var(--sev-none-border)",
};

function StackedBar({ counts, order, total }: { counts: Record<string, number>; order: string[]; total: number }) {
  return (
    <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-canvas ring-1 ring-subtle">
      {order.map((key, index) => {
        const count = counts[key] ?? 0;
        if (!count || total <= 0) return null;
        return (
          <div
            key={key}
            title={`${SEVERITY_LABELS[key as ResidualSeverity] ?? key}: ${count}`}
            style={{ width: `${(count / total) * 100}%`, backgroundColor: BAR_COLORS[key], animationDelay: `${index * 35}ms` }}
            className="evat-bar-grow h-full first:rounded-l-full last:rounded-r-full"
          />
        );
      })}
    </div>
  );
}

function LayerCard({
  step,
  title,
  children,
}: {
  step: number;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <Card className="evat-card-lift flex h-full flex-col p-4" data-testid={`kpi-layer-${step}`}>
      <div className="flex items-center gap-2.5">
        <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-primary/10 text-[11px] font-bold text-primary">{step}</span>
        <h3 className="min-w-0 truncate text-[13px] font-semibold text-ink">{title}</h3>
      </div>
      <div className="mt-3 flex flex-1 flex-col">{children}</div>
    </Card>
  );
}

export function KpiLayers({ summary, showLateral = true }: { summary: VerificationSummary; showLateral?: boolean }) {
  const total = summary.total_findings;
  const residualHighCritical = (summary.residual_counts.CRITICAL ?? 0) + (summary.residual_counts.HIGH ?? 0);
  const originalHighCritical = (summary.original_counts.CRITICAL ?? 0) + (summary.original_counts.HIGH ?? 0);
  const maxScore = Math.max(summary.risk_score_original, 1);
  const residualPct = Math.min(100, (summary.risk_score_residual / maxScore) * 100);
  const originalPct = Math.min(100, (summary.risk_score_original / maxScore) * 100);

  return (
    <div className="motion-stagger grid gap-4 xl:grid-cols-3">
      <LayerCard step={1} title="Phơi nhiễm gốc">
        <div className="flex items-end gap-2">
          <AnimatedNumber value={total} className="text-kpi font-semibold text-ink" testId="kpi-total" />
          <span className="pb-1 text-xs text-muted">phát hiện đang hiệu lực</span>
        </div>
        <div className="mt-2">
          <StackedBar counts={summary.original_counts} order={ORIGINAL_ORDER} total={total} />
        </div>
        <div className="mt-3 grid grid-cols-5 gap-1.5">
          {ORIGINAL_ORDER.map((sev, index) => (
            <div key={sev} className="rounded-md border border-subtle bg-canvas/50 px-1 py-1.5 text-center">
              <AnimatedNumber
                value={summary.original_counts[sev] ?? 0}
                delay={index * 20}
                className="block text-[14px] font-semibold text-ink"
              />
              <p className="mt-0.5 flex min-h-[23px] items-center justify-center text-[10px] leading-[1.15] text-muted" title={SEVERITY_LABELS[sev]}>
                {SEVERITY_LABELS[sev]}
              </p>
            </div>
          ))}
        </div>
        <p className="mt-auto pt-3 text-[11px] text-muted">
          Cao/Nghiêm trọng ban đầu: <strong className="text-ink"><AnimatedNumber value={originalHighCritical} /></strong>
        </p>
      </LayerCard>

      <LayerCard step={2} title="Độ bao phủ xác minh">
        <div className="flex items-end gap-2">
          <AnimatedNumber value={summary.coverage_pct} decimals={1} suffix="%" className="text-kpi font-semibold text-ink" testId="kpi-coverage" />
          <span className="pb-1 text-xs text-muted">
            đã xác minh {summary.verified_count}/{total}
          </span>
        </div>
        <div className="mt-2 h-2.5 w-full overflow-hidden rounded-full bg-canvas ring-1 ring-subtle">
          <div className="kpi-bar-fill evat-bar-grow h-full rounded-full bg-primary" style={{ width: `${Math.min(100, summary.coverage_pct)}%` }} />
        </div>
        <div className="mt-3 flex items-center gap-3 text-[11px]">
          <span className="inline-flex items-center gap-1 text-muted">
            <CheckCircle2 className="h-3.5 w-3.5 text-pass" aria-hidden />
            Đã xác minh <strong className="text-ink"><AnimatedNumber value={summary.verified_count} delay={60} /></strong>
          </span>
          <span className="inline-flex items-center gap-1 text-muted">
            <AlertTriangle className="h-3.5 w-3.5 text-warn" aria-hidden />
            Chưa xác minh <strong className="text-ink"><AnimatedNumber value={summary.unverified_count} delay={80} /></strong>
          </span>
        </div>
        <div className="mt-3 grid grid-cols-2 gap-1.5">
          {STATUS_ORDER.map((status) => {
            const tone =
              status === "CONFIRMED"
                ? "sev-high"
                : status === "MITIGATED_BY_CONTROL"
                  ? "sev-pass"
                  : status === "FALSE_POSITIVE" || status === "NOT_APPLICABLE"
                    ? "sev-low"
                    : "sev-none";
            return (
              <div key={status} className={`flex min-h-[26px] items-center justify-between gap-1.5 rounded-md px-2 py-1 text-[11px] leading-tight ${tone}`}>
                <span className="min-w-0">{VERIFICATION_STATUS_LABELS[status]}</span>
                <strong className="shrink-0 tabular-nums">
                  <AnimatedNumber value={summary.status_counts[status] ?? 0} delay={60} />
                </strong>
              </div>
            );
          })}
        </div>
      </LayerCard>

      <LayerCard step={3} title="Tồn dư sau kiểm soát">
        <div className="flex items-end justify-between gap-2">
          <div className="flex items-end gap-2">
            <AnimatedNumber value={residualHighCritical} className="text-kpi font-semibold text-ink" testId="kpi-residual-high" />
            <span className="pb-1 text-xs text-muted">Cao/Nghiêm trọng còn lại</span>
          </div>
          <Badge tone={summary.reduction_pct > 0 ? "pass" : "neutral"} className="mb-1">
            <TrendingDown className="h-3 w-3" aria-hidden />
            Giảm <AnimatedNumber value={summary.reduction_pct} decimals={1} suffix="%" />
          </Badge>
        </div>
        <div className="mt-2 space-y-1.5">
          <div className="flex items-center gap-2 text-[10px] text-muted">
            <span className="w-14 shrink-0">Gốc</span>
            <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-canvas ring-1 ring-subtle">
              <div className="evat-bar-grow h-full rounded-full bg-muted/50" style={{ width: `${originalPct}%` }} />
            </div>
            <AnimatedNumber value={summary.risk_score_original} decimals={Number.isInteger(summary.risk_score_original) ? 0 : 1} className="w-8 shrink-0 text-right text-ink" />
          </div>
          <div className="flex items-center gap-2 text-[10px] text-muted">
            <span className="w-14 shrink-0">Tồn dư</span>
            <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-canvas ring-1 ring-subtle">
              <div className="kpi-bar-fill evat-bar-grow h-full rounded-full bg-primary" style={{ width: `${residualPct}%` }} />
            </div>
            <AnimatedNumber value={summary.risk_score_residual} decimals={Number.isInteger(summary.risk_score_residual) ? 0 : 1} className="w-8 shrink-0 text-right text-ink" />
          </div>
        </div>
        <div className="mt-3 grid grid-cols-3 gap-1.5">
          {RESIDUAL_ORDER.map((sev) => (
            <div key={sev} className="flex min-h-[26px] items-center justify-between gap-1 rounded-md border border-subtle bg-canvas/50 px-1.5 py-1 text-[10.5px] leading-tight">
              <span className="min-w-0 text-muted" title={SEVERITY_LABELS[sev]}>{SEVERITY_LABELS[sev]}</span>
              <strong className="shrink-0 tabular-nums text-ink">
                <AnimatedNumber value={summary.residual_counts[sev] ?? 0} delay={80} />
              </strong>
            </div>
          ))}
        </div>
        {showLateral ? (
          <div className="mt-auto pt-3">
            {summary.lateral_warning_count > 0 ? (
              <div className="flex items-start gap-1.5 rounded-md border border-warn/30 bg-warn/5 px-2 py-1.5 text-[11px] text-ink/85">
                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warn" aria-hidden />
                <span>
                  <strong><AnimatedNumber value={summary.lateral_warning_count} delay={80} /></strong> phát hiện có cảnh báo di chuyển ngang — kiểm soát bù bị giới hạn hiệu lực.
                </span>
              </div>
            ) : (
              <p className="text-[11px] text-muted">Không có cảnh báo di chuyển ngang từ cờ cấu trúc.</p>
            )}
          </div>
        ) : null}
      </LayerCard>
    </div>
  );
}
