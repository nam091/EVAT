import { ShieldCheck } from "lucide-react";
import { TCVN_DISCLAIMER, TCVN_LEVEL_COLORS } from "../../lib/format";
import type { TcvnGroup, TcvnPayload } from "../../lib/types";
import { Badge, Card, CardBody, CardHeader } from "../../components/ui";

function statusTone(status: TcvnGroup["status"]): "pass" | "medium" | "high" {
  if (status === "COMPLIANT") return "pass";
  if (status === "PARTIAL") return "medium";
  return "high";
}

export function TcvnCard({ tcvn }: { tcvn: TcvnPayload }) {
  const disclaimer = tcvn.disclaimer || TCVN_DISCLAIMER;
  return (
    <Card data-testid="tcvn-card">
      <CardHeader
        title="Ánh xạ TCVN 11930:2017"
        subtitle={tcvn.title || "Yêu cầu cơ bản về an toàn hệ thống thông tin theo cấp độ"}
        actions={
          <div className="flex flex-wrap items-center justify-end gap-1.5">
            <span data-testid="tcvn-disclaimer">
              <Badge tone="neutral" title="Không phải kết luận tuân thủ chính thức">
                {disclaimer}
              </Badge>
            </span>
            <Badge tone={statusTone(tcvn.overall.status)}>{tcvn.overall.status_label}</Badge>
          </div>
        }
      />
      <CardBody className="space-y-4">
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-primary/20 bg-primary/5 px-3 py-2 text-[11px] leading-relaxed text-ink/85">
          <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-primary" aria-hidden />
          <span>
            <strong>{tcvn.standard}:</strong> {disclaimer}. Đây là ánh xạ tham chiếu kỹ thuật từ phát hiện và STRIDE, không thay thế đánh giá cấp độ/tuân thủ chính thức.
          </span>
        </div>
        <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {tcvn.groups.map((group) => {
            const unresolvedPct = group.total > 0 ? Math.min(100, Math.round((group.unresolved / group.total) * 100)) : 0;
            return (
              <div key={group.id} className="rounded-lg border border-subtle bg-canvas/40 px-3 py-2.5" data-testid={`tcvn-group-${group.id}`}>
                <div className="flex items-start justify-between gap-2">
                  <p className="text-[12px] font-semibold text-ink">{group.name}</p>
                  <Badge tone={statusTone(group.status)}>{group.status_label}</Badge>
                </div>
                <p className="mt-1 line-clamp-2 text-[10px] leading-snug text-muted" title={group.requirement}>
                  {group.requirement}
                </p>
                <div className="mt-2 flex items-center justify-between text-[10px] text-muted">
                  <span>
                    <strong className="text-ink">{group.unresolved}</strong>/{group.total} phát hiện cần xử lý
                  </span>
                  <span>Cao/ST {group.high_critical}</span>
                </div>
                <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-canvas ring-1 ring-subtle">
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${unresolvedPct}%`,
                      backgroundColor: group.high_critical > 0 ? "var(--sev-critical-bg)" : "var(--warn)",
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>
        <div>
          <div className="mb-2 flex items-center justify-between gap-2">
            <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">Phân bổ theo cấp TCVN 11930:2017 ({disclaimer})</h3>
            <span className="text-[10px] text-muted">
              {tcvn.overall.unresolved} phát hiện chưa xử lý · {tcvn.overall.compliant_groups}/{tcvn.overall.total_groups} nhóm chưa có phát hiện
            </span>
          </div>
          <div className="grid gap-2 sm:grid-cols-5">
            {tcvn.levels.map((level) => (
              <div
                key={level.level}
                className="rounded-lg border border-subtle bg-surface px-2.5 py-2"
                data-testid={`tcvn-level-${level.level}`}
                title={level.description}
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="text-[11px] font-semibold text-ink">{level.name}</span>
                  <span className="h-2 w-2 rounded-full" style={{ backgroundColor: TCVN_LEVEL_COLORS[level.level] ?? "#94a3b8" }} />
                </div>
                <p className="mt-1 text-[18px] font-semibold tabular-nums text-ink">{level.unresolved}</p>
                <p className="text-[10px] leading-snug text-muted">phát hiện ánh xạ</p>
              </div>
            ))}
          </div>
        </div>
        {tcvn.overall.unassigned > 0 ? (
          <p className="text-[10px] text-muted">{tcvn.overall.unassigned} phát hiện chưa thuộc nhóm TCVN nào.</p>
        ) : null}
      </CardBody>
    </Card>
  );
}
