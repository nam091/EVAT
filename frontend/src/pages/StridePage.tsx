import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Crown,
  FileQuestion,
  Lightbulb,
  Paperclip,
  RefreshCw,
  Save,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
} from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { DOMAIN_LABELS, LAYER_LABELS, STRIDE_LABELS, STRIDE_NAMES_VI, formatDateTime } from "../lib/format";
import type { Project, StrideCell, StrideCategory, StrideMatrix, StrideRow } from "../lib/types";
import { canWriteProject, useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";
import { EvidencePanel } from "../features/evidence";
import {
  Badge,
  Button,
  Card,
  Drawer,
  EmptyState,
  ErrorBanner,
  InfoNote,
  LoadingBlock,
  PageHeader,
  Select,
  SeverityBadge,
  Tabs,
} from "../components/ui";

const CATEGORIES: StrideCategory[] = ["S", "T", "R", "I", "D", "E"];
const STRIDE_LAYER_SHORT: Record<string, string> = { NETWORK: "Mạng", APP_K8S: "App/K8s", AD: "AD" };

const MANUAL_RESULTS = [
  { value: "", label: "Không kết luận" },
  { value: "NEEDS_REVIEW", label: "Cần kiểm tra thêm" },
  { value: "MITIGATED", label: "Đã có kiểm soát (cần bằng chứng)" },
  { value: "ACCEPTED_RISK", label: "Chấp nhận rủi ro có thời hạn" },
  { value: "NOT_APPLICABLE", label: "Không áp dụng" },
];

const RESULT_LABELS: Record<string, string> = Object.fromEntries(MANUAL_RESULTS.map((r) => [r.value, r.label]));

function maxSeverityOf(cell: StrideCell): "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | null {
  const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  let best: string | null = null;
  for (const item of cell.auto) {
    if (best === null || order.indexOf(item.severity) < order.indexOf(best)) best = item.severity;
  }
  return best as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | null;
}

function CellContent({ cell }: { cell: StrideCell }) {
  if (cell.status === "EMPTY") {
    return (
      <span className="flex h-full min-h-[42px] w-full items-center justify-center text-muted/60">
        <span className="text-base leading-none">—</span>
      </span>
    );
  }
  const maxSev = maxSeverityOf(cell);
  return (
    <div className="flex h-full min-h-[42px] flex-col gap-1">
      <div className="flex items-center justify-between gap-1">
        {cell.auto_count > 0 ? (
          <span className="inline-flex items-center gap-1">
            <span
              className="h-2 w-2 rounded-full"
              style={{
                backgroundColor:
                  maxSev === "CRITICAL"
                    ? "var(--sev-critical-bg)"
                    : maxSev === "HIGH"
                      ? "var(--sev-high-bg)"
                      : maxSev === "MEDIUM"
                        ? "var(--sev-medium-bg)"
                        : maxSev === "LOW"
                          ? "var(--sev-low-border)"
                          : "var(--sev-pass-border)",
              }}
            />
            <span className="text-[10px] font-semibold text-muted">{cell.auto_count} tín hiệu</span>
          </span>
        ) : null}
        {cell.manual_note ? <span className="text-[9px] font-bold uppercase tracking-wide" style={{ color: "var(--advisory)" }}>Thủ công</span> : null}
        {(cell.evidences?.length ?? 0) > 0 ? (
          <span className="inline-flex items-center gap-0.5 text-[9px] font-semibold text-primary" title={`${cell.evidences?.length} bằng chứng đính kèm`}>
            <Paperclip className="h-2.5 w-2.5" aria-hidden />
            {cell.evidences?.length}
          </span>
        ) : null}
      </div>
      {cell.manual_note ? (
        <p className="line-clamp-3 text-left text-[11px] leading-snug text-ink/85">{cell.manual_note}</p>
      ) : (
        <p className="line-clamp-3 text-left text-[11px] leading-snug text-muted">{cell.auto[0]?.title ?? ""}</p>
      )}
    </div>
  );
}

function StrideDrawer({
  project,
  row,
  category,
  cell,
  canWrite,
  aiEnabled,
  onClose,
  onCellUpdated,
  onRefresh,
}: {
  project: Project;
  row: StrideRow;
  category: StrideCategory;
  cell: StrideCell;
  canWrite: boolean;
  aiEnabled: boolean;
  onClose: () => void;
  onCellUpdated: (cell: StrideCell, summary: StrideMatrix["summary"]) => void;
  onRefresh: () => Promise<void> | void;
}) {
  const readOnly = !canWrite || project.status === "FINALIZED";
  const [note, setNote] = useState(cell.manual_note ?? "");
  const [manualResult, setManualResult] = useState(cell.manual_result ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [advisoryQuestion, setAdvisoryQuestion] = useState("");
  const [advisory, setAdvisory] = useState<{ advisory: string; verification_status: string; model: string; notice: string } | null>(null);
  const [advisoryLoading, setAdvisoryLoading] = useState(false);
  const [advisoryError, setAdvisoryError] = useState<string | null>(null);

  const persist = async (nextNote: string, nextResult: string | null) => {
    setSaving(true);
    setError(null);
    try {
      const res = await api.stride.saveNote(project.id, {
        target_type: row.target_type,
        target_key: row.target_key,
        stride_category: category,
        manual_note: nextNote,
        manual_result: nextResult,
      });
      if (res.cell) onCellUpdated(res.cell, res.summary);
      setNote(res.cell?.manual_note ?? "");
      setManualResult(res.cell?.manual_result ?? "");
      toast.success(nextNote ? "Đã lưu đánh giá STRIDE" : "Đã xóa đánh giá thủ công", `${row.label} · ${category} — ${STRIDE_LABELS[category]}`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const askAdvisory = async () => {
    setAdvisoryLoading(true);
    setAdvisoryError(null);
    try {
      const res = await api.stride.advisory(project.id, {
        target_type: row.target_type,
        target_key: row.target_key,
        stride_category: category,
        question: advisoryQuestion.trim() || undefined,
      });
      setAdvisory(res);
    } catch (err) {
      setAdvisoryError(errorMessage(err));
    } finally {
      setAdvisoryLoading(false);
    }
  };

  return (
    <Drawer
      open
      onClose={onClose}
      testId="stride-drawer"
      widthClass="w-full max-w-[580px]"
      title={row.label}
      subtitle={
        <span>
          {row.sublabel} · {(row.layers && row.layers.length > 0 ? row.layers : [row.layer]).map((layer) => LAYER_LABELS[layer] ?? layer).join(" · ")}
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
              {cell.manual_note ? (
                <Button variant="danger" size="sm" icon={<Trash2 className="h-3.5 w-3.5" />} loading={saving} onClick={() => void persist("", null)}>
                  Xóa ghi chú
                </Button>
              ) : null}
            </div>
            <div className="flex items-center gap-2">
              <Button variant="secondary" onClick={onClose} disabled={saving}>
                Đóng
              </Button>
              <Button
                variant="primary"
                icon={<Save className="h-4 w-4" />}
                loading={saving}
                disabled={!note.trim()}
                onClick={() => void persist(note.trim(), manualResult || null)}
                data-testid="stride-save"
              >
                Lưu đánh giá
              </Button>
            </div>
          </div>
        )
      }
    >
      <div className="space-y-5">
        <div className="flex items-center gap-3 rounded-lg border border-subtle bg-canvas/60 px-3 py-3">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-lg font-bold text-primary">{category}</span>
          <div className="min-w-0">
            <p className="text-[13px] font-semibold text-ink">
              {STRIDE_LABELS[category]} <span className="font-normal text-muted">· {STRIDE_NAMES_VI[category]}</span>
            </p>
            <div className="mt-1 flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={row.severity} />
              {row.is_crown_jewel ? (
                <Badge tone="critical">
                  <Crown className="h-3 w-3" aria-hidden />
                  Crown Jewel
                </Badge>
              ) : null}
              {row.is_outlier ? <Badge tone="medium">Outlier</Badge> : null}
              <Badge tone="neutral">{row.target_type === "FLOW" ? "Luồng dữ liệu" : "Thành phần"}</Badge>
              {(row.layers && row.layers.length > 0 ? row.layers : [row.layer]).map((layer) => (
                <Badge key={layer} tone="neutral" title={LAYER_LABELS[layer] ?? layer}>
                  {STRIDE_LAYER_SHORT[layer] ?? LAYER_LABELS[layer] ?? layer}
                </Badge>
              ))}
              {cell.status !== "EMPTY" ? (
                <Badge tone={cell.status === "MANUAL" ? "vex" : "primary"}>
                  {cell.status === "MANUAL" ? "Có đánh giá thủ công" : "Tín hiệu tự động"}
                </Badge>
              ) : (
                <Badge tone="neutral">Chưa có đánh giá</Badge>
              )}
            </div>
          </div>
        </div>

        <section>
          <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">
            <ShieldAlert className="h-3.5 w-3.5" aria-hidden />
            Bằng chứng tự động ({cell.auto.length})
          </h3>
          {cell.auto.length === 0 ? (
            <InfoNote>Không có tín hiệu tự động từ dữ liệu đã nạp cho hạng mục này. Hãy dùng câu hỏi gợi ý bên dưới để kiểm tra thủ công.</InfoNote>
          ) : (
            <div className="space-y-2">
              {cell.auto.map((item) => (
                <div key={item.ref_id} className="rounded-lg border border-subtle bg-surface p-3">
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-[13px] font-medium text-ink">{item.title}</p>
                    <SeverityBadge severity={item.residual_severity} className="shrink-0" />
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    {item.cve ? <span className="rounded bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-primary">{item.cve}</span> : null}
                    <span className="font-mono text-[10px] text-muted">{item.vuln_id}</span>
                    <Badge tone="neutral">{DOMAIN_LABELS[item.source_domain] ?? item.source_domain}</Badge>
                    <span className="truncate text-[10px] text-muted">{item.asset_name}</span>
                  </div>
                  {item.required_evidence_hint ? (
                    <p className="mt-2 text-[11px] leading-relaxed text-muted">
                      <span className="font-semibold text-ink/80">Cần kiểm chứng:</span> {item.required_evidence_hint}
                    </p>
                  ) : null}
                  {Object.keys(item.evidence || {}).length > 0 ? (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {Object.entries(item.evidence)
                        .slice(0, 6)
                        .map(([k, v]) => (
                          <span key={k} className="max-w-full truncate rounded border border-subtle bg-canvas/60 px-1.5 py-0.5 font-mono text-[10px] text-muted" title={`${k}: ${String(v)}`}>
                            {k}={typeof v === "object" ? JSON.stringify(v) : String(v)}
                          </span>
                        ))}
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </section>

        <section>
          <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">
            <Lightbulb className="h-3.5 w-3.5" aria-hidden />
            Câu hỏi gợi ý
          </h3>
          <ol className="space-y-1.5">
            {cell.guided_prompts.map((prompt, index) => (
              <li key={index} className="flex items-start gap-2 rounded-md border border-subtle bg-canvas/40 px-2.5 py-2 text-[12px] leading-relaxed text-ink/90">
                <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-primary/10 text-[9px] font-bold text-primary">{index + 1}</span>
                {prompt}
              </li>
            ))}
          </ol>
        </section>

        <section className="border-t border-subtle pt-4">
          <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">
            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden />
            Đánh giá thủ công
          </h3>
          {readOnly ? (
            cell.manual_note ? (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  {cell.manual_result ? <Badge tone="vex">{RESULT_LABELS[cell.manual_result] ?? cell.manual_result}</Badge> : null}
                  <span className="text-[11px] text-muted">Cập nhật {formatDateTime(cell.manual_updated_at)}</span>
                </div>
                <div className="rounded-lg border border-subtle bg-canvas/50 p-3 text-xs leading-relaxed text-ink/90 whitespace-pre-wrap">{cell.manual_note}</div>
              </div>
            ) : (
              <InfoNote>Chưa có đánh giá thủ công cho hạng mục này.</InfoNote>
            )
          ) : (
            <div className="space-y-3">
              <div>
                <label htmlFor="stride-note" className="evat-label">
                  Ghi chú đánh giá thủ công
                </label>
                <textarea
                  id="stride-note"
                  data-testid="stride-note"
                  className="evat-input min-h-[96px] resize-y"
                  placeholder="Ghi lại bằng chứng, câu trả lời cho câu hỏi gợi ý và lý do kết luận. Không kết luận “an toàn” khi chưa có bằng chứng."
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  maxLength={4000}
                />
                <div className="mt-1 flex justify-between text-[11px] text-muted">
                  <span>Lưu trữ kèm người thực hiện và thời điểm (UTC+7).</span>
                  <span className="tabular-nums">{note.length}/4000</span>
                </div>
              </div>
              <div>
                <label htmlFor="stride-result" className="evat-label">
                  Kết luận thủ công (tùy chọn)
                </label>
                <Select id="stride-result" data-testid="stride-result" value={manualResult} onChange={(e) => setManualResult(e.target.value)}>
                  {MANUAL_RESULTS.map((r) => (
                    <option key={r.value} value={r.value}>
                      {r.label}
                    </option>
                  ))}
                </Select>
              </div>
              {cell.manual_updated_at ? (
                <p className="text-[11px] text-muted">Cập nhật lần cuối: {formatDateTime(cell.manual_updated_at)}</p>
              ) : null}
              {error ? <ErrorBanner message={error} /> : null}
            </div>
          )}
        </section>

        <div className="border-t border-subtle pt-4">
          <EvidencePanel
            projectId={project.id}
            strideAssessmentId={cell.assessment_id ?? null}
            initialEvidences={cell.evidences ?? []}
            canWrite={canWrite}
            finalized={project.status === "FINALIZED"}
            title="Bằng chứng đính kèm cho đánh giá thủ công"
            onChanged={() => void onRefresh()}
          />
        </div>

        <section className="border-t border-subtle pt-4">
          <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">
            <Bot className="h-3.5 w-3.5" aria-hidden />
            AI Advisory (tùy chọn, mặc định tắt)
          </h3>
          {!aiEnabled ? (
            <InfoNote>
              AI Advisory đang <strong>tắt</strong> theo mặc định. Quản trị nền tảng có thể bật trong trang Quản trị khi đã cấu hình endpoint LLM nội bộ/ZDR; mọi đầu ra AI luôn ở trạng thái <strong>UNVERIFIED</strong> và chỉ mang tính gợi ý câu hỏi.
            </InfoNote>
          ) : readOnly ? (
            <InfoNote>AI Advisory chỉ dành cho vai trò được ghi dữ liệu (VA_LEAD / VA_ENGINEER).</InfoNote>
          ) : (
            <div className="space-y-2.5">
              <div className="flex items-end gap-2">
                <div className="flex-1">
                  <label htmlFor="stride-ai-q" className="evat-label">
                    Câu hỏi bổ sung (tùy chọn)
                  </label>
                  <input
                    id="stride-ai-q"
                    className="evat-input"
                    placeholder="vd: Có bằng chứng nào về xác thực hai đầu luồng?"
                    value={advisoryQuestion}
                    onChange={(e) => setAdvisoryQuestion(e.target.value)}
                    maxLength={500}
                  />
                </div>
                <Button variant="secondary" icon={<Sparkles className="h-4 w-4" />} loading={advisoryLoading} onClick={() => void askAdvisory()} data-testid="stride-ai-ask">
                  Gợi ý
                </Button>
              </div>
              {advisoryError ? <ErrorBanner message={advisoryError} /> : null}
              {advisory ? (
                <div className="rounded-lg border border-advisory/30 bg-advisory/5 p-3" data-testid="stride-ai-output">
                  <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
                    <Badge tone="vex">UNVERIFIED</Badge>
                    <span className="text-[11px] text-muted">Mô hình: {advisory.model || "internal"}</span>
                  </div>
                  <p className="whitespace-pre-wrap text-xs leading-relaxed text-ink/90">{advisory.advisory}</p>
                  <p className="mt-2 text-[11px] text-muted">{advisory.notice}</p>
                </div>
              ) : null}
            </div>
          )}
        </section>
      </div>
    </Drawer>
  );
}

export function StridePage({ project }: { project: Project }) {
  const user = useAuthStore((s) => s.user);
  const flags = useAuthStore((s) => s.flags);
  const canWrite = canWriteProject(user);
  const [matrix, setMatrix] = useState<StrideMatrix | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState("matrix");
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("");
  const [selected, setSelected] = useState<{ targetType: string; targetKey: string; category: StrideCategory } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.stride.matrix(project.id);
      setMatrix(res);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [project.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const filteredRows = useMemo(() => {
    if (!matrix) return [];
    const term = search.trim().toLowerCase();
    return matrix.rows.filter((row) => {
      if (typeFilter && row.target_type !== typeFilter) return false;
      if (term) {
        const hay = `${row.label} ${row.sublabel} ${row.trust_boundary}`.toLowerCase();
        if (!hay.includes(term)) return false;
      }
      return true;
    });
  }, [matrix, search, typeFilter]);

  const selectedRow = selected && matrix ? matrix.rows.find((r) => r.target_type === selected.targetType && r.target_key === selected.targetKey) ?? null : null;
  const selectedCell = selectedRow && selected ? selectedRow.cells[selected.category] : null;

  const applyCellUpdate = (targetKey: string, category: StrideCategory, cell: StrideCell, summary: StrideMatrix["summary"]) => {
    setMatrix((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        summary,
        rows: prev.rows.map((row) =>
          row.target_key === targetKey ? { ...row, cells: { ...row.cells, [category]: cell } } : row,
        ),
      };
    });
  };

  const summary = matrix?.summary;

  return (
    <div>
      <PageHeader
        title="Rủi ro &amp; STRIDE"
        subtitle="Ma trận STRIDE theo từng thành phần và luồng cắt biên. Ô tự động tổng hợp tín hiệu từ dữ liệu đã nạp; ô thủ công lưu bằng chứng và câu trả lời của kỹ sư."
        meta={
          <span className="text-[11px] text-muted">
            Dự án: <strong className="text-ink">{project.name}</strong> · {project.code}
          </span>
        }
        actions={
          <>
            <Badge tone={flags.enable_ai_advisory ? "vex" : "neutral"}>
              <Bot className="h-3 w-3" aria-hidden />
              AI Advisory: {flags.enable_ai_advisory ? "Bật" : "Tắt"}
            </Badge>
            <Button variant="secondary" size="sm" icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={() => void load()} disabled={loading}>
              Tải lại
            </Button>
          </>
        }
      />

      {!flags.enable_ai_advisory ? (
        <InfoNote className="mb-4">
          AI Advisory mặc định <strong>tắt</strong>. Mọi đánh giá trong ma trận dựa trên bằng chứng đã nạp và ghi chú thủ công; không có kết luận tự động nào được coi là “an toàn”.
        </InfoNote>
      ) : null}

      {error ? (
        <ErrorBanner title="Không tải được ma trận STRIDE" message={error} action={<Button size="sm" onClick={() => void load()}>Thử lại</Button>} />
      ) : loading && !matrix ? (
        <LoadingBlock label="Đang dựng ma trận STRIDE…" />
      ) : matrix && summary ? (
        <>
          <div className="grid gap-3 sm:grid-cols-3 xl:grid-cols-6">
            {[
              { label: "Đối tượng", value: summary.rows, hint: `${summary.node_rows} thành phần · ${summary.flow_rows} luồng` },
              { label: "Độ bao phủ", value: `${summary.coverage_pct}%`, hint: `${summary.auto_cells + summary.manual_cells}/${summary.total_cells} ô có dữ liệu` },
              { label: "Ô tự động", value: summary.auto_cells, hint: "Từ tín hiệu dữ liệu nạp" },
              { label: "Ô thủ công", value: summary.manual_cells, hint: "Có ghi chú của kỹ sư" },
              { label: "Ô trống", value: summary.empty_cells, hint: "Chưa có tín hiệu/ghi chú" },
              { label: "Chưa gán nhãn", value: summary.unmapped_count, hint: "Phát hiện chưa ánh xạ STRIDE" },
            ].map((tile) => (
              <Card key={tile.label} className="px-3 py-2.5">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">{tile.label}</p>
                <p className="mt-0.5 text-[20px] font-semibold tabular-nums text-ink">{tile.value}</p>
                <p className="mt-0.5 text-[10px] leading-snug text-muted">{tile.hint}</p>
              </Card>
            ))}
          </div>

          <Card className="mt-4">
            <div className="flex flex-wrap items-center gap-2 px-4 pt-2">
              <Tabs
                items={[
                  { id: "matrix", label: "Ma trận STRIDE", count: filteredRows.length },
                  { id: "unmapped", label: "Phát hiện chưa gán nhãn", count: matrix.unmapped_findings.length },
                ]}
                active={tab}
                onChange={setTab}
                className="flex-1 border-b-0"
              />
            </div>

            {tab === "matrix" ? (
              <>
                <div className="flex flex-wrap items-center gap-2 border-b border-subtle px-4 py-3">
                  <div className="relative min-w-[220px] flex-1">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" aria-hidden />
                    <input
                      className="evat-input pl-8"
                      placeholder="Tìm thành phần, trust boundary…"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      aria-label="Tìm đối tượng STRIDE"
                      data-testid="stride-search"
                    />
                  </div>
                  <Select aria-label="Lọc loại đối tượng" className="w-[190px]" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
                    <option value="">Mọi đối tượng</option>
                    <option value="NODE_CLUSTER">Thành phần</option>
                    <option value="FLOW">Luồng dữ liệu</option>
                  </Select>
                  <span className="ml-auto text-[11px] text-muted">
                    Hiển thị <strong className="text-ink">{filteredRows.length}</strong> / {matrix.rows.length} đối tượng
                  </span>
                </div>

                {filteredRows.length === 0 ? (
                  <div className="p-4">
                    <EmptyState title="Không có đối tượng khớp bộ lọc" description="Thử xóa từ khóa tìm kiếm hoặc chọn lại loại đối tượng." />
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="evat-table min-w-[940px]" data-testid="stride-matrix">
                      <thead>
                        <tr>
                          <th className="sticky left-0 z-10 min-w-[224px] bg-surface">Đối tượng</th>
                          {CATEGORIES.map((cat) => (
                            <th key={cat} className="min-w-[116px] text-center" title={`${STRIDE_LABELS[cat]} — ${STRIDE_NAMES_VI[cat]}`}>
                              <span className="font-mono text-[13px] font-bold text-primary">{cat}</span>
                              <span className="ml-1.5 font-normal normal-case tracking-normal text-muted">{STRIDE_NAMES_VI[cat]}</span>
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {filteredRows.map((row) => (
                          <tr key={`${row.target_type}:${row.target_key}`} data-target-key={row.target_key} data-target-type={row.target_type}>
                            <td className="sticky left-0 z-10 bg-surface">
                              <div className="flex items-start gap-1.5">
                                <div className="min-w-0">
                                  <p className="flex items-center gap-1.5 text-[13px] font-medium text-ink">
                                    {row.is_crown_jewel ? <Crown className="h-3.5 w-3.5 shrink-0 text-critical" aria-label="Crown Jewel" /> : null}
                                    <span className="truncate" title={row.label}>
                                      {row.label}
                                    </span>
                                  </p>
                                  <p className="mt-0.5 truncate text-[10px] text-muted" title={row.sublabel}>
                                    {row.sublabel}
                                  </p>
                                  <div className="mt-1 flex flex-wrap items-center gap-1">
                                    {(row.layers && row.layers.length > 0 ? row.layers : [row.layer]).map((layer) => (
                                      <Badge key={layer} tone="neutral" title={LAYER_LABELS[layer] ?? layer}>
                                        {STRIDE_LAYER_SHORT[layer] ?? LAYER_LABELS[layer] ?? layer}
                                      </Badge>
                                    ))}
                                    {row.is_outlier ? (
                                      <Badge tone="medium">
                                        <AlertTriangle className="h-2.5 w-2.5" aria-hidden />
                                        Outlier
                                      </Badge>
                                    ) : null}
                                    {row.target_type === "FLOW" ? <Badge tone="neutral">Luồng</Badge> : null}
                                  </div>
                                </div>
                              </div>
                            </td>
                            {CATEGORIES.map((cat) => {
                              const cell = row.cells[cat];
                              return (
                                <td key={cat} className="p-1 align-top">
                                  <button
                                    type="button"
                                    data-category={cat}
                                    data-status={cell.status}
                                    aria-label={`${row.label} — ${STRIDE_LABELS[cat]} (${cell.status})`}
                                    onClick={() => setSelected({ targetType: row.target_type, targetKey: row.target_key, category: cat })}
                                    className={[
                                      "h-full w-full rounded-md border p-1.5 text-left transition-colors",
                                      cell.status === "AUTO"
                                        ? "border-primary/20 bg-primary/5 hover:border-primary/50"
                                        : cell.status === "MANUAL"
                                          ? "border-advisory/25 bg-advisory/5 hover:border-advisory/50"
                                          : "border-dashed border-subtle bg-transparent hover:border-primary/40 hover:bg-primary/5",
                                    ].join(" ")}
                                  >
                                    <CellContent cell={cell} />
                                  </button>
                                </td>
                              );
                            })}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            ) : (
              <div>
                {matrix.unmapped_findings.length === 0 ? (
                  <div className="p-4">
                    <EmptyState
                      icon={<CheckCircle2 className="h-5 w-5" />}
                      title="Tất cả phát hiện đã có ánh xạ STRIDE"
                      description="Không có phát hiện nào bị bỏ sót khỏi ma trận STRIDE."
                    />
                  </div>
                ) : (
                  <>
                    <div className="border-b border-subtle px-4 py-3">
                      <InfoNote tone="warning">
                        <span className="inline-flex items-start gap-1.5">
                          <FileQuestion className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
                          {matrix.unmapped_findings.length} phát hiện chưa có ánh xạ STRIDE nên chưa xuất hiện trong ma trận. Cần bổ sung ánh xạ trong bộ tri thức hoặc đánh giá thủ công có bằng chứng.
                        </span>
                      </InfoNote>
                    </div>
                    <div className="overflow-x-auto">
                      <table className="evat-table">
                        <thead>
                          <tr>
                            <th>Phát hiện</th>
                            <th>Tài sản</th>
                            <th>Nguồn</th>
                            <th>Mức gốc</th>
                          </tr>
                        </thead>
                        <tbody>
                          {matrix.unmapped_findings.map((item) => (
                            <tr key={item.finding_ref_id}>
                              <td>
                                <p className="font-medium text-ink">{item.title}</p>
                                <p className="mt-0.5 font-mono text-[10px] text-muted">
                                  {item.cve ? `${item.cve} · ` : ""}
                                  {item.vuln_id}
                                </p>
                              </td>
                              <td className="text-xs text-ink">{item.asset_name}</td>
                              <td>
                                <Badge tone="neutral">{DOMAIN_LABELS[item.source_domain] ?? item.source_domain}</Badge>
                              </td>
                              <td>
                                <SeverityBadge severity={item.severity} />
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}
              </div>
            )}
          </Card>
        </>
      ) : null}

      {selected && selectedRow && selectedCell ? (
        <StrideDrawer
          key={`${selectedRow.target_key}:${selected.category}`}
          project={project}
          row={selectedRow}
          category={selected.category}
          cell={selectedCell}
          canWrite={canWrite}
          aiEnabled={flags.enable_ai_advisory}
          onClose={() => setSelected(null)}
          onCellUpdated={(cell, nextSummary) => applyCellUpdate(selectedRow.target_key, selected.category, cell, nextSummary)}
          onRefresh={load}
        />
      ) : null}
    </div>
  );
}
