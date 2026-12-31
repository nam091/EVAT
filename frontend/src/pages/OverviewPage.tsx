import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Activity,
  ArrowRight,
  Camera,
  CheckCircle2,
  Crown,
  FileJson2,
  FileSpreadsheet,
  GitCompareArrows,
  Layers,
  PlusCircle,
  RefreshCw,
  Route,
  ShieldAlert,
  Target,
  TrendingDown,
  Workflow,
} from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { VERIFICATION_STATUS_LABELS, formatDateTime, formatShortDateTime, severityLabel } from "../lib/format";
import type { DiffFinding, DiffPath, KpiPayload, Project, RetestDiff, Snapshot } from "../lib/types";
import { canWriteProject, useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";
import { KpiLayers } from "../components/KpiLayers";
import { TcvnCard } from "../features/tcvn";
import { ExportMenu } from "../features/export";
import {
  AnimatedNumber,
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  ErrorBanner,
  InfoNote,
  LoadingBlock,
  Modal,
  PageHeader,
  Select,
  SeverityBadge,
  Tabs,
} from "../components/ui";

function SnapshotModal({
  open,
  projectId,
  onClose,
  onCreated,
}: {
  open: boolean;
  projectId: string;
  onClose: () => void;
  onCreated: (snapshot: Snapshot) => void;
}) {
  const [label, setLabel] = useState("");
  const [kind, setKind] = useState<"BASELINE" | "RETEST">("BASELINE");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setLabel("");
      setKind("BASELINE");
      setError(null);
    }
  }, [open]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (label.trim().length < 2) {
      setError("Tên snapshot cần tối thiểu 2 ký tự.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const snap = await api.overview.createSnapshot(projectId, { label: label.trim(), kind });
      toast.success("Đã tạo snapshot", `${snap.label} · ${snap.kind}`);
      onCreated(snap);
      onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={() => (saving ? undefined : onClose())}
      title="Tạo snapshot đánh giá"
      subtitle="Lưu trạng thái phát hiện và đường tấn công tại thời điểm hiện tại để so sánh sau retest."
      closeOnBackdrop={!saving}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={saving}>
            Hủy
          </Button>
          <Button variant="primary" loading={saving} icon={<Camera className="h-4 w-4" />} type="submit" form="snapshot-form">
            Tạo snapshot
          </Button>
        </>
      }
    >
      <form id="snapshot-form" onSubmit={submit} className="space-y-4" noValidate>
        {error ? <ErrorBanner message={error} /> : null}
        <div>
          <label htmlFor="snapshot-label" className="evat-label">
            Tên snapshot <span className="text-danger">*</span>
          </label>
          <input
            id="snapshot-label"
            className="evat-input"
            data-autofocus
            data-testid="snapshot-label"
            placeholder="vd: Baseline trước đợt vá tháng 12"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            maxLength={160}
          />
        </div>
        <div>
          <label htmlFor="snapshot-kind" className="evat-label">
            Loại snapshot
          </label>
          <Select id="snapshot-kind" data-testid="snapshot-kind" value={kind} onChange={(e) => setKind(e.target.value as "BASELINE" | "RETEST")}>
            <option value="BASELINE">BASELINE — mốc so sánh ban đầu</option>
            <option value="RETEST">RETEST — mốc kiểm tra lại</option>
          </Select>
        </div>
      </form>
    </Modal>
  );
}

function FindingDiffList({ items, mode }: { items: DiffFinding[]; mode: "fixed" | "still_open" | "new" }) {
  if (items.length === 0) {
    return <p className="rounded-lg border border-dashed border-subtle px-3 py-4 text-center text-xs text-muted">Không có phát hiện nào.</p>;
  }
  return (
    <ul className="space-y-1.5">
      {items.map((item) => (
        <li key={`${item.source_domain}:${item.finding_ref_id}`} className="rounded-lg border border-subtle bg-surface px-3 py-2">
          <div className="flex items-start justify-between gap-2">
            <p className="text-[12px] font-medium text-ink">{item.title}</p>
            <div className="flex shrink-0 items-center gap-1">
              {mode === "still_open" ? (
                item.severity_changed ? (
                  <>
                    <span className="text-[10px] text-muted">{severityLabel(item.baseline_residual ?? item.baseline_severity ?? "INFO")}</span>
                    <ArrowRight className="h-3 w-3 text-muted" aria-hidden />
                    <SeverityBadge severity={item.current_residual ?? item.current_severity ?? "INFO"} />
                  </>
                ) : (
                  <SeverityBadge severity={item.current_residual ?? item.current_severity ?? "INFO"} />
                )
              ) : (
                <SeverityBadge severity={item.residual_severity ?? item.severity ?? "INFO"} />
              )}
            </div>
          </div>
          <p className="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] text-muted">
            {item.cve ? <span className="rounded bg-primary/10 px-1 font-mono font-semibold text-primary">{item.cve}</span> : null}
            <span className="font-mono">{item.vuln_id}</span>
            <span>· {item.asset_name}</span>
            {item.verification_status ? <span>· {VERIFICATION_STATUS_LABELS[item.verification_status] ?? item.verification_status}</span> : null}
          </p>
        </li>
      ))}
    </ul>
  );
}

function PathDiffList({ items, mode }: { items: DiffPath[]; mode: "blocked" | "still_open" | "new" }) {
  if (items.length === 0) {
    return <p className="rounded-lg border border-dashed border-subtle px-3 py-4 text-center text-xs text-muted">Không có đường tấn công nào.</p>;
  }
  return (
    <ul className="space-y-1.5">
      {items.map((item) => (
        <li key={item.hash} className="rounded-lg border border-subtle bg-surface px-3 py-2">
          <div className="flex items-center justify-between gap-2">
            <Badge tone={mode === "blocked" ? "pass" : mode === "new" ? "high" : "medium"}>
              {mode === "blocked" ? "Đã chặn" : mode === "new" ? "Mới" : "Còn sống"}
            </Badge>
            <span className="text-[10px] text-muted">
              Chi phí <strong className="text-ink">{item.cost}</strong>
              {item.crosses_domains ? " · liên miền" : ""}
            </span>
          </div>
          <p className="mt-1.5 text-[11px] leading-relaxed text-ink/85">{item.narrative}</p>
        </li>
      ))}
    </ul>
  );
}

export function OverviewPage({ project }: { project: Project }) {
  const user = useAuthStore((s) => s.user);
  const canWrite = canWriteProject(user);
  const [kpi, setKpi] = useState<KpiPayload | null>(null);
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [snapshotOpen, setSnapshotOpen] = useState(false);
  const [baselineId, setBaselineId] = useState("");
  const [currentId, setCurrentId] = useState("");
  const [diff, setDiff] = useState<RetestDiff | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffError, setDiffError] = useState<string | null>(null);
  const [diffTab, setDiffTab] = useState("findings");
  const [exporting, setExporting] = useState<"json" | "xlsx" | "drawio" | "retest" | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [kpiRes, snapRes] = await Promise.all([api.overview.kpi(project.id), api.overview.snapshots(project.id)]);
      setKpi(kpiRes);
      setSnapshots(snapRes.snapshots);
      setBaselineId((prev) => {
        if (prev && snapRes.snapshots.some((s) => s.id === prev)) return prev;
        const latestBaseline = snapRes.snapshots.find((s) => s.kind === "BASELINE");
        return latestBaseline?.id ?? snapRes.snapshots[0]?.id ?? "";
      });
      setCurrentId((prev) => (prev && snapRes.snapshots.some((s) => s.id === prev) ? prev : ""));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [project.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const runDiff = async () => {
    if (!baselineId) return;
    setDiffLoading(true);
    setDiffError(null);
    try {
      const res = await api.overview.retestDiff(project.id, baselineId, currentId || undefined);
      setDiff(res);
    } catch (err) {
      setDiffError(errorMessage(err));
      setDiff(null);
    } finally {
      setDiffLoading(false);
    }
  };

  const exportFile = async (kind: "json" | "xlsx" | "drawio" | "retest") => {
    if (kind === "retest" && !baselineId) {
      toast.error("Chưa có snapshot baseline", "Tạo snapshot BASELINE trước khi xuất Excel đối chiếu Retest.");
      return;
    }
    setExporting(kind);
    try {
      if (kind === "json") await api.overview.exportFindingsJson(project.id, `evat-${project.code}-findings.json`);
      else if (kind === "xlsx") await api.overview.exportFindingsXlsx(project.id, `evat-${project.code}-findings.xlsx`);
      else if (kind === "retest") {
        const filename = `evat-${project.code}-retest-diff.xlsx`;
        await api.overview.exportRetestDiffXlsx(project.id, filename, baselineId, currentId || undefined);
        toast.success("Đã xuất Excel đối chiếu Retest", filename);
        return;
      } else await api.overview.exportDrawio(project.id, `evat-${project.code}-diagram.drawio`);
      toast.success("Đã xuất tệp", `evat-${project.code}-${kind === "drawio" ? "diagram.drawio" : `findings.${kind}`}`);
    } catch (err) {
      toast.error("Không xuất được tệp", errorMessage(err));
    } finally {
      setExporting(null);
    }
  };

  const exportItems = [
    {
      key: "json",
      label: "JSON chuẩn hóa",
      hint: "findings.json",
      icon: <FileJson2 className="h-3.5 w-3.5" />,
      testId: "overview-export-json",
      onClick: () => void exportFile("json"),
      disabled: exporting !== null,
    },
    {
      key: "xlsx",
      label: "Excel 3 lớp (.xlsx)",
      hint: "Tổng quan, STRIDE, TCVN, đường tấn công",
      icon: <FileSpreadsheet className="h-3.5 w-3.5" />,
      testId: "overview-export-xlsx",
      onClick: () => void exportFile("xlsx"),
      disabled: exporting !== null,
    },
    {
      key: "drawio",
      label: "Sơ đồ Draw.io",
      hint: "diagram.drawio",
      icon: <Workflow className="h-3.5 w-3.5" />,
      testId: "overview-export-drawio",
      onClick: () => void exportFile("drawio"),
      disabled: exporting !== null,
    },
    {
      key: "retest",
      label: "Excel đối chiếu Retest",
      hint: "retest-diff.xlsx",
      icon: <FileSpreadsheet className="h-3.5 w-3.5" />,
      testId: "overview-export-retest-diff",
      onClick: () => void exportFile("retest"),
      disabled: exporting !== null || snapshots.length === 0 || !baselineId,
      dividerBefore: true,
    },
  ];

  const onSnapshotCreated = (snapshot: Snapshot) => {
    setSnapshots((prev) => [snapshot, ...prev]);
    setBaselineId(snapshot.id);
    setCurrentId("");
    setDiff(null);
    void load();
  };

  return (
    <div>
      <PageHeader
        title="Tổng quan &amp; Retest"
        meta={
          <span className="text-[11px] text-muted">
            Dự án: <strong className="text-ink">{project.name}</strong> · {project.code} · Crown Jewel: {(project.crown_jewel_roles ?? ["Database"]).join(", ")}
          </span>
        }
        actions={
          <>
            <Button variant="secondary" size="sm" icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={() => void load()} disabled={loading}>
              Tải lại
            </Button>
            <ExportMenu items={exportItems} disabled={exporting !== null} testId="overview-export-menu" />
            {canWrite ? (
              <Button variant="primary" size="sm" icon={<Camera className="h-4 w-4" />} onClick={() => setSnapshotOpen(true)} data-testid="create-snapshot-button">
                Tạo snapshot
              </Button>
            ) : null}
          </>
        }
      />

      {!canWrite ? <InfoNote className="mb-4">Vai trò DEV_INFRA chỉ được xem tổng quan, so sánh snapshot và xuất báo cáo.</InfoNote> : null}
      {project.status === "FINALIZED" ? (
        <InfoNote tone="warning" className="mb-4">
          Dự án đã <strong>FINALIZED</strong> — dữ liệu được khóa append-only; bạn vẫn có thể xem tổng quan, so sánh snapshot và xuất báo cáo.
        </InfoNote>
      ) : null}

      {error ? (
        <ErrorBanner title="Không tải được tổng quan" message={error} action={<Button size="sm" onClick={() => void load()}>Thử lại</Button>} />
      ) : loading && !kpi ? (
        <LoadingBlock label="Đang tổng hợp KPI và đường tấn công…" />
      ) : kpi ? (
        <div className="space-y-4">
          <KpiLayers summary={kpi.summary} />

          {kpi.tcvn ? <TcvnCard tcvn={kpi.tcvn} /> : null}

          <div className="motion-stagger grid gap-4 xl:grid-cols-2">
            <Card className="flex h-full flex-col">
              <CardHeader
                title="Đường tấn công &amp; điểm nghẽn"
                actions={
                  kpi.attack.topology_status === "INSUFFICIENT_TOPOLOGY" ? (
                    <Badge tone="medium">Chưa đủ dữ liệu topology</Badge>
                  ) : (
                    <Badge tone={kpi.attack.total_paths > 0 ? "high" : "pass"}>
                      <Route className="h-3 w-3" aria-hidden />
                      {kpi.attack.total_paths} đường tấn công
                    </Badge>
                  )
                }
              />
              <CardBody className="flex-1 space-y-4">
                <div className="grid grid-cols-3 gap-2">
                  <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Crown Jewel</p>
                    <AnimatedNumber value={kpi.attack.crown_jewels.length} delay={40} className="mt-0.5 block text-lg font-semibold text-ink" />
                  </div>
                  <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Điểm vào</p>
                    <AnimatedNumber value={kpi.attack.entry_points.length} delay={60} className="mt-0.5 block text-lg font-semibold text-ink" />
                  </div>
                  <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Liên miền</p>
                    <p className="mt-0.5 text-lg font-semibold text-ink">{kpi.attack.crosses_domains ? "Có" : "Không"}</p>
                  </div>
                </div>

                {kpi.attack.crown_jewels.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-muted">
                      <Crown className="h-3.5 w-3.5 text-critical" aria-hidden />
                      Crown Jewel:
                    </span>
                    {kpi.attack.crown_jewels.map((cj) => (
                      <Badge key={cj.key} tone="critical">
                        {cj.label}
                      </Badge>
                    ))}
                  </div>
                ) : null}

                <div>
                  <h3 className="mb-2 text-[11px] font-bold uppercase tracking-wider text-muted">Đường tấn công rẻ nhất</h3>
                  {kpi.attack.top_paths.length === 0 ? (
                    kpi.attack.topology_status === "INSUFFICIENT_TOPOLOGY" ? (
                      <InfoNote tone="warning">Chưa đủ dữ liệu topology để mô phỏng đường tấn công</InfoNote>
                    ) : (
                      <InfoNote tone="primary" className="flex items-start gap-2">
                        <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-pass" aria-hidden />
                        Không còn đường tấn công sống sót tới Crown Jewel theo dữ liệu và xác minh hiện tại.
                      </InfoNote>
                    )
                  ) : (
                    <ol className="space-y-2">
                      {kpi.attack.top_paths.map((path, index) => (
                        <li key={path.hash} className="rounded-lg border border-subtle bg-surface px-3 py-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="flex items-center gap-1.5 text-[11px] font-semibold text-muted">
                              <span className="flex h-4.5 w-4.5 items-center justify-center rounded-full bg-danger/10 px-1.5 text-[10px] font-bold text-danger">
                                {index + 1}
                              </span>
                              Đường tới {path.crown_jewel_label}
                            </span>
                            <div className="flex items-center gap-1">
                              {path.crosses_domains ? <Badge tone="high">Liên miền</Badge> : null}
                              <Badge tone="neutral">Chi phí {path.cost}</Badge>
                            </div>
                          </div>
                          <p className="mt-1.5 text-[12px] leading-relaxed text-ink/90">{path.display_narrative}</p>
                        </li>
                      ))}
                    </ol>
                  )}
                </div>

                {kpi.attack.top_choke_points.length > 0 ? (
                  <div>
                    <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">
                      <Target className="h-3.5 w-3.5" aria-hidden />
                      Điểm nghẽn giảm phơi nhiễm nhiều nhất
                    </h3>
                    <div className="space-y-1.5">
                      {kpi.attack.top_choke_points.map((cp) => (
                        <div key={`${cp.type}:${cp.key}`} className="flex items-center gap-2 rounded-md border border-subtle bg-canvas/40 px-2.5 py-1.5">
                          <Badge tone="neutral">{cp.type === "CLUSTER" ? "Khối" : cp.type === "NODE" ? "Nút" : "Luồng"}</Badge>
                          <span className="min-w-0 flex-1 truncate text-[12px] font-medium text-ink" title={cp.label}>
                            {cp.label}
                          </span>
                          <span className="shrink-0 text-[11px] text-muted">
                            {cp.paths_through} đường
                          </span>
                          <span className="w-24 shrink-0">
                            <span className="block h-1.5 w-full overflow-hidden rounded-full bg-canvas ring-1 ring-subtle">
                              <span className="kpi-bar-fill evat-bar-grow block h-full rounded-full bg-primary" style={{ width: `${Math.min(100, cp.exposure_reduction_pct)}%` }} />
                            </span>
                          </span>
                          <span className="w-11 shrink-0 text-right text-[11px] font-semibold tabular-nums text-primary">
                            <AnimatedNumber value={cp.exposure_reduction_pct} decimals={Number.isInteger(cp.exposure_reduction_pct) ? 0 : 1} prefix="-" suffix="%" />
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}
              </CardBody>
            </Card>

            <div className="flex h-full flex-col gap-4">
              <Card className="flex h-full flex-col">
                <CardHeader title="Đồ thị hợp nhất" />
                <CardBody className="flex-1">
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                    {[
                      { label: "Khối", value: kpi.graph.clusters },
                      { label: "Thành phần", value: kpi.graph.raw_nodes },
                      { label: "Luồng", value: kpi.graph.raw_edges },
                      { label: "Outlier", value: kpi.graph.outliers },
                    ].map((tile, index) => (
                      <div key={tile.label} className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
                        <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">{tile.label}</p>
                        <AnimatedNumber value={tile.value} delay={index * 30} className="mt-0.5 block text-lg font-semibold text-ink" />
                      </div>
                    ))}
                  </div>
                  <div className="mt-3 grid grid-cols-3 gap-2">
                    <div className="flex items-center justify-between rounded-lg border border-subtle px-3 py-2 text-xs">
                      <span className="text-muted">Mạng</span>
                      <strong className="tabular-nums text-ink"><AnimatedNumber value={kpi.graph.layers.network} delay={60} /></strong>
                    </div>
                    <div className="flex items-center justify-between rounded-lg border border-subtle px-3 py-2 text-xs">
                      <span className="text-muted">App / K8s</span>
                      <strong className="tabular-nums text-ink"><AnimatedNumber value={kpi.graph.layers.app_k8s} delay={80} /></strong>
                    </div>
                    <div className="flex items-center justify-between rounded-lg border border-subtle px-3 py-2 text-xs">
                      <span className="text-muted">AD</span>
                      <strong className="tabular-nums text-ink"><AnimatedNumber value={kpi.graph.layers.ad} delay={100} /></strong>
                    </div>
                  </div>
                  <div className="mt-3 flex items-center gap-2 text-[11px] text-muted">
                    <Layers className="h-3.5 w-3.5" aria-hidden />
                    Crown Jewel hiện có: <strong className="text-ink"><AnimatedNumber value={kpi.graph.crown_jewels} delay={100} /></strong>
                  </div>
                </CardBody>
              </Card>

              <Card className="flex h-full flex-col">
                <CardHeader
                  title="Snapshot đã lưu"
                  subtitle={`${snapshots.length} snapshot · mới nhất trước`}
                  actions={
                    canWrite ? (
                      <Button variant="secondary" size="sm" icon={<PlusCircle className="h-3.5 w-3.5" />} onClick={() => setSnapshotOpen(true)}>
                        Tạo mới
                      </Button>
                    ) : null
                  }
                />
                <CardBody className="flex-1">
                  {snapshots.length === 0 ? (
                    <EmptyState
                      icon={<Camera className="h-5 w-5" />}
                      title="Chưa có snapshot nào"
                      description="Tạo snapshot BASELINE trước khi vá để sau này so sánh phát hiện đã khắc phục, còn tồn tại và đường tấn công bị chặn."
                      action={canWrite ? <Button variant="primary" size="sm" onClick={() => setSnapshotOpen(true)}>Tạo snapshot đầu tiên</Button> : undefined}
                    />
                  ) : (
                    <ul className="space-y-1.5">
                      {snapshots.map((snap) => (
                        <li key={snap.id} className="flex items-center justify-between gap-3 rounded-lg border border-subtle bg-canvas/40 px-3 py-2">
                          <div className="min-w-0">
                            <p className="flex items-center gap-1.5 truncate text-[12px] font-medium text-ink">
                              {snap.label}
                              <Badge tone={snap.kind === "BASELINE" ? "primary" : "medium"}>{snap.kind}</Badge>
                            </p>
                            <p className="mt-0.5 text-[10px] text-muted">{formatDateTime(snap.created_at)}</p>
                          </div>
                          <div className="flex shrink-0 flex-wrap items-center justify-end gap-x-2 gap-y-0.5 text-[10px] text-muted">
                            <span>{snap.summary.findings ?? 0} phát hiện</span>
                            <span>·</span>
                            <span>{snap.summary.paths ?? 0} đường</span>
                            <span>·</span>
                            <span className="font-semibold text-danger">{snap.summary.critical_high ?? 0} Cao/Nghiêm trọng</span>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </CardBody>
              </Card>
            </div>
          </div>

          <Card className="flex flex-col">
            <CardHeader
              title="Retest &amp; so sánh sau xác minh"
              actions={
                <div className="flex flex-wrap items-center gap-2">
                  <Select
                    aria-label="Chọn snapshot baseline"
                    className="w-[230px]"
                    value={baselineId}
                    onChange={(e) => {
                      const next = e.target.value;
                      setBaselineId(next);
                      if (currentId === next) setCurrentId("");
                      setDiff(null);
                      setDiffError(null);
                    }}
                    disabled={snapshots.length === 0}
                    data-testid="baseline-select"
                  >
                    {snapshots.length === 0 ? <option value="">Chưa có snapshot</option> : null}
                    {snapshots.map((snap) => (
                      <option key={snap.id} value={snap.id}>
                        {snap.kind} · {snap.label} · {formatShortDateTime(snap.created_at)}
                      </option>
                    ))}
                  </Select>
                  <Select
                    aria-label="Chọn mốc đối chiếu"
                    className="w-[200px]"
                    value={currentId}
                    onChange={(e) => {
                      setCurrentId(e.target.value);
                      setDiff(null);
                      setDiffError(null);
                    }}
                    disabled={snapshots.length === 0}
                    data-testid="retest-current-select"
                  >
                    <option value="">Trạng thái hiện tại</option>
                    {snapshots
                      .filter((snap) => snap.id !== baselineId)
                      .map((snap) => (
                        <option key={snap.id} value={snap.id}>
                          {snap.kind} · {snap.label} · {formatShortDateTime(snap.created_at)}
                        </option>
                      ))}
                  </Select>
                  <Button
                    variant="primary"
                    size="sm"
                    icon={<GitCompareArrows className="h-3.5 w-3.5" />}
                    loading={diffLoading}
                    disabled={!baselineId}
                    onClick={() => void runDiff()}
                    data-testid="run-retest-diff"
                  >
                    So sánh
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    icon={<FileSpreadsheet className="h-3.5 w-3.5" />}
                    loading={exporting === "retest"}
                    disabled={!baselineId || exporting !== null}
                    onClick={() => void exportFile("retest")}
                    data-testid="retest-export-xlsx"
                  >
                    Xuất Excel
                  </Button>
                </div>
              }
            />
            <CardBody>
              {diffError ? (
                <div className="mb-3">
                  <ErrorBanner message={diffError} />
                </div>
              ) : null}
              {!diff && !diffError ? (
                <EmptyState
                  icon={<GitCompareArrows className="h-5 w-5" />}
                  title={snapshots.length === 0 ? "Chưa có baseline để so sánh" : "Chọn snapshot và bấm “So sánh”"}
                  description={
                    snapshots.length === 0
                      ? "Tạo snapshot BASELINE trước khi ghi nhận xác minh, sau đó quay lại đây để đo mức cải thiện."
                      : "EVAT sẽ đối chiếu danh sách phát hiện (Đã khắc phục / Vẫn còn / Mới) và đường tấn công (Đã chặn / Còn sống / Mới) giữa snapshot và hiện tại."
                  }
                />
              ) : diff ? (
                <div className="space-y-4" data-testid="retest-diff-result">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-subtle bg-canvas/50 px-3 py-2 text-[11px] text-muted">
                    <span>
                      Baseline: <strong className="text-ink">{diff.baseline.label}</strong> ({diff.baseline.kind}) · {formatDateTime(diff.baseline.created_at)}
                    </span>
                    <span>
                      Đối chiếu: <strong className="text-ink">{diff.current.label ?? "Trạng thái hiện tại"}</strong>
                      {diff.current.kind && diff.current.kind !== "LIVE" ? ` (${diff.current.kind})` : ""} · <strong className="text-ink">{diff.current.summary.findings}</strong> phát hiện ·{" "}
                      <strong className="text-ink">{diff.current.summary.paths}</strong> đường tấn công · <strong className="text-danger">{diff.current.summary.critical_high}</strong> Cao/Nghiêm trọng
                    </span>
                  </div>

                  <div className="motion-stagger grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                    <div className="rounded-lg border border-pass/30 bg-pass/5 px-3 py-2.5">
                      <p className="flex items-center gap-1.5 text-[11px] font-semibold text-pass">
                        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden />
                        Đã khắc phục
                      </p>
                      <AnimatedNumber value={diff.summary.fixed} className="mt-0.5 block text-[22px] font-semibold text-ink" testId="diff-fixed" />
                      <p className="text-[10px] text-muted">phát hiện không còn hiệu lực so với baseline</p>
                    </div>
                    <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2.5">
                      <p className="flex items-center gap-1.5 text-[11px] font-semibold text-muted">
                        <ShieldAlert className="h-3.5 w-3.5" aria-hidden />
                        Vẫn còn
                      </p>
                      <AnimatedNumber value={diff.summary.still_open} className="mt-0.5 block text-[22px] font-semibold text-ink" testId="diff-still-open" />
                      <p className="text-[10px] text-muted">phát hiện còn tồn tại (có thể đã đổi tồn dư)</p>
                    </div>
                    <div className="rounded-lg border border-danger/30 bg-danger/5 px-3 py-2.5">
                      <p className="flex items-center gap-1.5 text-[11px] font-semibold text-danger">
                        <TrendingDown className="h-3.5 w-3.5" aria-hidden />
                        Mới phát sinh
                      </p>
                      <AnimatedNumber value={diff.summary.new} className="mt-0.5 block text-[22px] font-semibold text-ink" testId="diff-new" />
                      <p className="text-[10px] text-muted">phát hiện chưa từng có trong baseline</p>
                    </div>
                    <div className="rounded-lg border border-primary/30 bg-primary/5 px-3 py-2.5">
                      <p className="flex items-center gap-1.5 text-[11px] font-semibold text-primary">
                        <Activity className="h-3.5 w-3.5" aria-hidden />
                        Đường tấn công bị chặn
                      </p>
                      <AnimatedNumber value={diff.summary.paths_blocked} className="mt-0.5 block text-[22px] font-semibold text-ink" testId="diff-paths-blocked" />
                      <p className="text-[10px] text-muted">
                        còn sống {diff.summary.paths_still_open} · mới {diff.summary.paths_new}
                      </p>
                    </div>
                  </div>

                  <Tabs
                    items={[
                      { id: "findings", label: "Phát hiện", count: diff.summary.fixed + diff.summary.still_open + diff.summary.new },
                      { id: "paths", label: "Đường tấn công", count: diff.summary.paths_blocked + diff.summary.paths_still_open + diff.summary.paths_new },
                    ]}
                    active={diffTab}
                    onChange={setDiffTab}
                  />

                  {diffTab === "findings" ? (
                    <div className="motion-stagger grid gap-4 lg:grid-cols-3">
                      <div>
                        <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-pass">
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden />
                          Đã khắc phục ({diff.summary.fixed})
                        </h3>
                        <FindingDiffList items={diff.findings.fixed} mode="fixed" />
                      </div>
                      <div>
                        <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden />
                          Vẫn còn ({diff.summary.still_open})
                        </h3>
                        <FindingDiffList items={diff.findings.still_open} mode="still_open" />
                      </div>
                      <div>
                        <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-danger">
                          <TrendingDown className="h-3.5 w-3.5" aria-hidden />
                          Mới ({diff.summary.new})
                        </h3>
                        <FindingDiffList items={diff.findings.new} mode="new" />
                      </div>
                    </div>
                  ) : (
                    <div className="motion-stagger grid gap-4 lg:grid-cols-3">
                      <div>
                        <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-pass">
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden />
                          Đã chặn ({diff.summary.paths_blocked})
                        </h3>
                        <PathDiffList items={diff.paths.blocked} mode="blocked" />
                      </div>
                      <div>
                        <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden />
                          Còn sống ({diff.summary.paths_still_open})
                        </h3>
                        <PathDiffList items={diff.paths.still_open} mode="still_open" />
                      </div>
                      <div>
                        <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-danger">
                          <TrendingDown className="h-3.5 w-3.5" aria-hidden />
                          Mới ({diff.summary.paths_new})
                        </h3>
                        <PathDiffList items={diff.paths.new} mode="new" />
                      </div>
                    </div>
                  )}
                </div>
              ) : null}
            </CardBody>
          </Card>
        </div>
      ) : null}

      <SnapshotModal open={snapshotOpen} projectId={project.id} onClose={() => setSnapshotOpen(false)} onCreated={onSnapshotCreated} />
    </div>
  );
}
