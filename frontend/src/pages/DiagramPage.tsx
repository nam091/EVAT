import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Copy,
  Crown,
  FileImage,
  FlaskConical,
  FileJson2,
  Image as ImageIcon,
  Maximize2,
  RefreshCw,
  ShieldAlert,
  Waypoints,
  Workflow,
} from "lucide-react";
import { api, errorMessage } from "../lib/api";
import {
  DOMAIN_LABELS,
  EXPOSURE_LABELS,
  LAYER_LABELS,
  OUTLIER_REASON_LABELS,
  SEVERITY_LABELS,
  formatDateTime,
  severityLabel,
} from "../lib/format";
import { navigate } from "../lib/router";
import type {
  FindingView,
  GraphEdge,
  GraphNode,
  GraphPayload,
  Layer,
  LintIssue,
  Project,
  SubdiagramPayload,
  WhatIfResult,
} from "../lib/types";
import { buildDiagramLayout, type DiagramLayout } from "../lib/diagram/layout";
import { downloadPngReport, downloadSvgReport } from "../lib/diagram/export";
import { canWriteProject, useAuthStore } from "../stores/auth";
import { useProjectStore } from "../stores/project";
import { toast } from "../stores/toast";
import { DiagramCanvas } from "../components/diagram/DiagramCanvas";
import { VerificationDrawer } from "../components/VerificationDrawer";
import { WhatIfDrawer } from "../features/what-if";
import { GraphOverridePanel } from "../features/graph-override";
import {
  Badge,
  Button,
  Drawer,
  EmptyState,
  ErrorBanner,
  InfoNote,
  LoadingBlock,
  Modal,
  MoreMenu,
  SeverityBadge,
  VerificationBadge,
  cn,
  type MenuItem,
} from "../components/ui";

type DiagramMode = "standard" | "attack" | "report";

const ALL_LAYERS: Layer[] = ["NETWORK", "APP_K8S", "AD"];
const LAYER_NAMES: Record<Layer, string> = { NETWORK: "Mạng", APP_K8S: "App / K8s", AD: "AD" };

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

function slugify(text: string): string {
  return text
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/gi, "d")
    .replace(/[^a-zA-Z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .toLowerCase()
    .slice(0, 48);
}

function NodeDetailDrawer({
  project,
  node,
  nodes,
  findings,
  findingsLoading,
  findingsError,
  canWrite,
  onClose,
  onOpenSubdiagram,
  onVerifyFinding,
  onReloadFindings,
  onOverrideChanged,
  onMerged,
}: {
  project: Project;
  node: GraphNode;
  nodes: GraphNode[];
  findings: FindingView[] | null;
  findingsLoading: boolean;
  findingsError: string | null;
  canWrite: boolean;
  onClose: () => void;
  onOpenSubdiagram: (id: string) => void;
  onVerifyFinding: (refId: string) => void;
  onReloadFindings: () => void;
  onOverrideChanged: () => Promise<void> | void;
  onMerged: () => void;
}) {
  const readOnly = !canWrite || project.status === "FINALIZED";
  const nodeFindings = useMemo(() => {
    if (!findings) return [];
    const keys = new Set<string>([node.key, node.id, ...(node.member_keys ?? [])]);
    return findings.filter((finding) => keys.has(finding.asset_key));
  }, [findings, node]);

  const flags = (node.flags ?? []).filter(Boolean);

  return (
    <Drawer
      open
      onClose={onClose}
      testId="node-drawer"
      widthClass="w-full max-w-[520px]"
      title={node.label}
      subtitle={
        <span className="flex flex-wrap items-center gap-1.5">
          <span className="font-medium text-ink">{node.role_tech || node.kind}</span>
          <span>·</span>
          <span>{(node.layers && node.layers.length > 0 ? node.layers : [node.layer]).map((layer) => LAYER_LABELS[layer] ?? layer).join(" · ")}</span>
          <span>·</span>
          <span>Trust boundary: {node.trust_boundary}</span>
        </span>
      }
      footer={
        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] text-muted">
            {readOnly ? "Chế độ chỉ đọc — không thể ghi nhận xác minh." : "Chọn phát hiện để xác minh ngay tại đây."}
          </span>
          <div className="flex items-center gap-2">
            {node.is_cluster ? (
              <Button variant="primary" icon={<Waypoints className="h-4 w-4" />} onClick={() => onOpenSubdiagram(node.id)} data-testid="open-subdiagram">
                Mở sơ đồ con
              </Button>
            ) : null}
            <Button variant="secondary" onClick={onClose}>
              Đóng
            </Button>
          </div>
        </div>
      }
    >
      <div className="space-y-5">
        <div className="flex flex-wrap items-center gap-1.5">
          <SeverityBadge severity={node.severity} />
          <Badge tone="neutral">Mức gốc: {SEVERITY_LABELS[node.original_max_severity] ?? node.original_max_severity}</Badge>
          <Badge tone="neutral">{node.finding_count} phát hiện</Badge>
          {(node.layers && node.layers.length > 0 ? node.layers : [node.layer]).map((layer) => (
            <Badge key={layer} tone="neutral">{LAYER_LABELS[layer] ?? layer}</Badge>
          ))}
          {node.member_count > 1 ? <Badge tone="primary">{node.member_count} thành phần</Badge> : null}
          {node.is_crown_jewel ? (
            <Badge tone="critical">
              <Crown className="h-3 w-3" aria-hidden />
              Crown Jewel
            </Badge>
          ) : null}
          {node.outlier ? (
            <Badge tone="medium">
              <AlertTriangle className="h-3 w-3" aria-hidden />
              Outlier
            </Badge>
          ) : null}
          {node.on_attack_path ? <Badge tone="high">Nằm trên đường tấn công</Badge> : null}
        </div>

        {node.outlier && node.outlier_reasons.length > 0 ? (
          <div>
            <h3 className="mb-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">Lý do tách Outlier</h3>
            <div className="flex flex-wrap gap-1.5">
              {node.outlier_reasons.map((reason) => (
                <Badge key={reason} tone="medium">
                  {OUTLIER_REASON_LABELS[reason] ?? reason}
                </Badge>
              ))}
            </div>
          </div>
        ) : null}

        {flags.length > 0 ? (
          <div>
            <h3 className="mb-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">Cờ cấu trúc</h3>
            <div className="flex flex-wrap gap-1.5">
              {flags.map((flag) => (
                <Badge key={flag} tone="low" className="font-mono">
                  {FLAG_LABELS[flag] ?? flag}
                </Badge>
              ))}
            </div>
          </div>
        ) : null}

        {node.is_cluster && node.members && node.members.length > 0 ? (
          <div>
            <h3 className="mb-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">Thành phần trong khối ({node.members.length})</h3>
            <ul className="space-y-1">
              {node.members.map((member) => (
                <li key={member.node_key} className="flex items-center justify-between gap-2 rounded-md border border-subtle bg-canvas/40 px-2.5 py-1.5">
                  <span className="flex min-w-0 items-center gap-1.5">
                    {member.outlier ? <AlertTriangle className="h-3 w-3 shrink-0 text-warn" aria-hidden /> : null}
                    <span className="truncate text-[12px] font-medium text-ink" title={member.name}>
                      {member.name}
                    </span>
                    <span className="shrink-0 text-[10px] text-muted">{member.kind}</span>
                  </span>
                  <SeverityBadge severity={member.severity} className="shrink-0" />
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        <GraphOverridePanel
          project={project}
          node={node}
          nodes={nodes}
          canWrite={canWrite}
          onChanged={onOverrideChanged}
          onMerged={onMerged}
        />

        <div className="border-t border-subtle pt-4">
          <div className="mb-2 flex items-center justify-between gap-2">
            <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">Phát hiện gắn với thành phần</h3>
            <Button variant="ghost" size="sm" icon={<RefreshCw className="h-3 w-3" />} onClick={onReloadFindings} disabled={findingsLoading}>
              Làm mới
            </Button>
          </div>
          {findingsError ? (
            <div className="mb-2">
              <ErrorBanner message={findingsError} />
            </div>
          ) : null}
          {findingsLoading && !findings ? (
            <LoadingBlock label="Đang tải phát hiện…" className="py-6" />
          ) : nodeFindings.length === 0 ? (
            <InfoNote>Không có phát hiện nào gắn với thành phần này.</InfoNote>
          ) : (
            <ul className="space-y-2">
              {nodeFindings.map((finding) => (
                <li key={finding.finding_ref_id} className="rounded-lg border border-subtle bg-surface p-3" data-finding-ref={finding.finding_ref_id}>
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-[12.5px] font-medium text-ink">{finding.title}</p>
                    <div className="flex shrink-0 flex-wrap items-center justify-end gap-1">
                      <SeverityBadge severity={finding.original_severity} />
                      {finding.residual_severity !== finding.original_severity ? <SeverityBadge severity={finding.residual_severity} /> : null}
                    </div>
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    {finding.cve ? <span className="rounded bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-primary">{finding.cve}</span> : null}
                    <span className="font-mono text-[10px] text-muted">{finding.vuln_id}</span>
                    <Badge tone="neutral">{DOMAIN_LABELS[finding.source_domain] ?? finding.source_domain}</Badge>
                    <VerificationBadge status={finding.verification_status} />
                    {finding.lateral_movement_warning ? (
                      <Badge tone="medium">
                        <ShieldAlert className="h-3 w-3" aria-hidden />
                        Lateral
                      </Badge>
                    ) : null}
                  </div>
                  {finding.verification ? (
                    <div className="mt-2 rounded-md bg-canvas/60 px-2 py-1.5 text-[11px] text-muted">
                      <p className="line-clamp-2">
                        <span className="font-semibold text-ink/80">Bằng chứng:</span> {finding.verification.evidence_note}
                      </p>
                      <p className="mt-1">
                        Tồn dư: <strong className="text-ink">{finding.residual_severity === "NONE" ? "Đã xử lý" : severityLabel(finding.residual_severity)}</strong> · Phơi nhiễm:{" "}
                        <strong className="text-ink">{EXPOSURE_LABELS[finding.effective_exposure]}</strong>
                        {finding.verification.compensating_control_type ? ` · ${finding.verification.compensating_control_type}` : ""}
                      </p>
                    </div>
                  ) : (
                    <p className="mt-2 text-[11px] text-muted">Chưa có xác minh — cần thu thập bằng chứng thực tế.</p>
                  )}
                  <div className="mt-2 flex items-center justify-between gap-2">
                    <span className="text-[10px] text-muted">
                      {finding.verification ? `Cập nhật ${formatDateTime(finding.verification.updated_at ?? finding.verification.created_at)}` : finding.required_evidence_hint ? "Có gợi ý bằng chứng cần thu thập" : ""}
                    </span>
                    <Button
                      variant={finding.verification ? "secondary" : "primary"}
                      size="sm"
                      onClick={() => onVerifyFinding(finding.finding_ref_id)}
                      data-testid={`node-finding-open-${finding.finding_ref_id}`}
                    >
                      {readOnly ? "Xem xác minh" : finding.verification ? "Sửa xác minh" : "Xác minh"}
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </Drawer>
  );
}

function EdgeDetailDrawer({
  project,
  edge,
  sourceLabel,
  targetLabel,
  canWrite,
  onClose,
  onUpdated,
}: {
  project: Project;
  edge: GraphEdge;
  sourceLabel: string;
  targetLabel: string;
  canWrite: boolean;
  onClose: () => void;
  onUpdated: () => void;
}) {
  const readOnly = !canWrite || project.status === "FINALIZED";
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<"CONFIRM" | "DISMISS" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const inferred = edge.provenance === "INFERRED" && edge.status !== "CONFIRMED";

  const runAction = async (action: "CONFIRM" | "DISMISS") => {
    const ids = (edge.raw_edge_ids ?? []).filter(Boolean);
    if (ids.length === 0) {
      setError("Không xác định được luồng gốc để cập nhật.");
      return;
    }
    setBusy(action);
    setError(null);
    try {
      await api.graph.provenance(project.id, { edge_ids: ids, action, note: note.trim() || undefined });
      toast.success(action === "CONFIRM" ? "Đã xác nhận luồng dữ liệu" : "Đã bỏ luồng dữ liệu", `${sourceLabel} → ${targetLabel}`);
      onUpdated();
      onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <Drawer
      open
      onClose={onClose}
      testId="edge-drawer"
      widthClass="w-full max-w-[480px]"
      title={edge.label || edge.kind}
      subtitle={
        <span className="flex flex-wrap items-center gap-1.5">
          <span className="font-medium text-ink">{sourceLabel}</span>
          <span>→</span>
          <span className="font-medium text-ink">{targetLabel}</span>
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
            <Button
              variant="danger"
              size="sm"
              loading={busy === "DISMISS"}
              disabled={busy !== null || edge.can_dismiss === false}
              onClick={() => void runAction("DISMISS")}
              data-testid="edge-dismiss"
            >
              Bỏ luồng
            </Button>
            <div className="flex items-center gap-2">
              <Button variant="secondary" onClick={onClose} disabled={busy !== null}>
                Đóng
              </Button>
              <Button
                variant="primary"
                loading={busy === "CONFIRM"}
                disabled={busy !== null}
                onClick={() => void runAction("CONFIRM")}
                data-testid="edge-confirm"
              >
                {edge.can_confirm ? "Xác nhận luồng" : "Xác nhận lại"}
              </Button>
            </div>
          </div>
        )
      }
    >
      <div className="space-y-5">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone={inferred ? "medium" : "pass"}>
            {inferred ? "Suy luận [Inferred]" : edge.provenance === "INFERRED" ? "Suy luận đã xác nhận" : "Quan sát được"}
          </Badge>
          <Badge tone={edge.status === "CONFIRMED" ? "pass" : "neutral"}>
            {edge.status === "CONFIRMED" ? "Đã xác nhận" : edge.status === "DISMISSED" ? "Đã bỏ" : "Đang hiệu lực"}
          </Badge>
          <Badge tone={edge.is_boundary_crossing ? "primary" : "neutral"}>{edge.is_boundary_crossing ? "Cắt biên tin cậy" : "Nội bộ"}</Badge>
          <Badge tone={edge.has_tls ? "pass" : "medium"}>{edge.has_tls ? "Có TLS" : "Chưa có TLS"}</Badge>
          <Badge tone={edge.has_auth ? "pass" : "medium"}>{edge.has_auth ? "Có xác thực" : "Chưa xác nhận xác thực"}</Badge>
        </div>

        {inferred ? (
          <InfoNote tone="warning" className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warn" aria-hidden />
            <span>
              Luồng này được <strong>suy luận</strong> từ dữ liệu tĩnh (kiến trúc/manifest), chưa có bằng chứng quan sát trực tiếp. Hãy xác nhận bằng log/cấu hình thực tế hoặc bỏ luồng nếu không tồn tại.
            </span>
          </InfoNote>
        ) : null}

        {edge.is_boundary_crossing && (!edge.has_tls || !edge.has_auth) ? (
          <InfoNote tone="warning" className="flex items-start gap-2">
            <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warn" aria-hidden />
            <span>Luồng cắt biên nhưng chưa được xác nhận đủ mã hóa/xác thực — được tính là tín hiệu STRIDE cho luồng.</span>
          </InfoNote>
        ) : null}

        <dl className="grid grid-cols-2 gap-2 text-xs">
          <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
            <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted">Loại luồng</dt>
            <dd className="mt-0.5 font-mono text-[11px] text-ink">{edge.kind}</dd>
          </div>
          <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
            <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted">Lớp</dt>
            <dd className="mt-0.5 text-ink">{LAYER_LABELS[edge.layer] ?? edge.layer}</dd>
          </div>
          <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
            <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted">Giao thức</dt>
            <dd className="mt-0.5 font-mono text-[11px] text-ink">{edge.protocol ?? "—"}</dd>
          </div>
          <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
            <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted">Cổng</dt>
            <dd className="mt-0.5 font-mono text-[11px] text-ink">{edge.port ?? "—"}</dd>
          </div>
          <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
            <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted">Số luồng gốc</dt>
            <dd className="mt-0.5 tabular-nums text-ink">{edge.count ?? 1}</dd>
          </div>
          <div className="rounded-lg border border-subtle bg-canvas/50 px-3 py-2">
            <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted">Trạng thái STRIDE</dt>
            <dd className="mt-0.5 text-ink">{edge.is_boundary_crossing || edge.kind !== "FLOW" ? "Có tín hiệu cần đánh giá" : "Không cắt biên"}</dd>
          </div>
        </dl>

        {!readOnly ? (
          <div>
            <label htmlFor="edge-note" className="evat-label">
              Ghi chú xác nhận nguồn gốc (tùy chọn)
            </label>
            <textarea
              id="edge-note"
              data-testid="edge-note"
              className="evat-input min-h-[72px] resize-y"
              placeholder="vd: Xác nhận từ log firewall ngày…, hoặc lý do bỏ luồng…"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              maxLength={1000}
            />
          </div>
        ) : null}

        {error ? <ErrorBanner message={error} /> : null}
      </div>
    </Drawer>
  );
}

export function DiagramPage({ project }: { project: Project }) {
  const user = useAuthStore((s) => s.user);
  const canWrite = canWriteProject(user);
  const refreshProject = useProjectStore((s) => s.refresh);
  const [mode, setMode] = useState<DiagramMode>("standard");
  const [activeLayers, setActiveLayers] = useState<Layer[]>(ALL_LAYERS);
  const [subcluster, setSubcluster] = useState<GraphNode | null>(null);
  const [payload, setPayload] = useState<GraphPayload | null>(null);
  const [subPayload, setSubPayload] = useState<SubdiagramPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [layout, setLayout] = useState<DiagramLayout | null>(null);
  const [layoutBuilding, setLayoutBuilding] = useState(false);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [verifyFindingRef, setVerifyFindingRef] = useState<string | null>(null);
  const [findings, setFindings] = useState<FindingView[] | null>(null);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [findingsError, setFindingsError] = useState<string | null>(null);
  const [lintOpen, setLintOpen] = useState(false);
  const [jsonOpen, setJsonOpen] = useState(false);
  const [whatIfOpen, setWhatIfOpen] = useState(false);
  const [whatIfResult, setWhatIfResult] = useState<WhatIfResult | null>(null);
  const [fitNonce, setFitNonce] = useState(0);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const layersKey = activeLayers.join(",");

  useEffect(() => {
    setSubcluster(null);
    setMode("standard");
    setActiveLayers(ALL_LAYERS);
    setFindings(null);
    setPayload(null);
    setSubPayload(null);
    setWhatIfOpen(false);
    setWhatIfResult(null);
  }, [project.id]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    const request = subcluster
      ? api.graph.subdiagram(project.id, subcluster.id)
      : api.graph.get(project.id, {
          layers: activeLayers.length === ALL_LAYERS.length ? undefined : layersKey,
          view: mode === "report" ? "report" : "standard",
        });
    request
      .then((res) => {
        if (cancelled) return;
        if (subcluster) setSubPayload(res as SubdiagramPayload);
        else setPayload(res as GraphPayload);
        setLoading(false);
      })
      .catch((err) => {
        if (cancelled) return;
        setError(errorMessage(err));
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [project.id, subcluster, activeLayers.length, layersKey, mode, refreshTick]);

  const model = useMemo(() => {
    if (subcluster && subPayload) {
      const nodes = subPayload.nodes.map((node) => ({ ...node, display_name: node.display_name ?? node.label }));
      return {
        nodes,
        edges: subPayload.edges,
        boundaries: [
          {
            name: subPayload.cluster.label,
            trust_boundary: subPayload.cluster.trust_boundary,
            cluster_ids: nodes.map((node) => node.id),
            layers: Array.from(new Set(nodes.map((node) => node.layer))),
            cluster_count: nodes.length,
            member_count: nodes.length,
          },
        ],
        attackPaths: subPayload.attack_paths,
        lint: [] as LintIssue[],
        isSubdiagram: true,
        frameTitle: subPayload.cluster.label,
      };
    }
    if (!payload) return null;
    return {
      nodes: payload.nodes,
      edges: payload.edges,
      boundaries: payload.boundaries,
      attackPaths: payload.attack_paths,
      lint: payload.lint,
      isSubdiagram: false,
      frameTitle: undefined,
    };
  }, [payload, subPayload, subcluster]);

  useEffect(() => {
    if (!model) {
      setLayout(null);
      return;
    }
    let cancelled = false;
    setLayoutBuilding(true);
    buildDiagramLayout({
      nodes: model.nodes,
      edges: model.edges,
      boundaries: model.boundaries,
      subdiagram: model.isSubdiagram,
      frameTitle: model.frameTitle,
    })
      .then((result) => {
        if (cancelled) return;
        setLayout(result);
        setLayoutBuilding(false);
      })
      .catch((err) => {
        if (cancelled) return;
        setLayoutBuilding(false);
        setError(errorMessage(err));
      });
    return () => {
      cancelled = true;
    };
  }, [model]);

  useEffect(() => {
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setVerifyFindingRef(null);
  }, [subcluster, mode === "report", layersKey]);

  const selectedNode = useMemo(
    () => (selectedNodeId && model ? model.nodes.find((node) => node.id === selectedNodeId) ?? null : null),
    [model, selectedNodeId],
  );
  const selectedEdge = useMemo(
    () => (selectedEdgeId && model ? model.edges.find((edge) => edge.id === selectedEdgeId) ?? null : null),
    [model, selectedEdgeId],
  );

  useEffect(() => {
    if (selectedNodeId && model && !model.nodes.some((node) => node.id === selectedNodeId)) setSelectedNodeId(null);
    if (selectedEdgeId && model && !model.edges.some((edge) => edge.id === selectedEdgeId)) setSelectedEdgeId(null);
  }, [model, selectedNodeId, selectedEdgeId]);

  const loadFindings = useCallback(async () => {
    setFindingsLoading(true);
    setFindingsError(null);
    try {
      const res = await api.findings.list(project.id, { include_inactive: false });
      setFindings(res.findings);
    } catch (err) {
      setFindingsError(errorMessage(err));
    } finally {
      setFindingsLoading(false);
    }
  }, [project.id]);

  useEffect(() => {
    if (selectedNodeId && findings === null && !findingsLoading) {
      void loadFindings();
    }
  }, [selectedNodeId, findings, findingsLoading, loadFindings]);

  const attackOverlay = useMemo(() => {
    const nodeIds = new Set<string>();
    const edgeIds = new Set<string>();
    if (!model || mode !== "attack") return { nodeIds, edgeIds };
    const paths = model.attackPaths?.paths ?? [];
    const rawToId = new Map<string, string>();
    for (const node of model.nodes) {
      rawToId.set(node.id, node.id);
      rawToId.set(node.key, node.id);
      for (const memberKey of node.member_keys ?? []) rawToId.set(memberKey, node.id);
    }
    for (const path of paths) {
      const pathNodeKeys = model.isSubdiagram ? path.node_keys : path.cluster_keys ?? path.node_keys;
      for (const key of pathNodeKeys) nodeIds.add(rawToId.get(key) ?? key);
      for (const step of path.steps ?? []) {
        const fromId = rawToId.get(step.from_key) ?? step.from_key;
        const toId = rawToId.get(step.to_key) ?? step.to_key;
        if (fromId === toId) continue;
        const matched = model.edges.find(
          (edge) => (edge.source === fromId && edge.target === toId) || (edge.source === toId && edge.target === fromId),
        );
        if (matched) edgeIds.add(matched.id);
      }
      if ((path.steps ?? []).length === 0) {
        for (let index = 0; index < pathNodeKeys.length - 1; index += 1) {
          const fromId = rawToId.get(pathNodeKeys[index]) ?? pathNodeKeys[index];
          const toId = rawToId.get(pathNodeKeys[index + 1]) ?? pathNodeKeys[index + 1];
          const matched = model.edges.find(
            (edge) => (edge.source === fromId && edge.target === toId) || (edge.source === toId && edge.target === fromId),
          );
          if (matched) edgeIds.add(matched.id);
        }
      }
    }
    return { nodeIds, edgeIds };
  }, [model, mode]);

  const whatIfOverlay = useMemo(() => {
    const nodeIds = new Set<string>();
    const edgeIds = new Set<string>();
    if (!payload || !whatIfResult) return { nodeIds, edgeIds };
    const rawToId = new Map<string, string>();
    for (const node of payload.nodes) {
      rawToId.set(node.id, node.id);
      rawToId.set(node.key, node.id);
      for (const memberKey of node.member_keys ?? []) rawToId.set(memberKey, node.id);
    }
    const addEdge = (fromKey: string | null | undefined, toKey: string | null | undefined) => {
      if (!fromKey || !toKey) return;
      const fromId = rawToId.get(fromKey) ?? fromKey;
      const toId = rawToId.get(toKey) ?? toKey;
      if (fromId === toId) return;
      const matched = payload.edges.find(
        (edge) => (edge.source === fromId && edge.target === toId) || (edge.source === toId && edge.target === fromId),
      );
      if (matched) edgeIds.add(matched.id);
    };
    for (const path of whatIfResult.eliminated_paths) {
      const keys = path.cluster_keys && path.cluster_keys.length > 0 ? path.cluster_keys : path.node_keys ?? [];
      for (const key of keys) {
        const id = rawToId.get(key) ?? key;
        if (payload.nodes.some((node) => node.id === id)) nodeIds.add(id);
      }
      for (const step of path.steps ?? []) addEdge(step.from_key, step.to_key);
      if ((path.steps ?? []).length === 0) {
        for (let index = 0; index < keys.length - 1; index += 1) addEdge(keys[index], keys[index + 1]);
      }
    }
    return { nodeIds, edgeIds };
  }, [payload, whatIfResult]);

  const openSubdiagram = (nodeId: string) => {
    if (!model) return;
    const node = model.nodes.find((item) => item.id === nodeId);
    if (!node || !node.is_cluster) return;
    setSubcluster(node);
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setVerifyFindingRef(null);
  };

  const exitSubdiagram = () => {
    setSubcluster(null);
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setVerifyFindingRef(null);
  };

  const toggleLayer = (layer: Layer) => {
    setActiveLayers((prev) => {
      if (prev.includes(layer)) {
        if (prev.length === 1) return prev;
        return prev.filter((item) => item !== layer);
      }
      return ALL_LAYERS.filter((item) => prev.includes(item) || item === layer);
    });
  };

  const exportName = (extension: string) => {
    const suffix = subcluster ? `-${slugify(subcluster.label) || "chi-tiet"}` : "";
    return `evat-${slugify(project.code) || "du-an"}-diagram${suffix}.${extension}`;
  };

  const handleExportSvg = () => {
    if (!svgRef.current || !layout) return;
    try {
      downloadSvgReport(svgRef.current, layout, exportName("svg"));
      toast.success("Đã xuất sơ đồ SVG", exportName("svg"));
    } catch (err) {
      toast.error("Không xuất được SVG", errorMessage(err));
    }
  };

  const handleExportPng = async () => {
    if (!svgRef.current || !layout) return;
    try {
      await downloadPngReport(svgRef.current, layout, exportName("png"));
      toast.success("Đã xuất sơ đồ PNG", exportName("png"));
    } catch (err) {
      toast.error("Không xuất được PNG", errorMessage(err));
    }
  };

  const handleExportDrawio = async () => {
    try {
      await api.overview.exportDrawio(project.id, `evat-${slugify(project.code) || "du-an"}-diagram.drawio`);
      toast.success("Đã xuất sơ đồ Draw.io", "Tệp .drawio tải về từ EVAT");
    } catch (err) {
      toast.error("Không xuất được Draw.io", errorMessage(err));
    }
  };

  const jsonPayload = subcluster ? subPayload : payload;

  const copyJson = async () => {
    if (!jsonPayload) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(jsonPayload, null, 2));
      toast.success("Đã sao chép JSON", "Dữ liệu đồ thị đã vào bộ nhớ tạm.");
    } catch {
      toast.error("Không sao chép được", "Trình duyệt từ chối quyền truy cập bộ nhớ tạm.");
    }
  };

  const menuItems: MenuItem[] = [
    { label: "Xuất SVG", icon: <FileImage className="h-3.5 w-3.5" />, onClick: handleExportSvg, disabled: !layout || layout.nodes.length === 0 },
    { label: "Xuất PNG", icon: <ImageIcon className="h-3.5 w-3.5" />, onClick: () => void handleExportPng(), disabled: !layout || layout.nodes.length === 0 },
    ...(!subcluster
      ? [{ label: "Xuất Draw.io", icon: <Workflow className="h-3.5 w-3.5" />, onClick: () => void handleExportDrawio(), disabled: loading }]
      : []),
    { label: "Xem JSON dữ liệu", icon: <FileJson2 className="h-3.5 w-3.5" />, onClick: () => setJsonOpen(true), disabled: !jsonPayload, dividerBefore: true },
    { label: "Căn lại khung", icon: <Maximize2 className="h-3.5 w-3.5" />, onClick: () => setFitNonce((value) => value + 1), disabled: !layout },
  ];

  const stats = payload?.stats;
  const attackPaths = model?.attackPaths;
  const lint = model?.lint ?? [];
  const lintWarnings = lint.filter((item) => item.severity === "WARNING").length;

  const selectedFinding = verifyFindingRef && findings ? findings.find((item) => item.finding_ref_id === verifyFindingRef) ?? null : null;
  const selectedSource = selectedEdge && model ? model.nodes.find((node) => node.id === selectedEdge.source) ?? null : null;
  const selectedTarget = selectedEdge && model ? model.nodes.find((node) => node.id === selectedEdge.target) ?? null : null;

  return (
    <div className="flex h-full min-h-0 flex-col bg-canvas" data-testid="diagram-page">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-subtle bg-surface px-4 py-2.5">
        <div className="flex min-w-0 items-center gap-2.5">
          {subcluster ? (
            <Button variant="ghost" size="sm" icon={<ArrowLeft className="h-3.5 w-3.5" />} onClick={exitSubdiagram} data-testid="subdiagram-back">
              Sơ đồ tổng
            </Button>
          ) : null}
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="truncate text-[15px] font-semibold text-ink">
                {subcluster ? `Chi tiết · ${subcluster.label}` : project.name}
              </h1>
              {subcluster ? <Badge tone="primary">Sơ đồ con</Badge> : <Badge tone={project.status === "FINALIZED" ? "pass" : "neutral"}>{project.status}</Badge>}
              {!subcluster && mode === "attack" ? (
                <Badge tone={attackPaths && attackPaths.paths.length > 0 ? "high" : "pass"}>
                  <ShieldAlert className="h-3 w-3" aria-hidden />
                  {attackPaths && attackPaths.paths.length > 0 ? `${attackPaths.paths.length} đường tấn công` : "Không còn đường tấn công"}
                </Badge>
              ) : null}
              {!subcluster && mode === "report" ? <Badge tone="primary">Thu gọn báo cáo</Badge> : null}
            </div>
            <p className="mt-0.5 truncate text-[11px] text-muted">
              {subcluster
                ? `${subcluster.trust_boundary} · ${model?.nodes.length ?? 0} thành phần bên trong khối`
                : stats
                  ? `${stats.clusters} khối · ${stats.edges} luồng · ${stats.active_findings} phát hiện · ${stats.crown_jewels} Crown Jewel · ${stats.outliers} outlier`
                  : "Đang tải thống kê đồ thị…"}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!subcluster ? (
            <>
              <div className="flex items-center overflow-hidden rounded-lg border border-subtle bg-canvas/50 p-0.5" role="group" aria-label="Chế độ xem sơ đồ">
                {(
                  [
                    { id: "standard", label: "DFD Chuẩn" },
                    { id: "attack", label: "Attack Path" },
                    { id: "report", label: "Thu gọn báo cáo" },
                  ] as { id: DiagramMode; label: string }[]
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    data-testid={`diagram-mode-${item.id}`}
                    aria-pressed={mode === item.id}
                    onClick={() => setMode(item.id)}
                    className={cn(
                      "h-7 rounded-md px-2.5 text-[12px] font-medium transition-colors",
                      mode === item.id ? "bg-primary text-primary-fg shadow-sm" : "text-muted hover:text-ink",
                    )}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-1" role="group" aria-label="Lớp dữ liệu">
                {ALL_LAYERS.map((layer) => {
                  const active = activeLayers.includes(layer);
                  const onlyOne = active && activeLayers.length === 1;
                  return (
                    <button
                      key={layer}
                      type="button"
                      data-testid={`layer-toggle-${layer}`}
                      aria-pressed={active}
                      disabled={onlyOne}
                      title={onlyOne ? "Cần giữ ít nhất một lớp" : `Bật/tắt lớp ${LAYER_NAMES[layer]}`}
                      onClick={() => toggleLayer(layer)}
                      className={cn(
                        "inline-flex h-7 items-center gap-1.5 rounded-lg border px-2 text-[11.5px] font-medium transition-colors",
                        active
                          ? "border-primary/35 bg-primary/10 text-primary"
                          : "border-subtle bg-surface text-muted hover:text-ink",
                        onlyOne && "cursor-not-allowed opacity-70",
                      )}
                    >
                      <span className={cn("h-1.5 w-1.5 rounded-full", active ? "bg-primary" : "bg-muted/40")} />
                      {LAYER_NAMES[layer]}
                    </button>
                  );
                })}
              </div>
            </>
          ) : null}

          {!subcluster ? (
            <Button
              variant="secondary"
              size="sm"
              icon={<FlaskConical className="h-3.5 w-3.5" />}
              onClick={() => setWhatIfOpen(true)}
              disabled={!payload || loading}
              data-testid="what-if-open"
            >
              What-If
            </Button>
          ) : null}

          {!subcluster ? (
            <button
              type="button"
              data-testid="diagram-lint-button"
              onClick={() => setLintOpen(true)}
              className={cn(
                "inline-flex h-8 items-center gap-1.5 rounded-lg border px-2.5 text-[11.5px] font-medium transition-colors",
                lintWarnings > 0
                  ? "border-warn/35 bg-warn/10 text-warn hover:bg-warn/15"
                  : "border-subtle bg-surface text-muted hover:text-ink",
              )}
              title="Kiểm tra chất lượng sơ đồ"
            >
              {lintWarnings > 0 ? <AlertTriangle className="h-3.5 w-3.5" aria-hidden /> : <CheckCircle2 className="h-3.5 w-3.5 text-pass" aria-hidden />}
              {lint.length > 0 ? `${lint.length} cảnh báo` : "Sơ đồ sạch"}
            </button>
          ) : null}

          <Button
            variant="secondary"
            size="icon"
            onClick={() => setRefreshTick((value) => value + 1)}
            aria-label="Tải lại sơ đồ"
            title="Tải lại sơ đồ"
            data-testid="diagram-refresh"
            disabled={loading}
          >
            <RefreshCw className={cn("h-3.5 w-3.5", loading && "animate-spin")} />
          </Button>
          <MoreMenu items={menuItems} testId="diagram-more-menu" />
        </div>
      </div>

      <div className="relative min-h-0 flex-1">
        {error && !model ? (
          <div className="p-5">
            <ErrorBanner
              title="Không tải được sơ đồ"
              message={error}
              action={
                <Button size="sm" onClick={() => setRefreshTick((value) => value + 1)}>
                  Thử lại
                </Button>
              }
            />
          </div>
        ) : !model || (!layout && loading) ? (
          <LoadingBlock label="Đang dựng sơ đồ luồng dữ liệu…" className="h-full" />
        ) : layout && layout.nodes.length === 0 ? (
          <div className="flex h-full items-center justify-center p-6">
            <EmptyState
              icon={<Waypoints className="h-5 w-5" />}
              title={subcluster ? "Khối này không có thành phần nào để hiển thị" : "Chưa có dữ liệu để dựng sơ đồ"}
              description={
                subcluster
                  ? "Quay lại sơ đồ tổng hoặc kiểm tra lại dữ liệu đã nạp."
                  : "Hãy nạp ít nhất một nguồn dữ liệu (Nessus, Kubernetes, mạng hoặc AD) để EVAT dựng đồ thị và sơ đồ DFD."
              }
              action={
                subcluster ? (
                  <Button onClick={exitSubdiagram}>Quay lại sơ đồ tổng</Button>
                ) : (
                  <Button variant="primary" onClick={() => navigate(`/projects/${project.id}/ingest`)}>
                    Nạp dữ liệu ngay
                  </Button>
                )
              }
            />
          </div>
        ) : layout ? (
          <>
            <DiagramCanvas
              layout={layout}
              attackMode={mode === "attack"}
              pathNodeIds={attackOverlay.nodeIds}
              pathEdgeIds={attackOverlay.edgeIds}
              whatIfEliminatedNodeIds={whatIfOverlay.nodeIds}
              whatIfEliminatedEdgeIds={whatIfOverlay.edgeIds}
              selectedNodeId={selectedNodeId}
              selectedEdgeId={selectedEdgeId}
              onSelectNode={(id) => {
                setSelectedEdgeId(null);
                setSelectedNodeId(id);
              }}
              onSelectEdge={(id) => {
                setSelectedNodeId(null);
                setSelectedEdgeId(id);
              }}
              onOpenSubdiagram={subcluster ? undefined : openSubdiagram}
              fitKey={`${fitNonce}:${subcluster ? subcluster.id : "main"}`}
              svgRef={svgRef}
            />
            {(loading || layoutBuilding) && (
              <div className="pointer-events-none absolute left-1/2 top-3 flex -translate-x-1/2 items-center gap-2 rounded-full border border-subtle bg-surface/95 px-3 py-1.5 text-[11px] font-medium text-muted shadow-sm">
                <RefreshCw className="h-3 w-3 animate-spin" aria-hidden />
                Đang cập nhật sơ đồ…
              </div>
            )}
            {whatIfResult ? (
              <div
                data-testid="what-if-result-banner"
                className="absolute left-4 top-3 z-10 flex max-w-[calc(100%-2rem)] flex-wrap items-center gap-2 rounded-lg border border-pass/40 bg-surface/95 px-3 py-1.5 text-[11px] text-ink shadow-sm"
              >
                <Badge tone="pass">What-If: đã triệt tiêu {whatIfResult.paths_eliminated} đường</Badge>
                <span className="text-muted">Nét đứt xanh trên sơ đồ thể hiện đường bị loại bỏ ({whatIfResult.paths_before} → {whatIfResult.paths_after}).</span>
                <Button variant="ghost" size="sm" onClick={() => setWhatIfOpen(true)}>
                  Xem lại
                </Button>
                <Button variant="ghost" size="sm" onClick={() => setWhatIfResult(null)} data-testid="what-if-clear-result-banner">
                  Xóa mô phỏng
                </Button>
              </div>
            ) : null}
            {error ? (
              <div className="absolute inset-x-4 top-12 z-10">
                <ErrorBanner message={error} />
              </div>
            ) : null}
          </>
        ) : null}
      </div>

      {selectedNode ? (
        <NodeDetailDrawer
          key={selectedNode.id}
          project={project}
          node={selectedNode}
          nodes={model?.nodes ?? payload?.nodes ?? []}
          findings={findings}
          findingsLoading={findingsLoading}
          findingsError={findingsError}
          canWrite={canWrite}
          onClose={() => setSelectedNodeId(null)}
          onOpenSubdiagram={(id) => {
            setSelectedNodeId(null);
            openSubdiagram(id);
          }}
          onVerifyFinding={(refId) => setVerifyFindingRef(refId)}
          onReloadFindings={() => void loadFindings()}
          onOverrideChanged={async () => {
            setRefreshTick((value) => value + 1);
            await loadFindings();
            await refreshProject();
          }}
          onMerged={() => setSelectedNodeId(null)}
        />
      ) : null}

      {selectedEdge && model ? (
        <EdgeDetailDrawer
          key={selectedEdge.id}
          project={project}
          edge={selectedEdge}
          sourceLabel={selectedSource?.label ?? selectedEdge.source}
          targetLabel={selectedTarget?.label ?? selectedEdge.target}
          canWrite={canWrite}
          onClose={() => setSelectedEdgeId(null)}
          onUpdated={() => {
            setRefreshTick((value) => value + 1);
            void refreshProject();
          }}
        />
      ) : null}

      {whatIfOpen && payload ? (
        <WhatIfDrawer
          project={project}
          nodes={payload.nodes}
          edges={payload.edges}
          boundaries={payload.boundaries}
          findings={findings}
          initialResult={whatIfResult}
          onResult={setWhatIfResult}
          onClose={() => setWhatIfOpen(false)}
        />
      ) : null}

      {selectedFinding ? (
        <VerificationDrawer
          key={selectedFinding.finding_ref_id}
          project={project}
          finding={selectedFinding}
          canWrite={canWrite}
          onClose={() => setVerifyFindingRef(null)}
          onSaved={async () => {
            await loadFindings();
            setRefreshTick((value) => value + 1);
            await refreshProject();
          }}
        />
      ) : null}

      <Modal
        open={lintOpen}
        onClose={() => setLintOpen(false)}
        title="Kiểm tra chất lượng sơ đồ"
        subtitle={`${lintWarnings} cảnh báo · ${lint.length - lintWarnings} ghi chú thông tin`}
        size="lg"
      >
        {lint.length === 0 ? (
          <EmptyState icon={<CheckCircle2 className="h-5 w-5" />} title="Sơ đồ sạch" description="Không phát hiện thành phần cô lập hay luồng cắt biên thiếu TLS/xác thực." />
        ) : (
          <ul className="space-y-2" data-testid="lint-list">
            {lint.map((issue, index) => (
              <li key={`${issue.code}-${issue.target_key}-${index}`}>
                <button
                  type="button"
                  onClick={() => {
                    setLintOpen(false);
                    if (model?.nodes.some((node) => node.id === issue.target_key)) {
                      setSelectedEdgeId(null);
                      setSelectedNodeId(issue.target_key);
                    } else if (model?.edges.some((edge) => edge.id === issue.target_key)) {
                      setSelectedNodeId(null);
                      setSelectedEdgeId(issue.target_key);
                    }
                  }}
                  className="flex w-full items-start gap-2.5 rounded-lg border border-subtle bg-surface px-3 py-2.5 text-left transition-colors hover:border-primary/40 hover:bg-primary/5"
                >
                  <Badge tone={issue.severity === "WARNING" ? "medium" : "neutral"} className="mt-0.5 shrink-0">
                    {issue.severity === "WARNING" ? "Cảnh báo" : "Thông tin"}
                  </Badge>
                  <div className="min-w-0">
                    <p className="text-[12.5px] text-ink">{issue.message}</p>
                    <p className="mt-0.5 font-mono text-[10px] text-muted">
                      {issue.code} · {issue.target_label}
                    </p>
                  </div>
                </button>
              </li>
            ))}
          </ul>
        )}
      </Modal>

      <Modal
        open={jsonOpen}
        onClose={() => setJsonOpen(false)}
        title="Dữ liệu đồ thị (JSON)"
        subtitle={subcluster ? `Sơ đồ con: ${subcluster.label}` : "Payload hiện tại từ API /graph"}
        size="xl"
        footer={
          <>
            <Button variant="secondary" icon={<Copy className="h-3.5 w-3.5" />} onClick={() => void copyJson()}>
              Sao chép JSON
            </Button>
            <Button variant="primary" onClick={() => setJsonOpen(false)}>
              Đóng
            </Button>
          </>
        }
      >
        <pre className="max-h-[60vh] overflow-auto rounded-lg border border-subtle bg-canvas p-3 font-mono text-[10.5px] leading-relaxed text-ink" data-testid="diagram-json">
          {jsonPayload ? JSON.stringify(jsonPayload, null, 2) : "Không có dữ liệu."}
        </pre>
      </Modal>
    </div>
  );
}
