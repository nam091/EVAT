import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Copy,
  Crown,
  FileImage,
  FileJson2,
  Filter,
  FlaskConical,
  Image as ImageIcon,
  Maximize2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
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
  AttackPathsPayload,
  Boundary,
  BoundaryStub,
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
import { ExportMenu } from "../features/export";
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
  SegmentedControl,
  Select,
  SeverityBadge,
  VerificationBadge,
  cn,
  type MenuItem,
} from "../components/ui";

type DiagramMode = "standard" | "attack" | "report";
type FocusState = { type: "crown" | "boundary"; value: string; label: string } | null;

interface ViewModel {
  nodes: GraphNode[];
  edges: GraphEdge[];
  boundaries: Boundary[];
  attackPaths: AttackPathsPayload;
  lint: LintIssue[];
  isSubdiagram: boolean;
  frameTitle?: string;
  frameless: boolean;
  boundaryStubs: BoundaryStub[];
  breadcrumbLabel?: string;
  topologyInsufficient: boolean;
}

const ALL_LAYERS: Layer[] = ["NETWORK", "APP_K8S", "AD"];
const LAYER_NAMES: Record<Layer, string> = { NETWORK: "Mạng", APP_K8S: "App / K8s", AD: "AD" };
const MODE_ITEMS: { id: DiagramMode; label: string }[] = [
  { id: "standard", label: "Tổng quan" },
  { id: "attack", label: "Attack Path" },
  { id: "report", label: "Thu gọn" },
];
const TOPOLOGY_INSUFFICIENT_TEXT = "Chưa đủ dữ liệu topology để mô phỏng đường tấn công";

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

function buildBoundaries(nodes: GraphNode[]): Boundary[] {
  const map = new Map<string, GraphNode[]>();
  for (const node of nodes) {
    const name = node.trust_boundary || "Khác";
    const list = map.get(name) ?? [];
    list.push(node);
    map.set(name, list);
  }
  return Array.from(map.entries())
    .sort(([a], [b]) => {
      const ae = a.trim().toLowerCase() === "external" ? 0 : 1;
      const be = b.trim().toLowerCase() === "external" ? 0 : 1;
      if (ae !== be) return ae - be;
      return a.localeCompare(b);
    })
    .map(([name, members]) => ({
      name,
      trust_boundary: name,
      cluster_ids: members.map((node) => node.id),
      layers: Array.from(new Set(members.map((node) => node.layer))),
      cluster_count: members.length,
      member_count: members.reduce((sum, node) => sum + (node.member_count || 1), 0),
    }));
}

function clusterIdMap(nodes: GraphNode[]): Map<string, string> {
  const map = new Map<string, string>();
  for (const node of nodes) {
    map.set(node.id, node.id);
    map.set(node.key, node.id);
    for (const memberKey of node.member_keys ?? []) map.set(memberKey, node.id);
  }
  return map;
}

function buildAttackView(payload: GraphPayload): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const rawToCluster = clusterIdMap(payload.nodes);
  const knownIds = new Set(payload.nodes.map((node) => node.id));
  const ids = new Set<string>();
  for (const path of payload.attack_paths.paths ?? []) {
    const keys = path.cluster_keys && path.cluster_keys.length > 0 ? path.cluster_keys : path.node_keys ?? [];
    for (const key of keys) {
      const id = rawToCluster.get(key) ?? key;
      if (knownIds.has(id)) ids.add(id);
    }
  }
  if (ids.size === 0) return { nodes: [], edges: [] };
  const nodes = payload.nodes.filter((node) => ids.has(node.id));
  const edges = payload.edges.filter((edge) => ids.has(edge.source) && ids.has(edge.target));
  return { nodes, edges };
}

function buildFocusView(payload: GraphPayload, focus: NonNullable<FocusState>): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const nodes = payload.nodes;
  const edges = payload.edges;
  const rawToCluster = clusterIdMap(nodes);
  const knownIds = new Set(nodes.map((node) => node.id));
  const kept = new Set<string>();

  if (focus.type === "boundary") {
    const zoneIds = new Set(nodes.filter((node) => node.trust_boundary === focus.value).map((node) => node.id));
    for (const id of zoneIds) kept.add(id);
    for (const edge of edges) {
      if (zoneIds.has(edge.source) && !zoneIds.has(edge.target)) kept.add(edge.target);
      if (zoneIds.has(edge.target) && !zoneIds.has(edge.source)) kept.add(edge.source);
    }
  } else {
    const target = nodes.find((node) => node.id === focus.value) ?? nodes.find((node) => node.label === focus.label);
    const targetId = target?.id ?? focus.value;
    if (knownIds.has(targetId)) kept.add(targetId);
    const relevantPaths = (payload.attack_paths.paths ?? []).filter((path) => {
      const crownId = rawToCluster.get(path.crown_jewel_key) ?? path.crown_jewel_key;
      if (crownId === targetId) return true;
      return (path.cluster_keys ?? []).some((key) => (rawToCluster.get(key) ?? key) === targetId);
    });
    const paths = relevantPaths.length > 0 ? relevantPaths : payload.attack_paths.paths ?? [];
    for (const path of paths) {
      const keys = path.cluster_keys && path.cluster_keys.length > 0 ? path.cluster_keys : path.node_keys ?? [];
      for (const key of keys) {
        const id = rawToCluster.get(key) ?? key;
        if (knownIds.has(id)) kept.add(id);
      }
    }
    for (const edge of edges) {
      if (edge.source === targetId && knownIds.has(edge.target)) kept.add(edge.target);
      if (edge.target === targetId && knownIds.has(edge.source)) kept.add(edge.source);
    }
    if (target) {
      for (const node of nodes) {
        if (node.trust_boundary === target.trust_boundary) kept.add(node.id);
      }
    }
  }
  const keptNodes = nodes.filter((node) => kept.has(node.id));
  const keptEdges = edges.filter((edge) => kept.has(edge.source) && kept.has(edge.target));
  return { nodes: keptNodes, edges: keptEdges };
}

function buildComplexBoundaryStubs(payload: GraphPayload, clusterIds: string[]): BoundaryStub[] {
  const kept = new Set(clusterIds);
  const nodeById = new Map(payload.nodes.map((node) => [node.id, node]));
  const stubMap = new Map<string, BoundaryStub>();
  for (const edge of payload.edges) {
    const srcIn = kept.has(edge.source);
    const dstIn = kept.has(edge.target);
    if (srcIn === dstIn) continue;
    const outsideId = srcIn ? edge.target : edge.source;
    const outside = nodeById.get(outsideId);
    const direction = srcIn ? "outbound" : "inbound";
    const key = outsideId;
    const existing = stubMap.get(key);
    if (existing) {
      existing.count += 1;
      const directions = new Set(existing.directions ?? [existing.direction]);
      directions.add(direction);
      existing.directions = Array.from(directions).sort();
      if (existing.directions.length > 1) existing.direction = "both";
      const labels = new Set(existing.edge_labels ?? [existing.edge_label]);
      labels.add(edge.label);
      existing.edge_labels = Array.from(labels).sort();
    } else {
      stubMap.set(key, {
        node_key: outsideId,
        label: outside?.label ?? outsideId,
        trust_boundary: outside?.trust_boundary ?? "",
        direction,
        directions: [direction],
        edge_label: edge.label,
        edge_kind: edge.kind,
        edge_labels: [edge.label],
        count: 1,
      });
    }
  }
  return Array.from(stubMap.values()).sort((a, b) =>
    `${a.direction}|${a.trust_boundary}|${a.label}`.localeCompare(`${b.direction}|${b.trust_boundary}|${b.label}`),
  );
}

function NodeDetailDrawer({
  project,
  node,
  nodes,
  findings,
  findingsLoading,
  findingsError,
  canWrite,
  canOpenSubdiagram,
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
  canOpenSubdiagram: boolean;
  onClose: () => void;
  onOpenSubdiagram: (id: string) => void;
  onVerifyFinding: (refId: string) => void;
  onReloadFindings: () => void;
  onOverrideChanged: () => Promise<void> | void;
  onMerged: () => void;
}) {
  const readOnly = !canWrite || project.status === "FINALIZED";
  const [overrideOpen, setOverrideOpen] = useState(false);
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
            {canOpenSubdiagram && node.is_cluster ? (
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
          {node.is_complex ? <Badge tone="primary">{node.child_cluster_count ?? 0} khối con</Badge> : null}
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

        <div className="border-t border-subtle pt-4" data-testid="node-findings-section">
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
                    <p className="min-w-0 flex-1 break-words text-[12.5px] font-medium text-ink">{finding.title}</p>
                    <div className="flex min-w-0 max-w-[58%] flex-wrap items-center justify-end gap-1">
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
                  ) : null}
                  <div className="mt-2 flex items-center justify-between gap-2">
                    {finding.verification ? (
                      <span className="text-[10px] text-muted">
                        Cập nhật {formatDateTime(finding.verification.updated_at ?? finding.verification.created_at)}
                      </span>
                    ) : (
                      <span />
                    )}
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

        <section className="border-t border-subtle pt-4" data-testid="node-override-accordion">
          <button
            type="button"
            onClick={() => setOverrideOpen((value) => !value)}
            aria-expanded={overrideOpen}
            data-testid="node-override-toggle"
            className="flex w-full items-center justify-between gap-2 rounded-lg px-1 py-1 text-left transition-colors hover:text-ink"
          >
            <span className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden />
              Tùy chỉnh thủ công
            </span>
            <ChevronDown className={cn("h-4 w-4 text-muted transition-transform", overrideOpen && "rotate-180")} aria-hidden />
          </button>
          {overrideOpen ? (
            <div className="collapse-in mt-3">
              <GraphOverridePanel
                project={project}
                node={node}
                nodes={nodes}
                canWrite={canWrite}
                onChanged={onOverrideChanged}
                onMerged={onMerged}
              />
            </div>
          ) : null}
        </section>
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
            {inferred ? "Suy luận [Inferred]" : edge.provenance === "INFERRED" ? "Suy luận đã xác nhận" : edge.provenance === "MANUAL_VERIFIED" ? "Xác nhận thủ công" : "Quan sát được"}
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
  const [filterOpen, setFilterOpen] = useState(false);
  const [focus, setFocus] = useState<FocusState>(null);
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
  const [exporting, setExporting] = useState(false);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const layersKey = activeLayers.join(",");
  const focusKey = focus ? `${focus.type}:${focus.value}` : "";

  useEffect(() => {
    setSubcluster(null);
    setMode("standard");
    setActiveLayers(ALL_LAYERS);
    setFocus(null);
    setFilterOpen(false);
    setFindings(null);
    setPayload(null);
    setSubPayload(null);
    setWhatIfOpen(false);
    setWhatIfResult(null);
  }, [project.id]);

  useEffect(() => {
    let cancelled = false;
    setError(null);
    if (subcluster?.is_complex) {
      setLoading(false);
      return () => {
        cancelled = true;
      };
    }
    setLoading(true);
    const request = subcluster
      ? api.graph.subdiagram(project.id, subcluster.id)
      : api.graph.get(project.id, {
          layers: activeLayers.length === ALL_LAYERS.length ? undefined : layersKey,
          view: mode === "report" && !focus ? "report" : "standard",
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
  }, [project.id, subcluster, activeLayers.length, layersKey, mode, focusKey, refreshTick]);

  const model = useMemo<ViewModel | null>(() => {
    if (subcluster) {
      if (subcluster.is_complex) {
        if (!payload) return null;
        const ids = new Set(subcluster.cluster_ids ?? []);
        const nodes = payload.nodes
          .filter((node) => ids.has(node.id))
          .map((node) => ({ ...node, display_name: node.display_name ?? node.label }));
        const kept = new Set(nodes.map((node) => node.id));
        const edges = payload.edges.filter((edge) => kept.has(edge.source) && kept.has(edge.target));
        const boundaries = buildBoundaries(nodes);
        const boundaryStubs = buildComplexBoundaryStubs(payload, Array.from(kept));
        return {
          nodes,
          edges,
          boundaries,
          attackPaths: payload.attack_paths,
          lint: [] as LintIssue[],
          isSubdiagram: true,
          frameTitle: subcluster.label,
          frameless: false,
          boundaryStubs,
          breadcrumbLabel: subcluster.label,
          topologyInsufficient: (payload.topology_status ?? payload.attack_paths.summary.topology_status) === "INSUFFICIENT_TOPOLOGY",
        };
      }
      if (!subPayload) return null;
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
            member_count: nodes.reduce((sum, node) => sum + (node.member_count || 1), 0),
          },
        ],
        attackPaths: subPayload.attack_paths,
        lint: [] as LintIssue[],
        isSubdiagram: true,
        frameTitle: subPayload.cluster.label,
        frameless: false,
        boundaryStubs: subPayload.boundary_stubs ?? [],
        breadcrumbLabel: subPayload.cluster.label,
        topologyInsufficient: subPayload.attack_paths.summary.topology_status === "INSUFFICIENT_TOPOLOGY",
      };
    }
    if (!payload) return null;
    const topologyInsufficient = (payload.topology_status ?? payload.attack_paths.summary.topology_status) === "INSUFFICIENT_TOPOLOGY";
    if (focus) {
      const filtered = buildFocusView(payload, focus);
      return {
        nodes: filtered.nodes,
        edges: filtered.edges,
        boundaries: buildBoundaries(filtered.nodes),
        attackPaths: payload.attack_paths,
        lint: payload.lint,
        isSubdiagram: false,
        frameless: false,
        boundaryStubs: [],
        topologyInsufficient,
      };
    }
    if (mode === "standard" && payload.level0) {
      return {
        nodes: payload.level0.nodes,
        edges: payload.level0.edges,
        boundaries: payload.level0.boundaries,
        attackPaths: payload.attack_paths,
        lint: payload.lint,
        isSubdiagram: false,
        frameless: payload.level0.frameless,
        boundaryStubs: [],
        topologyInsufficient,
      };
    }
    if (mode === "attack") {
      const attackView = buildAttackView(payload);
      return {
        nodes: attackView.nodes,
        edges: attackView.edges,
        boundaries: buildBoundaries(attackView.nodes),
        attackPaths: payload.attack_paths,
        lint: payload.lint,
        isSubdiagram: false,
        frameless: false,
        boundaryStubs: [],
        topologyInsufficient,
      };
    }
    return {
      nodes: payload.nodes,
      edges: payload.edges,
      boundaries: payload.boundaries,
      attackPaths: payload.attack_paths,
      lint: payload.lint,
      isSubdiagram: false,
      frameless: false,
      boundaryStubs: [],
      topologyInsufficient,
    };
  }, [payload, subPayload, subcluster, mode, focus]);

  useEffect(() => {
    if (!model) {
      setLayout(null);
      return;
    }
    let cancelled = false;
    const controller = new AbortController();
    setLayoutBuilding(true);
    buildDiagramLayout({
      nodes: model.nodes,
      edges: model.edges,
      boundaries: model.boundaries,
      subdiagram: model.isSubdiagram,
      frameTitle: model.frameTitle,
      frameless: model.frameless,
      signal: controller.signal,
    })
      .then((result) => {
        if (cancelled) return;
        setLayout(result);
        setLayoutBuilding(false);
      })
      .catch((err) => {
        if (cancelled || controller.signal.aborted) return;
        setLayoutBuilding(false);
        setError(errorMessage(err));
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [model]);

  useEffect(() => {
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setVerifyFindingRef(null);
  }, [subcluster, mode, layersKey, focusKey]);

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

  const canOpenSubdiagram = !subcluster && !focus && mode === "standard" && Boolean(payload?.level0);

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
      const pathNodeKeys = model.isSubdiagram ? path.node_keys : path.cluster_keys?.length ? path.cluster_keys : path.node_keys ?? [];
      for (const key of pathNodeKeys) {
        const id = rawToId.get(key) ?? key;
        if (model.nodes.some((node) => node.id === id)) nodeIds.add(id);
      }
      const pairs: [string, string][] = [];
      if (model.isSubdiagram && (path.steps ?? []).length > 0) {
        for (const step of path.steps ?? []) pairs.push([step.from_key, step.to_key]);
      } else {
        for (let index = 0; index < pathNodeKeys.length - 1; index += 1) {
          pairs.push([pathNodeKeys[index], pathNodeKeys[index + 1]]);
        }
      }
      for (const [fromKey, toKey] of pairs) {
        const fromId = rawToId.get(fromKey) ?? fromKey;
        const toId = rawToId.get(toKey) ?? toKey;
        if (fromId === toId) continue;
        const matched = model.edges.find(
          (edge) => (edge.source === fromId && edge.target === toId) || (edge.source === toId && edge.target === fromId),
        );
        if (matched) edgeIds.add(matched.id);
      }
    }
    return { nodeIds, edgeIds };
  }, [model, mode]);

  const whatIfOverlay = useMemo(() => {
    const nodeIds = new Set<string>();
    const edgeIds = new Set<string>();
    if (!payload || !whatIfResult || !model) return { nodeIds, edgeIds };
    const modelNodeById = new Map(model.nodes.map((node) => [node.id, node]));
    const rawToCluster = clusterIdMap(payload.nodes);
    const clusterToModel = new Map<string, string>();
    for (const node of model.nodes) {
      clusterToModel.set(node.id, node.id);
      for (const cid of node.cluster_ids ?? []) clusterToModel.set(cid, node.id);
    }
    const resolveNode = (key: string | null | undefined): string | null => {
      if (!key) return null;
      if (modelNodeById.has(key)) return key;
      const clusterId = rawToCluster.get(key) ?? key;
      const modelId = clusterToModel.get(clusterId) ?? clusterId;
      return modelNodeById.has(modelId) ? modelId : null;
    };
    const addEdge = (fromKey: string | null | undefined, toKey: string | null | undefined) => {
      const fromId = resolveNode(fromKey);
      const toId = resolveNode(toKey);
      if (!fromId || !toId || fromId === toId) return;
      const matched = model.edges.find(
        (edge) => (edge.source === fromId && edge.target === toId) || (edge.source === toId && edge.target === fromId),
      );
      if (matched) edgeIds.add(matched.id);
    };
    for (const path of whatIfResult.eliminated_paths) {
      const keys = path.cluster_keys && path.cluster_keys.length > 0 ? path.cluster_keys : path.node_keys ?? [];
      for (const key of keys) {
        const id = resolveNode(key);
        if (id) nodeIds.add(id);
      }
      for (const step of path.steps ?? []) addEdge(step.from_key, step.to_key);
      if ((path.steps ?? []).length === 0) {
        for (let index = 0; index < keys.length - 1; index += 1) addEdge(keys[index], keys[index + 1]);
      }
    }
    return { nodeIds, edgeIds };
  }, [payload, whatIfResult, model]);

  const openSubdiagram = (nodeId: string) => {
    if (!model || !canOpenSubdiagram) return;
    const node = model.nodes.find((item) => item.id === nodeId);
    if (!node || !node.is_cluster) return;
    setSubPayload(null);
    setSubcluster(node);
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setVerifyFindingRef(null);
    setFilterOpen(false);
  };

  const exitSubdiagram = () => {
    setSubcluster(null);
    setSubPayload(null);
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
    const view = subcluster
      ? `chi-tiet-${slugify(subcluster.label) || "khoi"}`
      : focus
        ? `focus-${slugify(focus.label) || "loc"}`
        : mode === "attack"
          ? "attack-path"
          : mode === "report"
            ? "level1"
            : "level0";
    return `evat-dfd-${view}.${extension}`;
  };

  const handleExportSvg = () => {
    if (!svgRef.current || !layout) return;
    try {
      const filename = exportName("svg");
      downloadSvgReport(svgRef.current, layout, filename, { background: "#ffffff" });
      toast.success("Đã xuất sơ đồ SVG", filename);
    } catch (err) {
      toast.error("Không xuất được SVG", errorMessage(err));
    }
  };

  const handleExportPng = async (scale: 2 | 3) => {
    if (!svgRef.current || !layout) return;
    setExporting(true);
    try {
      const filename = exportName("png");
      await downloadPngReport(svgRef.current, layout, filename, { scale, background: "#ffffff" });
      toast.success(`Đã xuất sơ đồ PNG ${scale}x`, filename);
    } catch (err) {
      toast.error("Không xuất được PNG", errorMessage(err));
    } finally {
      setExporting(false);
    }
  };

  const handleExportDrawio = async () => {
    setExporting(true);
    try {
      await api.overview.exportDrawio(project.id, `evat-dfd-${slugify(project.code) || "du-an"}-diagram.drawio`);
      toast.success("Đã xuất sơ đồ Draw.io", "Tệp .drawio tải về từ EVAT");
    } catch (err) {
      toast.error("Không xuất được Draw.io", errorMessage(err));
    } finally {
      setExporting(false);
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

  const stats = payload?.stats;
  const attackPaths = model?.attackPaths ?? payload?.attack_paths;
  const lint = model?.lint ?? [];
  const lintWarnings = lint.filter((item) => item.severity === "WARNING").length;
  const topologyInsufficient = Boolean(model?.topologyInsufficient || (payload?.topology_status ?? payload?.attack_paths.summary.topology_status) === "INSUFFICIENT_TOPOLOGY");

  const menuItems: MenuItem[] = [
    {
      label: "Làm mới",
      icon: <RefreshCw className="h-3.5 w-3.5" />,
      onClick: () => setRefreshTick((value) => value + 1),
      disabled: loading,
      testId: "diagram-refresh",
    },
    {
      label: lint.length > 0 ? `Cảnh báo sơ đồ (${lint.length})` : "Cảnh báo sơ đồ",
      icon: lintWarnings > 0 ? <AlertTriangle className="h-3.5 w-3.5" /> : <CheckCircle2 className="h-3.5 w-3.5" />,
      onClick: () => setLintOpen(true),
      testId: "diagram-lint-button",
    },
    {
      label: "PNG 2x (nền trắng)",
      icon: <ImageIcon className="h-3.5 w-3.5" />,
      onClick: () => void handleExportPng(2),
      disabled: !layout || layout.nodes.length === 0 || exporting,
      dividerBefore: true,
      testId: "diagram-export-png-2x",
    },
    {
      label: "PNG 3x (nền trắng)",
      icon: <ImageIcon className="h-3.5 w-3.5" />,
      onClick: () => void handleExportPng(3),
      disabled: !layout || layout.nodes.length === 0 || exporting,
      testId: "diagram-export-png-3x",
    },
    {
      label: "Xuất SVG",
      icon: <FileImage className="h-3.5 w-3.5" />,
      onClick: handleExportSvg,
      disabled: !layout || layout.nodes.length === 0 || exporting,
      testId: "diagram-export-svg",
    },
    ...(!subcluster
      ? [
          {
            label: "Xuất Draw.io",
            icon: <Workflow className="h-3.5 w-3.5" />,
            onClick: () => void handleExportDrawio(),
            disabled: loading,
            testId: "diagram-export-drawio",
          },
        ]
      : []),
    {
      label: "Xem JSON dữ liệu",
      icon: <FileJson2 className="h-3.5 w-3.5" />,
      onClick: () => setJsonOpen(true),
      disabled: !jsonPayload,
      dividerBefore: true,
      testId: "diagram-json-open",
    },
    {
      label: "Đặt lại bố cục",
      icon: <Maximize2 className="h-3.5 w-3.5" />,
      onClick: () => setFitNonce((value) => value + 1),
      disabled: !layout,
      dividerBefore: true,
      testId: "diagram-reset-layout",
    },
  ];

  const exportMenuItems = [
    {
      key: "png-2x",
      label: "PNG 2x (nền trắng)",
      hint: exportName("png"),
      icon: <ImageIcon className="h-3.5 w-3.5" />,
      onClick: () => void handleExportPng(2),
      disabled: !layout || layout.nodes.length === 0 || exporting,
      testId: "diagram-export-menu-png-2x",
    },
    {
      key: "png-3x",
      label: "PNG 3x (nền trắng)",
      hint: exportName("png"),
      icon: <ImageIcon className="h-3.5 w-3.5" />,
      onClick: () => void handleExportPng(3),
      disabled: !layout || layout.nodes.length === 0 || exporting,
      testId: "diagram-export-menu-png-3x",
    },
    {
      key: "svg",
      label: "SVG chuẩn báo cáo",
      hint: exportName("svg"),
      icon: <FileImage className="h-3.5 w-3.5" />,
      onClick: handleExportSvg,
      disabled: !layout || layout.nodes.length === 0 || exporting,
      testId: "diagram-export-menu-svg",
    },
    ...(!subcluster
      ? [
          {
            key: "drawio",
            label: "Sơ đồ Draw.io",
            hint: "diagram.drawio",
            icon: <Workflow className="h-3.5 w-3.5" />,
            onClick: () => void handleExportDrawio(),
            disabled: loading || exporting,
            dividerBefore: true,
            testId: "diagram-export-menu-drawio",
          },
        ]
      : []),
  ];

  const crownOptions = useMemo(
    () => (payload ? payload.nodes.filter((node) => node.is_crown_jewel).sort((a, b) => a.label.localeCompare(b.label)) : []),
    [payload],
  );
  const boundaryOptions = useMemo(() => {
    if (!payload) return [];
    const names = payload.boundaries.map((boundary) => boundary.trust_boundary || boundary.name).filter(Boolean);
    return Array.from(new Set(names)).sort((a, b) => a.localeCompare(b));
  }, [payload]);

  const selectedFinding = verifyFindingRef && findings ? findings.find((item) => item.finding_ref_id === verifyFindingRef) ?? null : null;
  const selectedSource = selectedEdge && model ? model.nodes.find((node) => node.id === selectedEdge.source) ?? null : null;
  const selectedTarget = selectedEdge && model ? model.nodes.find((node) => node.id === selectedEdge.target) ?? null : null;

  const attackBadge = (() => {
    if (topologyInsufficient) return <Badge tone="medium">Chưa đủ dữ liệu topology</Badge>;
    const count = attackPaths?.paths.length ?? 0;
    return (
      <Badge tone={count > 0 ? "high" : "pass"}>
        <ShieldAlert className="h-3 w-3" aria-hidden />
        {count > 0 ? `${count} đường tấn công` : "Không còn đường tấn công"}
      </Badge>
    );
  })();

  const breadcrumb = model?.breadcrumbLabel ? (
    <div
      data-testid="diagram-breadcrumb"
      className="pointer-events-auto inline-flex items-center gap-1 rounded-lg border border-subtle bg-surface/95 px-2.5 py-1 text-[11px] font-medium text-ink shadow-sm"
    >
      <button type="button" onClick={exitSubdiagram} className="text-primary hover:underline" data-testid="breadcrumb-root">
        Tổng quan
      </button>
      <span className="text-muted"> / </span>
      <span className="max-w-[260px] truncate" title={model.breadcrumbLabel}>
        {model.breadcrumbLabel}
      </span>
    </div>
  ) : undefined;

  const focusPill = focus && !subcluster && model ? (
    <div
      data-testid="focus-pill"
      className="pointer-events-auto inline-flex items-center gap-1.5 rounded-full border border-primary/35 bg-surface/95 px-2.5 py-1 text-[11px] font-medium text-primary shadow-sm"
    >
      <span>
        Đang lọc: {focus.label} ({model.nodes.length}/{payload?.nodes.length ?? 0} khối)
      </span>{" "}
      <button
        type="button"
        onClick={() => setFocus(null)}
        aria-label="Bỏ lọc"
        data-testid="focus-clear"
        className="rounded-full px-1 text-[13px] leading-none text-primary hover:bg-primary/10"
      >
        ×
      </button>
    </div>
  ) : undefined;

  const boundaryStubs = model && model.boundaryStubs.length > 0 ? (
    <div
      data-testid="boundary-stubs"
      className="rounded-lg border border-dashed border-subtle bg-surface/90 p-2 shadow-sm backdrop-blur-sm"
    >
      <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-muted">Cổng biên</p>
      <div className="flex flex-wrap gap-1.5">
        {model.boundaryStubs.slice(0, 8).map((stub) => (
          <span
            key={stub.node_key}
            data-testid="boundary-stub-pill"
            data-stub-node={stub.label}
            data-stub-count={stub.count}
            className="inline-flex max-w-full items-center gap-1 rounded-full border border-subtle bg-canvas/70 px-2 py-0.5 text-[10px] text-muted"
            title={`${stub.direction === "outbound" ? "Ra" : stub.direction === "inbound" ? "Vào" : "Hai chiều"} · ${(stub.edge_labels ?? [stub.edge_label]).join(", ")}`}
          >
            <span className="text-primary">↔</span>
            <span className="max-w-[150px] truncate font-medium text-ink">{stub.label}</span>
            {stub.trust_boundary ? <span className="max-w-[80px] truncate">· {stub.trust_boundary}</span> : null}
            {stub.count > 1 ? (
              <span className="shrink-0 rounded-full bg-primary/10 px-1 font-semibold text-primary">×{stub.count}</span>
            ) : null}
          </span>
        ))}
        {model.boundaryStubs.length > 8 ? <span className="text-[10px] text-muted">+{model.boundaryStubs.length - 8}</span> : null}
      </div>
    </div>
  ) : undefined;

  return (
    <div className="flex h-full min-h-0 flex-col bg-canvas" data-testid="diagram-page">
      <div
        className="flex flex-nowrap items-center justify-between gap-2 border-b border-subtle bg-surface px-3 py-2"
        data-testid="diagram-header"
      >
        <div className="flex min-w-0 flex-1 items-center gap-2">
          <h1
            className="truncate text-[14px] font-semibold text-ink"
            title={
              stats
                ? `${project.name} · ${stats.clusters} khối · ${stats.edges} luồng · ${stats.active_findings} phát hiện · ${stats.crown_jewels} Crown Jewel`
                : project.name
            }
          >
            {project.name}
          </h1>
          <Badge tone={project.status === "FINALIZED" ? "pass" : "neutral"}>{project.status}</Badge>
          {subcluster ? <Badge tone="primary">Sơ đồ con</Badge> : null}
          {!subcluster && mode === "attack" ? attackBadge : null}
          {!subcluster && mode === "report" ? <Badge tone="primary">Thu gọn</Badge> : null}
        </div>

        <div className="flex shrink-0 flex-nowrap items-center gap-1.5">
          <SegmentedControl
            items={MODE_ITEMS.map((item) => ({
              id: item.id,
              label: item.label,
              testId: `diagram-mode-${item.id}`,
              disabled: Boolean(subcluster),
            }))}
            active={mode}
            onChange={(id) => setMode(id as DiagramMode)}
            ariaLabel="Chế độ xem sơ đồ"
            testId="dfd-mode-control"
          />

          <div className="relative">
            <Button
              variant="secondary"
              size="sm"
              icon={<Filter className="h-3.5 w-3.5" />}
              onClick={() => setFilterOpen((value) => !value)}
              aria-expanded={filterOpen}
              disabled={Boolean(subcluster)}
              data-testid="diagram-filter-button"
            >
              Lọc ▾
            </Button>
            {filterOpen && !subcluster ? (
              <div
                data-testid="diagram-filter-popover"
                className="pop-in absolute right-0 z-40 mt-1 w-[286px] rounded-lg border border-subtle bg-surface p-3 shadow-xl"
              >
                <div>
                  <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted">Lớp dữ liệu</p>
                  <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Lớp dữ liệu">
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
                            "inline-flex h-7 items-center gap-1.5 rounded-lg border px-2 text-[11px] font-medium transition-colors",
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
                </div>
                <div className="mt-3 border-t border-subtle pt-3">
                  <label htmlFor="diagram-focus-select" className="mb-1.5 block text-[10px] font-semibold uppercase tracking-wider text-muted">
                    Focus Crown Jewel / Trust Boundary
                  </label>
                  <Select
                    id="diagram-focus-select"
                    data-testid="focus-select"
                    value={focusKey}
                    onChange={(event) => {
                      const value = event.target.value;
                      if (!value) {
                        setFocus(null);
                        return;
                      }
                      const separator = value.indexOf(":");
                      const kind = value.slice(0, separator);
                      const target = value.slice(separator + 1);
                      if (kind === "crown") {
                        const node = payload?.nodes.find((item) => item.id === target);
                        setFocus({ type: "crown", value: target, label: node?.label ?? target });
                      } else if (kind === "boundary") {
                        setFocus({ type: "boundary", value: target, label: target });
                      }
                      setFilterOpen(false);
                    }}
                  >
                    <option value="">Không lọc</option>
                    <optgroup label="Crown Jewel">
                      {crownOptions.map((node) => (
                        <option key={node.id} value={`crown:${node.id}`}>
                          {node.label}
                        </option>
                      ))}
                    </optgroup>
                    <optgroup label="Trust Boundary / Zone">
                      {boundaryOptions.map((name) => (
                        <option key={name} value={`boundary:${name}`}>
                          {name}
                        </option>
                      ))}
                    </optgroup>
                  </Select>
                  {focus ? (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="mt-2 w-full"
                      onClick={() => {
                        setFocus(null);
                        setFilterOpen(false);
                      }}
                      data-testid="focus-clear-menu"
                    >
                      Bỏ lọc hiện tại
                    </Button>
                  ) : null}
                </div>
              </div>
            ) : null}
          </div>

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
          <ExportMenu
            items={exportMenuItems}
            disabled={!layout || layout.nodes.length === 0 || exporting}
            testId="diagram-export-menu"
          />
          <MoreMenu items={menuItems} testId="diagram-more-menu" buttonClassName="!h-8 !w-8" />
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
              title={
                topologyInsufficient && !subcluster
                  ? TOPOLOGY_INSUFFICIENT_TEXT
                  : subcluster
                    ? "Khối này không có thành phần nào để hiển thị"
                    : mode === "attack"
                      ? "Không còn đường tấn công sống sót"
                      : "Chưa có dữ liệu để dựng sơ đồ"
              }
              description={
                topologyInsufficient && !subcluster
                  ? "Cần bổ sung luồng dữ liệu, điểm vào External và Crown Jewel để mô phỏng đường tấn công."
                  : subcluster
                    ? "Quay lại sơ đồ tổng hoặc kiểm tra lại dữ liệu đã nạp."
                    : mode === "attack"
                      ? "Theo dữ liệu và xác minh hiện tại, không còn đường tấn công sống sót tới Crown Jewel."
                      : "Hãy nạp ít nhất một nguồn dữ liệu (Nessus, Kubernetes, mạng hoặc AD) để EVAT dựng đồ thị và sơ đồ DFD."
              }
              action={
                subcluster ? (
                  <Button onClick={exitSubdiagram}>Quay lại sơ đồ tổng</Button>
                ) : mode === "attack" ? (
                  <Button variant="secondary" onClick={() => setMode("standard")}>
                    Về tổng quan
                  </Button>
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
              whatIfActive={Boolean(whatIfResult)}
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
              onClearSelection={() => {
                setSelectedNodeId(null);
                setSelectedEdgeId(null);
              }}
              onOpenSubdiagram={canOpenSubdiagram ? openSubdiagram : undefined}
              fitKey={`${fitNonce}:${subcluster ? subcluster.id : "main"}:${mode}:${focusKey}:${layersKey}`}
              svgRef={svgRef}
              breadcrumb={breadcrumb}
              focusPill={focusPill}
              boundaryStubs={boundaryStubs}
            />
            {(loading || layoutBuilding) && (
              <div className="pointer-events-none absolute left-1/2 top-3 z-10 flex -translate-x-1/2 items-center gap-2 rounded-full border border-subtle bg-surface/95 px-3 py-1.5 text-[11px] font-medium text-muted shadow-sm">
                <RefreshCw className="h-3 w-3 animate-spin" aria-hidden />
                Đang cập nhật sơ đồ…
              </div>
            )}
            {topologyInsufficient && !subcluster && model.nodes.length > 0 ? (
              <div
                data-testid="topology-insufficient-notice"
                className="absolute left-1/2 top-3 z-10 -translate-x-1/2 rounded-lg border border-warn/40 bg-surface/95 px-3 py-1.5 text-[11px] font-medium text-warn shadow-sm"
              >
                {TOPOLOGY_INSUFFICIENT_TEXT}
              </div>
            ) : null}
            {whatIfResult ? (
              <div
                data-testid="what-if-result-banner"
                className="absolute bottom-4 left-4 z-10 flex max-w-[calc(100%-6.5rem)] flex-wrap items-center gap-2 rounded-lg border border-pass/40 bg-surface/95 px-3 py-1.5 text-[11px] text-ink shadow-sm"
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
          nodes={payload?.nodes ?? model?.nodes ?? []}
          findings={findings}
          findingsLoading={findingsLoading}
          findingsError={findingsError}
          canWrite={canWrite}
          canOpenSubdiagram={canOpenSubdiagram}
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
