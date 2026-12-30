import { useCallback, useEffect, useRef, useState, type DragEvent } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  CloudUpload,
  Copy,
  Download,
  FileCode2,
  FileJson2,
  FileText,
  FileUp,
  History,
  Network,
  Server,
  ShieldAlert,
  Trash2,
  Upload,
  Waypoints,
  Workflow,
} from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { SOURCE_LABELS, formatBytes, formatDateTime } from "../lib/format";
import { downloadBlob } from "../lib/diagram/export";
import { navigate } from "../lib/router";
import type { IngestBatch, IngestSummary, Project, ProjectStatus } from "../lib/types";
import { canWriteProject, useAuthStore } from "../stores/auth";
import { useProjectStore } from "../stores/project";
import { toast } from "../stores/toast";
import { Badge, Button, Card, CardBody, CardHeader, EmptyState, ErrorBanner, InfoNote, LoadingBlock, PageHeader, Select, StatusBadge } from "../components/ui";

type IngestKind = "nessus" | "k8s" | "network" | "ad" | "host_audit" | "architecture";

interface SourceDef {
  kind: IngestKind;
  title: string;
  description: string;
  accept: string;
  hint: string;
  icon: typeof Server;
  optional?: boolean;
  hasMode?: boolean;
}

const SOURCES: SourceDef[] = [
  {
    kind: "nessus",
    title: "Nessus (.nessus)",
    description: "Kết quả quét lỗ hổng chủ động. Mỗi host và phát hiện được chuẩn hóa, gắn nhãn STRIDE và CWE/CVE.",
    accept: ".nessus",
    hint: "Tệp XML .nessus xuất từ Nessus",
    icon: ShieldAlert,
  },
  {
    kind: "k8s",
    title: "Kubernetes snapshot",
    description: "Pod, Deployment, Service, Ingress, NetworkPolicy và RBAC. Hỗ trợ snapshot sống hoặc manifest tĩnh.",
    accept: ".json,.yaml,.yml",
    hint: "JSON/YAML live snapshot hoặc danh sách manifest",
    icon: Server,
    hasMode: true,
  },
  {
    kind: "network",
    title: "Cấu hình mạng",
    description: "Zone, thiết bị, firewall rule và luồng cho phép. Phát hiện rule any-any, shadowed và luồng cắt biên.",
    accept: ".yaml,.yml,.json",
    hint: "YAML/JSON mô tả zone, thiết bị và rule",
    icon: Network,
  },
  {
    kind: "ad",
    title: "Active Directory (BloodHound)",
    description: "Người dùng, nhóm, máy trạm, domain controller, ACL và phiên đăng nhập để mô phỏng đường leo thang đặc quyền.",
    accept: ".json",
    hint: "Tệp JSON xuất từ BloodHound",
    icon: Workflow,
  },
  {
    kind: "host_audit",
    title: "Kiểm tra cấu hình host",
    description: "Nessus Compliance (.nessus) hoặc JSON/CSV kiểm tra hardening (HardeningKitty, Lynis, generic). Điền tín hiệu STRIDE S và R.",
    accept: ".nessus,.json,.csv",
    hint: "Tệp .nessus compliance, JSON hoặc CSV kết quả kiểm tra cấu hình",
    icon: FileJson2,
  },
  {
    kind: "architecture",
    title: "Kiến trúc bổ sung (YAML/JSON)",
    description: "Thành phần và luồng dữ liệu khai báo theo schema evat.arch.v1 hoặc YAML nodes/edges cũ để bổ sung vùng đồ thị còn thiếu.",
    accept: ".yaml,.yml,.json",
    hint: "YAML/JSON evat.arch.v1 hoặc nodes/edges cũ",
    icon: FileText,
    optional: true,
  },
];

const STAT_LABELS: Record<string, string> = {
  nodes_created: "Thành phần mới",
  nodes_updated: "Thành phần cập nhật",
  edges_created: "Luồng mới",
  edges_updated: "Luồng cập nhật",
  findings_created: "Phát hiện mới",
  findings_updated: "Phát hiện cập nhật",
  findings_deactivated: "Phát hiện ngừng hiệu lực",
  redactions: "Giá trị đã che",
  info_skipped: "Mục INFO bỏ qua",
  hosts: "Host",
  documents: "Tài liệu K8s",
  workloads: "Workload",
  services: "Service",
  ingresses: "Ingress",
  namespaces: "Namespace",
  zones: "Zone",
  devices: "Thiết bị",
  rules: "Rule",
  shadowed_rules: "Rule bị che",
  any_any_rules: "Rule any-any",
  flows: "Luồng",
  host_links: "Liên kết host",
  users: "Người dùng",
  groups: "Nhóm",
  computers: "Máy trạm",
  domains: "Domain",
  ous: "OU",
  domain_controllers: "Domain Controller",
  dcsync_principals: "Principal DCSync",
  nodes: "Thành phần",
  edges: "Luồng",
  unresolved_objects: "Object chưa phân giải",
  failed_checks: "Kiểm tra thất bại",
  compliance_checks: "Kiểm tra compliance",
  passed_checks: "Kiểm tra đạt",
  hosts_checked: "Host kiểm tra",
};

const HIDDEN_STAT_KEYS = new Set(["source_mode", "schema_version", "origin"]);

function formatStatValue(_key: string, value: unknown): string {
  if (Array.isArray(value)) return value.join(", ");
  return String(value);
}

function warningTone(code: string): "medium" | "low" | "high" {
  if (code.includes("STATIC_MANIFEST")) return "medium";
  if (code.includes("REDACT") || code.includes("SECRET")) return "low";
  return "high";
}

function BatchStats({ stats, warnings, compact = false }: { stats: Record<string, unknown>; warnings: IngestBatch["warnings"]; compact?: boolean }) {
  const entries = Object.entries(stats).filter(([key, value]) => {
    if (HIDDEN_STAT_KEYS.has(key)) return false;
    if (value === null || value === undefined || value === "") return false;
    if (typeof value === "number" && value <= 0) return false;
    if (Array.isArray(value) && value.length === 0) return false;
    return true;
  });
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {entries.map(([key, value]) => (
        <span
          key={key}
          className="inline-flex items-center gap-1 rounded-md border border-subtle bg-canvas/70 px-2 py-0.5 text-[11px] text-muted"
          title={key}
        >
          {STAT_LABELS[key] ?? key}
          <strong className="font-semibold text-ink">{formatStatValue(key, value)}</strong>
        </span>
      ))}
      {warnings?.map((warning) => (
        <Badge key={warning.code} tone={warningTone(warning.code)} title={warning.code} className="max-w-full whitespace-normal text-left leading-snug">
          <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden />
          <span>{warning.message}</span>
        </Badge>
      ))}
      {entries.length === 0 && !compact ? <span className="text-[11px] text-muted">Không có thống kê.</span> : null}
    </div>
  );
}

function SourceCard({
  source,
  projectId,
  disabled,
  onUploaded,
}: {
  source: SourceDef;
  projectId: string;
  disabled: boolean;
  onUploaded: (summary: IngestSummary) => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [sourceMode, setSourceMode] = useState("auto");
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<IngestSummary | null>(null);
  const [archToolsOpen, setArchToolsOpen] = useState(false);
  const [archBusy, setArchBusy] = useState<"sample" | "prompt" | null>(null);
  const Icon = source.icon;

  const acceptFile = (candidate: File | null | undefined) => {
    if (!candidate) return;
    setError(null);
    setFile(candidate);
  };

  const onDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragActive(false);
    if (disabled) return;
    acceptFile(event.dataTransfer.files?.[0]);
  };

  const downloadArchSample = async () => {
    setArchBusy("sample");
    setError(null);
    try {
      const sample = await api.architecture.sample();
      downloadBlob("evat-arch-v1-sample.yaml", new Blob([sample], { type: "application/yaml;charset=utf-8" }));
      toast.success("Đã tải mẫu evat.arch.v1", "evat-arch-v1-sample.yaml");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setArchBusy(null);
    }
  };

  const copyArchPrompt = async () => {
    setArchBusy("prompt");
    setError(null);
    try {
      const prompt = await api.architecture.extractionPrompt();
      await navigator.clipboard.writeText(prompt);
      toast.success("Đã sao chép Prompt trích xuất từ ảnh", "Prompt cấm AI bịa IP/port/TLS/Auth");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setArchBusy(null);
    }
  };

  const upload = async () => {
    if (!file || disabled) return;
    setUploading(true);
    setError(null);
    try {
      const summary = await api.ingest.upload(projectId, source.kind, file, source.kind === "k8s" ? sourceMode : undefined);
      setResult(summary);
      setFile(null);
      if (inputRef.current) inputRef.current.value = "";
      toast.success(`Đã nạp ${SOURCE_LABELS[summary.source_kind] ?? summary.source_kind}`, `${summary.filename} · ${summary.stats.findings_created ?? 0} phát hiện mới`);
      onUploaded(summary);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setUploading(false);
    }
  };

  return (
    <Card className="flex flex-col" data-testid={`ingest-card-${source.kind}`}>
      <div className="flex items-start gap-3 px-4 pt-4">
        <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
          <Icon className="h-4.5 w-4.5" aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <h3 className="text-card-title font-semibold text-ink">{source.title}</h3>
            {source.optional ? <Badge tone="neutral">Bổ sung</Badge> : null}
          </div>
          <p className="mt-1 text-xs leading-relaxed text-muted">{source.description}</p>
        </div>
      </div>

      <div className="flex flex-1 flex-col gap-3 px-4 pb-4 pt-3">
        <div
          role="button"
          tabIndex={disabled ? -1 : 0}
          aria-label={`Chọn tệp ${source.title}`}
          onClick={() => !disabled && inputRef.current?.click()}
          onKeyDown={(e) => {
            if (!disabled && (e.key === "Enter" || e.key === " ")) {
              e.preventDefault();
              inputRef.current?.click();
            }
          }}
          onDragOver={(e) => {
            e.preventDefault();
            if (!disabled) setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={onDrop}
          className={[
            "flex min-h-[96px] flex-col items-center justify-center rounded-lg border border-dashed px-3 py-3 text-center transition-colors",
            disabled ? "cursor-not-allowed border-subtle bg-canvas/40 opacity-60" : "cursor-pointer",
            dragActive
              ? "border-primary bg-primary/10"
              : "border-subtle bg-canvas/40 hover:border-primary/50 hover:bg-primary/5",
          ].join(" ")}
          data-testid={`ingest-dropzone-${source.kind}`}
        >
          {file ? (
            <>
              <FileJson2 className="h-5 w-5 text-primary" aria-hidden />
              <p className="mt-1.5 max-w-full truncate text-[13px] font-medium text-ink" title={file.name}>
                {file.name}
              </p>
              <p className="mt-0.5 text-[11px] text-muted">
                {formatBytes(file.size)} · bấm để chọn tệp khác
              </p>
            </>
          ) : (
            <>
              <CloudUpload className="h-5 w-5 text-muted" aria-hidden />
              <p className="mt-1.5 text-[13px] font-medium text-ink">Kéo thả tệp vào đây hoặc bấm để chọn</p>
              <p className="mt-0.5 text-[11px] text-muted">{source.hint}</p>
            </>
          )}
          <input
            ref={inputRef}
            type="file"
            accept={source.accept}
            className="hidden"
            disabled={disabled}
            data-testid={`ingest-input-${source.kind}`}
            onChange={(e) => acceptFile(e.target.files?.[0])}
          />
        </div>

        {source.kind === "architecture" ? (
          <div className="rounded-lg border border-subtle bg-canvas/40 p-2.5">
            <Button
              variant="secondary"
              size="sm"
              icon={<FileCode2 className="h-3.5 w-3.5" />}
              onClick={() => setArchToolsOpen((value) => !value)}
              aria-expanded={archToolsOpen}
              data-testid="arch-tools-button"
            >
              Tải mẫu &amp; Prompt trích xuất từ ảnh
            </Button>
            {archToolsOpen ? (
              <div className="mt-2 flex flex-wrap gap-1.5">
                <Button
                  variant="secondary"
                  size="sm"
                  icon={<Download className="h-3.5 w-3.5" />}
                  loading={archBusy === "sample"}
                  onClick={() => void downloadArchSample()}
                  data-testid="arch-sample-download"
                >
                  Tải mẫu YAML evat.arch.v1
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  icon={<Copy className="h-3.5 w-3.5" />}
                  loading={archBusy === "prompt"}
                  onClick={() => void copyArchPrompt()}
                  data-testid="arch-prompt-copy"
                >
                  Sao chép Prompt trích xuất từ ảnh
                </Button>
              </div>
            ) : null}
          </div>
        ) : null}

        {source.hasMode ? (
          <div>
            <label htmlFor={`mode-${source.kind}`} className="evat-label">
              Chế độ nguồn K8s
            </label>
            <Select id={`mode-${source.kind}`} value={sourceMode} onChange={(e) => setSourceMode(e.target.value)} disabled={disabled}>
              <option value="auto">Tự nhận diện (auto)</option>
              <option value="LIVE_SNAPSHOT">LIVE_SNAPSHOT — snapshot cluster đang chạy</option>
              <option value="STATIC_MANIFEST">STATIC_MANIFEST — manifest tĩnh (cảnh báo drift)</option>
            </Select>
            {sourceMode === "STATIC_MANIFEST" ? (
              <p className="mt-1 text-[11px] text-warn">Manifest tĩnh sẽ gắn cảnh báo STATIC_MANIFEST_DRIFT để nhắc đối chiếu với cluster thật.</p>
            ) : null}
          </div>
        ) : null}

        {error ? <ErrorBanner message={error} /> : null}

        {result ? (
          <div className="rounded-lg border border-pass/30 bg-pass/5 px-3 py-2.5" data-testid={`ingest-result-${source.kind}`}>
            <div className="flex items-center gap-1.5 text-xs font-semibold text-pass">
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden />
              Đã nạp · {result.filename}
            </div>
            <div className="mt-2">
              <BatchStats stats={result.stats} warnings={result.warnings} />
            </div>
          </div>
        ) : null}

        <div className="mt-auto flex items-center justify-between gap-2">
          <span className="truncate text-[11px] text-muted">{file ? "Sẵn sàng nạp" : "Chưa chọn tệp"}</span>
          <div className="flex items-center gap-1.5">
            {file ? (
              <Button variant="ghost" size="sm" icon={<Trash2 className="h-3.5 w-3.5" />} onClick={() => setFile(null)} disabled={uploading}>
                Bỏ chọn
              </Button>
            ) : null}
            <Button
              variant="primary"
              size="sm"
              icon={<Upload className="h-3.5 w-3.5" />}
              loading={uploading}
              disabled={!file || disabled}
              onClick={() => void upload()}
              data-testid={`ingest-submit-${source.kind}`}
            >
              Nạp dữ liệu
            </Button>
          </div>
        </div>
      </div>
    </Card>
  );
}

function allowedTransitions(status: ProjectStatus): ProjectStatus[] {
  if (status === "DRAFT") return ["ACTIVE", "TEST"];
  if (status === "TEST") return ["ACTIVE", "DRAFT"];
  if (status === "ACTIVE") return ["TEST"];
  return [];
}

export function IngestPage({ project }: { project: Project }) {
  const user = useAuthStore((s) => s.user);
  const refreshProject = useProjectStore((s) => s.refresh);
  const [batches, setBatches] = useState<IngestBatch[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastSummary, setLastSummary] = useState<IngestSummary | null>(null);
  const [statusBusy, setStatusBusy] = useState(false);
  const canWrite = canWriteProject(user);
  const readOnly = !canWrite || project.status === "FINALIZED";
  const status = project.status;
  const transitions = allowedTransitions(status);

  const loadBatches = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.projects.batches(project.id);
      setBatches(res.batches);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [project.id]);

  useEffect(() => {
    void loadBatches();
  }, [loadBatches]);

  const onUploaded = (summary: IngestSummary) => {
    setLastSummary(summary);
    void loadBatches();
    void refreshProject();
  };

  const changeStatus = async (next: ProjectStatus) => {
    setStatusBusy(true);
    try {
      await api.projects.changeStatus(project.id, next);
      await refreshProject();
      toast.success("Đã cập nhật trạng thái dự án", `${project.name}: ${next}`);
    } catch (err) {
      toast.error("Không đổi được trạng thái", errorMessage(err));
    } finally {
      setStatusBusy(false);
    }
  };

  const hasData = (project.node_count ?? 0) > 0 || (project.edge_count ?? 0) > 0;

  return (
    <div>
      <PageHeader
        title={project.name}
        subtitle={project.description || "Nạp các nguồn dữ liệu để dựng đồ thị hợp nhất, sau đó chuyển sang sơ đồ DFD và xác minh tồn dư."}
        meta={
          <>
            <StatusBadge status={project.status} />
            <span className="rounded bg-surface px-1.5 py-0.5 font-mono text-[10px] text-muted ring-1 ring-subtle">{project.code}</span>
            <span className="text-[11px] text-muted">
              {project.node_count ?? 0} thành phần · {project.edge_count ?? 0} luồng · {project.finding_count ?? 0} phát hiện
            </span>
          </>
        }
        actions={
          <>
            {canWrite && transitions.length > 0 ? (
              <Select
                aria-label="Đổi trạng thái dự án"
                className="w-[168px]"
                value=""
                disabled={statusBusy}
                onChange={(e) => {
                  const next = e.target.value as ProjectStatus;
                  if (next) void changeStatus(next);
                }}
              >
                <option value="">Đổi trạng thái…</option>
                {transitions.map((next) => (
                  <option key={next} value={next}>
                    {next === "ACTIVE" ? "Kích hoạt (ACTIVE)" : next === "TEST" ? "Kiểm thử (TEST)" : "Bản nháp (DRAFT)"}
                  </option>
                ))}
              </Select>
            ) : null}
            <Button variant="secondary" icon={<Waypoints className="h-4 w-4" />} onClick={() => navigate(`/projects/${project.id}/diagram`)}>
              Sơ đồ DFD
            </Button>
            {hasData ? (
              <Button variant="primary" icon={<Activity className="h-4 w-4" />} onClick={() => navigate(`/projects/${project.id}/verifications`)}>
                Xác minh &amp; Tồn dư
              </Button>
            ) : null}
          </>
        }
      />

      {project.status === "FINALIZED" ? (
        <InfoNote tone="warning" className="mb-4 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden />
          Dự án đã <strong>FINALIZED</strong> — chế độ append-only, không thể nạp thêm dữ liệu hay thay đổi xác minh.
        </InfoNote>
      ) : null}
      {!canWrite && project.status !== "FINALIZED" ? (
        <InfoNote className="mb-4">Vai trò DEV_INFRA chỉ được xem dữ liệu — không thể nạp tệp hoặc thay đổi trạng thái dự án.</InfoNote>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
        {SOURCES.map((source) => (
          <SourceCard key={source.kind} source={source} projectId={project.id} disabled={readOnly} onUploaded={onUploaded} />
        ))}
      </div>

      {lastSummary ? (
        <Card className="mt-5" data-testid="ingest-last-summary">
          <CardHeader
            title="Kết quả nạp gần nhất"
            subtitle={`${SOURCE_LABELS[lastSummary.source_kind] ?? lastSummary.source_kind} · ${lastSummary.filename}`}
            actions={
              <Button variant="ghost" size="sm" onClick={() => setLastSummary(null)}>
                Ẩn
              </Button>
            }
          />
          <CardBody>
            <BatchStats stats={lastSummary.stats} warnings={lastSummary.warnings} />
            {lastSummary.warnings?.length ? (
              <div className="mt-3 space-y-1.5">
                {lastSummary.warnings.map((warning) => (
                  <InfoNote key={warning.code} tone="warning">
                    {warning.message}
                  </InfoNote>
                ))}
              </div>
            ) : null}
          </CardBody>
        </Card>
      ) : null}

      <Card className="mt-5">
        <CardHeader
          title="Lịch sử nạp dữ liệu"
          subtitle={`${batches.length} lượt nạp · hiển thị mới nhất trước`}
          actions={
            <Button variant="ghost" size="sm" icon={<History className="h-3.5 w-3.5" />} onClick={() => void loadBatches()}>
              Làm mới
            </Button>
          }
        />
        {error ? (
          <CardBody>
            <ErrorBanner message={error} />
          </CardBody>
        ) : loading && batches.length === 0 ? (
          <LoadingBlock label="Đang tải lịch sử nạp…" />
        ) : batches.length === 0 ? (
          <CardBody>
            <EmptyState
              icon={<FileUp className="h-5 w-5" />}
              title="Chưa có lượt nạp nào"
              description="Chọn tệp ở các thẻ phía trên rồi bấm “Nạp dữ liệu”. Dữ liệu mẫu nằm trong thư mục samples/ của kho mã nguồn."
            />
          </CardBody>
        ) : (
          <div className="overflow-x-auto">
            <table className="evat-table" data-testid="ingest-history-table">
              <thead>
                <tr>
                  <th>Thời gian</th>
                  <th>Nguồn</th>
                  <th>Tệp</th>
                  <th>Thống kê &amp; cảnh báo</th>
                </tr>
              </thead>
              <tbody>
                {batches.map((batch) => (
                  <tr key={batch.id}>
                    <td className="whitespace-nowrap text-xs text-muted">{formatDateTime(batch.created_at)}</td>
                    <td className="whitespace-nowrap font-medium text-ink">{SOURCE_LABELS[batch.source_kind] ?? batch.source_kind}</td>
                    <td className="max-w-[220px] truncate text-xs text-ink" title={batch.filename}>
                      {batch.filename}
                    </td>
                    <td>
                      <BatchStats stats={batch.stats} warnings={batch.warnings} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
