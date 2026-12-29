import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, CheckCircle2, Download, FlaskConical, Play, Plus, Trash2 } from "lucide-react";
import { api, errorMessage } from "../../lib/api";
import { downloadBlob } from "../../lib/diagram/export";
import type {
  Boundary,
  FindingView,
  GraphEdge,
  GraphNode,
  Project,
  WhatIfAction,
  WhatIfActionType,
  WhatIfResult,
} from "../../lib/types";
import { toast } from "../../stores/toast";
import { Badge, Button, Drawer, ErrorBanner, InfoNote, Select } from "../../components/ui";

const ACTION_TYPES: { value: WhatIfActionType; label: string }[] = [
  { value: "BLOCK_NODE", label: "Chặn node / khối" },
  { value: "BLOCK_EDGE", label: "Chặn luồng dữ liệu" },
  { value: "PATCH_FINDING", label: "Vá một phát hiện" },
  { value: "PATCH_CVE", label: "Vá theo CVE" },
  { value: "APPLY_CONTROL", label: "Áp dụng kiểm soát phân vùng" },
];

const CONTROL_OPTIONS = [
  { value: "SEGMENTATION", label: "Phân vùng cách ly (SEGMENTATION)" },
  { value: "K8S_NETWORK_POLICY", label: "K8s NetworkPolicy" },
] as const;

function actionSummary(action: WhatIfAction, nodes: GraphNode[], edges: GraphEdge[], findings: FindingView[]): string {
  if (action.type === "BLOCK_NODE") {
    const node = nodes.find((item) => item.id === action.node_key);
    return `Chặn ${node?.label ?? action.node_key}`;
  }
  if (action.type === "BLOCK_EDGE") {
    const edge = edges.find((item) => item.id === action.edge_key);
    if (!edge) return `Chặn luồng ${action.edge_key}`;
    const source = nodes.find((item) => item.id === edge.source)?.label ?? edge.source;
    const target = nodes.find((item) => item.id === edge.target)?.label ?? edge.target;
    return `Chặn luồng ${source} → ${target} (${edge.label})`;
  }
  if (action.type === "PATCH_FINDING") {
    const finding = findings.find((item) => item.finding_ref_id === action.finding_ref_id);
    return `Vá phát hiện ${finding?.title ?? action.finding_ref_id}`;
  }
  if (action.type === "PATCH_CVE") return `Vá toàn bộ phát hiện ${action.cve}`;
  return `Áp dụng ${action.control} giữa ${action.from_boundary} và ${action.to_boundary}`;
}

export function WhatIfDrawer({
  project,
  nodes,
  edges,
  boundaries,
  findings: providedFindings,
  initialResult,
  onResult,
  onClose,
}: {
  project: Project;
  nodes: GraphNode[];
  edges: GraphEdge[];
  boundaries: Boundary[];
  findings?: FindingView[] | null;
  initialResult?: WhatIfResult | null;
  onResult: (result: WhatIfResult | null) => void;
  onClose: () => void;
}) {
  const [findings, setFindings] = useState<FindingView[]>(providedFindings ?? []);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [findingsError, setFindingsError] = useState<string | null>(null);
  const [actionType, setActionType] = useState<WhatIfActionType>("BLOCK_NODE");
  const [nodeKey, setNodeKey] = useState(nodes[0]?.id ?? "");
  const [edgeKey, setEdgeKey] = useState(edges[0]?.id ?? "");
  const [findingRef, setFindingRef] = useState("");
  const [cve, setCve] = useState("");
  const [control, setControl] = useState<"SEGMENTATION" | "K8S_NETWORK_POLICY">("SEGMENTATION");
  const boundaryNames = useMemo(() => {
    const names: string[] = [];
    for (const boundary of boundaries) {
      const name = boundary.trust_boundary || boundary.name;
      if (name && !names.includes(name)) names.push(name);
    }
    return names;
  }, [boundaries]);
  const [fromBoundary, setFromBoundary] = useState(boundaryNames[0] ?? "");
  const [toBoundary, setToBoundary] = useState(boundaryNames[1] ?? "");
  const [actions, setActions] = useState<WhatIfAction[]>([]);
  const [result, setResult] = useState<WhatIfResult | null>(initialResult ?? null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (providedFindings) {
      setFindings(providedFindings);
      return;
    }
    let cancelled = false;
    setFindingsLoading(true);
    setFindingsError(null);
    api.findings
      .list(project.id, { include_inactive: false })
      .then((res) => {
        if (cancelled) return;
        setFindings(res.findings);
        setFindingsLoading(false);
      })
      .catch((err) => {
        if (cancelled) return;
        setFindingsError(errorMessage(err));
        setFindingsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [project.id, providedFindings]);

  const cveOptions = useMemo(() => {
    const values = new Set<string>();
    for (const finding of findings) {
      for (const token of String(finding.cve ?? "").split(",")) {
        const value = token.trim().toUpperCase();
        if (value) values.add(value);
      }
    }
    return Array.from(values).sort();
  }, [findings]);

  useEffect(() => {
    if (!nodeKey && nodes.length > 0) setNodeKey(nodes[0].id);
    if (!edgeKey && edges.length > 0) setEdgeKey(edges[0].id);
    if (!findingRef && findings.length > 0) setFindingRef(findings[0].finding_ref_id);
    if (!cve && cveOptions.length > 0) setCve(cveOptions[0]);
  }, [nodes, edges, findings, cveOptions, nodeKey, edgeKey, findingRef, cve]);

  useEffect(() => {
    if (!fromBoundary && boundaryNames.length > 0) setFromBoundary(boundaryNames[0]);
    if (!toBoundary && boundaryNames.length > 1) setToBoundary(boundaryNames[1]);
  }, [boundaryNames, fromBoundary, toBoundary]);

  const updateActions = (next: WhatIfAction[]) => {
    setActions(next);
    setError(null);
    if (result) {
      setResult(null);
      onResult(null);
    }
  };

  const addAction = () => {
    let action: WhatIfAction | null = null;
    if (actionType === "BLOCK_NODE") {
      if (!nodeKey) return setError("Chọn node/khối cần chặn.");
      action = { type: "BLOCK_NODE", node_key: nodeKey };
    } else if (actionType === "BLOCK_EDGE") {
      if (!edgeKey) return setError("Chọn luồng cần chặn.");
      action = { type: "BLOCK_EDGE", edge_key: edgeKey };
    } else if (actionType === "PATCH_FINDING") {
      if (!findingRef) return setError("Chọn phát hiện cần vá.");
      action = { type: "PATCH_FINDING", finding_ref_id: findingRef };
    } else if (actionType === "PATCH_CVE") {
      if (!cve) return setError("Chọn CVE cần vá.");
      action = { type: "PATCH_CVE", cve };
    } else {
      if (!fromBoundary || !toBoundary || fromBoundary === toBoundary) {
        return setError("Chọn hai Trust Boundary khác nhau để áp dụng kiểm soát.");
      }
      action = { type: "APPLY_CONTROL", control, from_boundary: fromBoundary, to_boundary: toBoundary };
    }
    updateActions([...actions, action]);
  };

  const run = async () => {
    if (actions.length === 0) {
      setError("Cần thêm ít nhất một hành động What-If.");
      return;
    }
    setRunning(true);
    setError(null);
    try {
      const res = await api.whatIf.simulate(project.id, actions);
      setResult(res);
      onResult(res);
      toast.success("Đã mô phỏng What-If", res.message);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRunning(false);
    }
  };

  const exportResult = () => {
    if (!result) return;
    const content = JSON.stringify(
      {
        project: { id: project.id, code: project.code, name: project.name },
        generated_at: new Date().toISOString(),
        actions,
        result,
      },
      null,
      2,
    );
    downloadBlob(`evat-${project.code.toLowerCase()}-what-if.json`, new Blob([content], { type: "application/json;charset=utf-8" }));
    toast.success("Đã xuất JSON kết quả What-If", "Tệp kết quả mô phỏng tải về từ trình duyệt");
  };

  const clearResult = () => {
    setResult(null);
    onResult(null);
  };

  return (
    <Drawer
      open
      onClose={onClose}
      testId="what-if-drawer"
      widthClass="w-full max-w-[620px]"
      title="Mô phỏng What-If (Trước vs Sau)"
      subtitle={
        <span>
          Stateless in-memory · không ghi CSDL/audit · {project.name}
        </span>
      }
      footer={
        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] text-muted">Kết quả chỉ dùng để tham khảo kịch bản, không thay đổi dữ liệu dự án.</span>
          <div className="flex items-center gap-2">
            {result ? (
              <Button variant="secondary" size="sm" icon={<Download className="h-3.5 w-3.5" />} onClick={exportResult} data-testid="what-if-export-json">
                Xuất JSON kết quả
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
        <InfoNote tone="primary">
          Thêm một hoặc nhiều hành động (chặn node, chặn luồng, vá phát hiện/CVE, áp dụng kiểm soát phân vùng) rồi chạy mô phỏng để so sánh đường tấn công trước và sau. Kết quả không được lưu vào CSDL.
        </InfoNote>

        <section className="rounded-lg border border-subtle bg-canvas/40 p-3">
          <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">
            <FlaskConical className="h-3.5 w-3.5" aria-hidden />
            Thêm hành động
          </h3>
          <div className="space-y-2.5">
            <div>
              <label htmlFor="what-if-action-type" className="evat-label">
                Loại hành động
              </label>
              <Select
                id="what-if-action-type"
                data-testid="what-if-action-type"
                value={actionType}
                onChange={(event) => setActionType(event.target.value as WhatIfActionType)}
              >
                {ACTION_TYPES.map((item) => (
                  <option key={item.value} value={item.value}>
                    {item.label}
                  </option>
                ))}
              </Select>
            </div>

            {actionType === "BLOCK_NODE" ? (
              <div>
                <label htmlFor="what-if-node" className="evat-label">
                  Node / khối cần chặn
                </label>
                <Select id="what-if-node" data-testid="what-if-node-select" value={nodeKey} onChange={(event) => setNodeKey(event.target.value)}>
                  {nodes.map((node) => (
                    <option key={node.id} value={node.id}>
                      {node.label} · {node.trust_boundary}
                    </option>
                  ))}
                </Select>
              </div>
            ) : null}

            {actionType === "BLOCK_EDGE" ? (
              <div>
                <label htmlFor="what-if-edge" className="evat-label">
                  Luồng dữ liệu cần chặn
                </label>
                <Select id="what-if-edge" data-testid="what-if-edge-select" value={edgeKey} onChange={(event) => setEdgeKey(event.target.value)}>
                  {edges.map((edge) => {
                    const source = nodes.find((node) => node.id === edge.source)?.label ?? edge.source;
                    const target = nodes.find((node) => node.id === edge.target)?.label ?? edge.target;
                    return (
                      <option key={edge.id} value={edge.id}>
                        {source} → {target} · {edge.label}
                      </option>
                    );
                  })}
                </Select>
              </div>
            ) : null}

            {actionType === "PATCH_FINDING" ? (
              <div>
                <label htmlFor="what-if-finding" className="evat-label">
                  Phát hiện cần vá
                </label>
                {findingsError ? <ErrorBanner message={findingsError} /> : null}
                <Select
                  id="what-if-finding"
                  data-testid="what-if-finding-select"
                  value={findingRef}
                  onChange={(event) => setFindingRef(event.target.value)}
                  disabled={findingsLoading}
                >
                  {findings.length === 0 ? <option value="">Không có phát hiện</option> : null}
                  {findings.map((finding) => (
                    <option key={finding.finding_ref_id} value={finding.finding_ref_id}>
                      {finding.vuln_id} · {finding.title}
                    </option>
                  ))}
                </Select>
              </div>
            ) : null}

            {actionType === "PATCH_CVE" ? (
              <div>
                <label htmlFor="what-if-cve" className="evat-label">
                  CVE cần vá
                </label>
                <Select id="what-if-cve" data-testid="what-if-cve-select" value={cve} onChange={(event) => setCve(event.target.value)}>
                  {cveOptions.length === 0 ? <option value="">Không có CVE trong dữ liệu</option> : null}
                  {cveOptions.map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </Select>
              </div>
            ) : null}

            {actionType === "APPLY_CONTROL" ? (
              <div className="grid gap-2 sm:grid-cols-3">
                <div>
                  <label htmlFor="what-if-control" className="evat-label">
                    Kiểm soát
                  </label>
                  <Select
                    id="what-if-control"
                    data-testid="what-if-control-select"
                    value={control}
                    onChange={(event) => setControl(event.target.value as "SEGMENTATION" | "K8S_NETWORK_POLICY")}
                  >
                    {CONTROL_OPTIONS.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </Select>
                </div>
                <div>
                  <label htmlFor="what-if-from" className="evat-label">
                    Từ Trust Boundary
                  </label>
                  <Select id="what-if-from" data-testid="what-if-from-select" value={fromBoundary} onChange={(event) => setFromBoundary(event.target.value)}>
                    {boundaryNames.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </Select>
                </div>
                <div>
                  <label htmlFor="what-if-to" className="evat-label">
                    Tới Trust Boundary
                  </label>
                  <Select id="what-if-to" data-testid="what-if-to-select" value={toBoundary} onChange={(event) => setToBoundary(event.target.value)}>
                    {boundaryNames.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </Select>
                </div>
              </div>
            ) : null}

            <div className="flex justify-end">
              <Button variant="secondary" size="sm" icon={<Plus className="h-3.5 w-3.5" />} onClick={addAction} data-testid="what-if-add-action">
                Thêm hành động
              </Button>
            </div>
          </div>
        </section>

        <section>
          <div className="mb-2 flex items-center justify-between gap-2">
            <h3 className="text-[11px] font-bold uppercase tracking-wider text-muted">Kịch bản ({actions.length})</h3>
            {actions.length > 0 ? (
              <Button variant="ghost" size="sm" onClick={() => updateActions([])} data-testid="what-if-clear-actions">
                Xóa kịch bản
              </Button>
            ) : null}
          </div>
          {actions.length === 0 ? (
            <p className="rounded-lg border border-dashed border-subtle px-3 py-3 text-center text-[11px] text-muted">Chưa có hành động nào.</p>
          ) : (
            <ul className="space-y-1.5" data-testid="what-if-actions">
              {actions.map((action, index) => (
                <li key={`${action.type}-${index}`} className="flex items-center justify-between gap-2 rounded-md border border-subtle bg-surface px-2.5 py-2">
                  <span className="min-w-0 text-[12px] text-ink">
                    <span className="mr-1.5 font-mono text-[10px] font-semibold text-primary">{index + 1}.</span>
                    {actionSummary(action, nodes, edges, findings)}
                  </span>
                  <Button
                    variant="ghost"
                    size="sm"
                    icon={<Trash2 className="h-3.5 w-3.5" />}
                    onClick={() => updateActions(actions.filter((_, idx) => idx !== index))}
                    aria-label="Xóa hành động"
                  >
                    Xóa
                  </Button>
                </li>
              ))}
            </ul>
          )}
          {error ? (
            <div className="mt-2">
              <ErrorBanner message={error} />
            </div>
          ) : null}
          <div className="mt-3 flex justify-end">
            <Button variant="primary" icon={<Play className="h-3.5 w-3.5" />} loading={running} disabled={actions.length === 0} onClick={() => void run()} data-testid="what-if-run">
              Mô phỏng What-If
            </Button>
          </div>
        </section>

        {result ? (
          <section className="space-y-3" data-testid="what-if-result">
            <div
              className={[
                "rounded-lg border px-3 py-3 text-xs leading-relaxed",
                result.bypass_warning ? "border-warn/40 bg-warn/10" : "border-pass/35 bg-pass/5",
              ].join(" ")}
            >
              <div className="flex items-start gap-2">
                {result.bypass_warning ? (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
                ) : (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-pass" aria-hidden />
                )}
                <div className="min-w-0">
                  <p className="font-semibold text-ink" data-testid="what-if-message">{result.message}</p>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    <Badge tone="neutral">Đường tấn công: {result.paths_before} → {result.paths_after}</Badge>
                    <Badge tone={result.paths_eliminated > 0 ? "pass" : "neutral"}>Đã triệt tiêu {result.paths_eliminated}</Badge>
                    {result.bypass_detected ? <Badge tone="high">Còn đường sống sót</Badge> : <Badge tone="pass">Không còn đường tấn công</Badge>}
                    {result.bypass_warning ? <Badge tone="medium">Nguy cơ đường vòng / bypass</Badge> : null}
                  </div>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <div className="rounded-lg border border-subtle bg-surface px-3 py-2">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Trước</p>
                <p className="mt-0.5 text-[20px] font-semibold tabular-nums text-ink" data-testid="what-if-paths-before">{result.paths_before}</p>
                <p className="text-[10px] text-muted">đường tấn công</p>
              </div>
              <div className="rounded-lg border border-subtle bg-surface px-3 py-2">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Sau</p>
                <p className="mt-0.5 text-[20px] font-semibold tabular-nums text-ink" data-testid="what-if-paths-after">{result.paths_after}</p>
                <p className="text-[10px] text-muted">đường tấn công</p>
              </div>
              <div className="rounded-lg border border-subtle bg-surface px-3 py-2">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Giảm phơi nhiễm</p>
                <p className="mt-0.5 text-[20px] font-semibold tabular-nums text-pass" data-testid="what-if-exposure-reduction">-{result.exposure_reduction_pct}%</p>
                <p className="text-[10px] text-muted">{result.paths_eliminated} đường bị triệt tiêu</p>
              </div>
              <div className="rounded-lg border border-subtle bg-surface px-3 py-2">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Điểm rủi ro</p>
                <p className="mt-0.5 text-[20px] font-semibold tabular-nums text-ink">
                  {result.risk_score_before} → {result.risk_score_after}
                </p>
                <p className="text-[10px] text-muted">giảm {result.risk_score_reduction_pct}%</p>
              </div>
            </div>

            <div className="grid gap-2 sm:grid-cols-2">
              <div className="rounded-lg border border-subtle bg-canvas/40 px-3 py-2">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Crown Jewel được bảo vệ</p>
                <p className="mt-1 text-[11px] text-ink">
                  {result.crown_jewels_protected.length > 0 ? result.crown_jewels_protected.join(", ") : "Không có"}
                </p>
              </div>
              <div className="rounded-lg border border-subtle bg-canvas/40 px-3 py-2">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">Còn phơi nhiễm</p>
                <p className="mt-1 text-[11px] text-ink">
                  {result.crown_jewels_still_exposed.length > 0 ? result.crown_jewels_still_exposed.join(", ") : "Không còn"}
                </p>
              </div>
            </div>

            {result.eliminated_paths.length > 0 ? (
              <div>
                <h3 className="mb-1.5 text-[11px] font-bold uppercase tracking-wider text-pass">Đường tấn công đã triệt tiêu ({result.eliminated_paths.length})</h3>
                <ul className="space-y-1.5" data-testid="what-if-eliminated-list">
                  {result.eliminated_paths.map((path) => (
                    <li key={path.hash} className="rounded-md border border-pass/30 bg-pass/5 px-2.5 py-2 text-[11px] leading-relaxed text-ink/90">
                      {path.display_narrative}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            {result.remaining_paths.length > 0 ? (
              <div>
                <h3 className="mb-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">Đường tấn công còn sống ({result.remaining_paths.length})</h3>
                <ul className="space-y-1.5">
                  {result.remaining_paths.slice(0, 8).map((path) => (
                    <li key={path.hash} className="rounded-md border border-subtle bg-surface px-2.5 py-2 text-[11px] leading-relaxed text-ink/90">
                      {path.display_narrative}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            <div className="flex justify-end">
              <Button variant="ghost" size="sm" onClick={clearResult} data-testid="what-if-clear-result">
                Xóa kết quả mô phỏng
              </Button>
            </div>
          </section>
        ) : null}
      </div>
    </Drawer>
  );
}
