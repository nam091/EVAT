import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import { Crosshair, Minus, Plus, ShieldAlert } from "lucide-react";

import { CloudControls } from "./cloud/CloudControls";
import { CloudNode } from "./cloud/CloudNode";
import { apiFetch, errorMessage } from "../../lib/api";
import { computeGraphBounds, fitToView } from "../../lib/diagram/elkGeometry";
import { layoutCloudGraph, type CloudLayoutEdge, type CloudLayoutResult } from "../../lib/cloud/cloudElkLayout";
import { buildCloudSubgraph } from "../../lib/cloud/cloudGraph";
import type { CloudControlKey, CloudSimulationResult, CloudSummary } from "../../lib/cloud/types";
import { toast } from "../../stores/toast";

export interface CloudGraphViewProps {
  projectId: string;
  refreshKey?: number;
}

function isInteractiveTarget(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  return Boolean(target.closest("button, input, label, select, textarea, a"));
}

function edgeColor(edge: CloudLayoutEdge): string {
  if (edge.status === "BLOCKED") return "#16a34a";
  if (edge.detected) return "#d97706";
  if (edge.status === "EXPLOITED") return "#e11d48";
  return "#64748b";
}

function edgeMarker(edge: CloudLayoutEdge): string {
  if (edge.status === "BLOCKED") return "cloud-arrow-blocked";
  if (edge.detected) return "cloud-arrow-detected";
  if (edge.status === "EXPLOITED") return "cloud-arrow-exploited";
  return "cloud-arrow-normal";
}

function severityTone(severity: string): string {
  if (severity === "Critical") return "border-[#fca5a5] bg-[#fee2e2] text-[#991b1b]";
  if (severity === "High") return "border-[#fda4af] bg-[#fff1f2] text-[#be123c]";
  if (severity === "Medium") return "border-[#fde68a] bg-[#fef3c7] text-[#92400e]";
  return "border-[#cbd5e1] bg-[#f1f5f9] text-[#475569]";
}

export function CloudGraphView({ projectId, refreshKey = 0 }: CloudGraphViewProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const dragRef = useRef<{ x: number; y: number; panX: number; panY: number; moved: boolean } | null>(null);
  const simulateRequestRef = useRef(0);
  const layoutRequestRef = useRef(0);
  const [summary, setSummary] = useState<CloudSummary | null>(null);
  const [simulation, setSimulation] = useState<CloudSimulationResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [controls, setControls] = useState<Record<string, boolean>>({});
  const [simulating, setSimulating] = useState(false);
  const [expandedClusters, setExpandedClusters] = useState<Set<string>>(new Set());
  const [pinnedNodeKey, setPinnedNodeKey] = useState<string | null>(null);
  const [hoveredEdgeKey, setHoveredEdgeKey] = useState<string | null>(null);
  const [userScale, setUserScale] = useState<number | null>(null);
  const [fitView, setFitView] = useState({ scale: 1, panX: 0, panY: 0 });
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [elkState, setElkState] = useState<{ signature: string; layout: CloudLayoutResult } | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    setSummary(null);
    setSimulation(null);
    setControls({});
    setExpandedClusters(new Set());
    setPinnedNodeKey(null);
    setHoveredEdgeKey(null);
    setUserScale(null);
    setFitView({ scale: 1, panX: 0, panY: 0 });
    setPan({ x: 0, y: 0 });
    (async () => {
      try {
        const [summaryData, simulationData] = await Promise.all([
          apiFetch<CloudSummary>(`/projects/${projectId}/cloud/summary?include_graph=true`),
          apiFetch<CloudSimulationResult>(`/projects/${projectId}/cloud/simulate`, {
            method: "POST",
            body: JSON.stringify({}),
          }),
        ]);
        if (cancelled) return;
        setSummary(summaryData);
        setSimulation(simulationData);
      } catch (err) {
        if (!cancelled) setError(errorMessage(err));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [projectId, refreshKey]);

  const graph = useMemo(() => summary?.graph ?? { nodes: [], edges: [] }, [summary]);
  const paths = useMemo(() => simulation?.paths ?? [], [simulation]);
  const chokePoints = useMemo(
    () => simulation?.choke_points ?? summary?.choke_points ?? [],
    [simulation, summary],
  );
  const subgraph = useMemo(
    () => buildCloudSubgraph(graph, paths, chokePoints, expandedClusters),
    [graph, paths, chokePoints, expandedClusters],
  );
  const signature = useMemo(
    () =>
      JSON.stringify({
        nodes: subgraph.nodes.map((node) => [
          node.address,
          node.name,
          node.kind,
          node.is_public,
          node.is_crown_jewel,
          node.kind === "CLUSTER" ? node.cluster?.count ?? 0 : 0,
        ]),
        edges: subgraph.edges.map((edge) => [edge.key, edge.status, edge.detected]),
      }),
    [subgraph],
  );

  useEffect(() => {
    if (!summary || subgraph.nodes.length === 0) {
      setElkState(null);
      return;
    }
    const requestId = ++layoutRequestRef.current;
    let cancelled = false;
    layoutCloudGraph(subgraph.nodes, subgraph.edges)
      .then((layout) => {
        if (cancelled || requestId !== layoutRequestRef.current) return;
        setElkState({ signature, layout });
      })
      .catch(() => {
        if (!cancelled && requestId === layoutRequestRef.current) setElkState(null);
      });
    return () => {
      cancelled = true;
    };
  }, [signature, subgraph, summary]);

  const elkReady = elkState?.signature === signature;
  const layout = elkReady ? elkState.layout : null;

  const computeFit = useCallback(() => {
    const element = containerRef.current;
    if (!element || !layout || element.clientWidth === 0 || element.clientHeight === 0) {
      return { scale: 1, panX: 0, panY: 0 };
    }
    const bounds = computeGraphBounds(layout.nodes.values(), layout.edges);
    return fitToView(element.clientWidth, element.clientHeight, bounds, {
      padding: 24,
      minAutoZoom: 0.25,
      maxAutoZoom: 1,
    });
  }, [layout]);

  useEffect(() => {
    if (!layout) return;
    const update = () => {
      const next = computeFit();
      setFitView({ scale: next.scale, panX: next.panX, panY: next.panY });
      if (userScale === null) setPan({ x: next.panX, y: next.panY });
    };
    update();
    if (typeof ResizeObserver === "undefined" || !containerRef.current) return;
    const observer = new ResizeObserver(update);
    observer.observe(containerRef.current);
    return () => observer.disconnect();
  }, [layout, computeFit, userScale]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      setPinnedNodeKey(null);
      setHoveredEdgeKey(null);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, []);

  const scale = userScale ?? fitView.scale;
  const nodeStatus = useMemo(() => {
    const map = new Map<string, "EXPLOITED" | "BLOCKED" | "NONE">();
    for (const path of paths) {
      for (const address of path.nodes) {
        if (path.status === "EXPLOITED") map.set(address, "EXPLOITED");
        else if (map.get(address) !== "EXPLOITED") map.set(address, "BLOCKED");
      }
    }
    for (const cluster of subgraph.clusters) {
      if (cluster.cluster) map.set(cluster.address, cluster.cluster.pathStatus);
    }
    return map;
  }, [paths, subgraph.clusters]);

  const neighborKeys = useMemo(() => {
    if (!pinnedNodeKey) return null;
    const keys = new Set<string>([pinnedNodeKey]);
    for (const edge of subgraph.edges) {
      if (edge.source_address === pinnedNodeKey) keys.add(edge.target_address);
      if (edge.target_address === pinnedNodeKey) keys.add(edge.source_address);
    }
    return keys;
  }, [pinnedNodeKey, subgraph.edges]);

  const runSimulation = useCallback(
    async (nextControls: Record<string, boolean>) => {
      const requestId = ++simulateRequestRef.current;
      setSimulating(true);
      try {
        const result = await apiFetch<CloudSimulationResult>(`/projects/${projectId}/cloud/simulate`, {
          method: "POST",
          body: JSON.stringify({ what_if_overrides: nextControls }),
        });
        if (requestId === simulateRequestRef.current) setSimulation(result);
      } catch (err) {
        if (requestId === simulateRequestRef.current) toast("error", "Không chạy được mô phỏng Cloud", errorMessage(err));
      } finally {
        if (requestId === simulateRequestRef.current) setSimulating(false);
      }
    },
    [projectId],
  );

  const toggleControl = (key: CloudControlKey) => {
    const next = { ...controls, [key]: !controls[key] };
    setControls(next);
    void runSimulation(next);
  };

  const resetControls = () => {
    setControls({});
    void runSimulation({});
  };

  const toggleCluster = (clusterId: string) => {
    setExpandedClusters((current) => {
      const next = new Set(current);
      next.add(clusterId);
      return next;
    });
    setPinnedNodeKey(null);
    setUserScale(null);
  };

  const collapseClusters = () => {
    setExpandedClusters(new Set());
    setPinnedNodeKey(null);
    setUserScale(null);
  };

  const clearPin = () => {
    setPinnedNodeKey(null);
    setHoveredEdgeKey(null);
  };

  const zoomBy = (delta: number) => {
    setUserScale((current) => {
      const base = current ?? fitView.scale;
      return Math.min(1.6, Math.max(0.25, Math.round((base + delta) * 100) / 100));
    });
  };

  const resetFit = () => {
    const next = computeFit();
    setFitView({ scale: next.scale, panX: next.panX, panY: next.panY });
    setUserScale(null);
    setPan({ x: next.panX, y: next.panY });
  };

  const onPointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (isInteractiveTarget(event.target)) return;
    dragRef.current = { x: event.clientX, y: event.clientY, panX: pan.x, panY: pan.y, moved: false };
    event.currentTarget.setPointerCapture?.(event.pointerId);
  };
  const onPointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!dragRef.current) return;
    const dx = event.clientX - dragRef.current.x;
    const dy = event.clientY - dragRef.current.y;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) dragRef.current.moved = true;
    setPan({ x: dragRef.current.panX + dx, y: dragRef.current.panY + dy });
  };
  const onPointerUp = () => {
    if (dragRef.current && !dragRef.current.moved) clearPin();
    dragRef.current = null;
  };

  const simSummary = simulation?.summary;
  const findings = simulation?.posture_findings ?? summary?.posture_findings.items ?? [];
  const topFindings = findings.slice(0, 6);
  const topChokePoints = chokePoints.slice(0, 6);
  const activeControls = Object.entries(controls)
    .filter(([, enabled]) => enabled)
    .map(([key]) => key)
    .sort()
    .join(",");

  if (loading) {
    return (
      <div data-testid="cloud-graph-view" data-testid-loading="true" className="flex h-full items-center justify-center bg-canvas text-body text-muted">
        Đang tải Cloud / IaC graph…
      </div>
    );
  }
  if (error) {
    return (
      <div data-testid="cloud-graph-view" className="flex h-full items-center justify-center bg-canvas p-6 text-center">
        <div className="max-w-md space-y-2">
          <ShieldAlert size={24} strokeWidth={1.75} className="mx-auto text-danger" />
          <p className="text-card-title font-semibold">Không tải được Cloud / IaC</p>
          <p className="text-body text-muted">{error}</p>
        </div>
      </div>
    );
  }
  if (!summary || summary.resources.total === 0) {
    return (
      <div data-testid="cloud-graph-view" className="flex h-full items-center justify-center bg-canvas p-8 text-center">
        <div data-testid="cloud-empty-state" className="max-w-md space-y-2">
          <ShieldAlert size={24} strokeWidth={1.75} className="mx-auto text-muted" />
          <p className="text-card-title font-semibold">Chưa có dữ liệu Cloud / IaC</p>
          <p className="text-body text-muted">
            Nạp Terraform JSON (<span className="font-mono">terraform show -json</span>) hoặc ZIP trong panel{" "}
            <span className="font-semibold">Nạp K8s / VA</span> để dựng đồ thị tài nguyên cloud, posture findings và đường tấn công.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div data-testid="cloud-graph-view" data-project-id={projectId} className="flex h-full min-h-0 flex-col bg-canvas">
      <CloudControls
        controls={controls}
        onToggle={toggleControl}
        onReset={resetControls}
        simulating={simulating}
        pathsTotal={simSummary?.paths_total ?? summary.attack_paths.total}
        exploited={simSummary?.exploited ?? summary.attack_paths.total}
        blocked={simSummary?.blocked ?? 0}
        detected={simSummary?.detected ?? 0}
        findingsTotal={simSummary?.posture_findings_total ?? summary.posture_findings.total}
        expandedClusters={expandedClusters.size}
        onCollapseClusters={collapseClusters}
      />
      <div className="flex min-h-0 flex-1">
        <div
          ref={containerRef}
          data-testid="cloud-graph-canvas"
          data-layout-engine={elkReady ? "elk" : "fallback"}
          data-elk-loading={elkReady ? "false" : "true"}
          data-elk-ms={elkReady && elkState ? String(Math.round(elkState.layout.elapsedMs)) : ""}
          data-elk-bundles={elkReady && layout ? String(layout.edges.length) : ""}
          data-node-count={subgraph.nodes.length}
          data-edge-count={subgraph.edges.length}
          data-cluster-count={subgraph.clusters.length}
          data-pinned-node={pinnedNodeKey ?? ""}
          data-paths-total={simSummary?.paths_total ?? summary.attack_paths.total}
          data-exploited-paths={simSummary?.exploited ?? summary.attack_paths.total}
          data-blocked-paths={simSummary?.blocked ?? 0}
          data-detected-paths={simSummary?.detected ?? 0}
          data-controls-active={activeControls}
          className="relative min-h-0 flex-1 cursor-grab overflow-hidden bg-canvas active:cursor-grabbing"
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerCancel={onPointerUp}
        >
          {!elkReady || !layout ? (
            <div data-testid="cloud-elk-loading" className="absolute inset-0 flex items-center justify-center text-body text-muted">
              Đang dựng bố cục ELK…
            </div>
          ) : (
            <div
              className="absolute left-0 top-0 origin-top-left"
              style={{
                width: layout.width,
                height: layout.height,
                transform: `translate(${pan.x}px, ${pan.y}px) scale(${scale})`,
              }}
            >
              <svg
                className="pointer-events-none absolute left-0 top-0"
                width={layout.width}
                height={layout.height}
                viewBox={`0 0 ${layout.width} ${layout.height}`}
                aria-hidden="true"
              >
                <defs>
                  <marker id="cloud-arrow-normal" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" />
                  </marker>
                  <marker id="cloud-arrow-exploited" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="#e11d48" />
                  </marker>
                  <marker id="cloud-arrow-blocked" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="#16a34a" />
                  </marker>
                  <marker id="cloud-arrow-detected" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M 0 0 L 10 5 L 0 10 z" fill="#d97706" />
                  </marker>
                </defs>
                {layout.edges.map((edge) => {
                  const incident = !pinnedNodeKey || edge.sourceKey === pinnedNodeKey || edge.targetKey === pinnedNodeKey;
                  const opacity = incident ? 1 : 0.14;
                  const color = edgeColor(edge);
                  const hovered = hoveredEdgeKey === edge.key;
                  return (
                    <g
                      key={edge.key}
                      data-testid={`cloud-edge-${edge.key}`}
                      data-source-key={edge.sourceKey}
                      data-target-key={edge.targetKey}
                      data-edge-type={edge.edgeType}
                      data-edge-status={edge.status}
                      data-detected={edge.detected ? "true" : "false"}
                      data-hovered={hovered ? "true" : "false"}
                      style={{ opacity, transition: "opacity 120ms ease" }}
                      onMouseEnter={() => setHoveredEdgeKey(edge.key)}
                      onMouseLeave={() => setHoveredEdgeKey(null)}
                    >
                      <path
                        data-testid={`cloud-edge-halo-${edge.key}`}
                        data-halo="true"
                        d={edge.roundedPath}
                        fill="none"
                        stroke="var(--canvas)"
                        strokeWidth={hovered ? 6.5 : 5.5}
                        strokeLinejoin="round"
                        style={{ pointerEvents: "none" }}
                      />
                      <path
                        data-testid={`cloud-edge-path-${edge.key}`}
                        d={edge.roundedPath}
                        fill="none"
                        stroke={color}
                        strokeWidth={edge.status === "NONE" ? 1.6 : hovered ? 2.8 : 2.2}
                        strokeLinejoin="round"
                        markerEnd={`url(#${edgeMarker(edge)})`}
                        style={{ pointerEvents: "stroke", cursor: "pointer" }}
                      />
                      <path
                        data-testid={`cloud-edge-hit-${edge.key}`}
                        d={edge.roundedPath}
                        fill="none"
                        stroke="transparent"
                        strokeWidth={12}
                        strokeLinejoin="round"
                        style={{ pointerEvents: "stroke", cursor: "pointer" }}
                        onClick={(event) => {
                          event.stopPropagation();
                          setPinnedNodeKey(edge.sourceKey);
                        }}
                      />
                    </g>
                  );
                })}
              </svg>

              {[...layout.nodes.values()].map((node) => {
                const dimmed = Boolean(neighborKeys && !neighborKeys.has(node.address));
                return (
                  <CloudNode
                    key={node.address}
                    node={node}
                    pinned={pinnedNodeKey === node.address}
                    dimmed={dimmed}
                    pathStatus={nodeStatus.get(node.address) ?? "NONE"}
                    onSelect={(selected) => {
                      setPinnedNodeKey(selected.address);
                      setHoveredEdgeKey(null);
                    }}
                    onToggleCluster={toggleCluster}
                  />
                );
              })}

              <svg
                className="pointer-events-none absolute left-0 top-0"
                width={layout.width}
                height={layout.height}
                viewBox={`0 0 ${layout.width} ${layout.height}`}
                aria-hidden="true"
              >
                {layout.edges.map((edge) => {
                  const incident = !pinnedNodeKey || edge.sourceKey === pinnedNodeKey || edge.targetKey === pinnedNodeKey;
                  const opacity = incident ? 1 : 0.14;
                  const fill = edge.status === "BLOCKED" ? "#f0fdf4" : edge.detected ? "#fffbeb" : edge.status === "EXPLOITED" ? "#fff1f2" : "var(--surface)";
                  const stroke = edge.status === "BLOCKED" ? "#16a34a" : edge.detected ? "#d97706" : edge.status === "EXPLOITED" ? "#e11d48" : "#94a3b8";
                  const textColor = edge.status === "BLOCKED" ? "#15803d" : edge.detected ? "#b45309" : edge.status === "EXPLOITED" ? "#be123c" : "#475569";
                  return (
                    <g
                      key={edge.key}
                      data-testid={`cloud-edge-label-${edge.key}`}
                      data-edge-status={edge.status}
                      data-detected={edge.detected ? "true" : "false"}
                      data-label-suppressed="false"
                      style={{ opacity, transition: "opacity 120ms ease" }}
                    >
                      <rect
                        x={edge.labelX - edge.labelWidth / 2}
                        y={edge.labelY - edge.labelHeight / 2}
                        width={edge.labelWidth}
                        height={edge.labelHeight}
                        rx={5}
                        fill={fill}
                        stroke={stroke}
                        strokeWidth={0.9}
                      />
                      <text
                        x={edge.labelX}
                        y={edge.labelY + 4}
                        textAnchor="middle"
                        fontFamily="Inter, ui-sans-serif, system-ui, sans-serif"
                        fontSize={11}
                        fontWeight={600}
                        fill={textColor}
                      >
                        {edge.edgeType}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          )}

          <div className="absolute bottom-3 right-3 z-10 flex items-center gap-1 rounded-md border border-subtle bg-surface p-1 shadow-sm">
            <button
              type="button"
              data-testid="cloud-zoom-out"
              aria-label="Thu nhỏ"
              onClick={() => zoomBy(-0.1)}
              className="inline-flex h-7 w-7 items-center justify-center rounded text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              <Minus size={14} strokeWidth={1.75} />
            </button>
            <span data-testid="cloud-zoom-value" className="w-10 text-center text-badge tabular-nums text-muted">
              {Math.round(scale * 100)}%
            </span>
            <button
              type="button"
              data-testid="cloud-zoom-in"
              aria-label="Phóng to"
              onClick={() => zoomBy(0.1)}
              className="inline-flex h-7 w-7 items-center justify-center rounded text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              <Plus size={14} strokeWidth={1.75} />
            </button>
            <button
              type="button"
              data-testid="cloud-zoom-fit"
              aria-label="Vừa khung"
              onClick={resetFit}
              className="inline-flex h-7 w-7 items-center justify-center rounded text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              <Crosshair size={14} strokeWidth={1.75} />
            </button>
          </div>
        </div>

        <aside
          data-testid="cloud-insights-panel"
          className="hidden w-[260px] shrink-0 space-y-3 overflow-y-auto border-l border-subtle bg-surface p-3 lg:block"
        >
          <section className="space-y-1.5">
            <h3 className="text-card-title font-semibold">Cloud / IaC</h3>
            <div data-testid="cloud-insights-counts" className="grid grid-cols-2 gap-1.5 text-badge">
              <div className="rounded-md border border-subtle bg-canvas px-2 py-1">
                <span className="block text-muted">Resources</span>
                <span data-testid="cloud-insights-resources" className="font-semibold tabular-nums">{summary.resources.total}</span>
              </div>
              <div className="rounded-md border border-subtle bg-canvas px-2 py-1">
                <span className="block text-muted">Crown Jewels</span>
                <span data-testid="cloud-insights-crown-jewels" className="font-semibold tabular-nums">{summary.resources.crown_jewels}</span>
              </div>
              <div className="rounded-md border border-subtle bg-canvas px-2 py-1">
                <span className="block text-muted">Relations</span>
                <span data-testid="cloud-insights-relations" className="font-semibold tabular-nums">{summary.relations.total}</span>
              </div>
              <div className="rounded-md border border-subtle bg-canvas px-2 py-1">
                <span className="block text-muted">Linked assets</span>
                <span data-testid="cloud-insights-linked-assets" className="font-semibold tabular-nums">{summary.resources.linked_assets}</span>
              </div>
            </div>
          </section>

          <section data-testid="cloud-choke-points-panel" className="space-y-1.5">
            <h4 className="text-body font-semibold">Top Choke Points</h4>
            {topChokePoints.length === 0 ? (
              <p className="text-badge text-muted">Chưa có choke point.</p>
            ) : (
              <ul className="space-y-1">
                {topChokePoints.map((point) => (
                  <li
                    key={`${point.kind}-${point.address ?? `${point.source_address}->${point.target_address}:${point.edge_type}`}`}
                    className="rounded-md border border-subtle bg-canvas px-2 py-1 text-badge"
                  >
                    <span className="font-semibold">
                      {point.kind === "NODE" ? point.name : `${point.source_name} → ${point.target_name} (${point.edge_type})`}
                    </span>
                    <span className="ml-1 text-muted tabular-nums">· {point.path_count} đường</span>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section data-testid="cloud-findings-panel" className="space-y-1.5">
            <h4 className="text-body font-semibold">Cloud Posture Findings ({findings.length})</h4>
            {topFindings.length === 0 ? (
              <p className="text-badge text-muted">Không phát hiện cấu hình sai.</p>
            ) : (
              <ul className="space-y-1">
                {topFindings.map((finding) => (
                  <li key={finding.finding_id} className="rounded-md border border-subtle bg-canvas px-2 py-1 text-badge">
                    <div className="flex items-center gap-1">
                      <span className={`rounded border px-1 py-[1px] text-[9px] font-semibold leading-none ${severityTone(finding.severity)}`}>
                        {finding.severity}
                      </span>
                      <span
                        data-testid={`cloud-finding-title-${finding.finding_id}`}
                        className="line-clamp-2 min-w-0 break-words font-semibold leading-snug"
                        title={finding.title}
                      >
                        {finding.title}
                      </span>
                    </div>
                    <p className="mt-0.5 truncate text-muted" title={finding.description}>
                      {finding.resource_name ?? finding.target_name ?? finding.rule_id}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}
