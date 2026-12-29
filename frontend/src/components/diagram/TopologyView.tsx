import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import { Crosshair, Eye, EyeOff, Minus, MoreHorizontal, Plus, Route, ShieldAlert } from "lucide-react";

import { Button } from "../ui";
import { FlowDetails } from "./FlowDetails";
import { SimulationOverlay } from "./simulation/SimulationOverlay";
import { TopologyEdgeLabel, TopologyEdgePath } from "./TopologyEdge";
import { TopologyNode } from "./TopologyNode";
import { TopologyZoneFrame } from "./TopologyZoneFrame";
import {
  FLOW_FILTER_OPTIONS,
  SIMULATION_METRICS,
  VISUAL_METRICS,
  bundleFlows,
  computeAttackPath,
  defaultFlowFilterMode,
  filterBundles,
  hiddenInternalCounts,
  buildElkGraph,
  elkToDiagramLayout,
  layoutDiagram,
  placeLabelsForEdges,
  risksForAsset,
  risksForFlow,
  roundedOrthogonalPath,
  routeElkDiagram,
  routeTopologyDiagram,
  runElkLayout,
  summarizeRisks,
  topologyNodeHeights,
} from "../../lib/diagram";
import type { DiagramLayout, FlowFilterMode, RoutedEdge, RoutedTopologyDiagram } from "../../lib/diagram";
import type { Asset, DiagramRisk, Finding, Flow, SimulationResult } from "../../lib/types";

export const TOPOLOGY_GEOMETRY = VISUAL_METRICS;

export interface TopologySimulationState {
  result: SimulationResult | null;
  currentStepIndex: number;
  highlightStepNo?: number | null;
  whatIf?: boolean;
}

export interface TopologyViewProps {
  assets: Asset[];
  flows: Flow[];
  findings: Finding[];
  risks?: DiagramRisk[];
  selectedAssetKey: string | null;
  onSelectAsset: (asset: Asset) => void;
  onSelectFlow?: (flow: Flow) => void;
  simulation?: TopologySimulationState;
  compact?: boolean;
  attackPathEnabled?: boolean;
  onAttackPathChange?: (enabled: boolean) => void;
  showAttackPathToggle?: boolean;
}

function isInteractiveTarget(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  return Boolean(
    target.closest(
      'button, select, input, textarea, a, [data-testid="topology-flow-details"], [data-testid^="topology-edge"], [data-testid^="topology-bus"]',
    ),
  );
}

export function TopologyView({
  assets,
  flows,
  findings,
  risks = [],
  selectedAssetKey,
  onSelectAsset,
  onSelectFlow,
  simulation,
  compact = false,
  attackPathEnabled: controlledAttackPath,
  onAttackPathChange,
  showAttackPathToggle = true,
}: TopologyViewProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [localAttackPath, setLocalAttackPath] = useState(false);
  const attackPathEnabled = controlledAttackPath ?? localAttackPath;
  const toggleAttackPath = () => {
    const next = !attackPathEnabled;
    if (onAttackPathChange) onAttackPathChange(next);
    else setLocalAttackPath(next);
  };
  const metrics = compact ? SIMULATION_METRICS : VISUAL_METRICS;
  const [hoveredBundleKey, setHoveredBundleKey] = useState<string | null>(null);
  const [hoveredNodeKey, setHoveredNodeKey] = useState<string | null>(null);
  const [labelsPinned, setLabelsPinned] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const moreRef = useRef<HTMLDivElement>(null);
  const [userScale, setUserScale] = useState<number | null>(null);
  const [fitScale, setFitScale] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragRef = useRef<{ x: number; y: number; panX: number; panY: number; moved: boolean } | null>(null);
  const [filterModeState, setFilterModeState] = useState<FlowFilterMode | null>(null);
  const [pinnedNodeKey, setPinnedNodeKey] = useState<string | null>(null);
  const [pinnedBundleKey, setPinnedBundleKey] = useState<string | null>(null);
  const [selectedBundleKey, setSelectedBundleKey] = useState<string | null>(null);

  const sortedAssets = useMemo(
    () => [...assets].sort((a, b) => a.asset_key.localeCompare(b.asset_key)),
    [assets],
  );

  const nodeHeights = useMemo(
    () => topologyNodeHeights(sortedAssets, findings, risks),
    [sortedAssets, findings, risks],
  );
  const fallbackLayout = useMemo(
    () => layoutDiagram(sortedAssets, flows, "svg", metrics, { nodeHeights }),
    [sortedAssets, flows, metrics, nodeHeights],
  );
  const drawableFlows = fallbackLayout.drawableFlows;

  const attackPath = useMemo(
    () => computeAttackPath(sortedAssets, flows, findings),
    [sortedAssets, flows, findings],
  );
  const filterMode = filterModeState ?? defaultFlowFilterMode(flows.length);
  const attackActive = attackPathEnabled || filterMode === "attack";

  const allBundles = useMemo(
    () => bundleFlows(flows, sortedAssets, risks, attackPath.edges),
    [flows, sortedAssets, risks, attackPath.edges],
  );
  const visibleBundles = useMemo(() => filterBundles(allBundles, filterMode), [allBundles, filterMode]);
  const hiddenInternal = useMemo(() => hiddenInternalCounts(allBundles, filterMode), [allBundles, filterMode]);

  const focusNodeKeys = useMemo(() => {
    const set = new Set<string>();
    if (pinnedNodeKey) {
      set.add(pinnedNodeKey);
      for (const bundle of allBundles) {
        if (bundle.sourceKey === pinnedNodeKey) set.add(bundle.targetKey);
        if (bundle.targetKey === pinnedNodeKey) set.add(bundle.sourceKey);
      }
    } else if (pinnedBundleKey) {
      const bundle = allBundles.find((item) => item.key === pinnedBundleKey);
      if (bundle) {
        set.add(bundle.sourceKey);
        set.add(bundle.targetKey);
      }
    }
    return set;
  }, [pinnedNodeKey, pinnedBundleKey, allBundles]);

  const focusBundleKeys = useMemo(() => {
    const set = new Set<string>();
    if (pinnedNodeKey) {
      for (const bundle of allBundles) {
        if (bundle.sourceKey === pinnedNodeKey || bundle.targetKey === pinnedNodeKey) set.add(bundle.key);
      }
    } else if (pinnedBundleKey) {
      set.add(pinnedBundleKey);
    }
    return set;
  }, [pinnedNodeKey, pinnedBundleKey, allBundles]);

  const activeBundles = useMemo(() => {
    if (!pinnedNodeKey && !pinnedBundleKey) return visibleBundles;
    const visibleKeys = new Set(visibleBundles.map((bundle) => bundle.key));
    return allBundles.filter((bundle) => visibleKeys.has(bundle.key) || focusBundleKeys.has(bundle.key));
  }, [visibleBundles, allBundles, pinnedNodeKey, pinnedBundleKey, focusBundleKeys]);

  const fallbackRouted = useMemo(
    () => routeTopologyDiagram(fallbackLayout, activeBundles, metrics),
    [fallbackLayout, activeBundles, metrics],
  );
  const elkSignature = useMemo(() => {
    const assetKeys = sortedAssets.map((asset) => asset.asset_key).join("|");
    const bundleKeys = visibleBundles.map((bundle) => bundle.key).join("|");
    const heights = sortedAssets.map((asset) => `${asset.asset_key}:${nodeHeights.get(asset.asset_key) ?? ""}`).join("|");
    return `${assetKeys}::${bundleKeys}::${heights}::${metrics.NODE_W}:${metrics.NODE_H}:${compact ? "compact" : "full"}`;
  }, [sortedAssets, visibleBundles, nodeHeights, metrics, compact]);
  const [elkState, setElkState] = useState<{
    signature: string;
    layout: DiagramLayout;
    routed: RoutedTopologyDiagram;
    elapsedMs: number;
  } | null>(null);
  const elkRequestRef = useRef(0);
  useEffect(() => {
    const requestId = ++elkRequestRef.current;
    let cancelled = false;
    const { graph } = buildElkGraph({ assets: sortedAssets, bundles: visibleBundles, metrics, nodeHeights, zoneGap: compact ? 120 : undefined });
    runElkLayout(graph)
      .then(({ root, elapsedMs }) => {
        if (cancelled || requestId !== elkRequestRef.current) return;
        const nextLayout = elkToDiagramLayout(root, sortedAssets, flows, metrics);
        const nextRouted = routeElkDiagram(root, nextLayout, visibleBundles, metrics);
        setElkState({ signature: elkSignature, layout: nextLayout, routed: nextRouted, elapsedMs });
      })
      .catch(() => {
        if (!cancelled && requestId === elkRequestRef.current) setElkState(null);
      });
    return () => {
      cancelled = true;
    };
  }, [elkSignature, sortedAssets, visibleBundles, flows, metrics, nodeHeights, compact]);
  const elkReady = elkState?.signature === elkSignature;
  const layout = elkReady ? elkState.layout : fallbackLayout;
  const routed = useMemo(() => {
    if (!elkReady || !elkState) return fallbackRouted;
    const routedKeys = new Set(elkState.routed.edges.map((edge) => edge.bundleKey ?? edge.flow.flow_key));
    const hiddenBundles = activeBundles.filter((bundle) => !routedKeys.has(bundle.key));
    if (hiddenBundles.length === 0) return elkState.routed;
    const hiddenRouted = routeTopologyDiagram(elkState.layout, hiddenBundles, metrics);
    const merged = [...elkState.routed.edges, ...hiddenRouted.edges].sort((a, b) => a.index - b.index);
    placeLabelsForEdges(merged, elkState.layout, metrics);
    return { edges: merged, buses: elkState.routed.buses };
  }, [elkReady, elkState, fallbackRouted, activeBundles, metrics]);
  const edgeGeometry = routed.edges;
  const busGeometry = routed.buses;

  const selectedBundle = useMemo(
    () => (selectedBundleKey ? allBundles.find((bundle) => bundle.key === selectedBundleKey) ?? null : null),
    [selectedBundleKey, allBundles],
  );

  useEffect(() => {
    if (selectedBundleKey && (!selectedBundle || selectedBundle.flows.length < 2)) setSelectedBundleKey(null);
  }, [selectedBundleKey, selectedBundle]);

  const hasSubColumns = useMemo(
    () => [...layout.zoneSubColumns.values()].some((zone) => zone.count > 1),
    [layout],
  );
  const computeFit = useCallback(() => {
    const element = containerRef.current;
    if (!element || element.clientWidth === 0 || element.clientHeight === 0) return 1;
    const availableW = element.clientWidth - 32;
    const availableH = element.clientHeight - 96;
    const scale = Math.min(availableW / layout.width, availableH / layout.height, 1);
    const minScale = hasSubColumns ? 0.2 : 0.6;
    return Math.max(minScale, Math.round(scale * 100) / 100);
  }, [layout.width, layout.height, hasSubColumns]);

  useEffect(() => {
    const update = () => setFitScale(computeFit());
    update();
    if (typeof ResizeObserver === "undefined" || !containerRef.current) return;
    const observer = new ResizeObserver(update);
    observer.observe(containerRef.current);
    return () => observer.disconnect();
  }, [computeFit]);

  const scale = userScale ?? fitScale;
  const autoHideLabels = drawableFlows.length > 40 || scale < 0.6;
  const globalLabelsVisible =
    labelsPinned ||
    attackActive ||
    !autoHideLabels ||
    hoveredBundleKey !== null ||
    hoveredNodeKey !== null ||
    pinnedNodeKey !== null ||
    pinnedBundleKey !== null;

  useEffect(() => {
    if (!moreOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (moreRef.current && !moreRef.current.contains(event.target as Node)) setMoreOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMoreOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [moreOpen]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      setPinnedNodeKey(null);
      setPinnedBundleKey(null);
      setSelectedBundleKey(null);
      setHoveredBundleKey(null);
      setHoveredNodeKey(null);
      setMoreOpen(false);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, []);

  const hoveredEdge = hoveredBundleKey
    ? edgeGeometry.find((edge) => (edge.bundleKey ?? edge.flow.flow_key) === hoveredBundleKey) ?? null
    : null;
  const hoveredNodeKeys = hoveredEdge ? new Set([hoveredEdge.sourceKey, hoveredEdge.targetKey]) : null;

  const zoomBy = (delta: number) => {
    setUserScale((current) => {
      const base = current ?? fitScale;
      const minZoom = hasSubColumns ? 0.2 : 0.45;
      return Math.min(1.6, Math.max(minZoom, Math.round((base + delta) * 100) / 100));
    });
  };

  const resetFit = () => {
    setUserScale(null);
    setPan({ x: 0, y: 0 });
    setFitScale(computeFit());
  };

  const clearPin = () => {
    setPinnedNodeKey(null);
    setPinnedBundleKey(null);
    setSelectedBundleKey(null);
    setHoveredBundleKey(null);
    setHoveredNodeKey(null);
  };

  const handleNodeClick = (asset: Asset) => {
    setPinnedNodeKey(asset.asset_key);
    setPinnedBundleKey(null);
    setSelectedBundleKey(null);
    onSelectAsset(asset);
  };

  const handleSelectEdge = (edge: RoutedEdge) => {
    const bundle = edge.bundle;
    if (!bundle) {
      onSelectFlow?.(edge.flow);
      return;
    }
    setPinnedBundleKey(bundle.key);
    setPinnedNodeKey(null);
    setHoveredBundleKey(null);
    if (bundle.flows.length === 1) {
      setSelectedBundleKey(null);
      onSelectFlow?.(bundle.flows[0]);
    } else {
      setSelectedBundleKey(bundle.key);
    }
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
    setPan({
      x: dragRef.current.panX + dx,
      y: dragRef.current.panY + dy,
    });
  };
  const onPointerUp = () => {
    if (dragRef.current && !dragRef.current.moved) clearPin();
    dragRef.current = null;
  };

  if (sortedAssets.length === 0) {
    return (
      <div className="flex h-full items-center justify-center rounded-card border border-dashed border-subtle bg-surface p-8 text-center">
        <div className="max-w-sm space-y-2">
          <Route size={24} strokeWidth={1.75} className="mx-auto text-muted" />
          <p className="text-card-title font-semibold">Chưa có asset để xem topology</p>
          <p className="text-body text-muted">Thêm asset hoặc nạp K8s/VA để dựng sơ đồ trực quan theo Trust Boundary.</p>
        </div>
      </div>
    );
  }

  const busVisual = (bus: (typeof busGeometry)[number]) => {
    const busHasFocus = bus.branchKeys.some((key) => focusBundleKeys.has(key));
    const busHasHover = hoveredBundleKey !== null && bus.branchKeys.includes(hoveredBundleKey);
    const busInternalSafe =
      filterMode === "all" &&
      flows.length > 25 &&
      bus.branchKeys.every((key) => allBundles.find((bundle) => bundle.key === key)?.internalSafe);
    let opacity = 1;
    if (pinnedNodeKey || pinnedBundleKey) opacity = busHasFocus ? 1 : 0.14;
    else if (hoveredBundleKey) opacity = busHasHover ? 1 : 0.15;
    else if (attackActive) opacity = bus.attack ? 1 : 0.18;
    else if (busInternalSafe) opacity = 0.18;
    const emphasized = Boolean(pinnedNodeKey || pinnedBundleKey || hoveredBundleKey || attackActive);
    const stroke = attackActive && bus.attack
      ? "#e11d48"
      : emphasized && (busHasFocus || busHasHover)
        ? "#2563eb"
        : bus.stroke;
    const strokeWidth = emphasized && (busHasFocus || busHasHover || (attackActive && bus.attack))
      ? bus.attack
        ? 2.2
        : 2.0
      : busInternalSafe
        ? 1.05
        : bus.strokeWidth;
    return { opacity, stroke, strokeWidth };
  };

  return (
    <div className="relative flex h-full min-h-0 flex-col overflow-hidden rounded-card border border-subtle bg-surface">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-subtle px-3 py-2">
        <div className="flex flex-wrap items-center gap-2 text-badge text-muted">
          <span className="font-semibold text-ink">Topology</span>
          <span>·</span>
          <span>{sortedAssets.length} assets</span>
          <span>·</span>
          <span>{drawableFlows.length} flows</span>
          <span>·</span>
          <label className="inline-flex items-center gap-1 text-badge text-muted">
            <span>Luồng:</span>
            <span className="relative inline-flex items-center">
              <select
                data-testid="topology-flow-filter"
                aria-label="Lọc luồng"
                value={filterMode}
                onChange={(event) => setFilterModeState(event.target.value as FlowFilterMode)}
                className="appearance-none rounded border border-subtle bg-surface py-0.5 pl-1.5 pr-4 text-badge font-medium text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                {FLOW_FILTER_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
              <span className="pointer-events-none absolute right-1 text-[10px] text-muted">▾</span>
            </span>
          </label>
          {attackActive ? (
            <span data-testid="attack-path-summary" className="rounded-md bg-danger-tint px-1.5 py-0.5 font-semibold text-danger">
              {attackPath.nodes.size} node · {attackPath.edges.size} luồng trên đường tấn công
            </span>
          ) : null}
        </div>
        <div className="flex items-center gap-2">
          {showAttackPathToggle ? (
            <Button
              size="sm"
              variant={attackPathEnabled ? "primary" : "secondary"}
              data-testid="attack-path-toggle"
              aria-pressed={attackPathEnabled}
              icon={<ShieldAlert size={14} strokeWidth={1.75} />}
              onClick={toggleAttackPath}
            >
              Đường tấn công
            </Button>
          ) : null}
          <div className="relative" ref={moreRef}>
            <Button
              size="sm"
              variant="secondary"
              data-testid="topology-more-menu"
              aria-label="Tùy chọn topology"
              title="Tùy chọn topology"
              aria-haspopup="menu"
              aria-expanded={moreOpen}
              icon={<MoreHorizontal size={15} strokeWidth={1.75} />}
              onClick={() => setMoreOpen((value) => !value)}
            />
            {moreOpen ? (
              <div
                role="menu"
                data-testid="topology-more-panel"
                className="dropdown-panel absolute right-0 top-full z-50 mt-1 w-64 rounded-md border border-subtle bg-surface p-1 shadow-lg"
              >
                <button
                  type="button"
                  role="menuitem"
                  data-testid="topology-toggle-labels"
                  aria-pressed={labelsPinned}
                  onClick={() => {
                    setLabelsPinned((value) => !value);
                    setMoreOpen(false);
                  }}
                  className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                >
                  {labelsPinned ? <EyeOff size={14} strokeWidth={1.75} /> : <Eye size={14} strokeWidth={1.75} />}
                  {labelsPinned ? "Ẩn nhãn luồng" : "Hiện nhãn luồng"}
                </button>
                <p className="px-2 pb-1 text-[11px] leading-snug text-muted">
                  Tự động ẩn nhãn pill khi &gt;40 luồng hoặc zoom &lt;60%; nhãn trên trục bus/khe hẹp chỉ hiện khi ghim, hover hoặc bật toàn bộ nhãn.
                </p>
              </div>
            ) : null}
          </div>
        </div>
      </div>

      <div
        ref={containerRef}
        data-testid="topology-canvas"
        data-labels-visible={globalLabelsVisible ? "true" : "false"}
        data-filter-mode={filterMode}
        data-pinned-node={pinnedNodeKey ?? ""}
        data-pinned-bundle={pinnedBundleKey ?? ""}
        data-layout-engine={elkReady ? "elk" : "fallback"}
        data-elk-loading={elkReady ? "false" : "true"}
        data-elk-ms={elkReady && elkState ? String(Math.round(elkState.elapsedMs)) : ""}
        data-elk-bundles={elkReady && elkState ? String(elkState.routed.edges.length) : ""}
        className="relative min-h-0 flex-1 cursor-grab overflow-hidden bg-canvas active:cursor-grabbing"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
      >
        <div
          className="absolute left-0 top-0 origin-top-left"
          style={{
            width: layout.width,
            height: layout.height,
            transform: `translate(${pan.x}px, ${pan.y}px) scale(${scale})`,
          }}
        >
          {layout.zoneBoxes.map((box) => (
            <TopologyZoneFrame key={box.zone} box={box} />
          ))}

          <svg
            className="pointer-events-none absolute left-0 top-0"
            width={layout.width}
            height={layout.height}
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            aria-hidden="true"
          >
            <defs>
              <marker id="topo-arrow-normal" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#475569" />
              </marker>
              <marker id="topo-arrow-cross" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#2563eb" />
              </marker>
              <marker id="topo-arrow-active" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#2563eb" />
              </marker>
              <marker id="topo-arrow-attack" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#e11d48" />
              </marker>
            </defs>

            {busGeometry.map((bus) => {
              const visual = busVisual(bus);
              const trunkPath =
                bus.trunkPath ??
                roundedOrthogonalPath(
                  [
                    [bus.trunkX, bus.y1],
                    [bus.trunkX, bus.y2],
                  ],
                  0,
                );
              const representativeEdge = edgeGeometry.find(
                (edge) => (edge.bundleKey ?? edge.flow.flow_key) === bus.representativeKey,
              );
              return (
                <g
                  key={bus.id}
                  data-testid={`topology-bus-${bus.id}`}
                  data-bus-id={bus.id}
                  data-bus-direction={bus.direction}
                  data-bus-class={bus.busClass}
                  data-shared-trunk="true"
                  data-bus-trunk-x={bus.trunkX}
                  data-bus-junction-count={bus.junctionPoints.length}
                  style={{ opacity: visual.opacity, transition: "opacity 120ms ease" }}
                >
                  <path
                    data-testid={`topology-bus-halo-${bus.id}`}
                    data-halo="true"
                    d={trunkPath}
                    fill="none"
                    stroke="var(--canvas)"
                    strokeWidth={visual.strokeWidth + metrics.HALO_EXTRA}
                    strokeLinejoin="round"
                    style={{ pointerEvents: "none" }}
                  />
                  <path
                    data-testid={`topology-bus-trunk-${bus.id}`}
                    d={trunkPath}
                    fill="none"
                    stroke={visual.stroke}
                    strokeWidth={visual.strokeWidth}
                    strokeLinejoin="round"
                    style={{ pointerEvents: "stroke", cursor: "pointer" }}
                    onClick={(event) => {
                      event.stopPropagation();
                      if (representativeEdge) handleSelectEdge(representativeEdge);
                    }}
                  />
                  <path
                    data-testid={`topology-bus-hit-${bus.id}`}
                    d={trunkPath}
                    fill="none"
                    stroke="transparent"
                    strokeWidth={12}
                    style={{ pointerEvents: "stroke", cursor: "pointer" }}
                    onClick={(event) => {
                      event.stopPropagation();
                      if (representativeEdge) handleSelectEdge(representativeEdge);
                    }}
                  />
                </g>
              );
            })}

            {edgeGeometry.map((edge) => {
              const edgeKey = edge.bundleKey ?? edge.flow.flow_key;
              const bundle = edge.bundle;
              const isAttack = attackActive && (bundle?.attack ?? attackPath.edges.has(edge.flow.flow_key));
              const isFocus = pinnedNodeKey
                ? focusBundleKeys.has(edgeKey)
                : pinnedBundleKey
                  ? edgeKey === pinnedBundleKey
                  : false;
              const isHovered = hoveredBundleKey === edgeKey;
              const isConnected = isFocus || isHovered;
              const dimmedInternal =
                filterMode === "all" &&
                flows.length > 25 &&
                Boolean(bundle?.internalSafe) &&
                !isFocus &&
                !isHovered &&
                !pinnedNodeKey &&
                !pinnedBundleKey &&
                !attackActive;
              let opacity = 1;
              if (pinnedNodeKey || pinnedBundleKey) opacity = isFocus ? 1 : 0.14;
              else if (hoveredBundleKey) opacity = isHovered ? 1 : 0.15;
              else if (attackActive) opacity = isAttack ? 1 : 0.18;
              else if (dimmedInternal) opacity = 0.18;
              const strokeWidth =
                isFocus || isHovered
                  ? isAttack
                    ? 2.2
                    : 2.0
                  : isAttack
                    ? 2.2
                    : dimmedInternal
                      ? 1.05
                      : Number(edge.strokeWidth);
              const hoverDimmed = hoveredBundleKey !== null && !isHovered && !pinnedNodeKey && !pinnedBundleKey;
              const dimmed = attackActive && !isAttack && !isFocus && !isHovered;
              const riskSummary = bundle
                ? bundle.riskCount > 0
                  ? { count: bundle.riskCount, severity: bundle.riskSeverity ?? "Low" }
                  : null
                : summarizeRisks(risksForFlow(risks, edge.flow.flow_key));
              return (
                <TopologyEdgePath
                  key={edgeKey}
                  edge={edge}
                  attack={isAttack}
                  connected={isConnected}
                  focused={isFocus}
                  hovered={isHovered}
                  hoverDimmed={hoverDimmed}
                  dimmed={dimmed}
                  dimmedInternal={dimmedInternal}
                  onHover={setHoveredBundleKey}
                  onSelect={handleSelectEdge}
                  riskCount={riskSummary?.count ?? 0}
                  riskSeverity={riskSummary?.severity}
                  opacity={opacity}
                  strokeWidth={strokeWidth}
                />
              );
            })}

            {busGeometry.map((bus) => {
              const visual = busVisual(bus);
              return bus.junctionPoints.map(([x, y], index) => (
                <circle
                  key={`${bus.id}-junction-${index}`}
                  data-testid={`topology-bus-junction-${bus.id}-${index}`}
                  data-bus-junction="true"
                  data-bus-id={bus.id}
                  cx={x}
                  cy={y}
                  r={metrics.BUS_JUNCTION_RADIUS}
                  fill={visual.stroke}
                  style={{ opacity: visual.opacity, transition: "opacity 120ms ease" }}
                />
              ));
            })}
          </svg>

          {sortedAssets.map((asset) => {
            const position = layout.positions.get(asset.asset_key);
            if (!position) return null;
            const isPinned = pinnedNodeKey === asset.asset_key;
            const isFocusNode = pinnedNodeKey
              ? focusNodeKeys.has(asset.asset_key)
              : pinnedBundleKey
                ? focusNodeKeys.has(asset.asset_key)
                : false;
            const isAttackNode = attackActive && attackPath.nodes.has(asset.asset_key);
            const isHoverEndpoint = hoveredNodeKeys?.has(asset.asset_key) ?? false;
            let dimOpacity: number | undefined;
            if (pinnedNodeKey || pinnedBundleKey) dimOpacity = isFocusNode ? 1 : 0.14;
            else if (hoveredBundleKey) dimOpacity = isHoverEndpoint ? 1 : 0.35;
            const dimmed = dimOpacity === undefined && attackActive && !isAttackNode && !isFocusNode;
            const hiddenForNode =
              pinnedNodeKey && focusNodeKeys.has(asset.asset_key)
                ? null
                : hiddenInternal.get(asset.asset_key) ?? null;
            const nodeRiskSummary = summarizeRisks(risksForAsset(risks, asset.asset_key));
            return (
              <TopologyNode
                key={asset.asset_key}
                asset={asset}
                position={position}
                findings={findings}
                selected={selectedAssetKey === asset.asset_key || isPinned}
                attack={isAttackNode}
                dimmed={dimmed}
                dimOpacity={dimOpacity}
                pinned={isPinned}
                hiddenInternal={hiddenForNode}
                onSelect={handleNodeClick}
                onHover={setHoveredNodeKey}
                riskCount={nodeRiskSummary?.count ?? 0}
                riskSeverity={nodeRiskSummary?.severity}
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
            {edgeGeometry.map((edge) => {
              const edgeKey = edge.bundleKey ?? edge.flow.flow_key;
              const bundle = edge.bundle;
              const isAttack = attackActive && (bundle?.attack ?? attackPath.edges.has(edge.flow.flow_key));
              const isFocus = pinnedNodeKey
                ? focusBundleKeys.has(edgeKey)
                : pinnedBundleKey
                  ? edgeKey === pinnedBundleKey
                  : false;
              const isHovered = hoveredBundleKey === edgeKey;
              const isConnected = isFocus || isHovered;
              const pinned = pinnedNodeKey !== null || pinnedBundleKey !== null;
              let renderLabel = false;
              if (pinned) {
                renderLabel = isFocus || labelsPinned;
              } else if (hoveredBundleKey) {
                renderLabel = isHovered || (globalLabelsVisible && (!edge.labelSuppressed || labelsPinned));
              } else if (attackActive) {
                renderLabel = globalLabelsVisible;
              } else {
                renderLabel = globalLabelsVisible && (!edge.labelSuppressed || labelsPinned);
              }
              if (!renderLabel) return null;
              const hoverDimmed = hoveredBundleKey !== null && !isHovered && !pinned;
              const dimmed = attackActive && !isAttack && !isFocus && !isHovered;
              const riskSummary = bundle
                ? bundle.riskCount > 0
                  ? { count: bundle.riskCount, severity: bundle.riskSeverity ?? "Low" }
                  : null
                : summarizeRisks(risksForFlow(risks, edge.flow.flow_key));
              const labelOpacity = pinned && !isFocus ? 0.14 : hoverDimmed ? 0.3 : 1;
              return (
                <TopologyEdgeLabel
                  key={edgeKey}
                  edge={edge}
                  attack={isAttack}
                  connected={isConnected}
                  focused={isFocus}
                  hovered={isHovered}
                  hoverDimmed={hoverDimmed}
                  dimmed={dimmed}
                  onHover={setHoveredBundleKey}
                  onSelect={handleSelectEdge}
                  riskCount={riskSummary?.count ?? 0}
                  riskSeverity={riskSummary?.severity}
                  opacity={labelOpacity}
                />
              );
            })}
          </svg>

          {simulation?.result ? (
            <SimulationOverlay
              layout={layout}
              edges={edgeGeometry}
              result={simulation.result}
              currentStepIndex={simulation.currentStepIndex}
              highlightStepNo={simulation.highlightStepNo ?? null}
              whatIf={simulation.whatIf}
            />
          ) : null}
        </div>

        {selectedBundle && selectedBundle.flows.length >= 2 ? (
          <FlowDetails
            bundle={selectedBundle}
            risks={risks}
            onClose={() => {
              setSelectedBundleKey(null);
              setPinnedBundleKey(null);
            }}
            onOpenFlow={(flow) => {
              setSelectedBundleKey(null);
              onSelectFlow?.(flow);
            }}
          />
        ) : null}

        <div className="pointer-events-none absolute bottom-3 left-3 max-w-[calc(100%-160px)] truncate rounded-md border border-subtle bg-surface/90 px-2 py-1 text-[11px] text-muted shadow-sm">
          Nhấn node để ghim &amp; xem Findings · Esc hoặc click nền để bỏ ghim
        </div>

        <div className="absolute bottom-3 right-3 flex items-center gap-1 rounded-md border border-subtle bg-surface p-1 shadow-sm">
          <button
            type="button"
            data-testid="topology-zoom-out"
            aria-label="Thu nhỏ"
            onClick={() => zoomBy(-0.1)}
            className="rounded p-1 text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <Minus size={14} strokeWidth={1.75} />
          </button>
          <span data-testid="topology-zoom-label" className="min-w-10 text-center text-badge tabular-nums text-ink">
            {Math.round(scale * 100)}%
          </span>
          <button
            type="button"
            data-testid="topology-zoom-in"
            aria-label="Phóng to"
            onClick={() => zoomBy(0.1)}
            className="rounded p-1 text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <Plus size={14} strokeWidth={1.75} />
          </button>
          <button
            type="button"
            data-testid="topology-zoom-fit"
            aria-label="Fit"
            title="Fit"
            onClick={resetFit}
            className="rounded p-1 text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <Crosshair size={14} strokeWidth={1.75} />
          </button>
        </div>
      </div>
    </div>
  );
}
