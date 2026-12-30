import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent, type ReactNode, type RefObject } from "react";
import {
  AlertTriangle,
  Box,
  Boxes,
  Cloud,
  Crown,
  Database,
  Globe,
  Maximize2,
  Minus,
  Network,
  Plus,
  Server,
  Shield,
  User,
  Users,
} from "lucide-react";
import { LAYER_LABELS, SEVERITY_LABELS, severityLabel } from "../../lib/format";
import type { GraphNode, Layer, ResidualSeverity } from "../../lib/types";
import { fitToView } from "../../lib/diagram/elkGeometry";
import {
  FRAME_HEADER,
  LABEL_FONT,
  NODE_FONT,
  NODE_META_FONT,
  NODE_ROLE_FONT,
  getFrameHeader,
  type DiagramLayout,
  type LayoutEdge,
  type LayoutNode,
} from "../../lib/diagram/layout";
import { clampNumber, measureTextWidth, truncateToWidth } from "../../lib/diagram/text";
import { cn } from "../ui/cn";

const SEVERITY_COLOR: Record<string, string> = {
  CRITICAL: "var(--sev-critical-bg)",
  HIGH: "var(--sev-high-bg)",
  MEDIUM: "var(--sev-medium-bg)",
  LOW: "var(--sev-low-border)",
  INFO: "var(--sev-pass-border)",
  NONE: "var(--sev-none-border)",
};

const KIND_LABELS: Record<string, string> = {
  PROCESS: "Tiến trình",
  WORKLOAD: "Workload",
  DATA_STORE: "Kho dữ liệu",
  DATABASE: "Cơ sở dữ liệu",
  HOST: "Máy chủ",
  COMPUTER: "Máy trạm",
  USER: "Người dùng",
  GROUP: "Nhóm",
  DOMAIN: "Domain",
  DOMAIN_CONTROLLER: "Domain Controller",
  SERVICE: "Dịch vụ",
  INGRESS: "Ingress",
  GATEWAY: "Gateway",
  FIREWALL: "Firewall",
  EXTERNAL_ENTITY: "Bên ngoài",
  ZONE: "Vùng mạng",
  DEVICE: "Thiết bị",
  NAMESPACE: "Namespace",
};

function iconForNode(node: GraphNode) {
  const kind = String(node.kind || "").toUpperCase();
  const role = String(node.role_tech || "").toLowerCase();
  const layer: Layer = node.layer;
  if (node.is_external || kind === "EXTERNAL_ENTITY") return Globe;
  if (kind === "DATABASE" || kind === "DATA_STORE" || role.includes("database") || role.includes("db")) return Database;
  if (kind === "FIREWALL") return Shield;
  if (kind === "USER") return User;
  if (kind === "GROUP" || kind === "DOMAIN" || kind === "DOMAIN_CONTROLLER" || layer === "AD") return Users;
  if (kind === "INGRESS" || kind === "GATEWAY") return Cloud;
  if (kind === "SERVICE") return Network;
  if (kind === "HOST" || kind === "COMPUTER" || kind === "DEVICE") return Server;
  if (layer === "APP_K8S") return Boxes;
  return Box;
}

type SpotlightTarget = { kind: "node" | "edge"; id: string } | null;

function pointsToPath(points: [number, number][]): string {
  if (points.length === 0) return "";
  return points.map((point, index) => `${index === 0 ? "M" : "L"}${point[0].toFixed(1)} ${point[1].toFixed(1)}`).join(" ");
}

interface NodeShapeProps {
  layoutNode: LayoutNode;
  selected: boolean;
  attackMode: boolean;
  onPath: boolean;
  whatIfEliminated?: boolean;
  dimmed: boolean;
  spotlightEndpoint?: boolean;
  spotlightNodeActive?: boolean;
  spotlightDimmed?: boolean;
  onSelect: (id: string) => void;
  onOpenSubdiagram?: (id: string) => void;
  onHover: (id: string | null) => void;
}

function NodeShape({ layoutNode, selected, attackMode, onPath, whatIfEliminated, dimmed, spotlightEndpoint, spotlightNodeActive, spotlightDimmed, onSelect, onOpenSubdiagram, onHover }: NodeShapeProps) {
  const { node, x, y, width, height, integratedBoundary } = layoutNode;
  const clickTimerRef = useRef<number | null>(null);
  useEffect(
    () => () => {
      if (clickTimerRef.current !== null) window.clearTimeout(clickTimerRef.current);
    },
    [],
  );
  const label = (node.label || node.display_name || node.name || node.key || "").trim();
  const isCluster = Boolean(node.is_cluster);
  const isComplex = Boolean(node.is_complex);
  const kindUpper = String(node.kind || "").toUpperCase();
  const isExternal = Boolean(node.is_external) || kindUpper === "EXTERNAL_ENTITY";
  const isDataStore = kindUpper === "DATA_STORE" || kindUpper === "DATABASE";
  const nodeRadius = isExternal ? 4 : isDataStore ? 6 : 8;
  const nameMax = width - 33 - 12 - (isCluster ? 30 : 0);
  const nameText = truncateToWidth(label, nameMax, NODE_FONT, true);
  const roleRaw = node.role_tech || KIND_LABELS[kindUpper] || node.kind || "";
  const roleText = truncateToWidth(roleRaw, width - 33 - 12, NODE_ROLE_FONT, false);
  const iconReserve = (node.is_crown_jewel ? 16 : 0) + (node.outlier ? 16 : 0);
  const metaRaw = isComplex
    ? `${node.member_count} thành phần · ${node.attack_path_count ?? 0} đường tấn công`
    : `${node.finding_count} phát hiện`;
  const metaText = truncateToWidth(metaRaw, Math.max(40, width - 43 - 12 - iconReserve), NODE_META_FONT, false);
  const strokeColor = SEVERITY_COLOR[node.severity] ?? SEVERITY_COLOR.NONE;
  const Icon = iconForNode(node);
  const boundaryChipWidth = Math.ceil(measureTextWidth("TRUST BOUNDARY", 8.5, true) + 16);
  const titleLines = [
    label,
    integratedBoundary ? `Trust Boundary: ${integratedBoundary}` : "",
    `${roleRaw || KIND_LABELS[kindUpper] || node.kind} · ${LAYER_LABELS[node.layer] ?? node.layer}`,
    `Mức tồn dư: ${SEVERITY_LABELS[node.severity] ?? node.severity} · ${node.finding_count} phát hiện`,
    isComplex ? `Tiến trình phức hợp gồm ${node.member_count} thành phần (${node.child_cluster_count ?? 0} khối con) · ${node.attack_path_count ?? 0} đường tấn công đi qua` : "",
    node.is_cluster ? `Khối gồm ${node.member_count} thành phần — nhấp đúp để mở sơ đồ con` : "",
    node.is_crown_jewel ? "Crown Jewel" : "",
    node.outlier ? `Outlier: ${(node.outlier_reasons ?? []).join(", ")}` : "",
  ].filter(Boolean);

  return (
    <g
      data-node-id={node.id}
      data-node-key={node.key}
      data-node-label={label}
      data-x={x}
      data-y={y}
      data-w={width}
      data-h={height}
      data-layer={node.layer}
      data-severity={node.severity}
      data-cluster={isCluster ? "true" : "false"}
      data-complex={isComplex ? "true" : "false"}
      data-kind={kindUpper}
      data-on-path={onPath ? "true" : "false"}
      data-integrated-boundary={integratedBoundary ? "true" : undefined}
      data-boundary-name={integratedBoundary}
      data-spotlight-node={spotlightNodeActive ? "true" : undefined}
      data-spotlight-dimmed={spotlightDimmed ? "true" : undefined}
      transform={`translate(${x},${y})`}
      opacity={dimmed ? 0.3 : 1}
      tabIndex={0}
      role="button"
      aria-label={`${label} — ${severityLabel(node.severity)}`}
      className="diagram-node cursor-pointer outline-none focus-visible:[&>rect:first-of-type]:stroke-[3]"
      onClick={(event) => {
        event.stopPropagation();
        if (isCluster && onOpenSubdiagram) {
          if (clickTimerRef.current !== null) {
            window.clearTimeout(clickTimerRef.current);
            clickTimerRef.current = null;
            return;
          }
          clickTimerRef.current = window.setTimeout(() => {
            clickTimerRef.current = null;
            onSelect(node.id);
          }, 220);
          return;
        }
        onSelect(node.id);
      }}
      onDoubleClick={(event) => {
        event.stopPropagation();
        if (clickTimerRef.current !== null) {
          window.clearTimeout(clickTimerRef.current);
          clickTimerRef.current = null;
        }
        if (isCluster) onOpenSubdiagram?.(node.id);
      }}
      onPointerDown={(event) => event.stopPropagation()}
      onMouseEnter={() => onHover(node.id)}
      onMouseLeave={() => onHover(null)}
      onKeyDown={(event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onSelect(node.id);
        }
      }}
    >
      <title>{titleLines.join("\n")}</title>
      {integratedBoundary ? (
        <g data-boundary-chip="true">
          <rect
            data-boundary-outline="true"
            x={-3}
            y={-3}
            width={width + 6}
            height={height + 6}
            rx={nodeRadius + 2}
            fill="none"
            stroke="var(--diagram-zone-border)"
            strokeWidth={1}
            strokeDasharray="5 3"
            pointerEvents="none"
          />
          <g transform="translate(-3,-16)">
            <rect
              x={0}
              y={0}
              width={boundaryChipWidth}
              height={14}
              rx={4}
              fill="var(--diagram-zone-badge-bg)"
              stroke="var(--diagram-zone-border)"
              strokeWidth={0.7}
              strokeDasharray="3 2"
            />
            <text x={boundaryChipWidth / 2} y={10} fontSize={8.5} fontWeight={700} letterSpacing="0.04em" fill="var(--diagram-zone-title)" textAnchor="middle">
              TRUST BOUNDARY
            </text>
          </g>
        </g>
      ) : null}
      <rect x={0} y={0} width={width} height={height} rx={nodeRadius} fill="var(--diagram-node-fill)" stroke={strokeColor} strokeWidth={1.5} />
      {isComplex ? (
        <rect
          data-complex-border="true"
          x={3}
          y={3}
          width={width - 6}
          height={height - 6}
          rx={Math.max(2, nodeRadius - 2)}
          fill="none"
          stroke={strokeColor}
          strokeWidth={1}
          opacity={0.55}
        />
      ) : null}
      <Icon x={12} y={11} width={15} height={15} strokeWidth={1.8} style={{ color: "var(--diagram-node-sub)" }} aria-hidden />
      <text x={33} y={25} fontSize={NODE_FONT} fontWeight={600} fill="var(--diagram-node-name)">
        {nameText}
      </text>
      <text x={33} y={40} fontSize={NODE_ROLE_FONT} fill="var(--diagram-node-sub)">
        {roleText}
      </text>
      <circle cx={36} cy={52} r={3} fill={strokeColor} />
      <text x={43} y={56} fontSize={NODE_META_FONT} fill="var(--diagram-node-meta)">
        {metaText}
      </text>

      {isCluster ? (
        <g>
          <rect x={width - 38} y={8} width={30} height={16} rx={8} fill="var(--primary)" fillOpacity={0.12} />
          <text x={width - 23} y={19.5} fontSize={9.5} fontWeight={700} fill="var(--primary)" textAnchor="middle">
            ×{node.member_count}
          </text>
        </g>
      ) : null}

      {node.is_crown_jewel ? (
        <Crown
          x={width - (node.outlier ? 31 : 16)}
          y={46}
          width={12}
          height={12}
          strokeWidth={2}
          style={{ color: "var(--warn)" }}
          aria-hidden
        />
      ) : null}
      {node.outlier ? (
        <AlertTriangle
          x={width - 16}
          y={46}
          width={12}
          height={12}
          strokeWidth={2}
          style={{ color: "var(--warn)" }}
          aria-hidden
        />
      ) : null}

      {spotlightEndpoint ? (
        <rect
          data-spotlight-endpoint="true"
          x={-3}
          y={-3}
          width={width + 6}
          height={height + 6}
          rx={nodeRadius + 3}
          fill="none"
          stroke="var(--diagram-edge-spotlight)"
          strokeWidth={1.8}
          pointerEvents="none"
        />
      ) : null}
      {selected ? (
        <rect
          data-selection-ring="true"
          x={-3}
          y={-3}
          width={width + 6}
          height={height + 6}
          rx={nodeRadius + 3}
          fill="none"
          stroke="var(--primary)"
          strokeWidth={2}
          pointerEvents="none"
        />
      ) : null}
      {attackMode && onPath && !selected ? (
        <rect
          x={-3}
          y={-3}
          width={width + 6}
          height={height + 6}
          rx={nodeRadius + 3}
          fill="none"
          stroke="var(--diagram-edge-attack)"
          strokeWidth={1.6}
          strokeDasharray="5 3"
          pointerEvents="none"
        />
      ) : null}
      {whatIfEliminated ? (
        <rect
          data-what-if-eliminated="true"
          x={-5}
          y={-5}
          width={width + 10}
          height={height + 10}
          rx={14}
          fill="none"
          stroke="var(--pass)"
          strokeWidth={1.8}
          strokeDasharray="6 4"
          pointerEvents="none"
        />
      ) : null}
    </g>
  );
}

function FrameShape({ frame }: { frame: DiagramLayout["frames"][number] }) {
  const header = getFrameHeader(frame);
  const badgeX = frame.x + frame.width - header.badgeWidth - 10;
  const badgeY = frame.y + 8;
  return (
    <g data-frame={frame.key}>
      <rect
        x={frame.x}
        y={frame.y}
        width={frame.width}
        height={frame.height}
        rx={14}
        fill="var(--diagram-zone-bg)"
        stroke="var(--diagram-zone-border)"
        strokeWidth={1}
        strokeDasharray="6 4"
      />
      <text x={frame.x + 12} y={frame.y + 21} fontSize={11} fontWeight={700} letterSpacing="0.05em" fill="var(--diagram-zone-title)">
        {header.title}
      </text>
      <rect
        x={badgeX}
        y={badgeY}
        width={header.badgeWidth}
        height={18}
        rx={9}
        fill="var(--diagram-zone-badge-bg)"
        stroke="var(--diagram-zone-border)"
        strokeWidth={0.8}
      />
      <text x={badgeX + header.badgeWidth / 2} y={badgeY + 12} fontSize={9.5} fontWeight={600} fill="var(--diagram-zone-title)" textAnchor="middle">
        {header.badgeText}
      </text>
      <line
        x1={frame.x + 10}
        y1={frame.y + FRAME_HEADER - 6}
        x2={frame.x + frame.width - 10}
        y2={frame.y + FRAME_HEADER - 6}
        stroke="var(--diagram-zone-border)"
        strokeWidth={0.6}
        strokeDasharray="2 4"
        opacity={0.5}
      />
    </g>
  );
}

interface DiagramCanvasProps {
  layout: DiagramLayout;
  attackMode: boolean;
  pathNodeIds: Set<string>;
  pathEdgeIds: Set<string>;
  whatIfEliminatedNodeIds?: Set<string>;
  whatIfEliminatedEdgeIds?: Set<string>;
  whatIfActive?: boolean;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onSelectNode: (id: string) => void;
  onSelectEdge: (id: string) => void;
  onClearSelection?: () => void;
  onOpenSubdiagram?: (id: string) => void;
  fitKey: string;
  svgRef: RefObject<SVGSVGElement>;
  breadcrumb?: ReactNode;
  focusPill?: ReactNode;
  boundaryStubs?: ReactNode;
}

export function DiagramCanvas({
  layout,
  attackMode,
  pathNodeIds,
  pathEdgeIds,
  whatIfEliminatedNodeIds,
  whatIfEliminatedEdgeIds,
  whatIfActive = false,
  selectedNodeId,
  selectedEdgeId,
  onSelectNode,
  onSelectEdge,
  onClearSelection,
  onOpenSubdiagram,
  fitKey,
  svgRef,
  breadcrumb,
  focusPill,
  boundaryStubs,
}: DiagramCanvasProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ width: 0, height: 0 });
  const [transform, setTransform] = useState({ scale: 1, panX: 0, panY: 0 });
  const [dragging, setDragging] = useState(false);
  const [hoverNodeId, setHoverNodeId] = useState<string | null>(null);
  const [hoverEdgeId, setHoverEdgeId] = useState<string | null>(null);
  const [pinnedSpotlight, setPinnedSpotlight] = useState<SpotlightTarget>(null);
  const dragRef = useRef<{ pointerId: number; startX: number; startY: number; panX: number; panY: number; moved: boolean } | null>(null);
  const spotlightEnabled = !attackMode && !whatIfActive;

  useEffect(() => {
    const element = containerRef.current;
    if (!element) return;
    const update = () => {
      const rect = element.getBoundingClientRect();
      setSize({ width: Math.max(1, Math.round(rect.width)), height: Math.max(1, Math.round(rect.height)) });
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const fitNow = useCallback(() => {
    if (size.width <= 0 || size.height <= 0 || layout.nodes.length === 0) return;
    const result = fitToView(size.width, size.height, layout.bounds, { padding: 16, maxAutoZoom: 1, minAutoZoom: 0.25 });
    setTransform({ scale: result.scale, panX: result.panX, panY: result.panY });
  }, [layout, size.width, size.height]);

  useEffect(() => {
    fitNow();
  }, [fitKey, fitNow]);

  useEffect(() => {
    setHoverNodeId(null);
    setHoverEdgeId(null);
    setPinnedSpotlight(null);
  }, [layout]);

  useEffect(() => {
    if (!spotlightEnabled) {
      setHoverNodeId(null);
      setHoverEdgeId(null);
      setPinnedSpotlight(null);
    }
  }, [spotlightEnabled]);

  useEffect(() => {
    if (!selectedNodeId && !selectedEdgeId) {
      setPinnedSpotlight(null);
      setHoverNodeId(null);
      setHoverEdgeId(null);
    }
  }, [selectedNodeId, selectedEdgeId]);

  const clearSpotlight = useCallback(() => {
    setPinnedSpotlight(null);
    setHoverNodeId(null);
    setHoverEdgeId(null);
    onClearSelection?.();
  }, [onClearSelection]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      if (!pinnedSpotlight && !selectedNodeId && !selectedEdgeId) return;
      clearSpotlight();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [clearSpotlight, pinnedSpotlight, selectedEdgeId, selectedNodeId]);

  const zoomAt = useCallback((factor: number, centerX: number, centerY: number) => {
    setTransform((prev) => {
      const nextScale = clampNumber(prev.scale * factor, 0.2, 2.5);
      if (Math.abs(nextScale - prev.scale) < 1e-5) return prev;
      const worldX = (centerX - prev.panX) / prev.scale;
      const worldY = (centerY - prev.panY) / prev.scale;
      return {
        scale: nextScale,
        panX: centerX - worldX * nextScale,
        panY: centerY - worldY * nextScale,
      };
    });
  }, []);

  const zoomByButton = useCallback(
    (factor: number) => {
      zoomAt(factor, size.width / 2, size.height / 2);
    },
    [zoomAt, size.width, size.height],
  );

  useEffect(() => {
    const element = containerRef.current;
    if (!element) return;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const rect = element.getBoundingClientRect();
      const factor = Math.exp(-event.deltaY * 0.0014);
      zoomAt(factor, event.clientX - rect.left, event.clientY - rect.top);
    };
    element.addEventListener("wheel", onWheel, { passive: false });
    return () => element.removeEventListener("wheel", onWheel);
  }, [zoomAt]);

  const onPointerDown = (event: ReactPointerEvent<SVGSVGElement>) => {
    if (event.button !== 0) return;
    const target = event.target as Element | null;
    if (target?.closest("[data-node-id],[data-edge-id],[data-edge-hit-id],[data-label-for]")) return;
    dragRef.current = {
      pointerId: event.pointerId,
      startX: event.clientX,
      startY: event.clientY,
      panX: transform.panX,
      panY: transform.panY,
      moved: false,
    };
    event.currentTarget.setPointerCapture(event.pointerId);
    setDragging(true);
  };

  const onPointerMove = (event: ReactPointerEvent<SVGSVGElement>) => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    const dx = event.clientX - drag.startX;
    const dy = event.clientY - drag.startY;
    if (!drag.moved && Math.hypot(dx, dy) > 3) dragRef.current = { ...drag, moved: true };
    setTransform((prev) => ({ ...prev, panX: drag.panX + dx, panY: drag.panY + dy }));
  };

  const endDrag = (event: ReactPointerEvent<SVGSVGElement>) => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    dragRef.current = null;
    setDragging(false);
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    if (!drag.moved && (pinnedSpotlight || selectedNodeId || selectedEdgeId)) clearSpotlight();
  };

  const activeSpotlight: SpotlightTarget = useMemo(() => {
    if (!spotlightEnabled) return null;
    if (hoverEdgeId && layout.edges.some((edge) => edge.id === hoverEdgeId)) return { kind: "edge", id: hoverEdgeId };
    if (hoverNodeId && layout.nodes.some((node) => node.id === hoverNodeId)) return { kind: "node", id: hoverNodeId };
    return pinnedSpotlight;
  }, [hoverEdgeId, hoverNodeId, layout.edges, layout.nodes, pinnedSpotlight, spotlightEnabled]);
  const activeEdgeId = activeSpotlight?.kind === "edge" ? activeSpotlight.id : null;
  const activeNodeId = activeSpotlight?.kind === "node" ? activeSpotlight.id : null;
  const spotlightNodeIds = useMemo(() => {
    if (!activeNodeId) return null;
    const set = new Set<string>([activeNodeId]);
    for (const edge of layout.edges) {
      if (edge.edge.source === activeNodeId) set.add(edge.edge.target);
      if (edge.edge.target === activeNodeId) set.add(edge.edge.source);
    }
    return set;
  }, [activeNodeId, layout.edges]);
  const spotlightEdgeIds = useMemo(() => {
    const set = new Set<string>();
    if (activeEdgeId) set.add(activeEdgeId);
    if (activeNodeId) {
      for (const edge of layout.edges) {
        if (edge.edge.source === activeNodeId || edge.edge.target === activeNodeId) set.add(edge.id);
      }
    }
    return set;
  }, [activeEdgeId, activeNodeId, layout.edges]);
  const spotlightEndpointIds = useMemo(() => {
    const set = new Set<string>();
    if (!activeEdgeId) return set;
    const edge = layout.edges.find((item) => item.id === activeEdgeId);
    if (edge) {
      set.add(edge.edge.source);
      set.add(edge.edge.target);
    }
    return set;
  }, [activeEdgeId, layout.edges]);
  const spotlightEdgeList = useMemo(
    () => layout.edges.filter((edge) => spotlightEdgeIds.has(edge.id)),
    [layout.edges, spotlightEdgeIds],
  );

  const handleHoverNode = useCallback(
    (id: string | null) => {
      if (!spotlightEnabled) return;
      if (id !== null) setHoverEdgeId(null);
      setHoverNodeId(id);
    },
    [spotlightEnabled],
  );
  const handleHoverEdge = useCallback(
    (id: string | null) => {
      if (!spotlightEnabled) return;
      if (id !== null) setHoverNodeId(null);
      setHoverEdgeId(id);
    },
    [spotlightEnabled],
  );
  const handleSelectNode = useCallback(
    (id: string) => {
      if (spotlightEnabled) setPinnedSpotlight({ kind: "node", id });
      onSelectNode(id);
    },
    [onSelectNode, spotlightEnabled],
  );
  const handleSelectEdge = useCallback(
    (id: string) => {
      if (spotlightEnabled) setPinnedSpotlight({ kind: "edge", id });
      onSelectEdge(id);
    },
    [onSelectEdge, spotlightEnabled],
  );

  const zoomPercent = Math.round(transform.scale * 100);

  return (
    <div className="flex h-full w-full flex-col">
      <div
        data-testid="diagram-legend"
        aria-label="Chú giải sơ đồ"
        className="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-1 border-b border-subtle bg-surface px-4 py-1.5 text-[10.5px] leading-none text-muted"
      >
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as ResidualSeverity[]).map((sev) => (
            <span key={sev} className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-full" style={{ backgroundColor: SEVERITY_COLOR[sev] }} />
              {SEVERITY_LABELS[sev]}
            </span>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="inline-flex items-center gap-1">
            <span className="inline-block h-[1.5px] w-4 rounded bg-[var(--diagram-edge)]" />
            Quan sát
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="inline-block h-0 w-4 border-t-[1.5px] border-dashed border-[var(--diagram-edge)]" />
            Suy luận [Inferred]
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="inline-block h-[1.5px] w-4 rounded bg-[var(--diagram-edge-cross)]" />
            Cắt biên
          </span>
          <span className="inline-flex items-center gap-1" data-testid="legend-spotlight">
            <span className="inline-block h-0.5 w-4 rounded bg-[var(--diagram-edge-spotlight)]" />
            Spotlight / ghim
          </span>
          {attackMode ? (
            <span className="inline-flex items-center gap-1 font-semibold text-danger">
              <span className="inline-block h-0.5 w-4 rounded bg-[var(--diagram-edge-attack)]" />
              Đường tấn công
            </span>
          ) : null}
        </div>
      </div>
      <div ref={containerRef} className="evat-canvas-grid relative min-h-0 w-full flex-1 overflow-hidden bg-canvas" data-testid="evat-canvas-wrap">
      <svg
        ref={svgRef}
        data-testid="evat-canvas"
        data-zoom={transform.scale.toFixed(4)}
        data-pan-x={transform.panX.toFixed(2)}
        data-pan-y={transform.panY.toFixed(2)}
        data-spotlight-enabled={spotlightEnabled ? "true" : "false"}
        data-spotlight-kind={activeSpotlight?.kind ?? ""}
        data-spotlight-id={activeSpotlight?.id ?? ""}
        data-spotlight-pinned={pinnedSpotlight ? "true" : "false"}
        width={size.width || 800}
        height={size.height || 600}
        className={cn("h-full w-full touch-none select-none", dragging ? "cursor-grabbing" : "cursor-grab")}
        role="img"
        aria-label="Sơ đồ luồng dữ liệu EVAT"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={endDrag}
        onPointerCancel={endDrag}
      >
        <defs>
          <marker id="evat-arrow" viewBox="0 0 8 8" refX="7.2" refY="4" markerWidth="8" markerHeight="8" orient="auto-start-reverse" markerUnits="userSpaceOnUse">
            <path d="M0,0.6 L8,4 L0,7.4 Z" fill="var(--diagram-edge)" />
          </marker>
          <marker id="evat-arrow-cross" viewBox="0 0 8 8" refX="7.2" refY="4" markerWidth="8" markerHeight="8" orient="auto-start-reverse" markerUnits="userSpaceOnUse">
            <path d="M0,0.6 L8,4 L0,7.4 Z" fill="var(--diagram-edge-cross)" />
          </marker>
          <marker id="evat-arrow-attack" viewBox="0 0 8 8" refX="7.2" refY="4" markerWidth="8" markerHeight="8" orient="auto-start-reverse" markerUnits="userSpaceOnUse">
            <path d="M0,0.6 L8,4 L0,7.4 Z" fill="var(--diagram-edge-attack)" />
          </marker>
          <marker id="evat-arrow-spotlight" viewBox="0 0 8 8" refX="7.2" refY="4" markerWidth="8" markerHeight="8" orient="auto-start-reverse" markerUnits="userSpaceOnUse">
            <path d="M0,0.6 L8,4 L0,7.4 Z" fill="var(--diagram-edge-spotlight)" />
          </marker>
          <marker id="evat-arrow-primary" viewBox="0 0 8 8" refX="7.2" refY="4" markerWidth="8" markerHeight="8" orient="auto-start-reverse" markerUnits="userSpaceOnUse">
            <path d="M0,0.6 L8,4 L0,7.4 Z" fill="var(--primary)" />
          </marker>
        </defs>
        <g data-testid="evat-viewport" transform={`translate(${transform.panX.toFixed(2)},${transform.panY.toFixed(2)}) scale(${transform.scale.toFixed(4)})`}>
          <g data-layer="frames">
            {layout.frames.map((frame) => (
              <FrameShape key={frame.key} frame={frame} />
            ))}
          </g>

          <g data-layer="edges">
            {layout.edges.map((layoutEdge) => (
              <EdgeShape
                key={layoutEdge.id}
                layoutEdge={layoutEdge}
                attackMode={attackMode}
                onPath={pathEdgeIds.has(layoutEdge.id)}
                whatIfEliminated={whatIfEliminatedEdgeIds?.has(layoutEdge.id) ?? false}
                selected={selectedEdgeId === layoutEdge.id}
                spotlightEnabled={spotlightEnabled}
                spotlighted={spotlightEdgeIds.has(layoutEdge.id)}
                spotlightPrimary={activeEdgeId === layoutEdge.id}
                spotlightDimmed={spotlightEnabled && activeSpotlight !== null && !spotlightEdgeIds.has(layoutEdge.id)}
                spotlightDirection={
                  activeNodeId
                    ? layoutEdge.edge.source === activeNodeId
                      ? "out"
                      : layoutEdge.edge.target === activeNodeId
                        ? "in"
                        : undefined
                    : undefined
                }
                onSelect={handleSelectEdge}
                onHover={handleHoverEdge}
              />
            ))}
          </g>

          <g data-layer="nodes">
            {layout.nodes.map((layoutNode) => {
              const nodeId = layoutNode.id;
              const spotlightDimmed = spotlightEnabled && activeNodeId !== null && spotlightNodeIds !== null && !spotlightNodeIds.has(nodeId);
              const dimmed = attackMode ? !pathNodeIds.has(nodeId) : spotlightDimmed;
              return (
                <NodeShape
                  key={nodeId}
                  layoutNode={layoutNode}
                  selected={selectedNodeId === nodeId}
                  attackMode={attackMode}
                  onPath={pathNodeIds.has(nodeId)}
                  whatIfEliminated={whatIfEliminatedNodeIds?.has(nodeId) ?? false}
                  dimmed={dimmed}
                  spotlightEndpoint={spotlightEndpointIds.has(nodeId)}
                  spotlightNodeActive={activeNodeId === nodeId}
                  spotlightDimmed={spotlightDimmed}
                  onSelect={handleSelectNode}
                  onOpenSubdiagram={onOpenSubdiagram}
                  onHover={handleHoverNode}
                />
              );
            })}
          </g>

          {spotlightEnabled && spotlightEdgeList.length > 0 ? (
            <g data-layer="spotlight-edges" pointerEvents="none">
              {spotlightEdgeList.map((layoutEdge) => {
                const d = pointsToPath(layoutEdge.points);
                const direction = activeNodeId
                  ? layoutEdge.edge.source === activeNodeId
                    ? "out"
                    : layoutEdge.edge.target === activeNodeId
                      ? "in"
                      : undefined
                  : undefined;
                const width = activeEdgeId === layoutEdge.id ? 2.5 : direction === "out" ? 2.4 : 2.1;
                const inferred = layoutEdge.edge.provenance === "INFERRED" && layoutEdge.edge.status !== "CONFIRMED";
                return (
                  <g key={layoutEdge.id} data-spotlight-overlay={layoutEdge.id} data-spotlight-overlay-kind={activeNodeId ? "node" : "edge"}>
                    <path d={d} fill="none" stroke="var(--diagram-edge-casing)" strokeWidth={4.5} strokeLinejoin="round" strokeLinecap="round" />
                    <path
                      d={d}
                      fill="none"
                      stroke="var(--diagram-edge-spotlight)"
                      strokeWidth={width}
                      strokeDasharray={inferred ? "7 4" : undefined}
                      strokeLinejoin="round"
                      strokeLinecap="round"
                      markerEnd="url(#evat-arrow-spotlight)"
                    />
                  </g>
                );
              })}
            </g>
          ) : null}

          <g data-layer="labels">
            {layout.edges
              .filter((layoutEdge) => Boolean(layoutEdge.displayLabel))
              .map((layoutEdge) => (
                <EdgeLabel
                  key={layoutEdge.id}
                  layoutEdge={layoutEdge}
                  attackMode={attackMode}
                  onPath={pathEdgeIds.has(layoutEdge.id)}
                  selected={selectedEdgeId === layoutEdge.id}
                  spotlighted={spotlightEnabled && spotlightEdgeIds.has(layoutEdge.id)}
                  spotlightDimmed={spotlightEnabled && activeSpotlight !== null && !spotlightEdgeIds.has(layoutEdge.id)}
                  onSelect={handleSelectEdge}
                  onHover={handleHoverEdge}
                />
              ))}
          </g>
        </g>
      </svg>

      {breadcrumb || focusPill ? (
        <div className="pointer-events-none absolute left-3 top-3 z-10 flex max-w-[calc(100%-7rem)] flex-col items-start gap-2">
          {breadcrumb}
          {focusPill}
        </div>
      ) : null}
      {boundaryStubs ? (
        <div className="absolute right-3 top-3 z-10 max-w-[280px]">{boundaryStubs}</div>
      ) : null}
      <div className="absolute bottom-4 right-4 flex flex-col items-end gap-2">
        <div className="flex flex-col overflow-hidden rounded-lg border border-subtle bg-surface shadow-lg">
          <button
            type="button"
            onClick={() => zoomByButton(1.2)}
            aria-label="Phóng to"
            data-testid="zoom-in"
            className="flex h-8 w-9 items-center justify-center text-muted transition-colors hover:bg-primary/5 hover:text-ink"
          >
            <Plus className="h-4 w-4" />
          </button>
          <div
            data-testid="evat-zoom-value"
            className="flex h-8 w-9 items-center justify-center border-y border-subtle text-[10px] font-semibold tabular-nums text-ink"
            title="Tỷ lệ hiển thị hiện tại"
          >
            {zoomPercent}%
          </div>
          <button
            type="button"
            onClick={() => zoomByButton(1 / 1.2)}
            aria-label="Thu nhỏ"
            data-testid="zoom-out"
            className="flex h-8 w-9 items-center justify-center text-muted transition-colors hover:bg-primary/5 hover:text-ink"
          >
            <Minus className="h-4 w-4" />
          </button>
        </div>
        <button
          type="button"
          onClick={fitNow}
          data-testid="zoom-fit"
          className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-surface px-2.5 text-[11px] font-medium text-muted shadow-sm transition-colors hover:border-primary/40 hover:text-ink"
        >
          <Maximize2 className="h-3.5 w-3.5" aria-hidden />
          Vừa khung
        </button>
      </div>
      </div>
    </div>
  );
}

function EdgeShape({
  layoutEdge,
  attackMode,
  onPath,
  whatIfEliminated,
  selected,
  spotlightEnabled,
  spotlighted,
  spotlightPrimary,
  spotlightDimmed,
  spotlightDirection,
  onSelect,
  onHover,
}: {
  layoutEdge: LayoutEdge;
  attackMode: boolean;
  onPath: boolean;
  whatIfEliminated?: boolean;
  selected: boolean;
  spotlightEnabled: boolean;
  spotlighted: boolean;
  spotlightPrimary: boolean;
  spotlightDimmed: boolean;
  spotlightDirection?: "in" | "out";
  onSelect: (id: string) => void;
  onHover: (id: string | null) => void;
}) {
  const { edge, points } = layoutEdge;
  const d = pointsToPath(points);
  const inferred = edge.provenance === "INFERRED" && edge.status !== "CONFIRMED";
  const boundary = Boolean(edge.is_boundary_crossing);
  const isSpotlight = spotlightEnabled && spotlighted;
  const dimmed = (attackMode && !onPath) || spotlightDimmed;
  const dimOpacity = spotlightDimmed ? 0.15 : 0.16;
  let stroke = boundary ? "var(--diagram-edge-cross)" : "var(--diagram-edge)";
  let marker = boundary ? "url(#evat-arrow-cross)" : "url(#evat-arrow)";
  let strokeWidth = 1.5;
  if (selected && !isSpotlight) {
    stroke = "var(--primary)";
    marker = "url(#evat-arrow-primary)";
    strokeWidth = 2.6;
  } else if (isSpotlight) {
    stroke = "var(--diagram-edge-spotlight)";
    marker = "url(#evat-arrow-spotlight)";
    strokeWidth = spotlightPrimary ? 2.5 : spotlightDirection === "out" ? 2.4 : 2.1;
  } else if (onPath) {
    stroke = "var(--diagram-edge-attack)";
    marker = "url(#evat-arrow-attack)";
    strokeWidth = 2.3;
  }

  return (
    <g
      data-edge-group={edge.id}
      className="diagram-edge-group"
      opacity={dimmed ? dimOpacity : 1}
      data-spotlight-dimmed={spotlightDimmed ? "true" : undefined}
    >
      <path
        data-edge-casing={edge.id}
        d={d}
        fill="none"
        stroke="var(--diagram-edge-casing)"
        strokeWidth={4.5}
        strokeLinejoin="round"
        strokeLinecap="round"
        pointerEvents="none"
      />
      <path
        data-edge-id={edge.id}
        data-edge-label={layoutEdge.displayLabel}
        data-points={JSON.stringify(points)}
        data-source={edge.source}
        data-target={edge.target}
        data-provenance={edge.provenance}
        data-status={edge.status}
        data-boundary={boundary ? "true" : "false"}
        data-spotlight-styled={isSpotlight ? "edge" : undefined}
        data-spotlight-direction={spotlightDirection}
        d={d}
        fill="none"
        stroke={stroke}
        strokeWidth={strokeWidth}
        strokeDasharray={inferred ? "7 4" : undefined}
        strokeLinejoin="round"
        strokeLinecap="round"
        markerEnd={marker}
        pointerEvents="none"
      />
      {onPath ? (
        <path
          d={d}
          fill="none"
          stroke="var(--diagram-edge-attack)"
          strokeWidth={2}
          strokeDasharray="4 8"
          strokeLinecap="round"
          className="sim-flow-pulse"
          pointerEvents="none"
          data-export-ignore="true"
        />
      ) : null}
      {whatIfEliminated ? (
        <path
          data-what-if-eliminated="true"
          d={d}
          fill="none"
          stroke="var(--pass)"
          strokeWidth={2.2}
          strokeDasharray="6 5"
          strokeLinecap="round"
          className="whatif-eliminated-dash"
          pointerEvents="none"
        />
      ) : null}
      <path
        data-edge-hit-id={edge.id}
        d={d}
        fill="none"
        stroke="transparent"
        strokeWidth={14}
        pointerEvents="stroke"
        style={{ cursor: "pointer" }}
        onClick={(event) => {
          event.stopPropagation();
          onSelect(edge.id);
        }}
        onPointerDown={(event) => event.stopPropagation()}
        onMouseEnter={() => onHover(edge.id)}
        onMouseLeave={() => onHover(null)}
      />
    </g>
  );
}

function EdgeLabel({
  layoutEdge,
  attackMode,
  onPath,
  selected,
  spotlighted,
  spotlightDimmed,
  onSelect,
  onHover,
}: {
  layoutEdge: LayoutEdge;
  attackMode: boolean;
  onPath: boolean;
  selected: boolean;
  spotlighted: boolean;
  spotlightDimmed: boolean;
  onSelect: (id: string) => void;
  onHover: (id: string | null) => void;
}) {
  const { edge, displayLabel, labelX, labelY, labelWidth, labelHeight } = layoutEdge;
  const dimmed = (attackMode && !onPath) || spotlightDimmed;
  const dimOpacity = spotlightDimmed ? 0.15 : 0.2;
  const textWidth = measureTextWidth(displayLabel, LABEL_FONT, true);
  const fits = textWidth <= labelWidth - 8;
  const text = fits ? displayLabel : truncateToWidth(displayLabel, labelWidth - 8, LABEL_FONT, true);
  return (
    <g
      data-label-for={edge.id}
      data-label-x={labelX}
      data-label-y={labelY}
      data-label-w={labelWidth}
      data-label-h={labelHeight}
      data-label-text={displayLabel}
      className="diagram-edge-label"
      data-spotlight-dimmed={spotlightDimmed ? "true" : undefined}
      transform={`translate(${(labelX - labelWidth / 2).toFixed(2)},${(labelY - labelHeight / 2).toFixed(2)})`}
      opacity={dimmed ? dimOpacity : 1}
      style={{ cursor: "pointer" }}
      onClick={(event) => {
        event.stopPropagation();
        onSelect(edge.id);
      }}
      onPointerDown={(event) => event.stopPropagation()}
      onMouseEnter={() => onHover(edge.id)}
      onMouseLeave={() => onHover(null)}
    >
      <rect
        width={labelWidth}
        height={labelHeight}
        rx={5}
        fill="var(--diagram-label-bg)"
        stroke={selected ? "var(--primary)" : spotlighted ? "var(--diagram-edge-spotlight)" : "var(--diagram-label-border)"}
        strokeWidth={selected ? 1.4 : spotlighted ? 1.1 : 0.8}
        data-spotlight-styled={spotlighted ? "label" : undefined}
      />
      <text
        x={labelWidth / 2}
        y={labelHeight / 2 + 0.5}
        fontSize={LABEL_FONT}
        fontWeight={600}
        fill="var(--diagram-label-text)"
        textAnchor="middle"
        dominantBaseline="central"
      >
        {text}
      </text>
    </g>
  );
}
