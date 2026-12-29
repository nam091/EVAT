import { edgePathData } from "../TopologyEdge";
import type { DiagramLayout, RoutedEdge } from "../../../lib/diagram";
import { privilegeLabel } from "../../../lib/simulation/conditionLabels";
import { usePrefersReducedMotion } from "../../../lib/simulation/playback";
import type { SimulationResult, SimulationStep } from "../../../lib/simulation/types";

const STATUS_COLORS: Record<string, string> = {
  EXPLOITED: "#e11d48",
  BLOCKED: "#059669",
  CONDITIONAL: "#d97706",
};

function ShieldIcon({ x, y }: { x: number; y: number }) {
  return (
    <g transform={`translate(${x}, ${y})`} data-testid="sim-shield">
      <path d="M0 -9 L8 -6 V1 C8 6 4 9 0 11 C-4 9 -8 6 -8 1 V-6 Z" fill="#059669" stroke="#ffffff" strokeWidth={1.2} />
      <path d="M-3 1 L-1 3 L4 -3" fill="none" stroke="#ffffff" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" />
    </g>
  );
}

function DiamondIcon({ x, y }: { x: number; y: number }) {
  return (
    <g transform={`translate(${x}, ${y})`} data-testid="sim-conditional">
      <path d="M0 -7 L7 0 L0 7 L-7 0 Z" fill="#d97706" stroke="#ffffff" strokeWidth={1.2} />
      <text x={0} y={3} textAnchor="middle" fontSize={8} fontWeight={700} fill="#ffffff">
        ?
      </text>
    </g>
  );
}

function EscalationPill({ assetKey, step, x, y }: { assetKey: string; step: SimulationStep; x: number; y: number }) {
  const text = `${privilegeLabel(step.privilege_before)} → ${privilegeLabel(step.privilege_after)}`;
  const width = Math.max(96, text.length * 5.8 + 16);
  return (
    <g data-testid={`sim-escalation-${assetKey}`} transform={`translate(${x}, ${y})`}>
      <rect x={-width / 2} y={-9} width={width} height={18} rx={5} fill="#fff1f2" stroke="#e11d48" strokeWidth={1} />
      <text x={0} y={3.5} textAnchor="middle" fontSize={9.5} fontWeight={700} fill="#be123c">
        {text}
      </text>
    </g>
  );
}

export interface SimulationOverlayProps {
  layout: DiagramLayout;
  edges: RoutedEdge[];
  result: SimulationResult | null;
  currentStepIndex: number;
  highlightStepNo?: number | null;
  whatIf?: boolean;
}

export function SimulationOverlay({ layout, edges, result, currentStepIndex, highlightStepNo = null, whatIf = false }: SimulationOverlayProps) {
  const reducedMotion = usePrefersReducedMotion();
  if (!result) return null;
  const visible = result.steps.slice(0, Math.max(0, currentStepIndex + 1));
  const nodeStates = new Map<string, SimulationStep>();
  const flowStates = new Map<string, SimulationStep>();
  const escalations = new Map<string, SimulationStep>();
  for (const step of visible) {
    if (step.asset_key) {
      nodeStates.set(step.asset_key, step);
      if (step.privilege_before !== step.privilege_after) escalations.set(step.asset_key, step);
    }
    if (step.flow_key) flowStates.set(step.flow_key, step);
  }
  const current = result.steps[currentStepIndex] ?? null;
  const highlighted = highlightStepNo != null ? result.steps.find((step) => step.step_no === highlightStepNo) ?? null : null;
  const edgeByKey = new Map(edges.map((edge) => [edge.flow.flow_key, edge]));

  return (
    <svg
      className="pointer-events-none absolute left-0 top-0"
      width={layout.width}
      height={layout.height}
      viewBox={`0 0 ${layout.width} ${layout.height}`}
      data-testid="simulation-overlay"
      data-what-if={whatIf ? "true" : "false"}
      data-reduced-motion={reducedMotion ? "true" : "false"}
      data-current-step={current?.step_no ?? ""}
      aria-hidden="true"
    >
      {[...flowStates.entries()].map(([flowKey, step]) => {
        const edge = edgeByKey.get(flowKey);
        if (!edge) return null;
        const color = STATUS_COLORS[step.status] ?? "#64748b";
        const isHighlighted = highlighted?.flow_key === flowKey;
        return (
          <g key={`flow-${flowKey}`} data-testid={`sim-flow-${flowKey}`} data-status={step.status} data-step-no={step.step_no}>
            <path
              d={edgePathData(edge)}
              fill="none"
              stroke={color}
              strokeWidth={isHighlighted ? 5 : 3.5}
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeDasharray={step.status === "EXPLOITED" ? "10 6" : "4 4"}
              className={step.status === "EXPLOITED" && !reducedMotion ? "sim-flow-pulse" : undefined}
              opacity={0.9}
            />
            {step.status === "BLOCKED" ? <ShieldIcon x={edge.labelX} y={edge.labelY - 18} /> : null}
            {step.status === "CONDITIONAL" ? <DiamondIcon x={edge.labelX} y={edge.labelY - 18} /> : null}
          </g>
        );
      })}
      {[...nodeStates.entries()].map(([assetKey, step]) => {
        const box = layout.positions.get(assetKey);
        if (!box) return null;
        const color = STATUS_COLORS[step.status] ?? "#64748b";
        const isHighlighted = highlighted?.asset_key === assetKey;
        const escalation = escalations.get(assetKey);
        return (
          <g key={`node-${assetKey}`} data-testid={`sim-node-${assetKey}`} data-status={step.status} data-step-no={step.step_no}>
            {step.status === "EXPLOITED" ? (
              <rect
                x={box.x - 5}
                y={box.y - 5}
                width={box.width + 10}
                height={box.height + 10}
                rx={12}
                fill="none"
                stroke={color}
                strokeWidth={isHighlighted ? 4 : 3}
                className={!reducedMotion ? "sim-node-pulse" : undefined}
              />
            ) : (
              <rect
                x={box.x - 4}
                y={box.y - 4}
                width={box.width + 8}
                height={box.height + 8}
                rx={11}
                fill={step.status === "BLOCKED" ? "rgba(5, 150, 105, 0.08)" : "rgba(217, 119, 6, 0.08)"}
                stroke={color}
                strokeWidth={isHighlighted ? 4 : 2.5}
                strokeDasharray={step.status === "BLOCKED" ? undefined : "6 4"}
              />
            )}
            {step.status === "BLOCKED" ? <ShieldIcon x={box.x + box.width - 8} y={box.y + 8} /> : null}
            {step.status === "CONDITIONAL" ? <DiamondIcon x={box.x + box.width - 8} y={box.y + 8} /> : null}
            {escalation ? <EscalationPill assetKey={assetKey} step={escalation} x={box.x + box.width / 2} y={box.y - 16} /> : null}
          </g>
        );
      })}
      {current ? (
        <g data-testid="simulation-current-marker" data-step-no={current.step_no}>
          {current.asset_key && layout.positions.get(current.asset_key) ? (
            <circle
              cx={(layout.positions.get(current.asset_key)?.x ?? 0) + (layout.positions.get(current.asset_key)?.width ?? 0) / 2}
              cy={(layout.positions.get(current.asset_key)?.y ?? 0) - 12}
              r={5}
              fill={STATUS_COLORS[current.status] ?? "#64748b"}
              stroke="#ffffff"
              strokeWidth={2}
              className={!reducedMotion ? "sim-current-pulse" : undefined}
            />
          ) : null}
          {current.flow_key && edgeByKey.get(current.flow_key) ? (
            <circle
              cx={edgeByKey.get(current.flow_key)?.labelX ?? 0}
              cy={(edgeByKey.get(current.flow_key)?.labelY ?? 0) - 26}
              r={5}
              fill={STATUS_COLORS[current.status] ?? "#64748b"}
              stroke="#ffffff"
              strokeWidth={2}
              className={!reducedMotion ? "sim-current-pulse" : undefined}
            />
          ) : null}
        </g>
      ) : null}
    </svg>
  );
}
