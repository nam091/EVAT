import type { DiagramZoneBox } from "../../lib/diagram";
import { DIAGRAM_RADII, DIAGRAM_TYPOGRAPHY } from "../../lib/diagram";

export function TopologyZoneFrame({ box }: { box: DiagramZoneBox }) {
  return (
    <div
      data-testid={`topology-zone-${box.zone}`}
      className="absolute border border-dashed"
      style={{
        left: box.x,
        top: box.y,
        width: box.width,
        height: box.height,
        borderRadius: DIAGRAM_RADII.zone,
        borderColor: "var(--diagram-zone-border)",
        backgroundColor: "var(--diagram-zone-bg)",
      }}
    >
      <div className="flex items-center justify-between" style={{ paddingLeft: 12, paddingRight: 12, paddingTop: 8 }}>
        <span
          className="uppercase"
          style={{
            fontSize: DIAGRAM_TYPOGRAPHY.zoneTitle.size,
            fontWeight: DIAGRAM_TYPOGRAPHY.zoneTitle.weight,
            letterSpacing: DIAGRAM_TYPOGRAPHY.zoneTitle.letterSpacing,
            color: "var(--diagram-zone-title)",
          }}
        >
          {box.zone}
        </span>
        <span
          className="rounded px-1.5 py-0.5 tabular-nums"
          style={{
            fontSize: 10,
            fontWeight: 600,
            color: "var(--diagram-zone-title)",
            backgroundColor: "var(--diagram-zone-badge-bg)",
          }}
        >
          {box.count}
        </span>
      </div>
    </div>
  );
}
