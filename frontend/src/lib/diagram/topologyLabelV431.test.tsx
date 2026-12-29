import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { TopologyEdgeLabel } from "../../components/diagram/TopologyEdge";
import type { RoutedEdge } from "./index";
import { MIN_TOPOLOGY_LABEL_WIDTH, estimateTopologyLabelWidth } from "./themeTokens";

function edgeWithLabel(label: string, labelMaxWidth = MIN_TOPOLOGY_LABEL_WIDTH): RoutedEdge {
  return {
    flow: { flow_key: "svc-a->svc-b:https" },
    label,
    labelX: 100,
    labelY: 100,
    labelWidth: estimateTopologyLabelWidth(label),
    labelMaxWidth,
    kind: "forward",
    side: "right",
    busId: "",
    labelSuppressed: false,
  } as unknown as RoutedEdge;
}

describe("v4.3.1 topology label minimum width", () => {
  it("keeps auth_mode visible for short JWT and mTLS labels", () => {
    expect(MIN_TOPOLOGY_LABEL_WIDTH).toBeGreaterThanOrEqual(96);
    expect(estimateTopologyLabelWidth("https · JWT")).toBeGreaterThanOrEqual(96);
    expect(estimateTopologyLabelWidth("https · MTLS")).toBeGreaterThanOrEqual(96);
    const { rerender } = render(
      <svg>
        <TopologyEdgeLabel
          edge={edgeWithLabel("https · JWT")}
          attack={false}
          connected={false}
          hovered={false}
          hoverDimmed={false}
          dimmed={false}
          onHover={() => {}}
        />
      </svg>,
    );
    expect(screen.getByTestId("topology-edge-label-svc-a->svc-b:https")).toHaveTextContent("https · JWT");
    rerender(
      <svg>
        <TopologyEdgeLabel
          edge={edgeWithLabel("https · MTLS")}
          attack={false}
          connected={false}
          hovered={false}
          hoverDimmed={false}
          dimmed={false}
          onHover={() => {}}
        />
      </svg>,
    );
    expect(screen.getByTestId("topology-edge-label-svc-a->svc-b:https")).toHaveTextContent("https · MTLS");
  });
});
