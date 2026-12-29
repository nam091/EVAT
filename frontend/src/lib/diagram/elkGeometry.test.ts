import { describe, expect, it } from "vitest";

import {
  computeGraphBounds,
  fitGraphToView,
  fitToView,
  resolveEdgeLabelPositions,
  type EdgeLabelEdge,
  type EdgeLabelNode,
  type GraphBoundsNode,
} from "./elkGeometry";

function rectsOverlap(
  ax: number,
  ay: number,
  aw: number,
  ah: number,
  bx: number,
  by: number,
  bw: number,
  bh: number,
): boolean {
  return ax < bx + bw && ax + aw > bx && ay < by + bh && ay + ah > by;
}

describe("fitToView", () => {
  it("fits a wide 2211x656 graph inside the viewport with at least 20px padding", () => {
    const nodes: GraphBoundsNode[] = [
      { x: 16, y: 16, width: 220, height: 84 },
      { x: 900, y: 300, width: 240, height: 96 },
      { x: 1975, y: 556, width: 220, height: 84 },
    ];
    const edges = [
      { points: [[236, 58], [900, 58], [900, 348], [1975, 348]] as [number, number][] },
      { points: [[1140, 348], [1975, 598]] as [number, number][] },
    ];
    const result = fitGraphToView(1176, 600, nodes, edges, { padding: 24, minAutoZoom: 0.25, maxAutoZoom: 1 });
    expect(result.scale).toBeGreaterThanOrEqual(0.25);
    expect(result.scale).toBeLessThanOrEqual(1);
    for (const node of nodes) {
      const left = result.panX + node.x * result.scale;
      const right = result.panX + (node.x + node.width) * result.scale;
      const top = result.panY + node.y * result.scale;
      const bottom = result.panY + (node.y + node.height) * result.scale;
      expect(left).toBeGreaterThanOrEqual(20);
      expect(right).toBeLessThanOrEqual(1176 - 20);
      expect(top).toBeGreaterThanOrEqual(20);
      expect(bottom).toBeLessThanOrEqual(600 - 20);
    }
    const bounds = computeGraphBounds(nodes, edges);
    expect(result.panX + (bounds.minX + bounds.width / 2) * result.scale).toBeCloseTo(1176 / 2, 4);
    expect(result.panY + (bounds.minY + bounds.height / 2) * result.scale).toBeCloseTo(600 / 2, 4);
  });

  it("fits a larger expanded graph and clamps padding/minAutoZoom", () => {
    const nodes: GraphBoundsNode[] = [
      { x: 0, y: 0, width: 260, height: 100 },
      { x: 2740, y: 1100, width: 260, height: 100 },
    ];
    const edges = [{ points: [[260, 50], [2740, 1150]] as [number, number][] }];
    const result = fitGraphToView(1176, 600, nodes, edges, { padding: 10, minAutoZoom: 0.25, maxAutoZoom: 1 });
    expect(result.padding).toBe(24);
    expect(result.scale).toBeGreaterThanOrEqual(0.25);
    for (const node of nodes) {
      const left = result.panX + node.x * result.scale;
      const right = result.panX + (node.x + node.width) * result.scale;
      const top = result.panY + node.y * result.scale;
      const bottom = result.panY + (node.y + node.height) * result.scale;
      expect(left).toBeGreaterThanOrEqual(20);
      expect(right).toBeLessThanOrEqual(1176 - 20);
      expect(top).toBeGreaterThanOrEqual(20);
      expect(bottom).toBeLessThanOrEqual(600 - 20);
    }
    const huge = fitToView(1176, 600, { minX: 0, minY: 0, maxX: 20000, maxY: 20000, width: 20000, height: 20000 });
    expect(huge.scale).toBe(0.25);
  });
});

describe("resolveEdgeLabelPositions", () => {
  it("keeps parallel and converging edge labels clear of nodes and each other", () => {
    const nodes: EdgeLabelNode[] = [
      { x: 0, y: 200, width: 160, height: 80 },
      { x: 700, y: 200, width: 160, height: 80 },
      { x: 300, y: 80, width: 140, height: 60 },
      { x: 300, y: 340, width: 140, height: 60 },
    ];
    const parallel: EdgeLabelEdge[] = Array.from({ length: 6 }, (_, index) => ({
      key: `parallel-${index}`,
      label: "PERMITS_TRAFFIC",
      points: [
        [160, 220 + index * 10],
        [700, 220 + index * 10],
      ],
      status: "EXPLOITED",
    }));
    const converging: EdgeLabelEdge[] = [
      {
        key: "converge-top",
        label: "ROUTES_TO",
        points: [
          [0, 30],
          [220, 30],
          [220, 240],
          [700, 240],
        ],
      },
      {
        key: "converge-bottom",
        label: "ROUTES_TO",
        points: [
          [0, 450],
          [220, 450],
          [220, 250],
          [700, 250],
        ],
      },
      {
        key: "converge-mid",
        label: "PERMITS_TRAFFIC",
        points: [
          [0, 240],
          [700, 240],
        ],
      },
    ];
    const edges = [...parallel, ...converging];
    const placements = resolveEdgeLabelPositions(edges, nodes, {
      labelHeight: 18,
      gap: 6,
      bounds: { minX: 0, minY: 0, maxX: 860, maxY: 500 },
    });
    expect(placements).toHaveLength(edges.length);
    for (const placement of placements) {
      expect(Number.isFinite(placement.labelX)).toBe(true);
      expect(Number.isFinite(placement.labelY)).toBe(true);
      expect(placement.labelWidth).toBeGreaterThan(0);
      expect(placement.labelHeight).toBeGreaterThan(0);
    }
    for (let i = 0; i < placements.length; i += 1) {
      const a = placements[i];
      for (const node of nodes) {
        expect(
          rectsOverlap(
            a.labelX - a.labelWidth / 2,
            a.labelY - a.labelHeight / 2,
            a.labelWidth,
            a.labelHeight,
            node.x,
            node.y,
            node.width,
            node.height,
          ),
        ).toBe(false);
      }
      for (let j = i + 1; j < placements.length; j += 1) {
        const b = placements[j];
        expect(
          rectsOverlap(
            a.labelX - a.labelWidth / 2,
            a.labelY - a.labelHeight / 2,
            a.labelWidth,
            a.labelHeight,
            b.labelX - b.labelWidth / 2,
            b.labelY - b.labelHeight / 2,
            b.labelWidth,
            b.labelHeight,
          ),
        ).toBe(false);
      }
    }
  });
});
