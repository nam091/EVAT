import { describe, expect, it } from "vitest";

import { measureAdaptiveNodeBox } from "./nodeText";

describe("adaptive AD node box", () => {
  it("measures title, meta and all badges with readable typography and padding", () => {
    const box = measureAdaptiveNodeBox({
      name: "long.user.name_admin",
      kind: "USER",
      is_tier0: true,
      properties: {
        is_dc: true,
        has_spn: true,
        dontreqpreauth: true,
        unconstrained_delegation: true,
        constrained_delegation: true,
        rbcd: true,
        admin_count: true,
      },
    });
    expect(box.titleFontSize).toBeGreaterThanOrEqual(15);
    expect(box.paddingX).toBeGreaterThanOrEqual(16);
    expect(box.paddingY).toBeGreaterThanOrEqual(16);
    expect(box.badges).toEqual([
      "Tier-0",
      "DC",
      "SPN",
      "No Preauth",
      "Unconstrained",
      "Constrained",
      "RBCD",
      "AdminCount",
    ]);
    expect(box.width).toBeGreaterThan(300);
    expect(box.height).toBeGreaterThanOrEqual(70);
    expect(box.metaLabel).toBe("User");
  });

  it("keeps cluster labels and short nodes compact without a fixed 150px width", () => {
    const cluster = measureAdaptiveNodeBox({
      name: "+28 Users · MemberOf",
      kind: "CLUSTER",
      is_tier0: false,
      properties: {},
      cluster: {},
    });
    expect(cluster.badges).toEqual([]);
    expect(cluster.metaLabel).toBe("Cluster");
    expect(cluster.width).toBeGreaterThan(150);
    const short = measureAdaptiveNodeBox({ name: "Ops", kind: "GROUP", is_tier0: false, properties: {} });
    expect(short.width).toBeLessThan(150);
    expect(short.width).toBeGreaterThanOrEqual(96);
  });
});
