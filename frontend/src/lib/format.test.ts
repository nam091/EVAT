import { describe, expect, it } from "vitest";
import { ROLE_LABELS, SEVERITY_LABELS, VERIFICATION_STATUS_LABELS, formatDateTime, formatShortDateTime } from "./format";
import { projectRoute } from "./router";

describe("format helpers", () => {
  it("formats timestamps in UTC+7", () => {
    expect(formatDateTime("2026-01-15T03:04:05Z")).toBe("15/01/2026 10:04:05 UTC+7");
    expect(formatShortDateTime("2026-01-15T03:04:05Z")).toBe("15/01 10:04 UTC+7");
    expect(formatDateTime("2026-12-31T18:30:00Z")).toBe("01/01/2027 01:30:00 UTC+7");
    expect(formatDateTime(null)).toBe("—");
    expect(formatDateTime("not-a-date")).toBe("—");
  });

  it("exposes Vietnamese labels for the fixed RBAC roles and verification statuses", () => {
    expect(Object.keys(ROLE_LABELS)).toEqual(["PLATFORM_ADMIN", "VA_LEAD", "VA_ENGINEER", "DEV_INFRA"]);
    expect(Object.keys(VERIFICATION_STATUS_LABELS)).toEqual([
      "UNVERIFIED",
      "CONFIRMED",
      "MITIGATED_BY_CONTROL",
      "FALSE_POSITIVE",
      "NOT_APPLICABLE",
    ]);
    expect(Object.keys(VERIFICATION_STATUS_LABELS)).not.toContain("SAFE");
    expect(SEVERITY_LABELS.NONE).toBe("Không còn");
  });

  it("builds project routes safely", () => {
    expect(projectRoute("p-1", "diagram")).toBe("/projects/p-1/diagram");
    expect(projectRoute(null, "diagram")).toBe("/projects");
  });
});
