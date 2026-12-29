import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { InspectorIngestTab } from "./InspectorIngestTab";

function baseProps(overrides: Partial<Parameters<typeof InspectorIngestTab>[0]> = {}) {
  return {
    canWrite: true,
    k8sFiles: { sanitized: null, crb: null, roles: null },
    onK8sFilesChange: vi.fn(),
    vaFiles: [],
    onVaFilesChange: vi.fn(),
    vaJob: null,
    vaUploadProgress: null,
    vaPhase: "idle" as const,
    onIngestK8s: vi.fn(),
    onIngestVa: vi.fn(),
    onImportYaml: vi.fn(),
    onExportYaml: vi.fn(),
    onDownloadTemplate: vi.fn(),
    busy: null,
    k8sSummary: null,
    ...overrides,
  };
}

describe("InspectorIngestTab BloodHound AD upload", () => {
  it("accepts JSON/ZIP files, lists them, and starts AD ingest", () => {
    const onAdFilesChange = vi.fn();
    const onIngestAd = vi.fn();
    const users = new File(["{}"], "users.json", { type: "application/json" });
    const zip = new File(["zip"], "bloodhound.zip", { type: "application/zip" });
    render(
      <InspectorIngestTab
        {...baseProps({ adFiles: [users, zip], onAdFilesChange, onIngestAd })}
      />,
    );
    const input = screen.getByTestId("ad-files-input");
    expect(input).toHaveAttribute("multiple");
    expect(input).toHaveAttribute("accept", ".json,.zip,application/json,application/zip");
    expect(screen.getByTestId("ad-file-list")).toHaveTextContent("2 file");
    expect(screen.getByTestId("ad-file-item-0")).toHaveTextContent("users.json");
    expect(screen.getByTestId("ad-file-item-1")).toHaveTextContent("bloodhound.zip");
    fireEvent.click(screen.getByTestId("ad-ingest-button"));
    expect(onIngestAd).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByTestId("ad-file-remove-0"));
    expect(onAdFilesChange).toHaveBeenCalledWith([zip]);
  });

  it("shows AD ingest summary counts", () => {
    render(
      <InspectorIngestTab
        {...baseProps({
          adSummary: {
            files: 6,
            file_names: ["users.json"],
            records: 10,
            principals: { created: 10, updated: 0, unchanged: 0, total: 10 },
            relations: { created: 12, updated: 0, unchanged: 0, total: 12 },
            skipped_relations: 0,
            linked_assets: 1,
            by_kind: { USER: 4, GROUP: 2 },
            tier0: 3,
          },
        })}
      />,
    );
    expect(screen.getByTestId("ingest-ad-summary")).toHaveTextContent("10 principal");
    expect(screen.getByTestId("ingest-ad-summary")).toHaveTextContent("3 Tier-0");
  });
});
