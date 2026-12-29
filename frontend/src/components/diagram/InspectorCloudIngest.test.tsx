import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { InspectorIngestTab } from "./InspectorIngestTab";

function renderTab(overrides: Partial<Parameters<typeof InspectorIngestTab>[0]> = {}) {
  const props: Parameters<typeof InspectorIngestTab>[0] = {
    canWrite: true,
    k8sFiles: { sanitized: null, crb: null, roles: null },
    onK8sFilesChange: vi.fn(),
    vaFiles: [],
    onVaFilesChange: vi.fn(),
    vaJob: null,
    vaUploadProgress: null,
    vaPhase: "idle",
    onIngestK8s: vi.fn(),
    onIngestVa: vi.fn(),
    onImportYaml: vi.fn(),
    onExportYaml: vi.fn(),
    onDownloadTemplate: vi.fn(),
    busy: null,
    k8sSummary: null,
    ...overrides,
  };
  return { props, ...render(<InspectorIngestTab {...props} />) };
}

describe("InspectorIngestTab Terraform Cloud ingest", () => {
  it("accepts multiple Terraform JSON/ZIP files, lists them, removes individual files and ingests", () => {
    const onCloudFilesChange = vi.fn();
    const onIngestCloud = vi.fn();
    const plan = new File(["{}"], "plan.json", { type: "application/json" });
    const state = new File(["{}"], "state.json", { type: "application/json" });
    renderTab({
      cloudFiles: [plan, state],
      onCloudFilesChange,
      onIngestCloud,
      cloudSummary: {
        files: 2,
        file_names: ["plan.json", "state.json"],
        records: 2,
        resources: { created: 2, updated: 0, unchanged: 0, total: 2 },
        relations: { created: 1, updated: 0, unchanged: 0, total: 1 },
        skipped_relations: 0,
        merged_companions: 0,
        secret_fields: 0,
        linked_assets: 0,
        by_provider: { AWS: 2 },
        by_category: { DATABASE: 1, STORAGE: 1 },
        public: 1,
        crown_jewels: 1,
      },
    });
    const input = screen.getByTestId("cloud-files-input");
    expect(input).toHaveAttribute("multiple");
    expect(input).toHaveAttribute("accept", ".json,.zip,application/json,application/zip");
    expect(screen.getByText("Nạp Terraform JSON (terraform show -json / ZIP)")).toBeInTheDocument();
    expect(screen.getByTestId("cloud-file-list")).toHaveTextContent("2 file");
    expect(screen.getByTestId("cloud-file-item-0")).toHaveTextContent("plan.json");
    expect(screen.getByTestId("cloud-file-item-1")).toHaveTextContent("state.json");
    expect(screen.getByTestId("ingest-cloud-summary")).toHaveTextContent("2 tài nguyên");
    expect(screen.getByTestId("ingest-cloud-summary")).toHaveTextContent("1 crown jewels");

    fireEvent.click(screen.getByTestId("cloud-file-remove-0"));
    expect(onCloudFilesChange).toHaveBeenCalledWith([state]);
    fireEvent.click(screen.getByTestId("cloud-ingest-button"));
    expect(onIngestCloud).toHaveBeenCalledTimes(1);
  });

  it("merges newly selected files and disables ingest when no files are selected", () => {
    const onCloudFilesChange = vi.fn();
    const existing = new File(["{}"], "plan.json", { type: "application/json" });
    const added = new File(["{}"], "state.json", { type: "application/json" });
    const { unmount } = renderTab({ cloudFiles: [existing], onCloudFilesChange });
    fireEvent.change(screen.getByTestId("cloud-files-input"), { target: { files: [added] } });
    expect(onCloudFilesChange).toHaveBeenCalledWith([existing, added]);
    unmount();
    renderTab({ cloudFiles: [] });
    expect(screen.getByTestId("cloud-ingest-button")).toBeDisabled();
  });
});
