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

describe("InspectorIngestTab multi-file VA selection", () => {
  it("accepts multiple .nessus/.csv files, lists them with total size and removes individual files", () => {
    const onVaFilesChange = vi.fn();
    const first = new File(["a".repeat(1024)], "scan-1.nessus", { type: "application/xml" });
    const second = new File(["b".repeat(2048)], "scan-2.csv", { type: "text/csv" });
    const { rerender } = renderTab({ vaFiles: [first, second], onVaFilesChange });
    const input = screen.getByTestId("va-csv-input");
    expect(input).toHaveAttribute("multiple");
    expect(input).toHaveAttribute("accept", ".csv,.nessus,.xml,text/csv,application/xml,text/xml");
    expect(screen.getByTestId("va-file-list")).toHaveTextContent("2 file");
    expect(screen.getByTestId("va-files-total-size")).toHaveTextContent("3 KB");
    expect(screen.getByTestId("va-file-item-0")).toHaveTextContent("scan-1.nessus");
    expect(screen.getByTestId("va-file-item-1")).toHaveTextContent("scan-2.csv");

    fireEvent.click(screen.getByTestId("va-file-remove-0"));
    expect(onVaFilesChange).toHaveBeenCalledWith([second]);

    rerender(
      <InspectorIngestTab
        canWrite
        k8sFiles={{ sanitized: null, crb: null, roles: null }}
        onK8sFilesChange={vi.fn()}
        vaFiles={[second]}
        onVaFilesChange={onVaFilesChange}
        vaJob={null}
        vaUploadProgress={null}
        vaPhase="idle"
        onIngestK8s={vi.fn()}
        onIngestVa={vi.fn()}
        onImportYaml={vi.fn()}
        onExportYaml={vi.fn()}
        onDownloadTemplate={vi.fn()}
        busy={null}
        k8sSummary={null}
      />,
    );
    expect(screen.getByTestId("va-file-list")).toHaveTextContent("1 file");
  });

  it("merges newly selected files and starts the background job", () => {
    const onVaFilesChange = vi.fn();
    const onIngestVa = vi.fn();
    const existing = new File(["a"], "existing.nessus", { type: "application/xml" });
    const added = new File(["b"], "added.csv", { type: "text/csv" });
    renderTab({ vaFiles: [existing], onVaFilesChange, onIngestVa });
    fireEvent.change(screen.getByTestId("va-csv-input"), { target: { files: [added] } });
    expect(onVaFilesChange).toHaveBeenCalledWith([existing, added]);
    fireEvent.click(screen.getByTestId("va-ingest-button"));
    expect(onIngestVa).toHaveBeenCalledTimes(1);
  });

  it("disables the ingest button while a job is active or no files are selected", () => {
    const { unmount } = renderTab({ vaFiles: [], vaPhase: "idle" });
    expect(screen.getByTestId("va-ingest-button")).toBeDisabled();
    unmount();
    renderTab({ vaFiles: [new File(["a"], "scan.nessus")], vaPhase: "processing" });
    expect(screen.getByTestId("va-ingest-button")).toBeDisabled();
  });
});
