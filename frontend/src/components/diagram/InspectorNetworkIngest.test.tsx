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

describe("InspectorIngestTab Network LAN/WAN ingest", () => {
  it("accepts multiple network config files, lists them, removes individual files and ingests", () => {
    const onNetworkFilesChange = vi.fn();
    const onIngestNetwork = vi.fn();
    const router = new File(["hostname edge-rtr"], "edge-rtr.cfg", { type: "text/plain" });
    const rules = new File(["id,action"], "rules.csv", { type: "text/csv" });
    renderTab({
      networkFiles: [router, rules],
      onNetworkFilesChange,
      onIngestNetwork,
      networkSummary: {
        files: 2,
        file_names: ["edge-rtr.cfg", "rules.csv"],
        records: 12,
        formats: { CISCO_IOS: 1, FIREWALL_CSV: 1 },
        nodes: { created: 8, updated: 1, unchanged: 0, total: 9 },
        links: { created: 10, updated: 0, unchanged: 0, total: 10 },
        skipped_links: 1,
        secret_fields: 2,
        linked_assets: 3,
        by_vendor: { CISCO: 8, FORTINET: 1 },
        by_type: { FIREWALL: 1, ROUTER: 1, ACCESS_SWITCH: 7 },
        by_zone_tier: { WAN: 2, USER_LAN: 7 },
        entry_points: 1,
        crown_jewels: 2,
      },
    });
    const input = screen.getByTestId("network-files-input");
    expect(input).toHaveAttribute("multiple");
    expect(input).toHaveAttribute("accept", ".cfg,.conf,.txt,.yaml,.yml,.json,.csv,.zip,text/plain,application/json,application/yaml,application/zip,text/csv");
    expect(screen.getByText("Nạp cấu hình LAN/WAN (Cisco / FortiGate / YAML / CSV / ZIP)")).toBeInTheDocument();
    expect(screen.getByTestId("network-file-list")).toHaveTextContent("2 file");
    expect(screen.getByTestId("network-file-item-0")).toHaveTextContent("edge-rtr.cfg");
    expect(screen.getByTestId("network-file-item-1")).toHaveTextContent("rules.csv");
    expect(screen.getByTestId("ingest-network-summary")).toHaveTextContent("9 node");
    expect(screen.getByTestId("ingest-network-summary")).toHaveTextContent("10 link");
    expect(screen.getByTestId("ingest-network-summary")).toHaveTextContent("2 crown jewels");
    expect(screen.getByTestId("ingest-network-summary")).toHaveTextContent("3 asset liên kết");
    expect(screen.getByTestId("ingest-network-summary")).toHaveTextContent("2 secret field ẩn");

    fireEvent.click(screen.getByTestId("network-file-remove-0"));
    expect(onNetworkFilesChange).toHaveBeenCalledWith([rules]);
    fireEvent.click(screen.getByTestId("network-ingest-button"));
    expect(onIngestNetwork).toHaveBeenCalledTimes(1);
  });

  it("merges newly selected files and disables ingest when no files are selected", () => {
    const onNetworkFilesChange = vi.fn();
    const existing = new File(["hostname a"], "a.cfg", { type: "text/plain" });
    const added = new File(["hostname b"], "b.cfg", { type: "text/plain" });
    const { unmount } = renderTab({ networkFiles: [existing], onNetworkFilesChange });
    fireEvent.change(screen.getByTestId("network-files-input"), { target: { files: [added] } });
    expect(onNetworkFilesChange).toHaveBeenCalledWith([existing, added]);
    unmount();
    renderTab({ networkFiles: [] });
    expect(screen.getByTestId("network-ingest-button")).toBeDisabled();
  });
});
