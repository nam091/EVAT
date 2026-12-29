import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { DiagramStudioHeader } from "./DiagramStudioHeader";
import { FocusModePill } from "./FocusModePill";
import { InspectorIngestTab } from "./InspectorIngestTab";

function headerProps(enableCloudIac?: boolean) {
  return {
    canWrite: true,
    role: "VA_LEAD",
    mode: "draw" as const,
    enableCloudIac,
    onModeChange: vi.fn(),
    diagrams: [],
    latestVersion: 0,
    onReloadCanvas: vi.fn(),
    onRefreshVersions: vi.fn(),
    onLoadVersion: vi.fn(),
    lintResult: null,
    onToggleLintBar: vi.fn(),
    riskOverlay: false,
    onToggleRiskOverlay: vi.fn(),
    attackPathEnabled: false,
    onToggleAttackPath: vi.fn(),
    inspectorOpen: true,
    onToggleInspector: vi.fn(),
    fullscreen: false,
    onToggleFullscreen: vi.fn(),
    busy: null,
    onDraft: vi.fn(),
    onLint: vi.fn(),
    onOpenXmlModal: vi.fn(),
    onImportYaml: vi.fn(),
    onExportYaml: vi.fn(),
    onDownloadTemplate: vi.fn(),
    onExport: vi.fn(),
    onSave: vi.fn(),
  };
}

function pillProps(enableCloudIac?: boolean) {
  return {
    mode: "draw" as const,
    enableCloudIac,
    onModeChange: vi.fn(),
    canWrite: true,
    busy: null,
    dirty: false,
    onSave: vi.fn(),
    inspectorOpen: false,
    onToggleInspector: vi.fn(),
    onDraft: vi.fn(),
    onLint: vi.fn(),
    onOpenXmlModal: vi.fn(),
    onImportYaml: vi.fn(),
    onExportYaml: vi.fn(),
    onDownloadTemplate: vi.fn(),
    onReload: vi.fn(),
    onExport: vi.fn(),
    riskOverlay: false,
    onToggleRiskOverlay: vi.fn(),
    onExit: vi.fn(),
  };
}

function ingestProps(enableCloudIac?: boolean) {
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
    enableCloudIac,
  };
}

describe("SAC_ENABLE_CLOUD_IAC feature flag UI", () => {
  it("hides Cloud / IaC mode button, focus option and Terraform ingest by default", () => {
    render(<DiagramStudioHeader {...headerProps()} />);
    expect(screen.queryByTestId("mode-cloud")).not.toBeInTheDocument();
    expect(screen.getByTestId("mode-network")).toBeInTheDocument();

    render(<FocusModePill {...pillProps()} />);
    const select = screen.getByTestId("focus-mode-select");
    expect(select.querySelector('option[value="cloud"]')).toBeNull();
    expect(select.querySelector('option[value="network"]')).not.toBeNull();

    render(<InspectorIngestTab {...ingestProps(false)} />);
    expect(screen.queryByTestId("cloud-files-input")).not.toBeInTheDocument();
    expect(screen.queryByText(/Nạp Terraform JSON/)).not.toBeInTheDocument();
    expect(screen.getByTestId("network-files-input")).toBeInTheDocument();
  });

  it("shows Cloud / IaC mode and Terraform ingest when the flag is enabled", () => {
    render(<DiagramStudioHeader {...headerProps(true)} />);
    expect(screen.getByTestId("mode-cloud")).toBeInTheDocument();

    render(<FocusModePill {...pillProps(true)} />);
    const selects = screen.getAllByTestId("focus-mode-select");
    expect(selects[0].querySelector('option[value="cloud"]')).not.toBeNull();

    render(<InspectorIngestTab {...ingestProps(true)} />);
    expect(screen.getByTestId("cloud-files-input")).toBeInTheDocument();
    expect(screen.getByText(/Nạp Terraform JSON/)).toBeInTheDocument();
  });

  it("falls back to draw when a hidden cloud mode is requested", () => {
    const onModeChange = vi.fn();
    render(<FocusModePill {...pillProps(false)} onModeChange={onModeChange} />);
    const select = screen.getByTestId("focus-mode-select") as HTMLSelectElement;
    fireEvent.change(select, { target: { value: "network" } });
    expect(onModeChange).toHaveBeenCalledWith("network");
  });
});
