import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import type { DrawioEmbedHandle } from "../components/DrawioEmbed";
import { ApiError, apiFetch, errorMessage } from "../lib/api";
import { applyRiskOverlay, buildDraftDrawioXml } from "../lib/diagram";
import { downloadBlob, formatDateTime } from "../lib/format";
import type { ArchitectureYamlImportResult, Asset, Diagram, DiagramDetail, Finding, Flow, LintError, LintResult } from "../lib/types";
import { toast } from "../stores/toast";

function downloadDataUrl(data: string, filename: string) {
  if (data.startsWith("data:")) {
    const anchor = document.createElement("a");
    anchor.href = data;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    return;
  }
  const type = filename.endsWith(".svg") ? "image/svg+xml" : "application/octet-stream";
  downloadBlob(new Blob([data], { type }), filename);
}

export interface UseDiagramCanvasInput {
  projectId: string;
  assets: Asset[];
  flows: Flow[];
  findings: Finding[];
  diagrams: Diagram[];
  loading: boolean;
  loadDiagrams: () => Promise<Diagram[]>;
  loadRegistry: () => Promise<void>;
}

export function useDiagramCanvas({
  projectId,
  assets,
  flows,
  findings,
  diagrams,
  loading,
  loadDiagrams,
  loadRegistry,
}: UseDiagramCanvasInput) {
  const drawioRef = useRef<DrawioEmbedHandle>(null);
  const initialLoadedRef = useRef(false);
  const initialDetailRef = useRef(false);
  const pendingExportRef = useRef<((xml: string) => void) | null>(null);
  const currentXmlRef = useRef("");
  const savedXmlRef = useRef("");
  const riskOverlayRef = useRef(false);
  const drawioReadyRef = useRef(false);

  const [mode, setMode] = useState<"draw" | "visual" | "simulate" | "identity" | "cloud" | "network">("draw");
  const [currentXml, setCurrentXml] = useState("");
  const [dirty, setDirty] = useState(false);
  const [lintResult, setLintResult] = useState<LintResult | null>(null);
  const [lintBarOpen, setLintBarOpen] = useState(true);
  const [drawioReady, setDrawioReady] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [riskOverlay, setRiskOverlay] = useState(false);

  const latestVersion = useMemo(() => diagrams.reduce((max, item) => Math.max(max, item.version), 0), [diagrams]);

  const updateCurrentXml = useCallback((xml: string) => {
    currentXmlRef.current = xml;
    setCurrentXml(xml);
  }, []);

  useEffect(() => {
    initialLoadedRef.current = false;
    initialDetailRef.current = false;
    drawioReadyRef.current = false;
    riskOverlayRef.current = false;
    currentXmlRef.current = "";
    savedXmlRef.current = "";
    setCurrentXml("");
    setDirty(false);
    setLintResult(null);
    setRiskOverlay(false);
    setDrawioReady(false);
    setMode("draw");
  }, [projectId]);

  useEffect(() => {
    if (loading || initialDetailRef.current) return;
    initialDetailRef.current = true;
    if (diagrams.length === 0) return;
    let cancelled = false;
    (async () => {
      try {
        const detail = await apiFetch<DiagramDetail>(`/projects/${projectId}/diagrams/${diagrams[0].diagram_id}`);
        if (!cancelled) {
          updateCurrentXml(detail.dfd_xml);
          savedXmlRef.current = detail.dfd_xml;
          setDirty(false);
        }
      } catch (err) {
        if (!cancelled) toast("error", "Không tải được dữ liệu dự án", errorMessage(err));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [loading, diagrams, projectId, updateCurrentXml]);

  useEffect(() => {
    if (drawioReady && currentXml && !initialLoadedRef.current) {
      initialLoadedRef.current = true;
      drawioRef.current?.loadXml(currentXml);
    }
  }, [drawioReady, currentXml]);

  const handleXmlChange = (xml: string) => {
    if (riskOverlayRef.current) return;
    const changed = xml !== currentXmlRef.current;
    updateCurrentXml(xml);
    setDirty(xml !== savedXmlRef.current);
    if (changed) setLintResult(null);
    if (pendingExportRef.current) {
      const resolve = pendingExportRef.current;
      pendingExportRef.current = null;
      resolve(xml);
    }
  };

  const fetchLatestXml = useCallback((): Promise<string> => {
    if (!drawioReadyRef.current || riskOverlayRef.current) return Promise.resolve(currentXmlRef.current);
    return new Promise((resolve) => {
      let settled = false;
      const finish = (xml: string) => {
        if (settled) return;
        settled = true;
        if (pendingExportRef.current === finish) pendingExportRef.current = null;
        resolve(xml);
      };
      pendingExportRef.current = finish;
      drawioRef.current?.requestXml();
      window.setTimeout(() => finish(currentXmlRef.current), 1500);
    });
  }, []);

  const runLint = useCallback(
    async (xml: string): Promise<LintResult> => {
      const result = await apiFetch<LintResult>(`/projects/${projectId}/diagrams/lint`, {
        method: "POST",
        body: JSON.stringify({ dfd_xml: xml }),
      });
      setLintResult(result);
      if (!result.ok) setLintBarOpen(true);
      return result;
    },
    [projectId],
  );

  const handleLint = async () => {
    setBusy("lint");
    try {
      const xml = await fetchLatestXml();
      if (!xml) {
        toast("error", "Chưa có XML", "Nạp file XML hoặc vẽ sơ đồ trong Draw.io trước.");
        return;
      }
      updateCurrentXml(xml);
      const result = await runLint(xml);
      if (result.ok) {
        toast("success", "Lint OK", `${Object.keys(result.assets).length} assets, ${Object.keys(result.flows).length} flows`);
      } else {
        toast("error", "Lint thất bại", `${result.errors.length} lỗi — xem chi tiết bên dưới`);
      }
    } catch (err) {
      toast("error", "Không gọi được linter", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleSave = async () => {
    setBusy("save");
    try {
      let xml: string;
      if (riskOverlayRef.current) {
        xml = currentXmlRef.current;
        riskOverlayRef.current = false;
        setRiskOverlay(false);
        drawioRef.current?.loadXml(xml);
      } else {
        xml = await fetchLatestXml();
      }
      if (!xml) {
        toast("error", "Chưa có XML", "Nạp file XML hoặc vẽ sơ đồ trong Draw.io trước.");
        return;
      }
      updateCurrentXml(xml);
      const lint = await runLint(xml);
      if (!lint.ok) {
        toast("error", "Lint thất bại — không lưu", `${lint.errors.length} lỗi — xem chi tiết bên dưới`);
        return;
      }
      const saved = await apiFetch<Diagram>(`/projects/${projectId}/diagrams`, {
        method: "POST",
        body: JSON.stringify({ dfd_xml: xml }),
      });
      savedXmlRef.current = xml;
      setDirty(false);
      toast("success", "Đã lưu phiên bản", `Phiên bản v${saved.version}`);
      await loadDiagrams();
    } catch (err) {
      if (err instanceof ApiError && err.status === 422 && err.detail && typeof err.detail === "object") {
        const detail = err.detail as { errors?: LintError[]; warnings?: string[]; message?: string };
        if (Array.isArray(detail.errors)) {
          setLintResult({ ok: false, errors: detail.errors, warnings: detail.warnings ?? [], assets: {}, flows: {} });
          setLintBarOpen(true);
          toast("error", "Lint thất bại — không lưu", detail.message ?? "Sơ đồ chưa đạt kiểm tra.");
          return;
        }
      }
      toast("error", "Không lưu được phiên bản", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleDraft = () => {
    if (assets.length === 0) {
      toast("error", "Chưa có asset", "Thêm asset hoặc nạp K8s trước khi tự dựng nháp DFD.");
      return;
    }
    const xml = buildDraftDrawioXml(assets, flows);
    initialLoadedRef.current = drawioReadyRef.current;
    riskOverlayRef.current = false;
    setRiskOverlay(false);
    updateCurrentXml(xml);
    setDirty(true);
    setLintResult(null);
    setMode("draw");
    if (drawioReadyRef.current) drawioRef.current?.loadXml(xml);
    toast("success", "Đã dựng nháp DFD", `${assets.length} assets, ${flows.length} flows — kiểm tra và lưu phiên bản.`);
    void runLint(xml).catch((err) => toast("error", "Không kiểm tra được Lint", errorMessage(err)));
  };

  const handleToggleRiskOverlay = async () => {
    if (riskOverlayRef.current) {
      riskOverlayRef.current = false;
      setRiskOverlay(false);
      drawioRef.current?.loadXml(currentXmlRef.current);
      toast("info", "Đã tắt Lớp rủi ro", "Canvas trở về XML gốc sạch.");
      return;
    }
    if (!drawioReadyRef.current) {
      toast("info", "Draw.io đang tải", "Đợi canvas sẵn sàng rồi bật Lớp rủi ro.");
      return;
    }
    const base = await fetchLatestXml();
    if (!base) {
      toast("error", "Chưa có XML", "Nạp file XML hoặc dựng nháp DFD trước.");
      return;
    }
    updateCurrentXml(base);
    const overlaid = applyRiskOverlay(base, findings);
    riskOverlayRef.current = true;
    setRiskOverlay(true);
    drawioRef.current?.loadXml(overlaid);
    toast("info", "Đã bật Lớp rủi ro", "Highlight tạm thời — không lưu style overlay vào DB.");
  };

  const handleLoadXml = (xml: string) => {
    if (!xml.trim()) {
      toast("error", "XML rỗng", "Dán nội dung .drawio XML trước.");
      return;
    }
    initialLoadedRef.current = drawioReadyRef.current;
    riskOverlayRef.current = false;
    setRiskOverlay(false);
    updateCurrentXml(xml);
    setDirty(xml !== savedXmlRef.current);
    if (drawioReadyRef.current) drawioRef.current?.loadXml(xml);
    setLintResult(null);
    setMode("draw");
    toast("info", "Đã nạp XML vào Draw.io", "Bấm Lưu phiên bản để kiểm tra và lưu.");
  };

  const handleReloadCanvas = () => {
    if (!currentXmlRef.current) {
      toast("error", "Chưa có XML", "Chưa có sơ đồ để tải lại.");
      return;
    }
    riskOverlayRef.current = false;
    setRiskOverlay(false);
    initialLoadedRef.current = true;
    drawioRef.current?.loadXml(currentXmlRef.current);
    toast("info", "Đã tải lại canvas", "Sơ đồ hiện tại đã được nạp lại vào Draw.io.");
  };

  const handleLoadVersion = async (diagram: Diagram) => {
    try {
      const detail = await apiFetch<DiagramDetail>(`/projects/${projectId}/diagrams/${diagram.diagram_id}`);
      initialLoadedRef.current = drawioReadyRef.current;
      riskOverlayRef.current = false;
      setRiskOverlay(false);
      updateCurrentXml(detail.dfd_xml);
      savedXmlRef.current = detail.dfd_xml;
      setDirty(false);
      if (drawioReadyRef.current) drawioRef.current?.loadXml(detail.dfd_xml);
      setLintResult(null);
      toast("info", `Đã nạp phiên bản v${diagram.version}`, formatDateTime(diagram.created_at));
    } catch (err) {
      toast("error", "Không nạp được phiên bản", errorMessage(err));
    }
  };

  const handleExport = async (format: "png" | "svg") => {
    if (!drawioReadyRef.current) {
      toast("error", "Draw.io chưa sẵn sàng", "Đợi canvas tải xong rồi xuất ảnh.");
      return;
    }
    setBusy(`export-${format}`);
    try {
      const result = await drawioRef.current!.exportImage(format);
      const filename = `sac-dfd-v${latestVersion}.${format}`;
      if (format === "png") {
        const dataUrl = result.data.startsWith("data:") ? result.data : `data:image/png;base64,${result.data}`;
        downloadDataUrl(dataUrl, filename);
      } else if (result.data.startsWith("data:")) {
        downloadDataUrl(result.data, filename);
      } else {
        downloadBlob(new Blob([result.data], { type: "image/svg+xml" }), filename);
      }
      toast("success", `Đã xuất ${format.toUpperCase()}`, filename);
    } catch (err) {
      toast("error", `Không xuất được ${format.toUpperCase()}`, errorMessage(err));
    } finally {
      setBusy(null);
    }
  };


  const handleImportYaml = async (file: File, mode: "merge" | "replace"): Promise<boolean> => {
    setBusy("yaml-import");
    try {
      const formData = new FormData();
      formData.append("file", file);
      formData.append("mode", mode);
      const result = await apiFetch<ArchitectureYamlImportResult>(`/projects/${projectId}/architecture/import-yaml`, {
        method: "POST",
        body: formData,
      });
      await loadRegistry();
      await loadDiagrams().catch((err) => toast("error", "Không tải lại danh sách phiên bản", errorMessage(err)));
      initialLoadedRef.current = drawioReadyRef.current;
      riskOverlayRef.current = false;
      setRiskOverlay(false);
      updateCurrentXml(result.diagram_xml);
      savedXmlRef.current = result.diagram_xml;
      setDirty(false);
      setLintResult(null);
      setMode("draw");
      if (drawioReadyRef.current) drawioRef.current?.loadXml(result.diagram_xml);
      toast(
        "success",
        `Đã nạp YAML — ${result.assets_total} assets, ${result.flows_total} flows`,
        `${result.assets_created} asset mới, ${result.assets_updated} cập nhật · ${result.flows_created} flow mới, ${result.flows_updated} cập nhật${
          result.diagram_version ? ` · đã lưu phiên bản v${result.diagram_version}` : ""
        }`,
      );
      void runLint(result.diagram_xml).catch((err) => toast("error", "Không kiểm tra được Lint", errorMessage(err)));
      return true;
    } catch (err) {
      toast("error", "Không nạp được Architecture YAML", errorMessage(err));
      return false;
    } finally {
      setBusy(null);
    }
  };

  const handleExportYaml = async () => {
    setBusy("yaml-export");
    try {
      const blob = await apiFetch<Blob>(`/projects/${projectId}/architecture/export-yaml`);
      downloadBlob(blob, "architecture.yaml");
      toast("success", "Đã xuất Architecture YAML", "architecture.yaml");
    } catch (err) {
      toast("error", "Không xuất được Architecture YAML", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleTemplateYaml = async () => {
    setBusy("yaml-template");
    try {
      const blob = await apiFetch<Blob>(`/projects/${projectId}/architecture/template-yaml`);
      downloadBlob(blob, "architecture-template.yaml");
      toast("success", "Đã tải mẫu Architecture YAML", "architecture-template.yaml");
    } catch (err) {
      toast("error", "Không tải được mẫu Architecture YAML", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const onDrawioReady = () => {
    drawioReadyRef.current = true;
    setDrawioReady(true);
  };

  return {
    mode,
    setMode,
    drawioRef,
    currentXml,
    dirty,
    lintResult,
    lintBarOpen,
    setLintBarOpen,
    drawioReady,
    busy,
    riskOverlay,
    latestVersion,
    handleXmlChange,
    handleLint,
    handleSave,
    handleDraft,
    handleToggleRiskOverlay,
    handleLoadXml,
    handleReloadCanvas,
    handleLoadVersion,
    handleExport,
    handleImportYaml,
    handleExportYaml,
    handleTemplateYaml,
    onDrawioReady,
  };
}
