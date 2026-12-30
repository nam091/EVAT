import type { DiagramLayout } from "./layout";

const EXPORT_PADDING = 28;

const SVG_EXPORT_STYLE = `
svg {
  --canvas: #ffffff;
  --surface: #ffffff;
  --text-primary: #1f2937;
  --text-muted: #6b7280;
  --primary: #2563eb;
  --warn: #d97706;
  --pass: #059669;
  --sev-critical-bg: #8b0000;
  --sev-critical-border: #8b0000;
  --sev-high-bg: #e11d48;
  --sev-high-border: #e11d48;
  --sev-medium-bg: #d97706;
  --sev-medium-border: #d97706;
  --sev-pass-border: #059669;
  --sev-low-border: #94a3b8;
  --sev-none-border: #cbd5e1;
  --diagram-zone-bg: #f8fafc;
  --diagram-zone-border: #94a3b8;
  --diagram-zone-title: #475569;
  --diagram-zone-badge-bg: rgba(255, 255, 255, 0.75);
  --diagram-node-fill: #ffffff;
  --diagram-node-name: #0f172a;
  --diagram-node-sub: #475569;
  --diagram-node-meta: #64748b;
  --diagram-edge: #94a3b8;
  --diagram-edge-cross: #64748b;
  --diagram-edge-spotlight: #2563eb;
  --diagram-edge-attack: #dc2626;
  --diagram-edge-casing: #ffffff;
  --diagram-label-bg: #ffffff;
  --diagram-label-border: #cbd5e1;
  --diagram-label-text: #334155;
  font-family: "Inter Variable", Inter, system-ui, -apple-system, "Segoe UI", sans-serif;
}
text { font-family: inherit; }
`;

export interface ExportDimensions {
  width: number;
  height: number;
  viewBox: string;
}

export function exportDimensions(layout: DiagramLayout): ExportDimensions {
  const width = Math.max(1, Math.ceil(layout.bounds.width + EXPORT_PADDING * 2));
  const height = Math.max(1, Math.ceil(layout.bounds.height + EXPORT_PADDING * 2));
  const minX = layout.bounds.minX - EXPORT_PADDING;
  const minY = layout.bounds.minY - EXPORT_PADDING;
  return { width, height, viewBox: `${minX} ${minY} ${width} ${height}` };
}

export function buildExportSvgString(svg: SVGSVGElement, layout: DiagramLayout, options: { background?: string } = {}): string {
  const dims = exportDimensions(layout);
  const background = options.background ?? "#ffffff";
  const clone = svg.cloneNode(true) as SVGSVGElement;
  clone.removeAttribute("data-testid");
  clone.removeAttribute("style");
  clone.removeAttribute("class");
  clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  clone.setAttribute("width", String(dims.width));
  clone.setAttribute("height", String(dims.height));
  clone.setAttribute("viewBox", dims.viewBox);
  clone.querySelectorAll("[data-selection-ring]").forEach((el) => el.remove());
  clone.querySelectorAll("[data-export-ignore]").forEach((el) => el.remove());
  clone.querySelectorAll("[data-edge-hit-id]").forEach((el) => el.remove());
  clone.querySelectorAll("[data-spotlight-overlay]").forEach((el) => el.remove());
  clone.querySelectorAll("[data-spotlight-endpoint]").forEach((el) => el.remove());
  clone.querySelectorAll('[data-spotlight-dimmed="true"]').forEach((el) => {
    el.setAttribute("opacity", "1");
    el.removeAttribute("data-spotlight-dimmed");
  });
  clone.querySelectorAll('[data-spotlight-styled="edge"]').forEach((el) => {
    const boundary = el.getAttribute("data-boundary") === "true";
    el.setAttribute("stroke", boundary ? "var(--diagram-edge-cross)" : "var(--diagram-edge)");
    el.setAttribute("stroke-width", "1.5");
    el.setAttribute("marker-end", boundary ? "url(#evat-arrow-cross)" : "url(#evat-arrow)");
    el.removeAttribute("data-spotlight-styled");
    el.removeAttribute("data-spotlight-direction");
  });
  clone.querySelectorAll('[data-spotlight-styled="label"]').forEach((el) => {
    el.setAttribute("stroke", "var(--diagram-label-border)");
    el.setAttribute("stroke-width", "0.8");
    el.removeAttribute("data-spotlight-styled");
  });
  clone.removeAttribute("data-spotlight-enabled");
  clone.removeAttribute("data-spotlight-kind");
  clone.removeAttribute("data-spotlight-id");
  clone.removeAttribute("data-spotlight-pinned");
  const viewport = clone.querySelector('[data-testid="evat-viewport"]');
  if (viewport) viewport.setAttribute("transform", "translate(0,0) scale(1)");
  const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  bg.setAttribute("x", String(layout.bounds.minX - EXPORT_PADDING));
  bg.setAttribute("y", String(layout.bounds.minY - EXPORT_PADDING));
  bg.setAttribute("width", String(dims.width));
  bg.setAttribute("height", String(dims.height));
  bg.setAttribute("fill", background);
  const style = document.createElementNS("http://www.w3.org/2000/svg", "style");
  style.textContent = SVG_EXPORT_STYLE;
  const defs = clone.querySelector("defs");
  if (defs) {
    defs.insertAdjacentElement("beforebegin", style);
    defs.insertAdjacentElement("beforebegin", bg);
  } else {
    clone.insertBefore(style, clone.firstChild);
    clone.insertBefore(bg, style.nextSibling);
  }
  return new XMLSerializer().serializeToString(clone);
}

export function downloadBlob(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export function downloadSvgReport(svg: SVGSVGElement, layout: DiagramLayout, filename: string, options: { background?: string } = {}): void {
  const content = buildExportSvgString(svg, layout, options);
  downloadBlob(filename, new Blob([content], { type: "image/svg+xml;charset=utf-8" }));
}

export async function downloadPngReport(
  svg: SVGSVGElement,
  layout: DiagramLayout,
  filename: string,
  options: { scale?: number; background?: string } = {},
): Promise<void> {
  const dims = exportDimensions(layout);
  const background = options.background ?? "#ffffff";
  const content = buildExportSvgString(svg, layout, { background });
  const scale = options.scale ?? 2;
  const image = new Image();
  const dataUrl = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(content)}`;
  await new Promise<void>((resolve, reject) => {
    image.onload = () => resolve();
    image.onerror = () => reject(new Error("Không dựng được ảnh PNG từ sơ đồ."));
    image.src = dataUrl;
  });
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(dims.width * scale));
  canvas.height = Math.max(1, Math.round(dims.height * scale));
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Trình duyệt không hỗ trợ canvas 2D.");
  ctx.fillStyle = background;
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(image, 0, 0, canvas.width, canvas.height);
  const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob((result) => resolve(result), "image/png"));
  if (!blob) throw new Error("Không tạo được tệp PNG.");
  downloadBlob(filename, blob);
}
