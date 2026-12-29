import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(process.env.PW_REQUIRE_BASE || "/tmp/pw/node_modules/");
const { chromium } = require("playwright");
const BASE = "http://localhost:18080";
const ROOT = process.cwd();
const SHOTS = path.join(ROOT, "benchmarks/screenshots");
fs.mkdirSync(SHOTS, { recursive: true });
const CHROME_PATH = process.env.CHROME_PATH || path.join(os.homedir(), ".cache/ms-playwright/chromium-1260/chrome-linux64/chrome");
const projects = JSON.parse(fs.readFileSync(path.join(ROOT, "benchmarks/reports/phase4_projects.json"), "utf8"));
const BASELINE_PATH = path.join(ROOT, "benchmarks/reports/phase4_baseline_v426.json");
const REPORT_PATH = path.join(ROOT, "benchmarks/reports/phase5_elk_topology_verify.json");
const baseline = fs.existsSync(BASELINE_PATH) ? JSON.parse(fs.readFileSync(BASELINE_PATH, "utf8")) : { targets: {} };

const browser = await chromium.launch({ headless: true, executablePath: CHROME_PATH, args: ["--no-sandbox"] });
const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
await context.addInitScript(() => {
  window.__csp = [];
  document.addEventListener("securitypolicyviolation", (e) => window.__csp.push({ blockedURI: e.blockedURI, violatedDirective: e.violatedDirective }));
});
const page = await context.newPage();
page.setDefaultTimeout(120000);
const errors = { console: [], page: [], csp: [], external: [], failed: [], bad: [] };
page.on("console", (m) => { if (m.type() === "error") errors.console.push(m.text()); });
page.on("pageerror", (e) => errors.page.push(e.message));
page.on("request", (r) => { try { const u = new URL(r.url()); if (!["localhost", "127.0.0.1"].includes(u.hostname)) errors.external.push(r.url()); } catch {} });
page.on("requestfailed", (r) => { const err = r.failure()?.errorText || ""; if (r.url().includes("/drawio/") && err.includes("ERR_ABORTED")) return; errors.failed.push({ url: r.url(), err }); });
page.on("response", (r) => { if (r.status() >= 400) errors.bad.push({ url: r.url(), status: r.status() }); });

await page.goto(BASE + "/", { waitUntil: "domcontentloaded" });
await page.getByRole("button", { name: "Đăng nhập bằng Keycloak" }).click();
await page.waitForURL(/\/realms\/sac-tm\/protocol\/openid-connect\/auth/, { timeout: 150000 });
await page.fill("#username", "va-lead");
await page.fill("#password", "Demo@12345");
await page.click("#kc-login");
await page.waitForURL((url) => url.origin === BASE && !url.pathname.startsWith("/realms"), { timeout: 150000 });
await page.waitForSelector('[data-testid="user-menu-button"]', { timeout: 150000 });

async function waitForElk() {
  await page.waitForFunction(
    () => {
      const canvas = document.querySelector('[data-testid="topology-canvas"]');
      if (!canvas) return false;
      if (canvas.getAttribute("data-layout-engine") !== "elk" || canvas.getAttribute("data-elk-loading") !== "false") return false;
      return Boolean(canvas.getAttribute("data-elk-bundles"));
    },
    null,
    { timeout: 60000 },
  );
  await page.waitForTimeout(300);
}

async function openVisual(projectId) {
  await page.goto(BASE + "/#/projects/" + projectId + "/diagram");
  await page.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 120000 });
  await page.getByTestId("mode-visual").click();
  await page.getByTestId("topology-canvas").waitFor({ timeout: 60000 });
  await page.waitForSelector('button[data-testid^="topology-node-"]', { timeout: 60000 });
  await waitForElk();
}

async function measureTopology() {
  return page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="topology-canvas"]');
    const canvasRect = canvas.getBoundingClientRect();
    const svg = canvas.querySelector("svg");
    const layoutWidth = Number(svg?.getAttribute("width") || 0);
    const layoutHeight = Number(svg?.getAttribute("height") || 0);
    const clean = (pts) => {
      const dedup = [];
      for (const p of pts) {
        const last = dedup[dedup.length - 1];
        if (last && Math.hypot(last[0] - p[0], last[1] - p[1]) < 0.01) continue;
        dedup.push(p);
      }
      if (dedup.length <= 2) return dedup;
      const out = [dedup[0]];
      for (let i = 1; i < dedup.length - 1; i += 1) {
        const a = out[out.length - 1];
        const b = dedup[i];
        const c = dedup[i + 1];
        const sameX = Math.abs(a[0] - b[0]) < 0.01 && Math.abs(b[0] - c[0]) < 0.01;
        const sameY = Math.abs(a[1] - b[1]) < 0.01 && Math.abs(b[1] - c[1]) < 0.01;
        if (sameX || sameY) continue;
        out.push(b);
      }
      out.push(dedup[dedup.length - 1]);
      return out;
    };
    const parsePoints = (d) => {
      const tokens = d.match(/[MLQ]|-?\d+(?:\.\d+)?/g) || [];
      const pts = [];
      let i = 0;
      let cmd = null;
      while (i < tokens.length) {
        if (/^[MLQ]$/.test(tokens[i])) {
          cmd = tokens[i];
          i += 1;
        }
        if (cmd === "M" || cmd === "L") {
          pts.push([Number(tokens[i]), Number(tokens[i + 1])]);
          i += 2;
        } else if (cmd === "Q") {
          pts.push([Number(tokens[i]), Number(tokens[i + 1])]);
          pts.push([Number(tokens[i + 2]), Number(tokens[i + 3])]);
          i += 4;
        } else {
          i += 1;
        }
      }
      return clean(pts);
    };
    const nodeEls = Array.from(document.querySelectorAll('button[data-testid^="topology-node-"]'));
    const nodes = nodeEls.map((el) => {
      const key = el.getAttribute("data-testid").replace("topology-node-", "");
      const shape = el.getBoundingClientRect();
      const styleWidth = Number.parseFloat(el.style.width) || shape.width;
      const scale = shape.width / Math.max(1, styleWidth);
      const textEl = el.querySelector(`[data-testid="topology-node-key-${key}"]`);
      const text = textEl?.getBoundingClientRect();
      const margins = text
        ? {
            left: (text.left - shape.left) / scale,
            right: (shape.right - text.right) / scale,
            top: (text.top - shape.top) / scale,
            bottom: (shape.bottom - text.bottom) / scale,
          }
        : null;
      return {
        key,
        zone: el.getAttribute("data-zone") || "",
        x: Number.parseFloat(el.style.left),
        y: Number.parseFloat(el.style.top),
        width: Number.parseFloat(el.style.width),
        height: Number.parseFloat(el.style.height),
        margins,
        opacity: Number(getComputedStyle(el).opacity),
      };
    });
    const nodeByKey = new Map(nodes.map((node) => [node.key, node]));
    const edges = Array.from(
      document.querySelectorAll('[data-testid^="topology-edge-"][data-flow-key]:not([data-testid^="topology-edge-label-"])'),
    ).map((el) => {
      const pathEl = el.querySelector('[data-testid^="topology-edge-path-"]');
      const d = pathEl?.getAttribute("d") || "";
      const flowKey = el.getAttribute("data-flow-key") || "";
      const bundleKey = el.getAttribute("data-bundle-key") || flowKey;
      const source = el.getAttribute("data-source-key") || flowKey.split("->")[0] || "";
      const target = el.getAttribute("data-target-key") || flowKey.split("->")[1]?.split(":")[0] || "";
      return {
        key: bundleKey,
        flowKey,
        source,
        target,
        points: parsePoints(d),
        d,
        markerEnd: pathEl?.getAttribute("marker-end") || "",
        markerStart: pathEl?.getAttribute("marker-start") || "",
        opacity: Number(getComputedStyle(el).opacity),
        rect: pathEl?.getBoundingClientRect(),
      };
    });
    const labels = Array.from(document.querySelectorAll('[data-testid^="topology-edge-label-"]')).map((el) => {
      const rect = el.querySelector("rect");
      return {
        key: el.getAttribute("data-testid") || "",
        x: Number(rect?.getAttribute("x")),
        y: Number(rect?.getAttribute("y")),
        width: Number(rect?.getAttribute("width")),
        height: Number(rect?.getAttribute("height")),
        opacity: Number(getComputedStyle(el).opacity),
        text: (el.textContent || "").trim(),
      };
    });
    const zones = Array.from(document.querySelectorAll('[data-testid^="topology-zone-"]')).map((el) => ({
      zone: (el.getAttribute("data-testid") || "").replace("topology-zone-", ""),
      x: Number.parseFloat(el.style.left),
      y: Number.parseFloat(el.style.top),
      width: Number.parseFloat(el.style.width),
      height: Number.parseFloat(el.style.height),
    }));
    const zoneOrder = ["EXTERNAL", "DMZ", "APP", "DATA"];
    const zoneOrderValid =
      zones.length > 0 &&
      zones.every((zone, index) => index === 0 || zones[index - 1].x < zone.x) &&
      zones.every((zone) => zoneOrder.includes(zone.zone)) &&
      nodes.every((node) => {
        const zone = zones.find((item) => item.zone === node.zone);
        return Boolean(
          zone &&
            node.x >= zone.x - 1 &&
            node.x + node.width <= zone.x + zone.width + 1 &&
            node.y >= zone.y - 1 &&
            node.y + node.height <= zone.y + zone.height + 1,
        );
      });
    const zoneSubColumns = zones.map((zone) => {
      const members = nodes.filter((node) => node.zone === zone.zone);
      const xs = [...new Set(members.map((node) => Math.round(node.x)))].sort((a, b) => a - b);
      return { zone: zone.zone, nodeCount: members.length, distinctNodeX: xs.length };
    });
    const pointToNodeBorderDistance = (point, node) => {
      const left = node.x;
      const right = node.x + node.width;
      const top = node.y;
      const bottom = node.y + node.height;
      const [x, y] = point;
      if (x >= left && x <= right && y >= top && y <= bottom) {
        return Math.min(x - left, right - x, y - top, bottom - y);
      }
      const dx = x < left ? left - x : x > right ? x - right : 0;
      const dy = y < top ? top - y : y > bottom ? y - bottom : 0;
      return Math.hypot(dx, dy);
    };
    const danglingArrowheads = [];
    const shortArrowStems = [];
    const edgeNodeIntersections = [];
    for (const edge of edges) {
      const pts = edge.points;
      if (pts.length < 2) continue;
      const sourceNode = nodeByKey.get(edge.source);
      const targetNode = nodeByKey.get(edge.target);
      const start = pts[0];
      const end = pts[pts.length - 1];
      if (edge.markerEnd && edge.markerEnd !== "none") {
        const distance = targetNode ? pointToNodeBorderDistance(end, targetNode) : Infinity;
        if (distance > 2) danglingArrowheads.push({ edge: edge.key, end: "markerEnd", distance: Math.round(distance * 100) / 100 });
        const prev = pts[pts.length - 2];
        const stem = Math.hypot(end[0] - prev[0], end[1] - prev[1]);
        const horizontal = Math.abs(end[1] - prev[1]) < 0.5;
        const vertical = Math.abs(end[0] - prev[0]) < 0.5;
        const perpendicular = targetNode
          ? (horizontal && (Math.abs(end[0] - targetNode.x) < 2 || Math.abs(end[0] - (targetNode.x + targetNode.width)) < 2)) ||
            (vertical && (Math.abs(end[1] - targetNode.y) < 2 || Math.abs(end[1] - (targetNode.y + targetNode.height)) < 2))
          : false;
        if (stem < 16 - 0.01 || !perpendicular) shortArrowStems.push({ edge: edge.key, end: "markerEnd", stem: Math.round(stem * 100) / 100, perpendicular });
      }
      if (edge.markerStart && edge.markerStart !== "none") {
        const distance = sourceNode ? pointToNodeBorderDistance(start, sourceNode) : Infinity;
        if (distance > 2) danglingArrowheads.push({ edge: edge.key, end: "markerStart", distance: Math.round(distance * 100) / 100 });
        const next = pts[1];
        const stem = Math.hypot(next[0] - start[0], next[1] - start[1]);
        const horizontal = Math.abs(start[1] - next[1]) < 0.5;
        const vertical = Math.abs(start[0] - next[0]) < 0.5;
        const perpendicular = sourceNode
          ? (horizontal && (Math.abs(start[0] - sourceNode.x) < 2 || Math.abs(start[0] - (sourceNode.x + sourceNode.width)) < 2)) ||
            (vertical && (Math.abs(start[1] - sourceNode.y) < 2 || Math.abs(start[1] - (sourceNode.y + sourceNode.height)) < 2))
          : false;
        if (stem < 16 - 0.01 || !perpendicular) shortArrowStems.push({ edge: edge.key, end: "markerStart", stem: Math.round(stem * 100) / 100, perpendicular });
      }
      for (const node of nodes) {
        if (node.key === edge.source || node.key === edge.target) continue;
        let hit = false;
        for (let i = 0; i < pts.length - 1 && !hit; i += 1) {
          const [x1, y1] = pts[i];
          const [x2, y2] = pts[i + 1];
          const length = Math.hypot(x2 - x1, y2 - y1);
          const steps = Math.max(1, Math.ceil(length / 2));
          for (let s = 1; s < steps; s += 1) {
            const t = s / steps;
            const x = x1 + (x2 - x1) * t;
            const y = y1 + (y2 - y1) * t;
            if (x > node.x - 6 && x < node.x + node.width + 6 && y > node.y - 6 && y < node.y + node.height + 6) {
              hit = true;
              break;
            }
          }
        }
        if (hit) edgeNodeIntersections.push({ edge: edge.key, node: node.key });
      }
    }
    const crossings = [];
    for (let i = 0; i < edges.length; i += 1) {
      for (let j = i + 1; j < edges.length; j += 1) {
        const a = edges[i];
        const b = edges[j];
        if (a.source === b.source || a.source === b.target || a.target === b.source || a.target === b.target) continue;
        let crossed = false;
        for (let ai = 0; ai < a.points.length - 1 && !crossed; ai += 1) {
          const [ax1, ay1] = a.points[ai];
          const [ax2, ay2] = a.points[ai + 1];
          const aHorizontal = Math.abs(ay1 - ay2) < 0.5 && Math.abs(ax1 - ax2) > 1;
          const aVertical = Math.abs(ax1 - ax2) < 0.5 && Math.abs(ay1 - ay2) > 1;
          if (!aHorizontal && !aVertical) continue;
          for (let bi = 0; bi < b.points.length - 1 && !crossed; bi += 1) {
            const [bx1, by1] = b.points[bi];
            const [bx2, by2] = b.points[bi + 1];
            const bHorizontal = Math.abs(by1 - by2) < 0.5 && Math.abs(bx1 - bx2) > 1;
            const bVertical = Math.abs(bx1 - bx2) < 0.5 && Math.abs(by1 - by2) > 1;
            if (!bHorizontal && !bVertical) continue;
            if (aHorizontal && bVertical) {
              const x = bx1;
              const y = ay1;
              if (x > Math.min(ax1, ax2) + 2 && x < Math.max(ax1, ax2) - 2 && y > Math.min(by1, by2) + 2 && y < Math.max(by1, by2) - 2) crossed = true;
            } else if (aVertical && bHorizontal) {
              const x = ax1;
              const y = by1;
              if (x > Math.min(bx1, bx2) + 2 && x < Math.max(bx1, bx2) - 2 && y > Math.min(ay1, ay2) + 2 && y < Math.max(ay1, ay2) - 2) crossed = true;
            }
          }
        }
        if (crossed) crossings.push([a.key, b.key]);
      }
    }
    const labelNodeOverlap = [];
    for (const label of labels) {
      for (const node of nodes) {
        if (label.x < node.x + node.width && label.x + label.width > node.x && label.y < node.y + node.height && label.y + label.height > node.y) {
          labelNodeOverlap.push({ label: label.key, node: node.key });
        }
      }
    }
    const labelSvg = Array.from(canvas.querySelectorAll("svg")).find((item) => item.querySelector('[data-testid^="topology-edge-label-"]'));
    const lastNode = nodeEls[nodeEls.length - 1];
    const labelsAboveNodes = Boolean(labelSvg && lastNode && (lastNode.compareDocumentPosition(labelSvg) & Node.DOCUMENT_POSITION_FOLLOWING));
    const clippedPaths = edges
      .filter((edge) => edge.points.some(([x, y]) => x < -0.5 || x > layoutWidth + 0.5 || y < -0.5 || y > layoutHeight + 0.5))
      .map((edge) => edge.key);
    const clippedPathsCanvas = edges
      .filter((edge) => {
        const rect = edge.rect;
        return rect && (rect.left < canvasRect.left - 1 || rect.right > canvasRect.right + 1 || rect.top < canvasRect.top - 1 || rect.bottom > canvasRect.bottom + 1);
      })
      .map((edge) => edge.key);
    const textOverflow = nodes
      .filter((node) => node.margins && (node.margins.left < 8 || node.margins.right < 8 || node.margins.top < 8 || node.margins.bottom < 8))
      .map((node) => ({ key: node.key, margins: node.margins }));
    const minTextMargin = nodes.reduce((min, node) => {
      if (!node.margins) return min;
      return Math.min(min, node.margins.left, node.margins.right, node.margins.top, node.margins.bottom);
    }, Infinity);
    return {
      engine: canvas.getAttribute("data-layout-engine") || "",
      elkMs: Number(canvas.getAttribute("data-elk-ms") || 0),
      elkBundles: canvas.getAttribute("data-elk-bundles") || "",
      layoutWidth,
      layoutHeight,
      nodeCount: nodes.length,
      edgeCount: edges.length,
      labelCount: labels.length,
      labelsVisible: canvas.getAttribute("data-labels-visible") || "",
      pinnedNode: canvas.getAttribute("data-pinned-node") || "",
      crossings: crossings.length,
      crossingPairs: crossings.slice(0, 20),
      danglingArrowheads,
      shortArrowStems,
      edgeNodeIntersections,
      zoneOrderValid,
      zoneSubColumns,
      textOverflow,
      minTextMargin: Number.isFinite(minTextMargin) ? Math.round(minTextMargin * 10) / 10 : null,
      clippedPaths,
      clippedPathsCanvas,
      labelNodeOverlap,
      labelsAboveNodes,
      labels: labels.map((label) => ({ key: label.key, text: label.text, opacity: label.opacity })),
      edges: edges.map((edge) => ({ key: edge.key, source: edge.source, target: edge.target, opacity: edge.opacity, markerEnd: edge.markerEnd, markerStart: edge.markerStart })),
      nodes: nodes.map((node) => ({ key: node.key, zone: node.zone, opacity: node.opacity })),
    };
  });
}

const report = {
  suite: "phase5_elk_topology_verify",
  captured_at: new Date().toISOString(),
  engine: "elkjs 0.9.3 — ELK Layered Orthogonal (bundled offline, no CDN/worker/eval)",
  baseline: "benchmarks/reports/phase4_baseline_v426.json (v4.2.6)",
  targets: {},
  comparison: [],
  assertions: {},
  checks: [],
  screenshots: [],
  errors,
  all_pass: false,
  zero_errors: false,
};
const checks = [];
const check = (name, pass, detail) => {
  checks.push({ name, pass: Boolean(pass), detail });
  report.assertions[name] = { pass: Boolean(pass), detail };
};

const targetNames = ["anilallewar", "callista", "nodes60", "nodes100"];
for (const name of targetNames) {
  const info = projects[name];
  await openVisual(info.project_id);
  const metrics = await measureTopology();
  report.targets[name] = { project_id: info.project_id, assets: info.assets, flows: info.flows, ...metrics };
  const before = baseline.targets?.[name] || {};
  report.comparison.push({
    target: name,
    assets: info.assets,
    flows: info.flows,
    before_v426: {
      width: before.diagramWidth ?? null,
      height: before.diagramHeight ?? null,
      crossings: before.edgeCrossings ?? null,
      edges: before.displayedWires ?? null,
      nodes: before.nodeCount ?? null,
    },
    after_v427: {
      width: metrics.layoutWidth,
      height: metrics.layoutHeight,
      crossings: metrics.crossings,
      edges: metrics.edgeCount,
      nodes: metrics.nodeCount,
      elkMs: metrics.elkMs,
    },
  });
  check(`${name}_elk_engine_ready`, metrics.engine === "elk" && metrics.elkMs > 0 && metrics.elkBundles === String(metrics.edgeCount), {
    engine: metrics.engine,
    elkMs: metrics.elkMs,
    elkBundles: metrics.elkBundles,
    edgeCount: metrics.edgeCount,
  });
  check(`${name}_zero_dangling_arrowheads`, metrics.danglingArrowheads.length === 0, metrics.danglingArrowheads);
  check(`${name}_zero_short_arrow_stems`, metrics.shortArrowStems.length === 0, metrics.shortArrowStems);
  check(`${name}_zero_edge_node_intersections`, metrics.edgeNodeIntersections.length === 0, metrics.edgeNodeIntersections.slice(0, 20));
  check(`${name}_zone_order_valid`, metrics.zoneOrderValid, { zones: metrics.zoneSubColumns });
  check(`${name}_node_text_margin_ge_8`, metrics.textOverflow.length === 0, { violations: metrics.textOverflow, minTextMargin: metrics.minTextMargin });
  check(`${name}_zero_clipped_paths`, metrics.clippedPaths.length === 0, { clippedPaths: metrics.clippedPaths, clippedPathsCanvas: metrics.clippedPathsCanvas });
  check(`${name}_zero_label_node_overlap`, metrics.labelNodeOverlap.length === 0, metrics.labelNodeOverlap);
  check(`${name}_labels_above_nodes`, metrics.labelCount === 0 || metrics.labelsAboveNodes, { labelCount: metrics.labelCount, labelsAboveNodes: metrics.labelsAboveNodes });
  if (name === "nodes60" || name === "nodes100") {
    const appZone = metrics.zoneSubColumns.find((zone) => zone.zone === "APP");
    check(`${name}_large_zone_sub_layers`, Boolean(appZone && appZone.distinctNodeX >= 3), appZone);
    check(`${name}_height_bounded`, metrics.layoutHeight < (name === "nodes60" ? 2500 : 5000), { height: metrics.layoutHeight });
  }
  console.log("ELK", name, JSON.stringify({
    engine: metrics.engine,
    elkMs: metrics.elkMs,
    width: metrics.layoutWidth,
    height: metrics.layoutHeight,
    nodes: metrics.nodeCount,
    edges: metrics.edgeCount,
    crossings: metrics.crossings,
    dangling: metrics.danglingArrowheads.length,
    shortStems: metrics.shortArrowStems.length,
    edgeNode: metrics.edgeNodeIntersections.length,
    labels: metrics.labelCount,
    labelOverlap: metrics.labelNodeOverlap.length,
  }));
}

// Screenshot 1: callista default
await openVisual(projects.callista.project_id);
const callistaDefault = await measureTopology();
report.targets.callista_default = callistaDefault;
await page.screenshot({ path: path.join(SHOTS, "v427-elk-callista-default.png") });
report.screenshots.push("v427-elk-callista-default.png");

// Screenshot 2: callista zoom DMZ/APP
for (let i = 0; i < 4; i += 1) await page.getByTestId("topology-zoom-in").click();
await page.waitForTimeout(300);
const callistaZoom = await measureTopology();
report.targets.callista_zoom = { ...callistaZoom, zoom: await page.getByTestId("topology-zoom-label").textContent() };
await page.screenshot({ path: path.join(SHOTS, "v427-elk-callista-zoom-dmz-app.png") });
report.screenshots.push("v427-elk-callista-zoom-dmz-app.png");
check("callista_zoom_elk_ready", callistaZoom.engine === "elk" && callistaZoom.elkMs > 0, { zoom: report.targets.callista_zoom.zoom, engine: callistaZoom.engine });

// Screenshot 3: callista pinned auth-server
await page.getByTestId("topology-zoom-fit").click();
await page.waitForTimeout(250);
await page.getByTestId("topology-node-auth-server").click();
const assetDialog = page.getByRole("dialog");
if (await assetDialog.count()) {
  const closeButton = assetDialog.getByRole("button", { name: "Đóng" }).first();
  if (await closeButton.count()) await closeButton.click();
  await assetDialog.waitFor({ state: "detached", timeout: 10000 }).catch(() => {});
}
await page.mouse.move(12, 12);
await page.waitForTimeout(350);
const pinned = await measureTopology();
report.targets.callista_pinned = pinned;
await page.screenshot({ path: path.join(SHOTS, "v427-elk-callista-pinned.png") });
report.screenshots.push("v427-elk-callista-pinned.png");
const pinKey = "auth-server";
const incidentEdges = pinned.edges.filter((edge) => edge.source === pinKey || edge.target === pinKey);
const nonIncidentEdges = pinned.edges.filter((edge) => edge.source !== pinKey && edge.target !== pinKey);
const neighbors = new Set(incidentEdges.flatMap((edge) => [edge.source, edge.target]));
const neighborOnlyEdges = nonIncidentEdges.filter((edge) => neighbors.has(edge.source) && neighbors.has(edge.target));
const focusNodes = pinned.nodes.filter((node) => node.opacity === 1);
const dimNodes = pinned.nodes.filter((node) => node.opacity < 1);
const incidentOnly =
  pinned.pinnedNode === pinKey &&
  incidentEdges.length > 0 &&
  incidentEdges.every((edge) => edge.opacity === 1) &&
  nonIncidentEdges.length > 0 &&
  nonIncidentEdges.every((edge) => edge.opacity <= 0.14) &&
  neighborOnlyEdges.length > 0 &&
  neighborOnlyEdges.every((edge) => edge.opacity <= 0.14) &&
  focusNodes.some((node) => node.key === pinKey) &&
  dimNodes.length > 0 &&
  dimNodes.every((node) => node.opacity <= 0.14);
check("callista_click_to_pin_incident_only", incidentOnly, {
  pinnedNode: pinned.pinnedNode,
  incidentEdges: incidentEdges.length,
  incidentOpacityMin: incidentEdges.length ? Math.min(...incidentEdges.map((edge) => edge.opacity)) : null,
  nonIncidentEdges: nonIncidentEdges.length,
  nonIncidentOpacityMax: nonIncidentEdges.length ? Math.max(...nonIncidentEdges.map((edge) => edge.opacity)) : null,
  neighborOnlyEdges: neighborOnlyEdges.length,
  neighborOnlyOpacityMax: neighborOnlyEdges.length ? Math.max(...neighborOnlyEdges.map((edge) => edge.opacity)) : null,
  focusNodes: focusNodes.map((node) => node.key),
  dimNodes: dimNodes.length,
});
check("callista_pinned_labels_visible_above_nodes", pinned.labelCount > 0 && pinned.labelsVisible === "true" && pinned.labelsAboveNodes && pinned.labelNodeOverlap.length === 0, {
  labelCount: pinned.labelCount,
  labelsVisible: pinned.labelsVisible,
  labelsAboveNodes: pinned.labelsAboveNodes,
  labelNodeOverlap: pinned.labelNodeOverlap.length,
});
await page.keyboard.press("Escape");
await page.waitForTimeout(250);
const afterEsc = await measureTopology();
check("callista_esc_clears_pin", afterEsc.pinnedNode === "" && afterEsc.edges.every((edge) => edge.opacity === 1), {
  pinnedNode: afterEsc.pinnedNode,
  minOpacity: afterEsc.edges.length ? Math.min(...afterEsc.edges.map((edge) => edge.opacity)) : null,
});

// Screenshot 4: anilallewar
await openVisual(projects.anilallewar.project_id);
const anil = await measureTopology();
report.targets.anilallewar_default = anil;
await page.screenshot({ path: path.join(SHOTS, "v427-elk-anilallewar.png") });
report.screenshots.push("v427-elk-anilallewar.png");
// Screenshot 5: 60 nodes
await openVisual(projects.nodes60.project_id);
const nodes60 = await measureTopology();
report.targets.nodes60_default = nodes60;
await page.screenshot({ path: path.join(SHOTS, "v427-elk-60-nodes.png") });
report.screenshots.push("v427-elk-60-nodes.png");

const csp = await page.evaluate(() => window.__csp || []);
errors.csp = csp;
const screenshotChecks = report.screenshots.map((name) => {
  const file = path.join(SHOTS, name);
  return { name, exists: fs.existsSync(file), bytes: fs.existsSync(file) ? fs.statSync(file).size : 0 };
});
check("five_screenshots_written", screenshotChecks.length === 5 && screenshotChecks.every((item) => item.exists && item.bytes > 10000), screenshotChecks);
report.screenshot_files = screenshotChecks;
report.zero_errors = errors.console.length === 0 && errors.page.length === 0 && errors.csp.length === 0 && errors.external.length === 0 && errors.failed.length === 0 && errors.bad.length === 0;
check("zero_console_page_csp_external_http_errors", report.zero_errors, errors);
report.checks = checks;
report.all_pass = report.zero_errors && checks.every((item) => item.pass);
fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2));
console.log("PHASE5_ELK_DONE", JSON.stringify({ all_pass: report.all_pass, zero_errors: report.zero_errors, checks: checks.map((item) => [item.name, item.pass]) }));
await browser.close();
if (!report.all_pass) process.exitCode = 1;
