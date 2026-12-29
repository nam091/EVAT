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
const BASELINE_PATH = path.join(ROOT, "benchmarks/reports/phase4_baseline_v425.json");
const REPORT_PATH = path.join(ROOT, "benchmarks/reports/phase4_topology_verify.json");
const BASELINE_MODE = process.argv.includes("--baseline");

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

async function openVisual(projectId) {
  await page.goto(BASE + "/#/projects/" + projectId + "/diagram");
  await page.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 120000 });
  await page.getByTestId("mode-visual").click();
  await page.getByTestId("topology-canvas").waitFor({ timeout: 60000 });
  await page.waitForSelector('button[data-testid^="topology-node-"]', { timeout: 60000 });
  await page.waitForFunction(
    () => {
      const canvas = document.querySelector('[data-testid="topology-canvas"]');
      return canvas?.getAttribute("data-layout-engine") === "elk" && canvas?.getAttribute("data-elk-loading") === "false";
    },
    null,
    { timeout: 60000 },
  );
  await page.waitForTimeout(250);
}

async function measureTopology() {
  return page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="topology-canvas"]');
    const canvasRect = canvas.getBoundingClientRect();
    const svg = canvas.querySelector("svg");
    const layoutWidth = Number(svg?.getAttribute("width") || 0);
    const layoutHeight = Number(svg?.getAttribute("height") || 0);
    const parsePoints = (d) => {
      const tokens = d.match(/[MLQ]|-?\d+(?:\.\d+)?/g) || [];
      const points = [];
      let index = 0;
      let command = null;
      while (index < tokens.length) {
        if (/^[MLQ]$/.test(tokens[index])) {
          command = tokens[index];
          index += 1;
        }
        if (command === "M" || command === "L") {
          points.push([Number(tokens[index]), Number(tokens[index + 1])]);
          index += 2;
        } else if (command === "Q") {
          points.push([Number(tokens[index]), Number(tokens[index + 1])]);
          points.push([Number(tokens[index + 2]), Number(tokens[index + 3])]);
          index += 4;
        } else {
          index += 1;
        }
      }
      return points;
    };
    const edgePaths = Array.from(document.querySelectorAll('[data-testid^="topology-edge-path-"]'));
    const edges = edgePaths.map((pathEl) => {
      const group = pathEl.closest("[data-flow-key]");
      const flowKey = group?.getAttribute("data-flow-key") || "";
      const bundleKey = group?.getAttribute("data-bundle-key") || flowKey;
      const busId = group?.getAttribute("data-bus-id") || "";
      const busDirection = group?.getAttribute("data-bus-direction") || "";
      const kind = group?.getAttribute("data-edge-kind") || "";
      const d = pathEl.getAttribute("d") || "";
      const points = parsePoints(d);
      const source = group?.getAttribute("data-source-key") || flowKey.split("->")[0] || "";
      const target = group?.getAttribute("data-target-key") || flowKey.split("->")[1]?.split(":")[0] || "";
      return {
        flowKey,
        bundleKey,
        busId,
        busDirection,
        kind,
        d,
        points,
        source,
        target,
        opacity: Number(getComputedStyle(group).opacity),
        markerEnd: pathEl.getAttribute("marker-end") || "",
        markerStart: pathEl.getAttribute("marker-start") || "",
        hasQ: d.includes("Q"),
        rect: pathEl.getBoundingClientRect(),
      };
    });
    const nodeRects = Array.from(document.querySelectorAll('button[data-testid^="topology-node-"]')).map((el) => {
      const key = el.getAttribute("data-testid").replace("topology-node-", "");
      const styleLeft = Number.parseFloat(el.style.left);
      const styleTop = Number.parseFloat(el.style.top);
      const styleWidth = Number.parseFloat(el.style.width);
      const styleHeight = Number.parseFloat(el.style.height);
      const rect = el.getBoundingClientRect();
      const keyEl = el.querySelector(`[data-testid="topology-node-key-${key}"]`);
      const keyRect = keyEl?.getBoundingClientRect();
      const scale = rect.width / Math.max(1, styleWidth);
      const margins = keyRect
        ? {
            left: (keyRect.left - rect.left) / scale,
            right: (rect.right - keyRect.right) / scale,
            top: (keyRect.top - rect.top) / scale,
            bottom: (rect.bottom - keyRect.bottom) / scale,
          }
        : null;
      return {
        key,
        zone: el.getAttribute("data-zone") || "",
        styleLeft,
        styleTop,
        styleWidth,
        styleHeight,
        rect: { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom, width: rect.width, height: rect.height },
        margins,
        opacity: Number(getComputedStyle(el).opacity),
        hiddenInternal: el.getAttribute("data-hidden-internal-count") || "0",
      };
    });
    const pointToNodeBorderDistance = (point, node) => {
      const left = node.styleLeft;
      const right = node.styleLeft + node.styleWidth;
      const top = node.styleTop;
      const bottom = node.styleTop + node.styleHeight;
      const [x, y] = point;
      if (x >= left && x <= right && y >= top && y <= bottom) {
        return Math.min(x - left, right - x, y - top, bottom - y);
      }
      const dx = x < left ? left - x : x > right ? x - right : 0;
      const dy = y < top ? top - y : y > bottom ? y - bottom : 0;
      return Math.hypot(dx, dy);
    };
    const danglingArrowheads = [];
    for (const edge of edges) {
      if (!edge.points.length) continue;
      const first = edge.points[0];
      const last = edge.points[edge.points.length - 1];
      if (edge.markerEnd && edge.markerEnd !== "none") {
        const distance = Math.min(...nodeRects.map((node) => pointToNodeBorderDistance(last, node)));
        if (distance > 2) danglingArrowheads.push({ flowKey: edge.flowKey, end: "markerEnd", distance: Math.round(distance * 100) / 100 });
      }
      if (edge.markerStart && edge.markerStart !== "none") {
        const distance = Math.min(...nodeRects.map((node) => pointToNodeBorderDistance(first, node)));
        if (distance > 2) danglingArrowheads.push({ flowKey: edge.flowKey, end: "markerStart", distance: Math.round(distance * 100) / 100 });
      }
    }
    const clippedPaths = edges.filter((edge) => {
      const r = edge.rect;
      const outsideCanvas = r.left < canvasRect.left - 1 || r.right > canvasRect.right + 1 || r.top < canvasRect.top - 1 || r.bottom > canvasRect.bottom + 1;
      const outsideLayout = edge.points.some(([x, y]) => x < -0.5 || x > layoutWidth + 0.5 || y < -0.5 || y > layoutHeight + 0.5);
      return outsideCanvas || outsideLayout;
    }).map((edge) => edge.flowKey);
    const textOverflow = nodeRects
      .filter((node) => node.margins && (node.margins.left < 8 || node.margins.right < 8 || node.margins.top < 8 || node.margins.bottom < 8))
      .map((node) => ({ key: node.key, margins: node.margins }));
    const minTextMargin = nodeRects.reduce((min, node) => {
      if (!node.margins) return min;
      return Math.min(min, node.margins.left, node.margins.right, node.margins.top, node.margins.bottom);
    }, Infinity);
    const crossings = [];
    for (let i = 0; i < edges.length; i += 1) {
      for (let j = i + 1; j < edges.length; j += 1) {
        const a = edges[i];
        const b = edges[j];
        if (a.busId && a.busId === b.busId) continue;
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
        if (crossed) crossings.push([a.bundleKey, b.bundleKey]);
      }
    }
    const busIds = [...new Set(edges.map((edge) => edge.busId).filter(Boolean))];
    const busDirections = busIds.map((busId) => edges.find((edge) => edge.busId === busId)?.busDirection || "");
    const busJunctions = Array.from(document.querySelectorAll('[data-bus-junction="true"]')).map((el) => ({
      busId: el.getAttribute("data-bus-id") || "",
      r: Number(el.getAttribute("r")),
    }));
    const busTrunks = Array.from(document.querySelectorAll('[data-testid^="topology-bus-trunk-"]')).map((el) => ({
      id: el.getAttribute("data-testid") || "",
      d: el.getAttribute("d") || "",
      busId: el.closest("[data-bus-id]")?.getAttribute("data-bus-id") || "",
    }));
    const haloPaths = Array.from(document.querySelectorAll('[data-halo="true"]'));
    const firstHalo = haloPaths[0] || null;
    let haloLight = "";
    let haloDark = "";
    if (firstHalo) {
      haloLight = getComputedStyle(firstHalo).stroke;
      document.documentElement.classList.add("dark");
      document.documentElement.dataset.theme = "dark";
      haloDark = getComputedStyle(firstHalo).stroke;
      document.documentElement.classList.remove("dark");
      document.documentElement.dataset.theme = "light";
    }
    const hiddenIndicators = Array.from(document.querySelectorAll('[data-testid^="topology-node-hidden-internal-"]')).map((el) => ({
      node: (el.getAttribute("data-testid") || "").replace("topology-node-hidden-internal-", ""),
      text: (el.textContent || "").trim(),
      title: el.getAttribute("title") || "",
      count: Number(el.getAttribute("data-hidden-internal-count") || 0),
    }));
    const labels = Array.from(document.querySelectorAll('[data-testid^="topology-edge-label-"]')).map((el) => ({
      key: el.getAttribute("data-testid") || "",
      text: (el.textContent || "").trim(),
    }));
    const zoneSubColumns = Array.from(document.querySelectorAll('[data-testid^="topology-zone-"]')).map((el) => {
      const zone = (el.getAttribute("data-testid") || "").replace("topology-zone-", "");
      const nodes = nodeRects.filter((node) => node.zone === zone);
      const xs = [...new Set(nodes.map((node) => Math.round(node.styleLeft / 10) * 10))].sort((a, b) => a - b);
      return { zone, nodeCount: nodes.length, distinctNodeX: xs.length };
    });
    return {
      layoutEngine: canvas.getAttribute("data-layout-engine") || "",
      elkMs: Number(canvas.getAttribute("data-elk-ms") || 0),
      elkBundles: canvas.getAttribute("data-elk-bundles") || "",
      displayedWires: edges.length,
      edgeCrossings: crossings.length,
      crossingPairs: crossings.slice(0, 20),
      busFanout: busDirections.filter((direction) => direction === "fanout").length,
      busFanin: busDirections.filter((direction) => direction === "fanin").length,
      busCount: busIds.length,
      busJunctions: busJunctions.length,
      busJunctionRadius: busJunctions.length ? { min: Math.min(...busJunctions.map((item) => item.r)), max: Math.max(...busJunctions.map((item) => item.r)) } : null,
      busTrunks: busTrunks.length,
      diagramHeight: layoutHeight,
      diagramWidth: layoutWidth,
      nodeCount: nodeRects.length,
      labelCount: labels.length,
      haloCount: haloPaths.length,
      qCornerPathCount: edges.filter((edge) => edge.hasQ).length,
      haloLight,
      haloDark,
      haloDarkChanged: Boolean(haloLight && haloDark && haloLight !== haloDark),
      danglingArrowheads,
      clippedPaths,
      textOverflow,
      minTextMargin: Number.isFinite(minTextMargin) ? Math.round(minTextMargin * 10) / 10 : null,
      hiddenIndicators,
      zoneSubColumns,
      edges: edges.map((edge) => ({ bundleKey: edge.bundleKey, flowKey: edge.flowKey, busId: edge.busId, busDirection: edge.busDirection, opacity: edge.opacity, source: edge.source, target: edge.target })),
      nodes: nodeRects.map((node) => ({ key: node.key, opacity: node.opacity, hiddenInternal: node.hiddenInternal })),
    };
  });
}

async function measureRest(projectId) {
  await openVisual(projectId);
  return measureTopology();
}

if (BASELINE_MODE) {
  const baseline = { suite: "phase4_topology_baseline_v425", captured_at: new Date().toISOString(), targets: {}, errors };
  for (const [name, info] of Object.entries(projects)) {
    const metrics = await measureRest(info.project_id);
    baseline.targets[name] = { project_id: info.project_id, assets: info.assets, flows: info.flows, ...metrics };
    console.log("BASELINE", name, JSON.stringify({ wires: metrics.displayedWires, crossings: metrics.edgeCrossings, height: metrics.diagramHeight, nodes: metrics.nodeCount }));
  }
  baseline.zero_errors = errors.console.length === 0 && errors.page.length === 0 && errors.csp.length === 0 && errors.external.length === 0 && errors.failed.length === 0 && errors.bad.length === 0;
  fs.writeFileSync(BASELINE_PATH, JSON.stringify(baseline, null, 2));
  console.log("WROTE", BASELINE_PATH);
  await browser.close();
  process.exit(0);
}

const baseline = fs.existsSync(BASELINE_PATH) ? JSON.parse(fs.readFileSync(BASELINE_PATH, "utf8")) : { targets: {} };
const report = {
  suite: "phase4_topology_verify",
  captured_at: new Date().toISOString(),
  targets: {},
  table: [],
  assertions: {},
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

for (const [name, info] of Object.entries(projects)) {
  const metrics = await measureRest(info.project_id);
  const before = baseline.targets[name] || {};
  report.table.push({
    target: name,
    assets: info.assets,
    flows: info.flows,
    before_v425: {
      displayedWires: before.displayedWires ?? null,
      edgeCrossings: before.edgeCrossings ?? null,
      busFanout: before.busFanout ?? 0,
      busFanin: before.busFanin ?? 0,
      diagramHeight: before.diagramHeight ?? null,
    },
    after_v427: {
      displayedWires: metrics.displayedWires,
      edgeCrossings: metrics.edgeCrossings,
      diagramWidth: metrics.diagramWidth,
      diagramHeight: metrics.diagramHeight,
      layoutEngine: metrics.layoutEngine,
      elkMs: metrics.elkMs,
    },
  });
  report.targets[name] = { project_id: info.project_id, assets: info.assets, flows: info.flows, ...metrics };
  check(`${name}_zero_dangling_arrowheads`, metrics.danglingArrowheads.length === 0, metrics.danglingArrowheads);
  check(`${name}_zero_clipped_paths`, metrics.clippedPaths.length === 0, metrics.clippedPaths);
  check(`${name}_node_text_margin_ge_8`, metrics.textOverflow.length === 0, { violations: metrics.textOverflow, minTextMargin: metrics.minTextMargin });
  check(`${name}_halo_and_q_corners`, metrics.haloCount > 0 && metrics.qCornerPathCount > 0 && metrics.haloDarkChanged, {
    haloCount: metrics.haloCount,
    qCornerPathCount: metrics.qCornerPathCount,
    haloLight: metrics.haloLight,
    haloDark: metrics.haloDark,
  });
  check(`${name}_elk_routing`, metrics.layoutEngine === "elk" && metrics.elkMs > 0 && metrics.elkBundles === String(metrics.displayedWires) && metrics.displayedWires > 0 && metrics.qCornerPathCount > 0 && metrics.haloCount > 0 && metrics.haloDarkChanged, {
    layoutEngine: metrics.layoutEngine,
    elkMs: metrics.elkMs,
    elkBundles: metrics.elkBundles,
    displayedWires: metrics.displayedWires,
    qCornerPathCount: metrics.qCornerPathCount,
    haloCount: metrics.haloCount,
    haloDarkChanged: metrics.haloDarkChanged,
  });
  check(`${name}_hidden_internal_indicator`, metrics.hiddenIndicators.length > 0 && metrics.hiddenIndicators.every((item) => /^\+\d+ nội bộ$/.test(item.text) && item.title.includes("luồng nội bộ")), metrics.hiddenIndicators);
  console.log("AFTER", name, JSON.stringify({ wires: metrics.displayedWires, crossings: metrics.edgeCrossings, width: metrics.diagramWidth, height: metrics.diagramHeight, engine: metrics.layoutEngine, elkMs: metrics.elkMs, indicators: metrics.hiddenIndicators.length }));
}

// Callista default screenshot + pinned + all
await openVisual(projects.callista.project_id);
const callistaDefault = await measureTopology();
report.targets.callista_default = callistaDefault;
await page.screenshot({ path: path.join(SHOTS, "v426-callista-default.png") });
report.screenshots.push("v426-callista-default.png");

const pinTarget = callistaDefault.hiddenIndicators[0]?.node || callistaDefault.nodes.sort((a, b) => b.hiddenInternal - a.hiddenInternal)[0]?.key;
const beforePin = callistaDefault;
if (pinTarget) {
  await page.getByTestId(`topology-node-${pinTarget}`).click();
  const assetDialog = page.getByRole("dialog");
  if (await assetDialog.count()) {
    const closeButton = assetDialog.getByRole("button", { name: "Đóng" }).first();
    if (await closeButton.count()) await closeButton.click();
    await assetDialog.waitFor({ state: "detached", timeout: 10000 }).catch(() => {});
  }
  await page.mouse.move(12, 12);
  await page.waitForTimeout(220);
  const pinned = await page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="topology-canvas"]');
    const edges = Array.from(document.querySelectorAll('[data-testid^="topology-edge-path-"]')).map((pathEl) => {
      const group = pathEl.closest("[data-flow-key]");
      return {
        key: group?.getAttribute("data-bundle-key") || group?.getAttribute("data-flow-key") || "",
        opacity: Number(getComputedStyle(group).opacity),
        dimmedInternal: group?.getAttribute("data-dimmed-internal") === "true",
      };
    });
    const nodes = Array.from(document.querySelectorAll('button[data-testid^="topology-node-"]')).map((el) => ({
      key: el.getAttribute("data-testid").replace("topology-node-", ""),
      opacity: Number(getComputedStyle(el).opacity),
    }));
    const labels = Array.from(document.querySelectorAll('[data-testid^="topology-edge-label-"]')).map((el) => ({
      key: el.getAttribute("data-testid") || "",
      text: (el.textContent || "").trim(),
    }));
    return {
      pinnedNode: canvas.getAttribute("data-pinned-node") || "",
      edgeCount: edges.length,
      edges,
      nodes,
      labels,
      labelsVisible: canvas.getAttribute("data-labels-visible") || "",
    };
  });
  await page.screenshot({ path: path.join(SHOTS, "v426-callista-pinned.png") });
  report.screenshots.push("v426-callista-pinned.png");
  const backgroundEdges = pinned.edges.filter((edge) => edge.opacity < 1);
  const focusEdges = pinned.edges.filter((edge) => edge.opacity === 1);
  const backgroundNodes = pinned.nodes.filter((node) => node.opacity < 1);
  check("callista_click_to_pin_focus_persists", pinned.pinnedNode === pinTarget && focusEdges.length > 0 && backgroundEdges.length > 0 && backgroundEdges.every((edge) => edge.opacity <= 0.2) && backgroundNodes.every((node) => node.opacity <= 0.2), {
    pinTarget,
    pinnedNode: pinned.pinnedNode,
    focusEdges: focusEdges.length,
    backgroundEdges: backgroundEdges.length,
    maxBackgroundEdgeOpacity: backgroundEdges.length ? Math.max(...backgroundEdges.map((edge) => edge.opacity)) : null,
    maxBackgroundNodeOpacity: backgroundNodes.length ? Math.max(...backgroundNodes.map((node) => node.opacity)) : null,
  });
  check("callista_click_to_pin_reveals_hidden_internal_flows", pinned.edgeCount > beforePin.displayedWires && pinned.labels.length > 0 && pinned.labelsVisible === "true", {
    beforeEdges: beforePin.displayedWires,
    afterEdges: pinned.edgeCount,
    labels: pinned.labels.length,
    labelsVisible: pinned.labelsVisible,
  });
  await page.keyboard.press("Escape");
  await page.waitForTimeout(220);
  const afterEsc = await page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="topology-canvas"]');
    const edges = Array.from(document.querySelectorAll('[data-testid^="topology-edge-path-"]')).map((pathEl) => {
      const group = pathEl.closest("[data-flow-key]");
      return { opacity: Number(getComputedStyle(group).opacity) };
    });
    return {
      pinnedNode: canvas.getAttribute("data-pinned-node") || "",
      pinnedBundle: canvas.getAttribute("data-pinned-bundle") || "",
      edgeCount: edges.length,
      minOpacity: edges.length ? Math.min(...edges.map((edge) => edge.opacity)) : 1,
      maxOpacity: edges.length ? Math.max(...edges.map((edge) => edge.opacity)) : 1,
    };
  });
  check("callista_esc_resets_pin_clean", afterEsc.pinnedNode === "" && afterEsc.pinnedBundle === "" && afterEsc.edgeCount === beforePin.displayedWires && afterEsc.maxOpacity === 1, afterEsc);
} else {
  check("callista_click_to_pin_focus_persists", false, { error: "no pin target" });
  check("callista_click_to_pin_reveals_hidden_internal_flows", false, { error: "no pin target" });
  check("callista_esc_resets_pin_clean", false, { error: "no pin target" });
}

const beforeAllBundles = await page.getByTestId("topology-canvas").getAttribute("data-elk-bundles");
await page.getByTestId("topology-flow-filter").selectOption("all");
await page.waitForFunction(
  (previous) => {
    const canvas = document.querySelector('[data-testid="topology-canvas"]');
    if (!canvas) return false;
    if (canvas.getAttribute("data-layout-engine") !== "elk" || canvas.getAttribute("data-elk-loading") !== "false") return false;
    const bundles = canvas.getAttribute("data-elk-bundles") || "";
    return Boolean(bundles) && bundles !== previous;
  },
  beforeAllBundles,
  { timeout: 60000 },
);
await page.waitForTimeout(300);
await page.screenshot({ path: path.join(SHOTS, "v426-callista-all.png") });
report.screenshots.push("v426-callista-all.png");
const callistaAll = await measureTopology();
report.targets.callista_all = callistaAll;
check("callista_all_mode_shows_more_connections", callistaAll.displayedWires >= callistaDefault.displayedWires, {
  defaultWires: callistaDefault.displayedWires,
  allWires: callistaAll.displayedWires,
});

await openVisual(projects.nodes60.project_id);
const nodes60 = await measureTopology();
report.targets.nodes60_after = nodes60;
await page.screenshot({ path: path.join(SHOTS, "v426-60-nodes.png") });
report.screenshots.push("v426-60-nodes.png");
const appSub = nodes60.zoneSubColumns.find((zone) => zone.zone === "APP");
check("nodes60_three_subcolumns", Boolean(appSub && appSub.distinctNodeX >= 3), appSub);
check("nodes60_elk_sub_layers", nodes60.layoutEngine === "elk" && nodes60.elkMs > 0 && Boolean(appSub && appSub.distinctNodeX >= 3) && nodes60.diagramHeight < 2500, {
  layoutEngine: nodes60.layoutEngine,
  elkMs: nodes60.elkMs,
  appSub,
  diagramHeight: nodes60.diagramHeight,
});

const csp = await page.evaluate(() => window.__csp || []);
errors.csp = csp;
report.zero_errors = errors.console.length === 0 && errors.page.length === 0 && errors.csp.length === 0 && errors.external.length === 0 && errors.failed.length === 0 && errors.bad.length === 0;
report.all_pass = report.zero_errors && checks.every((item) => item.pass);
report.checks = checks;
fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2));
console.log("PHASE4_TOPOLOGY_DONE", JSON.stringify({ all_pass: report.all_pass, zero_errors: report.zero_errors, checks: checks.map((item) => [item.name, item.pass]) }));
await browser.close();
if (!report.all_pass) process.exitCode = 1;
