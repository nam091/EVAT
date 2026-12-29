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
const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "benchmarks/reports/phase3_projects.json"), "utf8"));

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

async function openProject(projectId) {
  await page.goto(BASE + "/#/projects/" + projectId + "/diagram");
  await page.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 120000 });
}

async function drawioCellCounts() {
  const frame = page.frames().find((item) => item.url().includes("/drawio/"));
  if (!frame) return { error: "drawio frame missing" };
  return frame.evaluate(() => {
    const cells = Array.from(document.querySelectorAll(".geDiagramContainer svg g")).filter((group) => {
      const child = group.firstElementChild;
      return child && (child.getAttribute("pointer-events") === "all" || child.getAttribute("pointer-events") === "stroke");
    });
    const shapes = cells.filter((group) => group.firstElementChild.getAttribute("pointer-events") === "all");
    const assetCells = shapes.filter((group) => group.firstElementChild.getAttribute("fill") === "#ffffff");
    const zoneCells = shapes.filter((group) => group.firstElementChild.getAttribute("fill") === "#f8fafc");
    const edgeCells = cells.filter((group) => group.firstElementChild.getAttribute("pointer-events") === "stroke");
    return {
      total: cells.length,
      shapes: shapes.length,
      assetCells: assetCells.length,
      zoneCells: zoneCells.length,
      edgeCells: edgeCells.length,
      svgCount: document.querySelectorAll("svg").length,
    };
  });
}

async function waitDrawioReady() {
  await page.waitForSelector('[data-testid="drawio-frame"][data-ready="true"]', { timeout: 180000 });
  await page.waitForTimeout(1800);
}

async function waitForElk(previousBundles = null) {
  await page.waitForFunction(
    (previous) => {
      const canvas = document.querySelector('[data-testid="topology-canvas"]');
      if (!canvas) return false;
      if (canvas.getAttribute("data-layout-engine") !== "elk" || canvas.getAttribute("data-elk-loading") !== "false") return false;
      const bundles = canvas.getAttribute("data-elk-bundles") || "";
      if (!bundles) return false;
      if (previous !== null && bundles === previous) return false;
      return true;
    },
    previousBundles,
    { timeout: 60000 },
  );
  await page.waitForTimeout(250);
}

const report = { suite: "phase3_ui", targets: {}, errors, all_pass: false };

// (1) Vẽ sơ đồ sau khi nạp architecture.yaml — kiểm tra cell thật trong Draw.io iframe, kể cả sau reload.
await openProject(manifest.yaml.project_id);
await waitDrawioReady();
const yamlFirst = await drawioCellCounts();
await page.reload({ waitUntil: "domcontentloaded" });
await page.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 120000 });
await waitDrawioReady();
const yamlReload = await drawioCellCounts();
await page.screenshot({ path: path.join(SHOTS, "phase3-yaml-draw.png") });
report.targets.yaml_draw = {
  project_id: manifest.yaml.project_id,
  expected_assets: manifest.yaml.assets,
  expected_flows: manifest.yaml.flows,
  first_load: yamlFirst,
  after_reload: yamlReload,
  pass:
    yamlFirst.assetCells === manifest.yaml.assets &&
    yamlFirst.zoneCells === 4 &&
    yamlFirst.edgeCells === manifest.yaml.flows &&
    yamlReload.assetCells === manifest.yaml.assets &&
    yamlReload.zoneCells === 4 &&
    yamlReload.edgeCells === manifest.yaml.flows,
};

// (2) microsecend-callistaenterprise: không tràn chữ, không cắt mép trái.
await openProject(manifest.callista.project_id);
await page.getByTestId("mode-visual").click();
await page.getByTestId("topology-canvas").waitFor({ timeout: 60000 });
await page.waitForSelector('button[data-testid^="topology-node-"]', { timeout: 60000 });
await waitForElk();
const callistaDefaultFilter = await page.getByTestId("topology-flow-filter").inputValue();
const callistaBeforeBundles = await page.getByTestId("topology-canvas").getAttribute("data-elk-bundles");
await page.getByTestId("topology-flow-filter").selectOption("all");
await waitForElk(callistaBeforeBundles);
await page.getByTestId("topology-more-menu").click();
await page.getByTestId("topology-toggle-labels").click();
await page.waitForTimeout(700);
const callista = await page.evaluate(() => {
  const canvas = document.querySelector('[data-testid="topology-canvas"]').getBoundingClientRect();
  const nodes = Array.from(document.querySelectorAll('button[data-testid^="topology-node-"]'));
  const textViolations = [];
  for (const el of nodes) {
    const key = el.getAttribute("data-testid").replace("topology-node-", "");
    const shape = el.getBoundingClientRect();
    const textEl = el.querySelector(`[data-testid="topology-node-key-${key}"]`);
    if (!textEl) continue;
    const text = textEl.getBoundingClientRect();
    const scale = shape.width / (Number.parseFloat(el.style.width) || shape.width);
    const leftMargin = (text.left - shape.left) / scale;
    const rightMargin = (shape.right - text.right) / scale;
    if (leftMargin < 8 || rightMargin < 8) {
      textViolations.push({
        key,
        leftMargin: Math.round(leftMargin * 10) / 10,
        rightMargin: Math.round(rightMargin * 10) / 10,
      });
    }
  }
  const rec = document.querySelector('[data-testid="topology-node-recommendation-service"]');
  const recKey = document.querySelector('[data-testid="topology-node-key-recommendation-service"]');
  const recShape = rec?.getBoundingClientRect();
  const recText = recKey?.getBoundingClientRect();
  const recScale = recShape ? recShape.width / Math.max(1, Number.parseFloat(rec?.style.width) || recShape.width) : 1;
  const paths = Array.from(document.querySelectorAll('[data-testid^="topology-edge-path-"]'));
  let pathMinX = Infinity;
  let pathMaxX = -Infinity;
  let clippedPaths = 0;
  for (const pathEl of paths) {
    const d = pathEl.getAttribute("d") || "";
    for (const match of d.matchAll(/[ML] ([-\d.]+) ([-\d.]+)/g)) {
      const x = Number(match[1]);
      pathMinX = Math.min(pathMinX, x);
      pathMaxX = Math.max(pathMaxX, x);
    }
    const rect = pathEl.getBoundingClientRect();
    if (rect.left < canvas.left - 1 || rect.right > canvas.right + 1) clippedPaths += 1;
  }
  const labels = Array.from(document.querySelectorAll('[data-testid^="topology-edge-label-"]'));
  const clippedLabels = labels.filter((el) => {
    const rect = el.getBoundingClientRect();
    return rect.left < canvas.left - 1 || rect.right > canvas.right + 1;
  }).length;
  const canvasEl = document.querySelector('[data-testid="topology-canvas"]');
  return {
    canvas: { left: canvas.left, right: canvas.right },
    zoom: document.querySelector('[data-testid="topology-zoom-label"]')?.textContent || "",
    layoutEngine: canvasEl?.getAttribute("data-layout-engine") || "",
    elkMs: Number(canvasEl?.getAttribute("data-elk-ms") || 0),
    elkBundles: canvasEl?.getAttribute("data-elk-bundles") || "",
    nodeCount: nodes.length,
    labelCount: labels.length,
    textViolations,
    recommendation: {
      textContent: recKey?.textContent || "",
      lines: recKey?.querySelectorAll("span").length || 0,
      shapeWidth: recShape ? Math.round(recShape.width * 10) / 10 : null,
      textWidth: recText ? Math.round(recText.width * 10) / 10 : null,
      leftMargin: recShape && recText ? Math.round(((recText.left - recShape.left) / recScale) * 10) / 10 : null,
      rightMargin: recShape && recText ? Math.round(((recShape.right - recText.right) / recScale) * 10) / 10 : null,
    },
    pathMinX,
    pathMaxX,
    clippedPaths,
    clippedLabels,
  };
});
await page.screenshot({ path: path.join(SHOTS, "phase3-callistaenterprise.png") });
report.targets.callistaenterprise = {
  project_id: manifest.callista.project_id,
  default_filter: callistaDefaultFilter,
  ...callista,
  pass:
    callistaDefaultFilter === "risk" &&
    callista.layoutEngine === "elk" &&
    callista.elkMs > 0 &&
    callista.elkBundles === String(manifest.callista.flows) &&
    callista.nodeCount === manifest.callista.assets &&
    callista.labelCount === manifest.callista.flows &&
    callista.textViolations.length === 0 &&
    callista.recommendation.textContent === "recommendation-service" &&
    callista.recommendation.lines === 2 &&
    callista.recommendation.leftMargin >= 8 &&
    callista.recommendation.rightMargin >= 8 &&
    callista.pathMinX >= 0 &&
    callista.clippedPaths === 0 &&
    callista.clippedLabels === 0,
};

// (3) 60 nodes: fan-out > 6 dùng shared trunk, không còn khối mũi tên xanh đặc ở mép DMZ.
await openProject(manifest.nodes60.project_id);
await page.getByTestId("mode-visual").click();
await page.getByTestId("topology-canvas").waitFor({ timeout: 60000 });
await page.waitForSelector('button[data-testid^="topology-node-"]', { timeout: 60000 });
await waitForElk();
const nodes60DefaultFilter = await page.getByTestId("topology-flow-filter").inputValue();
const nodes60BeforeBundles = await page.getByTestId("topology-canvas").getAttribute("data-elk-bundles");
await page.getByTestId("topology-flow-filter").selectOption("all");
await waitForElk(nodes60BeforeBundles);
await page.waitForTimeout(500);
const nodes60 = await page.evaluate(() => {
  const canvas = document.querySelector('[data-testid="topology-canvas"]').getBoundingClientRect();
  const nodes = Array.from(document.querySelectorAll('button[data-testid^="topology-node-"]'));
  const textViolations = [];
  for (const el of nodes) {
    const key = el.getAttribute("data-testid").replace("topology-node-", "");
    const shape = el.getBoundingClientRect();
    const textEl = el.querySelector(`[data-testid="topology-node-key-${key}"]`);
    if (!textEl) continue;
    const text = textEl.getBoundingClientRect();
    const scale = shape.width / (Number.parseFloat(el.style.width) || shape.width);
    const leftMargin = (text.left - shape.left) / scale;
    const rightMargin = (shape.right - text.right) / scale;
    if (leftMargin < 8 || rightMargin < 8) textViolations.push(key);
  }
  const paths = Array.from(document.querySelectorAll('[data-testid^="topology-edge-path-"]'));
  let pathMinX = Infinity;
  let clippedPaths = 0;
  for (const pathEl of paths) {
    const d = pathEl.getAttribute("d") || "";
    for (const match of d.matchAll(/[ML] ([-\d.]+) ([-\d.]+)/g)) pathMinX = Math.min(pathMinX, Number(match[1]));
    const rect = pathEl.getBoundingClientRect();
    if (rect.left < canvas.left - 1 || rect.right > canvas.right + 1) clippedPaths += 1;
  }
  const canvasEl = document.querySelector('[data-testid="topology-canvas"]');
  return {
    zoom: document.querySelector('[data-testid="topology-zoom-label"]')?.textContent || "",
    layoutEngine: canvasEl?.getAttribute("data-layout-engine") || "",
    elkMs: Number(canvasEl?.getAttribute("data-elk-ms") || 0),
    elkBundles: canvasEl?.getAttribute("data-elk-bundles") || "",
    nodeCount: nodes.length,
    pathCount: paths.length,
    labelsDefault: document.querySelectorAll('[data-testid^="topology-edge-label-"]').length,
    textViolations,
    pathMinX,
    clippedPaths,
  };
});
await page.screenshot({ path: path.join(SHOTS, "phase3-60-nodes.png") });
report.targets.nodes60 = {
  project_id: manifest.nodes60.project_id,
  default_filter: nodes60DefaultFilter,
  ...nodes60,
  pass:
    nodes60DefaultFilter === "risk" &&
    nodes60.layoutEngine === "elk" &&
    nodes60.elkMs > 0 &&
    nodes60.elkBundles === String(manifest.nodes60.flows - 1) &&
    nodes60.nodeCount === manifest.nodes60.assets &&
    nodes60.pathCount === manifest.nodes60.flows - 1 &&
    nodes60.labelsDefault === 0 &&
    nodes60.textViolations.length === 0 &&
    nodes60.pathMinX >= 0 &&
    nodes60.clippedPaths === 0,
};

const csp = await page.evaluate(() => window.__csp || []);
errors.csp = csp;
const zeroErrors = errors.console.length === 0 && errors.page.length === 0 && errors.csp.length === 0 && errors.external.length === 0 && errors.failed.length === 0 && errors.bad.length === 0;
report.zero_errors = zeroErrors;
report.all_pass = zeroErrors && Object.values(report.targets).every((target) => target.pass);
fs.writeFileSync(path.join(ROOT, "benchmarks/reports/phase3_ui_verify.json"), JSON.stringify(report, null, 2));
console.log("PHASE3_UI_DONE", JSON.stringify({ all_pass: report.all_pass, zero_errors: zeroErrors, targets: Object.fromEntries(Object.entries(report.targets).map(([key, value]) => [key, value.pass])) }));
await browser.close();
if (!report.all_pass) process.exitCode = 1;
