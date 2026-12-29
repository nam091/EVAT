import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
const require = createRequire(process.env.PW_REQUIRE_BASE || "/tmp/pw/node_modules/");
const { chromium } = require("playwright");
const BASE = "http://localhost:18080";
const ROOT = process.cwd();
const report = JSON.parse(fs.readFileSync(path.join(ROOT, "benchmarks/reports/suite_5_synthetic_200_metamorphic.json"), "utf8"));
const SHOTS = path.join(ROOT, "benchmarks/screenshots");
fs.mkdirSync(SHOTS, { recursive: true });
const CHROME_PATH = process.env.CHROME_PATH || path.join(os.homedir(), ".cache/ms-playwright/chromium-1260/chrome-linux64/chrome");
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
const results = [];
for (const item of report.ui_projects) {
  const entry = { index: item.index, nodes: item.nodes, project_id: item.project_id, flows: item.flows };
  const t0 = Date.now();
  await page.goto(BASE + "/#/projects/" + item.project_id + "/diagram");
  await page.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 120000 });
  await page.waitForSelector('[data-testid="drawio-frame"][data-ready="true"]', { timeout: 180000 });
  entry.draw_ready_ms = Date.now() - t0;
  await page.waitForTimeout(800);
  await page.getByTestId("diagram-focus-quick").click();
  await page.getByTestId("focus-exit").waitFor({ timeout: 30000 });
  await page.waitForTimeout(1000);
  entry.focus_frame = await page.evaluate(() => {
    const frame = document.querySelector('[data-testid="drawio-frame"]');
    const r = frame?.getBoundingClientRect();
    return r ? { width: Math.round(r.width), height: Math.round(r.height) } : null;
  });
  await page.screenshot({ path: path.join(SHOTS, `ui-${item.nodes}-draw.png`) });
  await page.getByTestId("focus-exit").click();
  await page.waitForTimeout(500);
  const tVis = Date.now();
  await page.getByTestId("mode-visual").click();
  await page.getByTestId("topology-canvas").waitFor({ timeout: 60000 });
  await page.waitForSelector('button[data-testid^="topology-node-"]', { timeout: 60000 });
  await page.waitForTimeout(800);
  entry.visual_render_ms = Date.now() - tVis;
  entry.visual = await page.evaluate(() => {
    const overlaps = (a, b, tol = 0.5) => a.left < b.right - tol && a.right > b.left + tol && a.top < b.bottom - tol && a.bottom > b.top + tol;
    const nodes = Array.from(document.querySelectorAll('button[data-testid^="topology-node-"]')).map((el) => ({ key: el.getAttribute("data-testid"), rect: el.getBoundingClientRect() }));
    const labels = Array.from(document.querySelectorAll('[data-testid^="topology-edge-label-"]')).map((el) => ({ key: el.getAttribute("data-testid"), rect: el.getBoundingClientRect() }));
    const zones = Array.from(document.querySelectorAll('[data-testid^="topology-zone-"]')).map((el) => ({ key: el.getAttribute("data-testid"), rect: el.getBoundingClientRect() }));
    let nodeNode = 0, labelNode = 0, labelLabel = 0, labelZone = 0;
    for (let i = 0; i < nodes.length; i += 1) for (let j = i + 1; j < nodes.length; j += 1) if (overlaps(nodes[i].rect, nodes[j].rect)) nodeNode += 1;
    for (const l of labels) for (const n of nodes) if (overlaps(l.rect, n.rect)) labelNode += 1;
    for (let i = 0; i < labels.length; i += 1) for (let j = i + 1; j < labels.length; j += 1) if (overlaps(labels[i].rect, labels[j].rect)) labelLabel += 1;
    for (const l of labels) for (const z of zones) if (overlaps(l.rect, z.rect)) labelZone += 1;
    const pairs = (nodes.length * (nodes.length - 1)) / 2 + labels.length * nodes.length + (labels.length * (labels.length - 1)) / 2 + labels.length * zones.length;
    const overlapPairs = nodeNode + labelNode + labelLabel + labelZone;
    return {
      nodeCount: nodes.length, labelCount: labels.length, zoneCount: zones.length,
      nodeNode, labelNode, labelLabel, labelZone, overlapPairs, pairs,
      overlapRatio: pairs ? Math.round((overlapPairs / pairs) * 10000) / 10000 : 0,
      zoom: document.querySelector('[data-testid="topology-zoom-label"]')?.textContent || "",
    };
  });
  await page.screenshot({ path: path.join(SHOTS, `ui-${item.nodes}-topology.png`) });
  results.push(entry);
  console.log("ui", item.nodes, "draw", entry.draw_ready_ms, "visual", entry.visual_render_ms, entry.visual);
}
const csp = await page.evaluate(() => window.__csp || []);
errors.csp = csp;
const out = { suite: 5, ui: results, errors, zero_errors: errors.console.length === 0 && errors.page.length === 0 && errors.csp.length === 0 && errors.external.length === 0 && errors.failed.length === 0 && errors.bad.length === 0 };
fs.writeFileSync(path.join(ROOT, "benchmarks/reports/suite_5_ui.json"), JSON.stringify(out, null, 2));
console.log("UI_DONE", JSON.stringify({ zero_errors: out.zero_errors, errors }));
await browser.close();
