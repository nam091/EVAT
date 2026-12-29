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

const suite5 = JSON.parse(fs.readFileSync(path.join(ROOT, "benchmarks/reports/suite_5_synthetic_200_metamorphic.json"), "utf8"));
const suite3 = JSON.parse(fs.readFileSync(path.join(ROOT, "benchmarks/reports/suite_3_microsecend_dfd.json"), "utf8"));
const targets = [];
for (const item of suite5.ui_projects || []) {
  if (item.nodes === 60 || item.nodes === 100) {
    targets.push({ name: `synthetic-${item.nodes}`, nodes: item.nodes, flows: item.flows, project_id: item.project_id, screenshot: `phase2-${item.nodes}-nodes.png` });
  }
}
const complex = (suite3.screenshots_projects || []).find((item) => item.name.includes("callistaenterprise")) || (suite3.screenshots_projects || [])[0];
if (complex) {
  targets.push({ name: "microsecend-complex", nodes: complex.assets, flows: complex.flows, project_id: complex.project_id, screenshot: "phase2-microsecend-complex.png" });
}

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
for (const target of targets) {
  const entry = { ...target, checks: {} };
  await page.goto(BASE + "/#/projects/" + target.project_id + "/diagram");
  await page.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 120000 });
  await page.getByTestId("mode-visual").click();
  await page.getByTestId("topology-canvas").waitFor({ timeout: 60000 });
  await page.waitForSelector('button[data-testid^="topology-node-"]', { timeout: 60000 });
  await page.waitForTimeout(600);
  entry.checks.labels_hidden_by_default = await page.evaluate(() => ({
    labels: document.querySelectorAll('[data-testid^="topology-edge-label-"]').length,
    visible: document.querySelector('[data-testid="topology-canvas"]')?.getAttribute("data-labels-visible"),
  }));
  await page.getByTestId("topology-more-menu").click();
  await page.getByTestId("topology-toggle-labels").click();
  await page.waitForTimeout(500);
  entry.checks.labels_after_toggle = await page.evaluate(() => ({
    labels: document.querySelectorAll('[data-testid^="topology-edge-label-"]').length,
    visible: document.querySelector('[data-testid="topology-canvas"]')?.getAttribute("data-labels-visible"),
  }));

  entry.checks.geometry = await page.evaluate(() => {
    const overlaps = (a, b, tol = 0.5) => a.left < b.right - tol && a.right > b.left + tol && a.top < b.bottom - tol && a.bottom > b.top + tol;
    const nodeRects = new Map();
    for (const el of document.querySelectorAll('button[data-testid^="topology-node-"]')) {
      const key = (el.getAttribute("data-testid") || "").replace(/^topology-node-/, "");
      nodeRects.set(key, el.getBoundingClientRect());
    }
    const zoneRects = Array.from(document.querySelectorAll('[data-testid^="topology-zone-"]')).map((el) => ({ key: el.getAttribute("data-testid"), rect: el.getBoundingClientRect() }));
    const paths = Array.from(document.querySelectorAll('[data-testid^="topology-edge-path-"]'));
    const endpointRows = [];
    let dangling = 0;
    for (const pathEl of paths) {
      const flowKey = (pathEl.getAttribute("data-testid") || "").replace(/^topology-edge-path-/, "");
      const arrow = flowKey.indexOf("->");
      const rest = arrow >= 0 ? flowKey.slice(arrow + 2) : flowKey;
      const colon = rest.lastIndexOf(":");
      const targetKey = colon >= 0 ? rest.slice(0, colon) : rest;
      const targetRect = nodeRects.get(targetKey);
      const marker = pathEl.getAttribute("marker-end") || "";
      let endpoint = null;
      let distance = null;
      let inside = false;
      if (targetRect && typeof pathEl.getTotalLength === "function") {
        const p = pathEl.getPointAtLength(pathEl.getTotalLength());
        const ctm = pathEl.getScreenCTM();
        if (ctm) {
          const screen = new DOMPoint(p.x, p.y).matrixTransform(ctm);
          endpoint = { x: screen.x, y: screen.y };
          const dx = Math.min(Math.abs(screen.x - targetRect.left), Math.abs(screen.x - targetRect.right));
          const dy = Math.min(Math.abs(screen.y - targetRect.top), Math.abs(screen.y - targetRect.bottom));
          inside = screen.x >= targetRect.left - 2.5 && screen.x <= targetRect.right + 2.5 && screen.y >= targetRect.top - 2.5 && screen.y <= targetRect.bottom + 2.5;
          distance = Math.min(dx, dy);
        }
      }
      const ok = Boolean(marker) && endpoint !== null && inside && distance !== null && distance <= 2.1;
      if (!ok) dangling += 1;
      endpointRows.push({ flowKey, targetKey, marker: Boolean(marker), endpoint, distance: distance === null ? null : Math.round(distance * 100) / 100, inside, ok });
    }

    const overhead = [];
    const corridorEdges = Array.from(document.querySelectorAll('[data-testid^="topology-edge-"][data-edge-kind="corridor"]'));
    for (const edge of corridorEdges) {
      const flowKey = edge.getAttribute("data-flow-key") || "";
      const label = document.querySelector(`[data-testid="topology-edge-label-${flowKey}"]`);
      if (!label) continue;
      const pill = label.querySelector("rect");
      const risk = label.querySelector('[data-testid^="topology-edge-risk-"] rect');
      if (pill) overhead.push({ flowKey, kind: "label", rect: pill.getBoundingClientRect() });
      if (risk) overhead.push({ flowKey, kind: "badge", rect: risk.getBoundingClientRect() });
    }
    let overheadOverlap = 0;
    const overheadOverlapPairs = [];
    for (let i = 0; i < overhead.length; i += 1) {
      for (let j = i + 1; j < overhead.length; j += 1) {
        if (overlaps(overhead[i].rect, overhead[j].rect)) {
          overheadOverlap += 1;
          overheadOverlapPairs.push([`${overhead[i].flowKey}:${overhead[i].kind}`, `${overhead[j].flowKey}:${overhead[j].kind}`]);
        }
      }
    }
    let overheadBoxOverlap = 0;
    for (const item of overhead) {
      for (const rect of nodeRects.values()) if (overlaps(item.rect, rect)) overheadBoxOverlap += 1;
      for (const zone of zoneRects) if (overlaps(item.rect, zone.rect)) overheadBoxOverlap += 1;
    }
    const badges = overhead.filter((item) => item.kind === "badge");
    let badgeRowViolations = 0;
    const badgeRows = [];
    for (const badge of badges) {
      const pill = overhead.find((item) => item.flowKey === badge.flowKey && item.kind === "label");
      if (!pill) { badgeRowViolations += 1; badgeRows.push({ flowKey: badge.flowKey, missingPill: true }); continue; }
      const cyBadge = (badge.rect.top + badge.rect.bottom) / 2;
      const cyPill = (pill.rect.top + pill.rect.bottom) / 2;
      const gap = Math.max(badge.rect.left - pill.rect.right, pill.rect.left - badge.rect.right);
      const row = { flowKey: badge.flowKey, cyBadge, cyPill, gap, badge: badge.rect, pill: pill.rect };
      if (Math.abs(cyBadge - cyPill) > 1.5 || gap < 1.5) { badgeRowViolations += 1; badgeRows.push(row); }
    }
    return {
      pathCount: paths.length,
      dangling,
      endpointMaxDistance: endpointRows.reduce((max, row) => Math.max(max, row.distance ?? 999), 0),
      endpointFailures: endpointRows.filter((row) => !row.ok).slice(0, 10),
      corridorCount: corridorEdges.length,
      overheadRectCount: overhead.length,
      overheadOverlap,
      overheadOverlapPairs: overheadOverlapPairs.slice(0, 10),
      overheadBoxOverlap,
      badgeCount: badges.length,
      badgeRowViolations,
      badgeRows: badgeRows.slice(0, 5),
    };
  });
  await page.screenshot({ path: path.join(SHOTS, target.screenshot) });
  entry.checks.pass =
    entry.checks.labels_hidden_by_default.labels === 0 &&
    entry.checks.labels_after_toggle.labels > 0 &&
    entry.checks.geometry.pathCount > 0 &&
    entry.checks.geometry.dangling === 0 &&
    entry.checks.geometry.overheadOverlap === 0 &&
    entry.checks.geometry.overheadBoxOverlap === 0 &&
    entry.checks.geometry.badgeRowViolations === 0;
  results.push(entry);
  console.log("PHASE2_UI", target.name, JSON.stringify(entry.checks));
}
const csp = await page.evaluate(() => window.__csp || []);
errors.csp = csp;
const zeroErrors = errors.console.length === 0 && errors.page.length === 0 && errors.csp.length === 0 && errors.external.length === 0 && errors.failed.length === 0 && errors.bad.length === 0;
const report = { suite: "phase2_ui", targets: results, errors, zero_errors: zeroErrors, all_pass: zeroErrors && results.every((item) => item.checks.pass) };
fs.writeFileSync(path.join(ROOT, "benchmarks/reports/phase2_ui_verify.json"), JSON.stringify(report, null, 2));
console.log("PHASE2_UI_DONE", JSON.stringify({ all_pass: report.all_pass, zero_errors: zeroErrors, errors }));
await browser.close();
if (!report.all_pass) process.exitCode = 1;
