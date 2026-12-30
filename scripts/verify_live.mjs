import { chromium } from "playwright";
import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync, existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BASE = process.env.EVAT_BASE_URL || "http://127.0.0.1:8091";
const SHOT_DIR = process.env.EVAT_SHOT_DIR || path.join(os.homedir(), ".capy/work/evat-shots-v22");
const EVIDENCE_DIR = process.env.EVAT_EVIDENCE_DIR || path.join(os.homedir(), ".capy/work/evat-evidences");
const HEADLESS = process.env.EVAT_HEADED !== "1";
mkdirSync(SHOT_DIR, { recursive: true });

const SAMPLES = {
  nessus: path.join(ROOT, "samples/nessus/scan.nessus"),
  k8s: path.join(ROOT, "samples/k8s/live_snapshot.json"),
  network: path.join(ROOT, "samples/network/enterprise-network.yaml"),
  fortigate: path.join(ROOT, "samples/network/fortigate.conf"),
  ad: path.join(ROOT, "samples/ad/bloodhound.json"),
  hostAudit: path.join(ROOT, "samples/host_audit/hardeningkitty.json"),
  evidence: path.join(ROOT, "samples/evidence/poc-sample.png"),
  knowledge: path.join(ROOT, "samples/knowledge/cve_cwe_sample.json"),
  architecture: path.join(ROOT, "backend/app/knowledge/evat-arch-v1.sample.yaml"),
};

const issues = { console: [], pageErrors: [], badResponses: [], externalRequests: [], requestFailures: [] };
const workerUrls = [];
const results = [];
const steps = [];
let shotIndex = 0;

function assert(condition, message) {
  if (!condition) throw new Error(`ASSERT: ${message}`);
}
function record(name, ok, detail = "") {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
  if (!ok) throw new Error(`Check failed: ${name} ${detail}`);
}
function note(text) {
  steps.push(text);
  console.log(`\n== ${text}`);
}
function evidenceFiles() {
  try {
    return readdirSync(EVIDENCE_DIR).filter((name) => !name.startsWith(".")).sort();
  } catch {
    return [];
  }
}

async function clearToasts(page) {
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const buttons = page.locator('[data-testid="evat-toast"] button[aria-label="Đóng thông báo"]');
    const count = await buttons.count();
    if (count === 0) break;
    try {
      await buttons.last().click({ timeout: 800 });
    } catch {
      // ignore transient closing toast
    }
    await page.waitForTimeout(260);
  }
  await page.waitForTimeout(180);
}

function attach(page, label) {
  page.on("console", (msg) => {
    if (msg.type() === "error") issues.console.push(`[${label}] ${msg.text()}`);
  });
  page.on("pageerror", (err) => issues.pageErrors.push(`[${label}] ${err.message}`));
  page.on("request", (req) => {
    const url = req.url();
    if (url.startsWith("data:") || url.startsWith("blob:")) return;
    try {
      const host = new URL(url).hostname;
      if (!["127.0.0.1", "localhost"].includes(host)) issues.externalRequests.push(`[${label}] ${url}`);
    } catch {
      // ignore
    }
  });
  page.on("requestfailed", (req) => {
    issues.requestFailures.push(`[${label}] ${req.method()} ${req.url()} — ${req.failure()?.errorText || "failed"}`);
  });
  page.on("response", (res) => {
    if (res.status() >= 400) issues.badResponses.push(`[${label}] ${res.status()} ${res.request().method()} ${res.url()}`);
  });
  page.on("worker", (worker) => workerUrls.push(worker.url()));
}

async function shot(page, name) {
  shotIndex += 1;
  const filename = `${String(shotIndex).padStart(2, "0")}-${name}.png`;
  const target = path.join(SHOT_DIR, filename);
  await page.screenshot({ path: target, fullPage: false });
  return target;
}

async function api(token, apiPath, { method = "GET", body, expectStatus = 200 } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(`${BASE}/api/v1${apiPath}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await response.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = text;
  }
  if (response.status !== expectStatus) {
    throw new Error(`API ${method} ${apiPath}: expected ${expectStatus}, got ${response.status} — ${text.slice(0, 240)}`);
  }
  return data;
}

async function tokenOf(page) {
  return page.evaluate(() => localStorage.getItem("evat_token"));
}

async function login(page, username) {
  await page.goto(`${BASE}/#/login`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("#login-username", { timeout: 15000 });
  await page.click(`[data-testid="demo-account-${username}"]`);
  const filled = await page.inputValue("#login-username");
  assert(filled === username, `demo chip did not fill username for ${username}`);
  await page.click('button[type="submit"]');
  if (username === "admin") {
    await page.waitForSelector('[data-testid="admin-users-table"]', { timeout: 15000 });
  } else {
    await page.waitForSelector('[data-testid="project-list"]', { timeout: 15000 });
  }
}

async function logout(page) {
  await page.click('[data-testid="logout-button"]');
  await page.waitForSelector("#login-username", { timeout: 10000 });
}

async function waitDiagramReady(page, { minNodes = 1 } = {}) {
  await page.waitForSelector('[data-testid="evat-canvas"]', { timeout: 25000 });
  await page.waitForFunction((min) => document.querySelectorAll("[data-node-id]").length >= min, minNodes, { timeout: 25000 });
  await page.waitForFunction(() => !document.body.innerText.includes("Đang cập nhật sơ đồ"), null, { timeout: 20000 });
  await page.waitForTimeout(450);
}

async function geometryCheck(page, label, { minZoom = 0.65, minNodes = 1, expectNodes = null, expectEdges = null } = {}) {
  await waitDiagramReady(page, { minNodes });
  const report = await page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    if (!canvas) return { error: "canvas missing" };
    const canvasRect = canvas.getBoundingClientRect();
    const zoom = parseFloat(canvas.getAttribute("data-zoom") || "0");
    const panX = parseFloat(canvas.getAttribute("data-pan-x") || "0");
    const panY = parseFloat(canvas.getAttribute("data-pan-y") || "0");
    const zoomText = (document.querySelector('[data-testid="evat-zoom-value"]')?.textContent || "").trim();
    const nodeEls = Array.from(document.querySelectorAll("[data-node-id]"));
    const labelEls = Array.from(document.querySelectorAll("[data-label-for]"));
    const edgeEls = Array.from(document.querySelectorAll("path[data-edge-id]"));
    const frameEls = Array.from(document.querySelectorAll("[data-frame]"));
    const nodes = nodeEls.map((el) => {
      const mainRect = el.querySelector(":scope > rect");
      const r = (mainRect || el).getBoundingClientRect();
      return {
        id: el.getAttribute("data-node-id"),
        label: el.getAttribute("data-node-label") || "",
        x: Number(el.getAttribute("data-x")),
        y: Number(el.getAttribute("data-y")),
        w: Number(el.getAttribute("data-w")),
        h: Number(el.getAttribute("data-h")),
        rect: { left: r.left, top: r.top, right: r.right, bottom: r.bottom },
        el,
      };
    });
    const nodeMap = new Map(nodes.map((n) => [n.id, n]));
    const overlap = (a, b, tol = 0.5) => a.left < b.right - tol && a.right > b.left + tol && a.top < b.bottom - tol && a.bottom > b.top + tol;
    const rectOverlapWorld = (a, b, tol = 0) => a.x < b.x + b.w - tol && a.x + a.w > b.x + tol && a.y < b.y + b.h - tol && a.y + a.h > b.y + tol;
    const report = {
      zoom,
      zoomText,
      nodeCount: nodes.length,
      edgeCount: edgeEls.length,
      labelCount: labelEls.length,
      frameCount: frameEls.length,
      dangling: 0,
      shortStems: 0,
      edgeNode: 0,
      clippedPaths: 0,
      clippedNodesViewport: 0,
      textOverflow: 0,
      nodeTextTruncated: 0,
      labelNodeOverlap: 0,
      labelLabelOverlap: 0,
      labelBoundaryBorderOverlap: 0,
      headerBadgeOverlap: 0,
      frameMinWidthViolations: 0,
      labelsAboveNodes: false,
      details: [],
    };
    const push = (kind, msg) => {
      if (report.details.length < 30) report.details.push(`${kind}: ${msg}`);
    };
    const frames = frameEls.map((g) => {
      const rects = g.querySelectorAll(":scope > rect");
      const texts = g.querySelectorAll(":scope > text");
      const frameRect = rects[0];
      const badgeRect = rects[1];
      const titleText = texts[0];
      const badgeText = texts[1];
      const x = Number(frameRect?.getAttribute("x") || 0);
      const y = Number(frameRect?.getAttribute("y") || 0);
      const w = Number(frameRect?.getAttribute("width") || 0);
      const h = Number(frameRect?.getAttribute("height") || 0);
      const titleWidth = titleText ? titleText.getComputedTextLength() : 0;
      const badgeWidth = Number(badgeRect?.getAttribute("width") || 0);
      const badgeX = Number(badgeRect?.getAttribute("x") || 0);
      const badgeY = Number(badgeRect?.getAttribute("y") || 0);
      return { key: g.getAttribute("data-frame"), x, y, w, h, titleWidth, badgeWidth, badgeX, badgeY, title: titleText?.textContent || "", badge: badgeText?.textContent || "" };
    });
    for (const frame of frames) {
      if (frame.w < frame.titleWidth + frame.badgeWidth + 24) {
        report.frameMinWidthViolations += 1;
        push("frameMinWidth", `${frame.title}: w=${frame.w} title=${frame.titleWidth.toFixed(1)} badge=${frame.badgeWidth.toFixed(1)}`);
      }
      const titleEnd = frame.x + 12 + frame.titleWidth;
      const badgeEnd = frame.badgeX + frame.badgeWidth;
      if (titleEnd > frame.badgeX - 8 || frame.badgeX < frame.x || badgeEnd > frame.x + frame.w || frame.badgeY < frame.y) {
        report.headerBadgeOverlap += 1;
        push("headerBadge", `${frame.title}: titleEnd=${titleEnd.toFixed(1)} badgeX=${frame.badgeX.toFixed(1)}`);
      }
    }
    for (const n of nodes) {
      if (n.rect.left < canvasRect.left - 1 || n.rect.right > canvasRect.right + 1 || n.rect.top < canvasRect.top - 1 || n.rect.bottom > canvasRect.bottom + 1) {
        report.clippedNodesViewport += 1;
        push("clippedNode", n.label);
      }
    }
    for (const n of nodes) {
      const box = (n.el.querySelector(":scope > rect") || n.el).getBoundingClientRect();
      for (const textEl of Array.from(n.el.querySelectorAll("text"))) {
        const tr = textEl.getBoundingClientRect();
        if (tr.left < box.left - 0.75 || tr.right > box.right + 0.75 || tr.top < box.top - 0.75 || tr.bottom > box.bottom + 0.75) {
          report.textOverflow += 1;
          push("textOverflow", `${n.label} "${textEl.textContent}"`);
        }
        if ((textEl.textContent || "").includes("…")) {
          report.nodeTextTruncated += 1;
          push("nodeTextTruncated", `${n.label} "${textEl.textContent}"`);
        }
      }
    }
    const labels = labelEls.map((el) => {
      const rectEl = el.querySelector(":scope > rect");
      const r = (rectEl || el).getBoundingClientRect();
      const textEl = el.querySelector("text");
      const lx = Number(el.getAttribute("data-label-x") || 0);
      const ly = Number(el.getAttribute("data-label-y") || 0);
      const lw = Number(el.getAttribute("data-label-w") || 0);
      const lh = Number(el.getAttribute("data-label-h") || 0);
      return {
        id: el.getAttribute("data-label-for"),
        text: el.getAttribute("data-label-text") || "",
        rect: { left: r.left, top: r.top, right: r.right, bottom: r.bottom },
        textRect: textEl ? textEl.getBoundingClientRect() : null,
        world: { x: lx - lw / 2, y: ly - lh / 2, w: lw, h: lh },
      };
    });
    for (const l of labels) {
      for (const n of nodes) {
        if (overlap(l.rect, n.rect, 0.5)) {
          report.labelNodeOverlap += 1;
          push("labelNode", `${l.text} x ${n.label}`);
        }
      }
      if (l.textRect) {
        if (l.textRect.left < l.rect.left - 0.75 || l.textRect.right > l.rect.right + 0.75 || l.textRect.top < l.rect.top - 0.75 || l.textRect.bottom > l.rect.bottom + 0.75) {
          report.textOverflow += 1;
          push("labelTextOverflow", l.text);
        }
      }
      if (l.rect.left < canvasRect.left - 1 || l.rect.right > canvasRect.right + 1 || l.rect.top < canvasRect.top - 1 || l.rect.bottom > canvasRect.bottom + 1) {
        report.clippedPaths += 1;
        push("clippedLabel", l.text);
      }
      for (const frame of frames) {
        const headerRect = { x: frame.x + 4, y: frame.y + 4, w: frame.w - 8, h: 36 };
        if (rectOverlapWorld(l.world, headerRect, 0)) {
          report.labelBoundaryBorderOverlap += 1;
          push("labelFrameHeader", `${l.text} x ${frame.title}`);
          continue;
        }
        const gap = 6;
        const insideBody =
          l.world.x >= frame.x + gap &&
          l.world.x + l.world.w <= frame.x + frame.w - gap &&
          l.world.y >= frame.y + 44 + gap &&
          l.world.y + l.world.h <= frame.y + frame.h - gap;
        const outsideFrame =
          l.world.x + l.world.w <= frame.x - gap ||
          l.world.x >= frame.x + frame.w + gap ||
          l.world.y + l.world.h <= frame.y - gap ||
          l.world.y >= frame.y + frame.h + gap;
        if (!insideBody && !outsideFrame) {
          report.labelBoundaryBorderOverlap += 1;
          push("labelFrameBorder", `${l.text} x ${frame.title}`);
        }
      }
    }
    for (let i = 0; i < labels.length; i += 1) {
      for (let j = i + 1; j < labels.length; j += 1) {
        if (overlap(labels[i].rect, labels[j].rect, 0.5)) {
          report.labelLabelOverlap += 1;
          push("labelLabel", `${labels[i].text} x ${labels[j].text}`);
        }
      }
    }
    const ordered = Array.from(document.querySelectorAll("[data-node-id], [data-label-for]"));
    const lastNodeIdx = ordered.map((el) => el.hasAttribute("data-node-id")).lastIndexOf(true);
    const firstLabelIdx = ordered.map((el) => el.hasAttribute("data-label-for")).indexOf(true);
    report.labelsAboveNodes = labels.length === 0 || firstLabelIdx > lastNodeIdx;
    const onBorder = (point, node) => {
      const eps = 0.75;
      const withinX = point[0] >= node.x - eps && point[0] <= node.x + node.w + eps;
      const withinY = point[1] >= node.y - eps && point[1] <= node.y + node.h + eps;
      const onV = Math.abs(point[0] - node.x) <= eps || Math.abs(point[0] - (node.x + node.w)) <= eps;
      const onH = Math.abs(point[1] - node.y) <= eps || Math.abs(point[1] - (node.y + node.h)) <= eps;
      return withinX && withinY && (onV || onH);
    };
    for (const el of edgeEls) {
      const points = JSON.parse(el.getAttribute("data-points") || "[]");
      const src = nodeMap.get(el.getAttribute("data-source"));
      const dst = nodeMap.get(el.getAttribute("data-target"));
      const edgeLabel = el.getAttribute("data-edge-label") || "";
      if (!src || !dst || points.length < 2) {
        report.dangling += 1;
        push("dangling", edgeLabel);
        continue;
      }
      const first = points[0];
      const last = points[points.length - 1];
      if (!onBorder(first, src) || !onBorder(last, dst)) {
        report.dangling += 1;
        push("dangling", `${edgeLabel}: ${JSON.stringify(first)} / ${JSON.stringify(last)}`);
      }
      const stem1 = Math.hypot(points[1][0] - first[0], points[1][1] - first[1]);
      const stem2 = Math.hypot(points[points.length - 2][0] - last[0], points[points.length - 2][1] - last[1]);
      if (stem1 < 15.5 || stem2 < 15.5) {
        report.shortStems += 1;
        push("shortStem", `${edgeLabel}: ${stem1.toFixed(1)}/${stem2.toFixed(1)}`);
      }
      for (let i = 0; i < points.length - 1; i += 1) {
        const [x1, y1] = points[i];
        const [x2, y2] = points[i + 1];
        const dx = Math.sign(x2 - x1) * 0.6;
        const dy = Math.sign(y2 - y1) * 0.6;
        const sminx = Math.min(x1 + dx, x2 - dx);
        const smaxx = Math.max(x1 + dx, x2 - dx);
        const sminy = Math.min(y1 + dy, y2 - dy);
        const smaxy = Math.max(y1 + dy, y2 - dy);
        for (const n of nodes) {
          if (smaxx > n.x + 0.5 && sminx < n.x + n.w - 0.5 && smaxy > n.y + 0.5 && sminy < n.y + n.h - 0.5) {
            report.edgeNode += 1;
            push("edgeNode", `${edgeLabel} x ${n.label}`);
          }
        }
      }
      for (const point of points) {
        const sx = panX + point[0] * zoom;
        const sy = panY + point[1] * zoom;
        if (sx < 0 || sx > canvasRect.width || sy < 0 || sy > canvasRect.height) {
          report.clippedPaths += 1;
          push("clippedPath", `${edgeLabel} (${sx.toFixed(0)},${sy.toFixed(0)})`);
          break;
        }
      }
    }
    return report;
  });
  assert(!report.error, `geometry ${label}: ${report.error || ""}`);
  const ok =
    report.dangling === 0 &&
    report.shortStems === 0 &&
    report.edgeNode === 0 &&
    report.clippedPaths === 0 &&
    report.clippedNodesViewport === 0 &&
    report.textOverflow === 0 &&
    report.nodeTextTruncated === 0 &&
    report.labelNodeOverlap === 0 &&
    report.labelLabelOverlap === 0 &&
    report.labelBoundaryBorderOverlap === 0 &&
    report.headerBadgeOverlap === 0 &&
    report.frameMinWidthViolations === 0 &&
    report.labelsAboveNodes === true &&
    report.zoom >= minZoom &&
    (expectNodes === null || report.nodeCount === expectNodes) &&
    (expectEdges === null || report.edgeCount === expectEdges);
  record(
    `geometry:${label}`,
    ok,
    `nodes=${report.nodeCount} edges=${report.edgeCount} labels=${report.labelCount} frames=${report.frameCount} zoom=${report.zoom.toFixed(3)} (${report.zoomText}) dangling=${report.dangling} shortStems=${report.shortStems} edgeNode=${report.edgeNode} clippedPaths=${report.clippedPaths} clippedNodes=${report.clippedNodesViewport} textOverflow=${report.textOverflow} truncated=${report.nodeTextTruncated} labelNode=${report.labelNodeOverlap} labelLabel=${report.labelLabelOverlap} labelFrame=${report.labelBoundaryBorderOverlap} headerBadge=${report.headerBadgeOverlap} frameMinWidth=${report.frameMinWidthViolations} labelsAboveNodes=${report.labelsAboveNodes}${report.details.length ? ` | ${report.details.join(" ; ")}` : ""}`,
  );
  return report;
}

async function downloadByClick(page, clickAction, targetPath) {
  const [download] = await Promise.all([page.waitForEvent("download", { timeout: 20000 }), clickAction()]);
  await download.saveAs(targetPath);
  const size = existsSync(targetPath) ? statSync(targetPath).size : 0;
  assert(size > 0, `download empty: ${targetPath}`);
  return { filename: download.suggestedFilename(), size, path: targetPath };
}

async function uploadSample(page, kind, filePath, { sourceMode } = {}) {
  if (sourceMode) await page.selectOption(`#mode-${kind}`, sourceMode);
  await page.setInputFiles(`[data-testid="ingest-input-${kind}"]`, filePath);
  await page.click(`[data-testid="ingest-submit-${kind}"]`);
  const basename = path.basename(filePath);
  await page.waitForFunction(
    ({ kind: sourceKind, filename }) =>
      document.querySelector(`[data-testid="ingest-result-${sourceKind}"]`)?.textContent?.includes(filename),
    { kind, filename: basename },
    { timeout: 30000 },
  );
  return (await page.locator(`[data-testid="ingest-result-${kind}"]`).innerText()).replace(/\s+/g, " ").trim();
}

const browser = await chromium.launch({ headless: HEADLESS });
const context = await browser.newContext({
  viewport: { width: 1440, height: 900 },
  locale: "vi-VN",
  timezoneId: "Asia/Ho_Chi_Minh",
  acceptDownloads: true,
  permissions: ["clipboard-read", "clipboard-write"],
});
const page = await context.newPage();
attach(page, "main");

// CSP forbids eval; Playwright waitForFunction uses eval internally, so poll via CDP evaluate.
page.waitForFunction = async (fn, arg, options = {}) => {
  const timeout = typeof options === "number" ? options : options?.timeout ?? 30000;
  const started = Date.now();
  let lastError;
  while (Date.now() - started < timeout) {
    try {
      if (await page.evaluate(fn, arg)) return;
    } catch (error) {
      lastError = error;
    }
    await page.waitForTimeout(100);
  }
  throw new Error(`waitForFunction timeout (${timeout}ms)${lastError ? `: ${lastError.message}` : ""}`);
};

const stamp = Date.now().toString().slice(-7);
const tempProjectName = `QA v22 ${stamp}`;
const tempProjectCode = `QA22-${stamp}`;
let tempProjectId = null;
let evidenceSnapshotBefore = [];

try {
  note("0. Login page + lead login");
  await page.goto(`${BASE}/#/login`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("#login-username");
  const demoChips = await page.locator('[data-testid^="demo-account-"]').count();
  record("login-demo-accounts", demoChips === 4, `chips=${demoChips}`);
  await shot(page, "login");
  await page.click('[data-testid="demo-account-lead"]');
  await page.click('button[type="submit"]');
  await page.waitForSelector('[data-testid="project-list"]', { timeout: 15000 });
  const demoCard = page.locator('[data-testid="project-card"]', { hasText: "Demo EVAT" }).first();
  record("seeded-demo-project-visible", (await demoCard.count()) === 1, "EVAT-DEMO visible after login");
  const health = await api(null, "/health");
  record("health-version-2-2-0", health.version === "2.2.0" && health.rls_enabled_tables === 10 && health.rls_forced_all === true, `version=${health.version} rls=${health.rls_enabled_tables}/${health.rls_expected_tables}`);
  const indexResponse = await fetch(`${BASE}/`);
  const cspHeader = indexResponse.headers.get("content-security-policy") || "";
  record("csp-worker-src", cspHeader.includes("worker-src 'self' blob:"), cspHeader.slice(0, 160));
  const leadToken = await tokenOf(page);
  const demoProject = (await api(leadToken, "/projects")).projects.find((p) => p.code === "EVAT-DEMO");
  assert(demoProject, "EVAT-DEMO missing via API");

  note("1. Create temp project via API + ingest all sources through Ingest UI");
  const temp = await api(leadToken, "/projects", {
    method: "POST",
    expectStatus: 201,
    body: { name: tempProjectName, code: tempProjectCode, description: "Dự án kiểm thử tự động EVAT v2.2.0 (sẽ xóa sau khi kiểm thử)", status: "DRAFT" },
  });
  tempProjectId = temp.id;
  await page.goto(`${BASE}/#/projects/${tempProjectId}/ingest`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector('[data-testid="ingest-card-nessus"]', { timeout: 15000 });
  const hostAuditCard = await page.locator('[data-testid="ingest-card-host_audit"]').count();
  record("ingest-host-audit-source-visible", hostAuditCard === 1, "host audit source card present");
  const ingestTexts = {};
  ingestTexts.nessus = await uploadSample(page, "nessus", SAMPLES.nessus);
  ingestTexts.k8s = await uploadSample(page, "k8s", SAMPLES.k8s, { sourceMode: "LIVE_SNAPSHOT" });
  ingestTexts.network = await uploadSample(page, "network", SAMPLES.network);
  ingestTexts.fortigate = await uploadSample(page, "network", SAMPLES.fortigate);
  ingestTexts.ad = await uploadSample(page, "ad", SAMPLES.ad);
  ingestTexts.hostAudit = await uploadSample(page, "host_audit", SAMPLES.hostAudit);
  record(
    "ingest-all-sources-ui",
    ingestTexts.nessus.includes("scan.nessus") &&
      ingestTexts.k8s.includes("live_snapshot.json") &&
      ingestTexts.network.includes("enterprise-network.yaml") &&
      ingestTexts.fortigate.includes("fortigate.conf") &&
      ingestTexts.ad.includes("bloodhound.json") &&
      ingestTexts.hostAudit.includes("hardeningkitty.json") &&
      ingestTexts.hostAudit.includes("Phát hiện mới 2"),
    JSON.stringify(Object.fromEntries(Object.entries(ingestTexts).map(([key, value]) => [key, value.slice(0, 90)]))),
  );
  await shot(page, "ingest-host-audit-result");

  const archCardText = await page.locator('[data-testid="ingest-card-architecture"]').innerText();
  record("ingest-architecture-card-v1", archCardText.includes("Kiến trúc bổ sung (YAML/JSON)"), archCardText.split("\n")[0]);
  await page.click('[data-testid="arch-tools-button"]');
  await page.waitForSelector('[data-testid="arch-sample-download"]', { timeout: 5000 });
  const samplePath = path.join(SHOT_DIR, "evat-arch-v1-sample.yaml");
  const sampleDownload = await downloadByClick(page, () => page.click('[data-testid="arch-sample-download"]'), samplePath);
  const sampleYaml = readFileSync(samplePath, "utf8");
  record("arch-sample-download-ui", sampleDownload.size > 500 && sampleYaml.includes("schema_version: evat.arch.v1"), `${sampleDownload.filename} (${sampleDownload.size} bytes)`);
  await page.click('[data-testid="arch-prompt-copy"]');
  await page.waitForSelector('[data-testid="evat-toast"]:has-text("Đã sao chép Prompt trích xuất từ ảnh")', { timeout: 5000 });
  const copiedPrompt = await page.evaluate(() => navigator.clipboard.readText());
  record("arch-extraction-prompt-copy-ui", copiedPrompt.includes("KHÔNG bịa IP") && copiedPrompt.includes("has_tls") && copiedPrompt.includes("provenance: INFERRED"), `${copiedPrompt.length} chars`);
  await clearToasts(page);
  await shot(page, "ingest-architecture-tools");
  ingestTexts.architecture = await uploadSample(page, "architecture", SAMPLES.architecture);
  record(
    "ingest-architecture-v1-ui",
    ingestTexts.architecture.includes("evat-arch-v1.sample.yaml") &&
      ingestTexts.architecture.includes("Thành phần") &&
      ingestTexts.architecture.includes("Luồng") &&
      ingestTexts.architecture.includes("Dữ liệu trích xuất từ sơ đồ — cần xác nhận thực tế") &&
      !/DIAGRAM_IMPORTED|schema_version|source_mode/i.test(ingestTexts.architecture),
    ingestTexts.architecture.slice(0, 260),
  );
  await shot(page, "ingest-architecture-result");

  note("2. Demo DFD v2.2: Level0 frameless, complex blocks, geometry 1440/1280/1024, Focus, Level1 breadcrumb/stubs, exports");
  await page.goto(`${BASE}/#/projects/${demoProject.id}/diagram`, { waitUntil: "domcontentloaded" });
  await waitDiagramReady(page, { minNodes: 8 });
  await clearToasts(page);
  const demoGraph = await api(leadToken, `/projects/${demoProject.id}/graph`);
  const level0 = demoGraph.level0;
  assert(level0 && level0.frameless === true, "level0 payload missing frameless");
  const complexBlocks = level0.nodes.filter((node) => node.is_complex);
  const modeButtons = await page.locator('[data-testid^="diagram-mode-"]').evaluateAll((els) => els.map((el) => el.getAttribute("data-testid")));
  const modeLabels = await page.locator('[data-testid^="diagram-mode-"]').allInnerTexts();
  record(
    "diagram-three-modes-only",
    modeButtons.length === 3 && modeButtons.includes("diagram-mode-standard") && modeButtons.includes("diagram-mode-attack") && modeButtons.includes("diagram-mode-report") && modeLabels.join("|") === "Tổng quan|Attack Path|Thu gọn",
    `${modeButtons.join(",")} labels=${modeLabels.join("|")}`,
  );
  const bodyText = await page.locator("body").innerText();
  record("no-attack-tree-word-ui", !/attack tree/i.test(bodyText), "no Attack Tree UI");
  const level0State = await page.evaluate(() => ({
    frames: document.querySelectorAll("[data-frame]").length,
    complex: document.querySelectorAll('[data-node-id][data-complex="true"]').length,
    complexBorders: document.querySelectorAll('[data-complex-border="true"]').length,
    nodes: document.querySelectorAll("[data-node-id]").length,
    edges: document.querySelectorAll("path[data-edge-id]").length,
  }));
  record(
    "diagram-level0-frameless-complex",
    level0State.frames === 0 &&
      level0State.complex === complexBlocks.length &&
      level0State.complexBorders === complexBlocks.length &&
      level0State.nodes === level0.nodes.length &&
      level0State.edges === level0.edges.length,
    `frames=${level0State.frames} complex=${level0State.complex}/${complexBlocks.length} borders=${level0State.complexBorders} nodes=${level0State.nodes}/${level0.nodes.length} edges=${level0State.edges}/${level0.edges.length}`,
  );
  const geo1440 = await geometryCheck(page, "demo-level0-1440", { minZoom: 0.7, minNodes: level0.nodes.length, expectNodes: level0.nodes.length, expectEdges: level0.edges.length });
  record("geometry-label-boundary-overlap-0", geo1440.labelBoundaryBorderOverlap === 0 && geo1440.headerBadgeOverlap === 0, `labelFrame=${geo1440.labelBoundaryBorderOverlap} headerBadge=${geo1440.headerBadgeOverlap}`);
  await shot(page, "dfd-level0-1440");
  const noOverflow1440 = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
  record("layout-no-horizontal-overflow-1440", noOverflow1440, "1440px");

  await page.setViewportSize({ width: 1280, height: 800 });
  await page.waitForTimeout(650);
  const geo1280 = await geometryCheck(page, "demo-level0-1280", { minZoom: 0.7, minNodes: level0.nodes.length, expectNodes: level0.nodes.length, expectEdges: level0.edges.length });
  record("zoom-1280-at-least-70", geo1280.zoom >= 0.7, `zoom=${geo1280.zoom.toFixed(3)} (${geo1280.zoomText})`);
  const header1280 = await page.evaluate(() => {
    const header = document.querySelector('[data-testid="diagram-header"]');
    if (!header) return { singleRow: false, reason: "missing header" };
    const hr = header.getBoundingClientRect();
    const children = Array.from(header.children).map((el) => {
      const r = el.getBoundingClientRect();
      return { left: r.left, right: r.right, top: r.top, bottom: r.bottom };
    });
    const controls = Array.from(header.querySelectorAll("button, select")).map((el) => {
      const r = el.getBoundingClientRect();
      return { top: r.top, bottom: r.bottom, left: r.left, right: r.right };
    }).filter((r) => r.right > r.left);
    const tops = controls.map((r) => r.top);
    const bottoms = controls.map((r) => r.bottom);
    const inBounds = controls.every((r) => r.left >= hr.left - 1 && r.right <= hr.right + 1 && r.top >= hr.top - 1 && r.bottom <= hr.bottom + 1);
    const singleRow = children.length >= 2 && Math.abs(children[0].top - children[1].top) < 24 && children[0].right <= children[1].left + 1 && Math.max(...bottoms) - Math.min(...tops) < 40 && inBounds && header.scrollWidth <= header.clientWidth + 1;
    return { singleRow, height: hr.height, width: hr.width, scrollWidth: header.scrollWidth, clientWidth: header.clientWidth, controls: controls.length, titleRight: children[0]?.right, controlsLeft: children[1]?.left };
  });
  record("header-single-row-1280", header1280.singleRow === true, JSON.stringify(header1280));
  await shot(page, "dfd-level0-1280");
  const noOverflow1280 = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
  record("layout-no-horizontal-overflow-1280", noOverflow1280, "1280px");

  await page.setViewportSize({ width: 1024, height: 768 });
  await page.waitForTimeout(650);
  const geo1024 = await geometryCheck(page, "demo-level0-1024", { minZoom: 0.5, minNodes: level0.nodes.length, expectNodes: level0.nodes.length, expectEdges: level0.edges.length });
  const noOverflow1024 = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
  record("layout-no-horizontal-overflow-1024", noOverflow1024, `1024px zoom=${geo1024.zoom.toFixed(3)}`);
  await shot(page, "dfd-level0-1024");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.waitForTimeout(650);
  await waitDiagramReady(page, { minNodes: level0.nodes.length });

  await page.click('[data-testid="diagram-filter-button"]');
  await page.waitForSelector('[data-testid="diagram-filter-popover"]', { timeout: 5000 });
  await shot(page, "dfd-filter-popover");
  const noAdGraph = await api(leadToken, `/projects/${demoProject.id}/graph?layers=NETWORK,APP_K8S`);
  const expectedNoAd = noAdGraph.level0.nodes.length;
  await page.click('[data-testid="layer-toggle-AD"]');
  await page.waitForFunction((n) => document.querySelectorAll("[data-node-id]").length === n, expectedNoAd, { timeout: 15000 });
  await waitDiagramReady(page, { minNodes: 1 });
  const pureAdHidden = (await page.locator('[data-node-label="WEBADMIN"]').count()) === 0;
  const filteredNodes = await page.locator("[data-node-id]").count();
  record("diagram-layer-toggle", pureAdHidden && filteredNodes === expectedNoAd, `AD off: ${level0.nodes.length} → ${filteredNodes} blocks (API ${expectedNoAd})`);
  await page.click('[data-testid="layer-toggle-AD"]');
  await page.waitForFunction((n) => document.querySelectorAll("[data-node-id]").length === n, level0.nodes.length, { timeout: 15000 });
  await waitDiagramReady(page, { minNodes: level0.nodes.length });

  const focusValue = await page.locator('[data-testid="focus-select"] option').evaluateAll((opts) => opts.find((opt) => (opt.textContent || "").trim() === "DB-01")?.value);
  assert(focusValue, "focus DB-01 option missing");
  await page.selectOption('[data-testid="focus-select"]', focusValue);
  await page.waitForSelector('[data-testid="focus-pill"]', { timeout: 15000 });
  await page.waitForFunction(() => !document.body.innerText.includes("Đang cập nhật sơ đồ"), null, { timeout: 15000 });
  await page.waitForTimeout(500);
  const focusState = await page.evaluate(() => ({
    pill: document.querySelector('[data-testid="focus-pill"]')?.textContent || "",
    nodes: document.querySelectorAll("[data-node-id]").length,
    labels: document.querySelectorAll("[data-label-for]").length,
  }));
  record(
    "diagram-focus-crown-jewel",
    focusState.pill.includes("Đang lọc: DB-01") && /\(\d+\/\d+ khối\)/.test(focusState.pill) && focusState.pill.includes("×") && focusState.nodes > 0 && focusState.nodes < demoGraph.nodes.length,
    `${focusState.pill.trim()} nodes=${focusState.nodes}/${demoGraph.nodes.length}`,
  );
  await shot(page, "dfd-focus-db01");
  await page.click('[data-testid="focus-clear"]');
  await page.waitForFunction((n) => document.querySelectorAll("[data-node-id]").length === n, level0.nodes.length, { timeout: 15000 });
  await waitDiagramReady(page, { minNodes: level0.nodes.length });

  const corpBlock = level0.nodes.find((node) => node.label === "CORP.EVAT.LOCAL");
  assert(corpBlock && corpBlock.is_complex, "CORP complex block missing");
  await page.locator('[data-node-id][data-node-label="CORP.EVAT.LOCAL"]').first().dblclick();
  await page.waitForSelector('[data-testid="diagram-breadcrumb"]', { timeout: 10000 });
  await waitDiagramReady(page, { minNodes: 5 });
  await page.waitForSelector('[data-testid="boundary-stubs"]', { timeout: 10000 });
  const subState = await page.evaluate(() => ({
    crumb: document.querySelector('[data-testid="diagram-breadcrumb"]')?.textContent || "",
    stubs: document.querySelector('[data-testid="boundary-stubs"]')?.textContent || "",
    nodes: document.querySelectorAll("[data-node-id]").length,
    edges: document.querySelectorAll("path[data-edge-id]").length,
  }));
  record("diagram-level1-breadcrumb", subState.crumb.includes("Tổng quan") && subState.crumb.includes("CORP.EVAT.LOCAL"), subState.crumb.trim());
  record("diagram-level1-boundary-stubs", subState.stubs.includes("Cổng biên") && subState.stubs.length > 20, subState.stubs.replace(/\s+/g, " ").slice(0, 140));
  record("diagram-level1-nodes", subState.nodes === corpBlock.cluster_ids.length, `nodes=${subState.nodes}/${corpBlock.cluster_ids.length} edges=${subState.edges}`);
  await shot(page, "dfd-level1-corp-breadcrumb");

  await page.click('[data-testid="diagram-more-menu"]');
  await page.waitForSelector('[data-testid="diagram-export-svg"]', { timeout: 5000 });
  const svgPath = path.join(SHOT_DIR, "evat-dfd-corp.svg");
  const svgDownload = await downloadByClick(page, () => page.click('[data-testid="diagram-export-svg"]'), svgPath);
  const svgText = readFileSync(svgPath, "utf8");
  record("diagram-export-svg-current-view", svgDownload.size > 1000 && svgText.includes("<svg") && svgText.includes("CORP.EVAT.LOCAL") && !svgText.includes("DB-01"), `${svgDownload.filename} (${svgDownload.size} bytes)`);
  await page.click('[data-testid="diagram-more-menu"]');
  await page.waitForSelector('[data-testid="diagram-export-png"]', { timeout: 5000 });
  const pngPath = path.join(SHOT_DIR, "evat-dfd-corp.png");
  const pngDownload = await downloadByClick(page, () => page.click('[data-testid="diagram-export-png"]'), pngPath);
  const pngHead = readFileSync(pngPath).subarray(0, 4).toString("hex");
  record("diagram-export-png-current-view", pngDownload.size > 1000 && pngHead === "89504e47", `${pngDownload.filename} (${pngDownload.size} bytes)`);
  await page.click('[data-testid="breadcrumb-root"]');
  await page.waitForFunction((n) => document.querySelectorAll("[data-node-id]").length === n, level0.nodes.length, { timeout: 15000 });
  await waitDiagramReady(page, { minNodes: level0.nodes.length });

  const attackPathClusters = new Set();
  for (const path of demoGraph.attack_paths.paths) {
    for (const key of path.cluster_keys || []) attackPathClusters.add(key);
  }
  await page.click('[data-testid="diagram-mode-attack"]');
  await page.waitForFunction(
    (n) => document.querySelectorAll('[data-node-id][data-on-path="true"]').length === n && document.querySelectorAll("[data-node-id]").length === n,
    attackPathClusters.size,
    { timeout: 15000 },
  );
  await waitDiagramReady(page, { minNodes: 1 });
  const onPathNodes = await page.locator('[data-node-id][data-on-path="true"]').count();
  const attackNodeCount = await page.locator("[data-node-id]").count();
  record("diagram-attack-mode", onPathNodes === attackPathClusters.size && attackNodeCount === attackPathClusters.size, `onPathNodes=${onPathNodes} nodes=${attackNodeCount} expected=${attackPathClusters.size}`);
  await shot(page, "dfd-attack-path");
  await page.click('[data-testid="diagram-mode-report"]');
  await waitDiagramReady(page, { minNodes: 5 });
  const reportNodes = await page.locator("[data-node-id]").count();
  record("diagram-report-mode", reportNodes > 0 && reportNodes <= demoGraph.nodes.length, `reportNodes=${reportNodes}`);
  await page.click('[data-testid="diagram-mode-standard"]');
  await page.waitForFunction((n) => document.querySelectorAll("[data-node-id]").length === n, level0.nodes.length, { timeout: 15000 });
  await waitDiagramReady(page, { minNodes: level0.nodes.length });

  note("3. What-If stateless + Remediation Planner on demo (plan steps, apply, dashed overlay, JSON export)");
  await page.click('[data-testid="what-if-open"]');
  await page.waitForSelector('[data-testid="what-if-drawer"]', { timeout: 5000 });
  const whatIfTypes = await page.locator('[data-testid="what-if-action-type"] option').evaluateAll((opts) => opts.map((opt) => ({ label: (opt.textContent || "").trim(), value: opt.value })));
  record("what-if-six-actions", whatIfTypes.length === 6 && whatIfTypes.some((opt) => opt.value === "PATCH_NODE_EXPLOITS"), whatIfTypes.map((opt) => opt.value).join(", "));
  const whatIfDrawerText = await page.locator('[data-testid="what-if-drawer"]').innerText();
  record("what-if-drawer-clean", !/Stateless in-memory|Lưu kịch bản|không lưu kịch bản/i.test(whatIfDrawerText) && whatIfDrawerText.includes("Mô phỏng tạm thời"), "no internal jargon/long footer");
  await page.click('[data-testid="remediation-plan-button"]');
  await page.waitForSelector('[data-testid="remediation-plan"]', { timeout: 20000 });
  const planState = await page.evaluate(() => ({
    text: document.querySelector('[data-testid="remediation-plan"]')?.innerText || "",
    steps: document.querySelectorAll('[data-testid^="remediation-step-"]').length,
    applyDisabled: document.querySelector('[data-testid="remediation-apply"]')?.disabled,
  }));
  record(
    "remediation-plan-ui",
    planState.text.includes("giảm 100%") &&
      planState.steps >= 1 &&
      planState.steps <= 5 &&
      planState.text.includes("Thấp") &&
      planState.text.includes("Trung bình") &&
      planState.text.includes("Giảm cộng dồn 75%") &&
      planState.text.includes("Giảm cộng dồn 100%") &&
      planState.applyDisabled === false,
    `steps=${planState.steps} text=${planState.text.replace(/\s+/g, " ").slice(0, 240)}`,
  );
  await clearToasts(page);
  await shot(page, "what-if-remediation-plan");
  await page.click('[data-testid="remediation-apply"]');
  await page.waitForSelector('[data-testid="what-if-result"]', { timeout: 20000 });
  const whatIfBefore = Number(await page.locator('[data-testid="what-if-paths-before"]').innerText());
  const whatIfAfter = Number(await page.locator('[data-testid="what-if-paths-after"]').innerText());
  const whatIfMsg = await page.locator('[data-testid="what-if-message"]').innerText();
  const overlayCount = await page.locator('[data-what-if-eliminated="true"]').count();
  record("remediation-apply-what-if-result", whatIfBefore === 4 && whatIfAfter === 0 && whatIfMsg.includes("triệt tiêu") && overlayCount > 0, `paths ${whatIfBefore} → ${whatIfAfter}; overlay=${overlayCount}; ${whatIfMsg}`);
  record("what-if-dashed-green-eliminated-overlay", overlayCount > 0, `data-what-if-eliminated=${overlayCount}`);
  await shot(page, "what-if-plan-result");
  const whatIfJsonPath = path.join(SHOT_DIR, "what-if-result.json");
  const whatIfDownload = await downloadByClick(page, () => page.click('[data-testid="what-if-export-json"]'), whatIfJsonPath);
  const whatIfJson = JSON.parse(readFileSync(whatIfJsonPath, "utf8"));
  record("what-if-export-json-client", whatIfDownload.size > 100 && whatIfJson.result?.paths_before === whatIfBefore && whatIfJson.actions?.length === 2, `size=${whatIfDownload.size} actions=${whatIfJson.actions?.length}`);
  await page.locator('[data-testid="what-if-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="what-if-drawer"]', { state: "detached", timeout: 5000 });
  await page.waitForSelector('[data-testid="what-if-result-banner"]', { timeout: 5000 });
  const bannerRect = await page.locator('[data-testid="what-if-result-banner"]').boundingBox();
  const legendRect = await page.locator('[data-testid="diagram-legend"]').boundingBox();
  const bannerOverlapsLegend = Boolean(
    bannerRect &&
      legendRect &&
      bannerRect.x < legendRect.x + legendRect.width &&
      bannerRect.x + bannerRect.width > legendRect.x &&
      bannerRect.y < legendRect.y + legendRect.height &&
      bannerRect.y + bannerRect.height > legendRect.y,
  );
  record("what-if-banner-not-overlap-legend", bannerRect !== null && legendRect !== null && !bannerOverlapsLegend, `banner=${JSON.stringify(bannerRect)} legend=${JSON.stringify(legendRect)}`);
  await shot(page, "dfd-what-if-eliminated-paths");
  record("what-if-canvas-banner", (await page.locator('[data-testid="what-if-result-banner"]').innerText()).includes("Nét đứt xanh"), "banner + dashed green");
  await page.click('[data-testid="what-if-clear-result-banner"]');
  await page.waitForSelector('[data-what-if-eliminated="true"]', { state: "detached", timeout: 5000 });

  note("4. Overview: TCVN card disclaimer + compact export dropdown + Excel download");
  await page.click('[data-testid="nav-overview"]');
  await page.waitForSelector('[data-testid="kpi-layer-1"]', { timeout: 15000 });
  await page.waitForSelector('[data-testid="tcvn-card"]', { timeout: 15000 });
  const overviewText = await page.locator("body").innerText();
  const disclaimer = await page.locator('[data-testid="tcvn-disclaimer"]').innerText();
  const groupCount = await page.locator('[data-testid^="tcvn-group-"]').count();
  const levelCount = await page.locator('[data-testid^="tcvn-level-"]').count();
  record(
    "overview-tcvn-card",
    disclaimer.trim() === "Ánh xạ tham chiếu kỹ thuật (sơ bộ)" &&
      groupCount === 4 &&
      levelCount === 5 &&
      !/tuân thủ TCVN 11930/i.test(overviewText) &&
      !/Attack Tree/i.test(overviewText) &&
      !/.docx|python-docx/i.test(overviewText),
    `disclaimer="${disclaimer.trim()}" groups=${groupCount} levels=${levelCount}`,
  );
  await clearToasts(page);
  await shot(page, "overview-tcvn");
  let scrollCheck = await page.evaluate(() => {
    const main = document.querySelector('[data-testid="app-main"]');
    const sidebar = document.querySelector('[data-testid="sidebar"]');
    if (!main || !sidebar) return null;
    const before = sidebar.getBoundingClientRect();
    main.scrollTop = 500;
    const after = sidebar.getBoundingClientRect();
    return { scrollTop: main.scrollTop, maxScroll: main.scrollHeight - main.clientHeight, shiftX: after.left - before.left, shiftY: after.top - before.top, width: after.width };
  });
  if (!scrollCheck || scrollCheck.scrollTop === 0) {
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.waitForTimeout(450);
    scrollCheck = await page.evaluate(() => {
      const main = document.querySelector('[data-testid="app-main"]');
      const sidebar = document.querySelector('[data-testid="sidebar"]');
      if (!main || !sidebar) return null;
      const before = sidebar.getBoundingClientRect();
      main.scrollTop = 500;
      const after = sidebar.getBoundingClientRect();
      return { scrollTop: main.scrollTop, maxScroll: main.scrollHeight - main.clientHeight, shiftX: after.left - before.left, shiftY: after.top - before.top, width: after.width };
    });
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.waitForTimeout(450);
  }
  await page.evaluate(() => {
    const main = document.querySelector('[data-testid="app-main"]');
    if (main) main.scrollTop = 0;
  });
  record(
    "sidebar-fixed-while-main-scrolls",
    Boolean(scrollCheck && scrollCheck.scrollTop > 0 && scrollCheck.shiftX === 0 && scrollCheck.shiftY === 0 && Math.round(scrollCheck.width) === 228),
    JSON.stringify(scrollCheck),
  );
  await page.click('[data-testid="overview-export-menu"]');
  await page.waitForSelector('[data-testid="export-menu"]');
  const xlsxPath = path.join(SHOT_DIR, "evat-report.xlsx");
  const xlsxDownload = await downloadByClick(page, () => page.click('[data-testid="overview-export-xlsx"]'), xlsxPath);
  record("overview-export-xlsx-download", xlsxDownload.size > 5000 && xlsxDownload.filename.endsWith(".xlsx"), `${xlsxDownload.filename} (${xlsxDownload.size} bytes)`);
  await page.click('[data-testid="overview-export-menu"]');
  await page.waitForSelector('[data-testid="export-menu"]');
  const jsonPath = path.join(SHOT_DIR, "evat-findings.json");
  const jsonDownload = await downloadByClick(page, () => page.click('[data-testid="overview-export-json"]'), jsonPath);
  const exportedJson = JSON.parse(readFileSync(jsonPath, "utf8"));
  record("overview-export-json-disclaimer", jsonDownload.size > 1000 && exportedJson.tcvn_disclaimer === "Ánh xạ tham chiếu kỹ thuật (sơ bộ)" && !("what_if_scenarios" in exportedJson), `${jsonDownload.filename}`);
  await page.click('[data-testid="overview-export-menu"]');
  await page.waitForSelector('[data-testid="export-menu"]');
  const drawioPath = path.join(SHOT_DIR, "evat-diagram.drawio");
  const drawioDownload = await downloadByClick(page, () => page.click('[data-testid="overview-export-drawio"]'), drawioPath);
  record("overview-export-drawio", drawioDownload.size > 1000 && readFileSync(drawioPath, "utf8").includes("<mxfile"), `${drawioDownload.filename}`);

  note("5. STRIDE matrix: DC layers AD+Mạng, manual S/R cells, evidence badge + drawer");
  await page.click('[data-testid="nav-stride"]');
  await page.waitForSelector('[data-testid="stride-matrix"]', { timeout: 15000 });
  const dcRow = page.locator('[data-testid="stride-matrix"] tbody tr', { hasText: "DC01" }).first();
  const dcText = (await dcRow.innerText()).replace(/\s+/g, " ");
  record("stride-dc-layers-ad-network", dcText.includes("AD") && dcText.includes("Mạng"), dcText.slice(0, 140));
  const hostAuditRow = page.locator('[data-testid="stride-matrix"] tbody tr', { hasText: "app-api-host" }).first();
  record("stride-host-audit-row", (await hostAuditRow.count()) === 1, "app-api-host present from host audit");
  await clearToasts(page);
  await shot(page, "stride-matrix");
  const manualRow = page
    .locator('[data-testid="stride-matrix"] tbody tr', { hasText: "Internet / WAN → fw-edge" })
    .filter({ has: page.locator('button[data-category="S"][data-status="MANUAL"]') })
    .first();
  await manualRow.locator('button[data-category="S"]').click();
  await page.waitForSelector('[data-testid="stride-drawer"]', { timeout: 5000 });
  await page.waitForFunction(() => document.querySelector('[data-testid="stride-drawer"] [data-testid="evidence-list"]')?.textContent?.includes("stride-proof.png"), null, { timeout: 10000 });
  const strideDrawerText = await page.locator('[data-testid="stride-drawer"]').innerText();
  record(
    "stride-evidence-visible-in-drawer",
    strideDrawerText.includes("stride-proof.png") && strideDrawerText.toLowerCase().includes("bằng chứng đính kèm"),
    "seeded STRIDE evidence listed",
  );
  await page.waitForTimeout(450);
  await clearToasts(page);
  await page.locator('[data-testid="stride-drawer"] [data-testid="evidence-list"]').scrollIntoViewIfNeeded();
  await shot(page, "stride-drawer-evidence");
  await page.locator('[data-testid="stride-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="stride-drawer"]', { state: "detached", timeout: 5000 });

  note("6. Verifications demo: 45 findings, host-audit filter, seeded evidence in drawer");
  await page.click('[data-testid="nav-verifications"]');
  await page.waitForSelector('[data-testid="findings-table"]', { timeout: 15000 });
  const demoRows = await page.locator('[data-testid="findings-table"] tbody tr').count();
  record("verifications-demo-rows", demoRows === 45, `rows=${demoRows}`);
  await page.selectOption('[data-testid="findings-filter-domain"]', "HOST_AUDIT");
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="findings-table"] tbody tr').length === 2, null, { timeout: 5000 });
  record("verifications-host-audit-filter", true, "HOST_AUDIT filter → 2 findings");
  await page.getByRole("button", { name: "Xóa bộ lọc" }).click();
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="findings-table"] tbody tr').length === 45, null, { timeout: 5000 });
  await page.fill('[data-testid="findings-search"]', "Quyền local admin trên nhiều");
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="findings-table"] tbody tr').length === 2, null, { timeout: 5000 });
  const webadminRow = page.locator('[data-testid="findings-table"] tbody tr', { hasText: "WEBADMIN" }).first();
  await webadminRow.click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { timeout: 5000 });
  await page.waitForSelector('[data-testid="evidence-list"]', { timeout: 10000 });
  record("verification-drawer-seeded-evidence", (await page.locator('[data-testid="evidence-list"]').innerText()).includes("poc-sample.png"), "seeded finding evidence visible");
  await page.waitForTimeout(450);
  await clearToasts(page);
  await shot(page, "verification-drawer-evidence");
  await page.locator('[data-testid="verify-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { state: "detached", timeout: 5000 });
  await page.getByRole("button", { name: "Xóa bộ lọc" }).click();

  note("7. Admin: health 10/10, knowledge override upload/reset, 403 project access");
  await logout(page);
  await login(page, "admin");
  await page.getByRole("tab", { name: /Tính năng & Sức khỏe/ }).click();
  await page.waitForSelector('[data-testid="knowledge-card"]', { timeout: 10000 });
  const adminFeaturesText = await page.locator("main").innerText().catch(() => page.locator("body").innerText());
  record("admin-health-10-10", adminFeaturesText.includes("10/10 bảng dữ liệu dự án"), "RLS 10/10");
  await clearToasts(page);
  await shot(page, "admin-features");
  await page.setInputFiles('[data-testid="knowledge-file-input"]', SAMPLES.knowledge);
  await page.waitForFunction(() => !document.querySelector('[data-testid="knowledge-upload-button"]')?.disabled, null, { timeout: 5000 });
  await page.click('[data-testid="knowledge-upload-button"]');
  await page.waitForFunction(() => document.querySelector('[data-testid="knowledge-card"]')?.textContent?.includes("Đang dùng bản override"), null, { timeout: 10000 });
  const knowledgeCardText = (await page.locator('[data-testid="knowledge-card"]').innerText()).replace(/\s+/g, " ");
  record("admin-knowledge-upload", knowledgeCardText.includes("2") && knowledgeCardText.includes("4"), knowledgeCardText.slice(0, 160));
  await shot(page, "admin-knowledge-override");
  await page.click('[data-testid="knowledge-reset-button"]');
  await page.waitForFunction(() => document.querySelector('[data-testid="knowledge-card"]')?.textContent?.includes("Bản mặc định"), null, { timeout: 10000 });
  record("admin-knowledge-reset", true, "restored bundled knowledge");
  const adminToken = await tokenOf(page);
  const adminProjects = await api(adminToken, "/projects", { expectStatus: 403 });
  record("admin-project-403", adminProjects.detail?.code === "PLATFORM_ADMIN_NO_PROJECT_ACCESS", adminProjects.detail?.code || "");
  await logout(page);

  note("8. Temp project: node drawer findings-first + manual override accordion (Crown / Boundary / Merge) + screenshots");
  await login(page, "lead");
  evidenceSnapshotBefore = evidenceFiles();
  await page.goto(`${BASE}/#/projects/${tempProjectId}/diagram`, { waitUntil: "domcontentloaded" });
  await waitDiagramReady(page, { minNodes: 8 });
  await page.locator('[data-node-id][data-node-label="WEB-01"]').first().click();
  await page.waitForSelector('[data-testid="node-drawer"]', { timeout: 5000 });
  const drawerLayout = await page.evaluate(() => {
    const drawer = document.querySelector('[data-testid="node-drawer"]');
    const findings = drawer?.querySelector('[data-testid="node-findings-section"]');
    const accordion = drawer?.querySelector('[data-testid="node-override-accordion"]');
    const panel = drawer?.querySelector('[data-testid="graph-override-panel"]');
    const text = drawer?.innerText || "";
    return {
      findingsBeforeAccordion: Boolean(findings && accordion && (findings.compareDocumentPosition(accordion) & Node.DOCUMENT_POSITION_FOLLOWING)),
      panelInitiallyHidden: !panel,
      noInternalTerms: !/MANUAL OVERRIDE|re-ingest/i.test(text),
      text: text.slice(0, 180),
    };
  });
  record(
    "node-drawer-findings-before-override",
    drawerLayout.findingsBeforeAccordion && drawerLayout.panelInitiallyHidden && drawerLayout.noInternalTerms,
    JSON.stringify(drawerLayout),
  );
  await clearToasts(page);
  await shot(page, "node-drawer-collapsed-override");
  await page.click('[data-testid="node-override-toggle"]');
  await page.waitForSelector('[data-testid="graph-override-panel"]', { timeout: 5000 });
  record("node-override-accordion-open", await page.locator('[data-testid="graph-override-panel"]').isVisible(), "accordion opens manually");
  await page.waitForTimeout(350);
  await clearToasts(page);
  await shot(page, "manual-override-panel");
  const crownButton = page.locator('[data-testid="override-crown-toggle"]');
  const crownBefore = (await crownButton.innerText()).trim();
  await crownButton.click();
  await page.waitForFunction((prev) => {
    const btn = document.querySelector('[data-testid="override-crown-toggle"]');
    return btn && btn.textContent.trim() !== prev;
  }, crownBefore, { timeout: 10000 });
  const crownAfter = (await crownButton.innerText()).trim();
  record("manual-override-crown-toggle", crownBefore !== crownAfter, `${crownBefore} → ${crownAfter}`);
  await crownButton.click();
  await page.waitForFunction((prev) => {
    const btn = document.querySelector('[data-testid="override-crown-toggle"]');
    return btn && btn.textContent.trim() === prev;
  }, crownBefore, { timeout: 10000 });
  await page.fill('[data-testid="override-trust-input"]', "DMZ-QA");
  await page.fill('[data-testid="override-zone-input"]', "QA-Zone");
  await page.click('[data-testid="override-boundary-save"]');
  await page.waitForSelector('[data-testid="evat-toast"]:has-text("Trust Boundary")', { timeout: 10000 });
  await page.waitForFunction(() => document.querySelector('[data-testid="node-drawer"]')?.textContent?.includes("DMZ-QA"), null, { timeout: 10000 });
  record("manual-override-boundary-zone", true, "WEB-01 trust_boundary=DMZ-QA zone=QA-Zone");
  const mergeOptions = await page.locator('[data-testid="override-merge-target"] option').evaluateAll((opts) => opts.map((o) => o.value).filter(Boolean));
  assert(mergeOptions.length > 0, "merge target options missing");
  await page.selectOption('[data-testid="override-merge-target"]', mergeOptions[0]);
  await page.click('[data-testid="override-merge-button"]');
  await page.waitForSelector('[data-testid="evat-toast"]:has-text("Đã gộp thành phần")', { timeout: 10000 });
  await page.waitForSelector('[data-testid="node-drawer"]', { state: "detached", timeout: 10000 });
  record("manual-override-merge-node", true, "merged WEB-01 into selected target");
  await waitDiagramReady(page, { minNodes: 5 });

  note("9. Temp project: bulk verification + floating bar + audit");
  await page.click('[data-testid="nav-verifications"]');
  await page.waitForSelector('[data-testid="findings-table"]', { timeout: 15000 });
  const checkboxes = page.locator('[data-testid^="finding-checkbox-"]');
  const checkboxCount = await checkboxes.count();
  assert(checkboxCount >= 2, "bulk checkboxes missing");
  await checkboxes.nth(0).check();
  await checkboxes.nth(1).check();
  await page.waitForSelector('[data-testid="bulk-verify-bar"]', { timeout: 5000 });
  const bulkBarText = await page.locator('[data-testid="bulk-verify-bar"]').innerText();
  record("bulk-floating-bar", bulkBarText.includes("Đã chọn 2"), bulkBarText.replace(/\s+/g, " ").slice(0, 120));
  await clearToasts(page);
  await shot(page, "bulk-verify-bar");
  await page.click('[data-testid="bulk-open-modal"]');
  await page.waitForSelector('[data-testid="bulk-modal"]', { timeout: 5000 });
  await page.selectOption('[data-testid="bulk-status"]', "MITIGATED_BY_CONTROL");
  await page.selectOption('[data-testid="bulk-control"]', "SEGMENTATION");
  await page.fill('[data-testid="bulk-note"]', "Bằng chứng Playwright: phân vùng cách ly đã xác nhận cho cả lô.");
  await page.fill('[data-testid="bulk-evidence-ref"]', "CHG-PW-001");
  await page.click('[data-testid="bulk-submit"]');
  await page.waitForSelector('[data-testid="bulk-result"]', { timeout: 15000 });
  const bulkResultText = (await page.locator('[data-testid="bulk-result"]').innerText()).replace(/\s+/g, " ");
  record("bulk-verification-result", bulkResultText.includes("Tổng 2") && bulkResultText.includes("Tạo mới 2"), bulkResultText.slice(0, 160));
  await clearToasts(page);
  await shot(page, "bulk-verification-result");
  await page.getByRole("dialog").getByRole("button", { name: "Đóng", exact: true }).last().click();
  await page.waitForSelector('[data-testid="bulk-modal"]', { state: "detached", timeout: 5000 });
  await page.waitForSelector('[data-testid="bulk-verify-bar"]', { state: "detached", timeout: 5000 });
  const tempLeadToken = await tokenOf(page);
  const auditLogs = (await api(tempLeadToken, `/projects/${tempProjectId}/audit-logs`)).logs;
  const bulkAudit = auditLogs.find((log) => log.action === "verification.bulk_recorded" && log.detail?.count === 2);
  record("bulk-verification-audit", Boolean(bulkAudit), bulkAudit ? `count=${bulkAudit.detail.count}` : "missing audit");

  note("10. Temp project: evidence upload / lightbox / delete inside VerificationDrawer");
  const firstRow = page.locator('[data-testid="findings-table"] tbody tr').first();
  await firstRow.click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { timeout: 5000 });
  await page.waitForSelector('[data-testid="verify-drawer"] [data-testid="evidence-panel"]', { timeout: 5000 });
  await page.setInputFiles('[data-testid="verify-drawer"] [data-testid="evidence-file-input"]', SAMPLES.evidence);
  await page.waitForFunction(() => !document.querySelector('[data-testid="verify-drawer"] [data-testid="evidence-upload-button"]')?.disabled, null, { timeout: 5000 });
  await page.click('[data-testid="verify-drawer"] [data-testid="evidence-upload-button"]');
  await page.waitForFunction(() => document.querySelector('[data-testid="verify-drawer"] [data-testid="evidence-list"]')?.textContent?.includes("poc-sample.png"), null, { timeout: 15000 });
  record("evidence-upload", true, "poc-sample.png uploaded and listed");
  await page.locator('[data-testid="verify-drawer"] [data-testid^="evidence-view-"]').first().click();
  await page.waitForSelector('[data-testid="evidence-lightbox"]', { timeout: 5000 });
  await page.waitForSelector('[data-testid="evidence-lightbox"] img', { timeout: 10000 });
  const lightboxImg = await page.locator('[data-testid="evidence-lightbox"] img').first();
  const imgLoaded = await lightboxImg.evaluate((img) => img.complete && img.naturalWidth > 0);
  record("evidence-lightbox-image", imgLoaded, "lightbox image loaded from authenticated blob");
  await page.waitForTimeout(300);
  await clearToasts(page);
  await shot(page, "evidence-lightbox");
  await page.getByRole("dialog", { name: "poc-sample.png" }).getByRole("button", { name: "Đóng", exact: true }).last().click();
  await page.waitForSelector('[data-testid="evidence-lightbox"]', { state: "detached", timeout: 5000 });
  await page.locator('[data-testid="verify-drawer"] [data-testid^="evidence-delete-"]').first().click();
  await page.waitForSelector('[role="dialog"][aria-label="Xóa bằng chứng đính kèm?"]', { timeout: 5000 });
  await page.getByRole("dialog", { name: "Xóa bằng chứng đính kèm?" }).getByRole("button", { name: "Xóa bằng chứng", exact: true }).click();
  await page.waitForFunction(() => !document.querySelector('[data-testid="verify-drawer"] [data-testid="evidence-list"]')?.textContent?.includes("poc-sample.png"), null, { timeout: 10000 });
  record("evidence-delete", true, "evidence deleted and removed from list");
  await page.locator('[data-testid="verify-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { state: "detached", timeout: 5000 });

  note("11. Temp project: STRIDE manual note + evidence upload via stride assessment");
  await page.click('[data-testid="nav-stride"]');
  await page.waitForSelector('[data-testid="stride-matrix"]', { timeout: 15000 });
  const emptyCell = page.locator('[data-testid="stride-matrix"] button[data-category][data-status="EMPTY"]').first();
  await emptyCell.click();
  await page.waitForSelector('[data-testid="stride-drawer"]', { timeout: 5000 });
  await page.fill('[data-testid="stride-note"]', "Bằng chứng Playwright: đã kiểm tra cấu hình thực tế cho ô STRIDE.");
  await page.selectOption('[data-testid="stride-result"]', "NEEDS_REVIEW");
  await page.click('[data-testid="stride-save"]');
  await page.waitForSelector('[data-testid="evat-toast"]:has-text("Đã lưu đánh giá STRIDE")', { timeout: 10000 });
  await page.waitForSelector('[data-testid="stride-drawer"] [data-testid="evidence-file-input"]', { timeout: 5000 });
  await page.setInputFiles('[data-testid="stride-drawer"] [data-testid="evidence-file-input"]', SAMPLES.evidence);
  await page.waitForFunction(() => !document.querySelector('[data-testid="stride-drawer"] [data-testid="evidence-upload-button"]')?.disabled, null, { timeout: 5000 });
  await page.click('[data-testid="stride-drawer"] [data-testid="evidence-upload-button"]');
  await page.waitForFunction(() => document.querySelector('[data-testid="stride-drawer"] [data-testid="evidence-list"]')?.textContent?.includes("poc-sample.png"), null, { timeout: 15000 });
  record("stride-evidence-upload", true, "evidence attached to stride_assessment_id");
  await page.locator('[data-testid="stride-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="stride-drawer"]', { state: "detached", timeout: 5000 });

  note("12. Temp project deletion cleanup (0 rows + 0 orphan evidence files)");
  const remaining = await api(tempLeadToken, `/projects/${tempProjectId}`, { method: "DELETE" });
  const remainingSum = Object.values(remaining.remaining_rows || {}).reduce((sum, value) => sum + Number(value), 0);
  record("temp-project-delete-zero-rows", remainingSum === 0 && remaining.remaining_rows?.evidence_attachments === 0, JSON.stringify(remaining.remaining_rows));
  const filesAfterDelete = evidenceFiles();
  record("temp-project-delete-zero-orphan-files", JSON.stringify(filesAfterDelete) === JSON.stringify(evidenceSnapshotBefore), `files=${filesAfterDelete.length}`);
  tempProjectId = null;

  note("13. DEV_INFRA read-only UI + API");
  await logout(page);
  await login(page, "dev");
  await page.goto(`${BASE}/#/projects/${demoProject.id}/diagram`, { waitUntil: "domcontentloaded" });
  await waitDiagramReady(page, { minNodes: 8 });
  await page.locator("[data-node-id]").first().click();
  await page.waitForSelector('[data-testid="node-drawer"]', { timeout: 5000 });
  await page.click('[data-testid="node-override-toggle"]');
  await page.waitForSelector('[data-testid="graph-override-panel"]', { timeout: 5000 });
  const devPanelText = await page.locator('[data-testid="graph-override-panel"]').innerText();
  const crownDisabled = await page.locator('[data-testid="override-crown-toggle"]').isDisabled();
  record("dev-readonly-override-panel", devPanelText.includes("chỉ được xem dữ liệu") && crownDisabled, "override controls disabled for DEV_INFRA");
  await page.locator('[data-testid="node-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.click('[data-testid="nav-verifications"]');
  await page.waitForSelector('[data-testid="findings-table"]', { timeout: 15000 });
  const devCheckboxes = await page.locator('[data-testid^="finding-checkbox-"]').count();
  record("dev-readonly-no-bulk", devCheckboxes === 0, `checkboxes=${devCheckboxes}`);
  const devToken = await tokenOf(page);
  const devWrite = await api(devToken, `/projects/${demoProject.id}/verifications`, {
    method: "POST",
    expectStatus: 403,
    body: { finding_ref_id: "x", status: "CONFIRMED", evidence_note: "không được phép" },
  });
  record("dev-readonly-api-403", devWrite.detail?.code === "READ_ONLY_ROLE", devWrite.detail?.code || "");

  note("14. Runtime hygiene checks");
  record("elk-web-worker-used", workerUrls.some((url) => url.includes("elkWorker") || url.startsWith("blob:")), workerUrls.slice(0, 3).join(" | ") || "no worker captured");
  record("console-errors", issues.console.length === 0, issues.console.slice(0, 5).join(" | "));
  record("page-errors", issues.pageErrors.length === 0, issues.pageErrors.slice(0, 5).join(" | "));
  record("http-errors", issues.badResponses.length === 0, issues.badResponses.slice(0, 8).join(" | "));
  record("external-requests", issues.externalRequests.length === 0, issues.externalRequests.slice(0, 5).join(" | "));
  record("request-failures", issues.requestFailures.length === 0, issues.requestFailures.slice(0, 5).join(" | "));

  console.log(`\nALL ${results.length} CHECKS PASSED`);
  console.log(`Screenshots: ${SHOT_DIR}`);
  writeFileSync(path.join(SHOT_DIR, "verify-summary.json"), JSON.stringify({ base: BASE, results, steps, issues, shots: shotIndex }, null, 2));
} catch (error) {
  console.error(`\nVERIFY FAILED: ${error.message}`);
  try {
    const failureShot = await shot(page, "failure");
    console.error(`Screenshot: ${failureShot}`);
  } catch {
    // ignore
  }
  if (tempProjectId) {
    try {
      const token = await tokenOf(page);
      if (token) await api(token, `/projects/${tempProjectId}`, { method: "DELETE" });
    } catch {
      // ignore cleanup error
    }
  }
  console.error("Recent issues:", JSON.stringify(issues, null, 2).slice(0, 3000));
  writeFileSync(path.join(SHOT_DIR, "verify-summary.json"), JSON.stringify({ base: BASE, results, steps, issues, error: String(error), shots: shotIndex }, null, 2));
  await browser.close();
  process.exit(1);
}

await browser.close();
