import { chromium } from "playwright";
import { mkdirSync, readFileSync, statSync, writeFileSync, existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BASE = process.env.EVAT_BASE_URL || "http://127.0.0.1:8090";
const SHOT_DIR = process.env.EVAT_SHOT_DIR || "/tmp/evat-verify";
const HEADLESS = process.env.EVAT_HEADED !== "1";
mkdirSync(SHOT_DIR, { recursive: true });

const SAMPLES = {
  nessus: path.join(ROOT, "samples/nessus/scan.nessus"),
  k8s: path.join(ROOT, "samples/k8s/live_snapshot.json"),
  network: path.join(ROOT, "samples/network/enterprise-network.yaml"),
  ad: path.join(ROOT, "samples/ad/bloodhound.json"),
};

const issues = { console: [], pageErrors: [], badResponses: [], externalRequests: [], requestFailures: [] };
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
      // ignore malformed URL
    }
  });
  page.on("requestfailed", (req) => {
    issues.requestFailures.push(`[${label}] ${req.method()} ${req.url()} — ${req.failure()?.errorText || "failed"}`);
  });
  page.on("response", (res) => {
    if (res.status() >= 400) issues.badResponses.push(`[${label}] ${res.status()} ${res.request().method()} ${res.url()}`);
  });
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
    throw new Error(`API ${method} ${apiPath}: expected ${expectStatus}, got ${response.status} — ${text.slice(0, 200)}`);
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
    await page.waitForSelector('[data-testid="project-list"], [data-testid="create-project-button"]', { timeout: 15000 });
    await page.waitForFunction(() => document.querySelector('[data-testid="project-list"]') || document.querySelector('[data-testid="create-project-button"]'));
  }
}

async function logout(page) {
  await page.click('[data-testid="logout-button"]');
  await page.waitForSelector("#login-username", { timeout: 10000 });
}

async function waitDiagramReady(page, { minNodes = 1 } = {}) {
  await page.waitForSelector('[data-testid="evat-canvas"]', { timeout: 20000 });
  await page.waitForFunction((min) => document.querySelectorAll("[data-node-id]").length >= min, minNodes, { timeout: 20000 });
  await page.waitForFunction(() => !document.body.innerText.includes("Đang cập nhật sơ đồ"), null, { timeout: 15000 });
  await page.waitForTimeout(350);
}

async function geometryCheck(page, label, { minZoom = 0.7, minNodes = 1, expectNodes = null, expectEdges = null } = {}) {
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
    const report = {
      zoom,
      zoomText,
      nodeCount: nodes.length,
      edgeCount: edgeEls.length,
      labelCount: labelEls.length,
      dangling: 0,
      shortStems: 0,
      edgeNode: 0,
      clippedPaths: 0,
      clippedNodesViewport: 0,
      textOverflow: 0,
      nodeTextTruncated: 0,
      labelNodeOverlap: 0,
      labelLabelOverlap: 0,
      labelsAboveNodes: false,
      details: [],
    };
    const push = (kind, msg) => {
      if (report.details.length < 30) report.details.push(`${kind}: ${msg}`);
    };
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
      return {
        id: el.getAttribute("data-label-for"),
        text: el.getAttribute("data-label-text") || "",
        rect: { left: r.left, top: r.top, right: r.right, bottom: r.bottom },
        textRect: textEl ? textEl.getBoundingClientRect() : null,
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
    report.labelsAboveNodes === true &&
    report.zoom >= minZoom &&
    (expectNodes === null || report.nodeCount === expectNodes) &&
    (expectEdges === null || report.edgeCount === expectEdges);
  record(
    `geometry:${label}`,
    ok,
    `nodes=${report.nodeCount} edges=${report.edgeCount} labels=${report.labelCount} zoom=${report.zoom.toFixed(3)} (${report.zoomText}) dangling=${report.dangling} shortStems=${report.shortStems} edgeNode=${report.edgeNode} clippedPaths=${report.clippedPaths} clippedNodes=${report.clippedNodesViewport} textOverflow=${report.textOverflow} truncated=${report.nodeTextTruncated} labelNode=${report.labelNodeOverlap} labelLabel=${report.labelLabelOverlap} labelsAboveNodes=${report.labelsAboveNodes}${report.details.length ? ` | ${report.details.join(" ; ")}` : ""}`,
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
  await page.waitForSelector(`[data-testid="ingest-result-${kind}"]`, { timeout: 30000 });
}

const browser = await chromium.launch({ headless: HEADLESS });
const context = await browser.newContext({
  viewport: { width: 1600, height: 1000 },
  locale: "vi-VN",
  timezoneId: "Asia/Ho_Chi_Minh",
  acceptDownloads: true,
});
const page = await context.newPage();
attach(page, "main");

// The app ships a strict CSP (script-src 'self', no unsafe-eval). Playwright's built-in
// waitForFunction evaluates its predicate via eval in the page, so poll through CDP instead.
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
const tempProjectName = `QA Playwright ${stamp}`;
const tempProjectCode = `PW-${stamp}`;
const tempProjectDesc = "Dự án kiểm thử tự động E2E (sẽ xóa sau khi kiểm thử)";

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
  await shot(page, "projects-list");
  const leadToken = await tokenOf(page);
  assert(leadToken, "lead token missing");

  note("1. Create project via UI");
  await page.click('[data-testid="create-project-button"]');
  await page.waitForSelector('[role="dialog"] #project-name');
  await page.fill("#project-name", tempProjectName);
  await page.fill("#project-code", tempProjectCode);
  await page.fill("#project-desc", tempProjectDesc);
  await page.getByRole("dialog").getByRole("button", { name: "Tạo dự án", exact: true }).click();
  await page.waitForFunction(() => /#\/projects\/[0-9a-f-]+\/ingest/.test(location.hash), null, { timeout: 15000 });
  const projectId = await page.evaluate(() => location.hash.match(/#\/projects\/([0-9a-f-]+)/)[1]);
  await page.waitForSelector('[data-testid="ingest-card-nessus"]');
  record("project-created", Boolean(projectId), `id=${projectId.slice(0, 8)}… code=${tempProjectCode}`);

  note("2. Ingest 4 sample sources via UI (+ invalid upload 422)");
  const badFile = "/tmp/evat-invalid-sample.nessus";
  writeFileSync(badFile, "this-is-not-a-nessus-file");
  await page.setInputFiles('[data-testid="ingest-input-nessus"]', badFile);
  await page.click('[data-testid="ingest-submit-nessus"]');
  await page.waitForSelector('[data-testid="ingest-card-nessus"] [role="alert"]', { timeout: 15000 });
  const badAlert = await page.locator('[data-testid="ingest-card-nessus"] [role="alert"]').innerText();
  record("ingest-invalid-422", badAlert.length > 5, badAlert.replace(/\s+/g, " ").slice(0, 90));

  await uploadSample(page, "nessus", SAMPLES.nessus);
  await uploadSample(page, "k8s", SAMPLES.k8s, { sourceMode: "LIVE_SNAPSHOT" });
  await uploadSample(page, "network", SAMPLES.network);
  await uploadSample(page, "ad", SAMPLES.ad);
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="ingest-history-table"] tbody tr').length >= 4, null, { timeout: 15000 });
  const batchRows = await page.locator('[data-testid="ingest-history-table"] tbody tr').count();
  const lastSummary = await page.locator('[data-testid="ingest-last-summary"]').innerText();
  record("ingest-history", batchRows === 4, `rows=${batchRows} | last="${lastSummary.replace(/\s+/g, " ").slice(0, 80)}"`);
  await shot(page, "ingest-results");

  note("3. Diagram geometric checks (standard)");
  await page.click('[data-testid="nav-diagram"]');
  await waitDiagramReady(page, { minNodes: 20 });
  const standardGeo = await geometryCheck(page, "standard", { minZoom: 0.7, expectNodes: 29, expectEdges: 34 });
  await shot(page, "diagram-standard");

  note("4. Lint modal + JSON modal + SVG/PNG export + subdiagram + edge provenance");
  await page.click('[data-testid="diagram-lint-button"]');
  await page.waitForSelector('[data-testid="lint-list"] li', { timeout: 5000 });
  const lintCount = await page.locator('[data-testid="lint-list"] li').count();
  record("lint-modal", lintCount > 0, `issues=${lintCount}`);
  await page.keyboard.press("Escape");
  await page.waitForSelector('[data-testid="lint-list"]', { state: "detached", timeout: 5000 });

  await page.click('[data-testid="diagram-more-menu"]');
  await page.getByRole("menuitem", { name: "Xem JSON dữ liệu" }).click();
  await page.waitForSelector('[data-testid="diagram-json"]');
  const jsonText = await page.locator('[data-testid="diagram-json"]').innerText();
  record("json-modal", jsonText.includes('"nodes"') && jsonText.includes('"attack_paths"'), `chars=${jsonText.length}`);
  await page.keyboard.press("Escape");
  await page.waitForSelector('[data-testid="diagram-json"]', { state: "detached", timeout: 5000 });

  await page.click('[data-testid="diagram-more-menu"]');
  const svgDownload = await downloadByClick(page, () => page.getByRole("menuitem", { name: "Xuất SVG" }).click(), path.join(SHOT_DIR, "diagram-export.svg"));
  const svgText = readFileSync(svgDownload.path, "utf8");
  record("export-svg", svgText.includes("<svg") && svgText.includes("data-node-id"), `size=${svgDownload.size} file=${svgDownload.filename}`);

  await page.click('[data-testid="diagram-more-menu"]');
  const pngDownload = await downloadByClick(page, () => page.getByRole("menuitem", { name: "Xuất PNG" }).click(), path.join(SHOT_DIR, "diagram-export.png"));
  record("export-png", pngDownload.size > 5000, `size=${pngDownload.size} file=${pngDownload.filename}`);
  await page.waitForTimeout(250);

  const clusterLocator = page.locator('[data-node-id][data-cluster="true"]').first();
  await clusterLocator.click();
  await page.waitForSelector('[data-testid="node-drawer"]');
  await page.click('[data-testid="open-subdiagram"]');
  await page.waitForSelector('[data-testid="subdiagram-back"]', { timeout: 15000 });
  const subGeo = await geometryCheck(page, "subdiagram", { minZoom: 0.7, minNodes: 2 });
  await shot(page, "diagram-subdiagram");
  await page.click('[data-testid="subdiagram-back"]');
  await waitDiagramReady(page, { minNodes: 20 });
  record("subdiagram-roundtrip", subGeo.nodeCount >= 2, `subNodes=${subGeo.nodeCount}`);

  const inferredEdge = await page.evaluate(() => {
    const el = document.querySelector('path[data-edge-id][data-provenance="INFERRED"][data-status="ACTIVE"]');
    if (!el) return null;
    return {
      id: el.getAttribute("data-edge-id"),
      label: el.getAttribute("data-edge-label"),
      source: el.getAttribute("data-source"),
      target: el.getAttribute("data-target"),
    };
  });
  assert(inferredEdge, "no inferred active edge found");
  await page.locator(`[data-label-for="${inferredEdge.id}"]`).click();
  await page.waitForSelector('[data-testid="edge-drawer"]', { timeout: 5000 });
  const edgeDrawerText = await page.locator('[data-testid="edge-drawer"]').innerText();
  record("edge-drawer-inferred", edgeDrawerText.includes("Suy luận [Inferred]"), inferredEdge.label);
  await page.fill('[data-testid="edge-note"]', "Xác nhận từ log kiểm thử Playwright.");
  await page.click('[data-testid="edge-confirm"]');
  await page.waitForSelector('[data-testid="edge-drawer"]', { state: "detached", timeout: 10000 });
  const confirmedEdgeTarget = {
    ...inferredEdge,
    baseLabel: inferredEdge.label.replace(" · [Inferred]", ""),
  };
  await page.waitForFunction(
    ({ source, target, baseLabel }) => {
      const edges = Array.from(document.querySelectorAll("path[data-edge-id]"));
      return edges.some(
        (el) =>
          el.getAttribute("data-source") === source &&
          el.getAttribute("data-target") === target &&
          (el.getAttribute("data-edge-label") === baseLabel || el.getAttribute("data-edge-label") === `${baseLabel} · [Inferred]`) &&
          el.getAttribute("data-provenance") === "OBSERVED" &&
          el.getAttribute("data-status") === "CONFIRMED",
      );
    },
    confirmedEdgeTarget,
    { timeout: 15000 },
  );
  await waitDiagramReady(page, { minNodes: 20 });
  record("edge-confirm-provenance", true, `confirmed "${inferredEdge.label}" → OBSERVED/CONFIRMED`);

  note("5. Attack Path + report + layer modes");
  await page.click('[data-testid="diagram-mode-attack"]');
  await page.waitForTimeout(400);
  const onPathNodes = await page.locator('[data-node-id][data-on-path="true"]').count();
  record("attack-mode", onPathNodes > 0, `onPathNodes=${onPathNodes}`);
  await shot(page, "diagram-attack");
  await geometryCheck(page, "attack", { minZoom: 0.7, minNodes: 20 });

  await page.click('[data-testid="diagram-mode-report"]');
  await page.waitForFunction(() => document.querySelectorAll("[data-node-id]").length < 29 && !document.body.innerText.includes("Đang cập nhật sơ đồ"), null, { timeout: 15000 });
  await page.waitForTimeout(300);
  const reportGeo = await geometryCheck(page, "report", { minZoom: 0.7, minNodes: 2 });
  record("report-mode-compact", reportGeo.nodeCount < standardGeo.nodeCount, `reportNodes=${reportGeo.nodeCount} < ${standardGeo.nodeCount}`);
  await shot(page, "diagram-report");
  await page.click('[data-testid="diagram-mode-standard"]');
  await waitDiagramReady(page, { minNodes: 29 });

  const expectedNoAd = (await api(leadToken, `/projects/${projectId}/graph?layers=NETWORK,APP_K8S`)).nodes.length;
  await page.click('[data-testid="layer-toggle-AD"]');
  await page.waitForFunction((expected) => document.querySelectorAll("[data-node-id]").length === expected && !document.body.innerText.includes("Đang cập nhật sơ đồ"), expectedNoAd, { timeout: 15000 });
  await page.waitForTimeout(300);
  const layerGeo = await geometryCheck(page, "layer-no-ad", { minZoom: 0.7, expectNodes: expectedNoAd });
  record("layer-toggle", layerGeo.nodeCount === expectedNoAd && expectedNoAd < standardGeo.nodeCount, `AD layer off → ${expectedNoAd} nodes (from ${standardGeo.nodeCount})`);
  await page.click('[data-testid="layer-toggle-AD"]');
  await waitDiagramReady(page, { minNodes: 29 });

  note("6. Overview baseline snapshot BEFORE verification + exports");
  await page.click('[data-testid="nav-overview"]');
  await page.waitForSelector('[data-testid="kpi-layer-1"]', { timeout: 15000 });
  await page.waitForFunction(() => !document.body.innerText.includes("Đang tổng hợp KPI"));
  await page.click('[data-testid="create-snapshot-button"]');
  await page.waitForSelector('[data-testid="snapshot-label"]');
  await page.fill('[data-testid="snapshot-label"]', "Baseline Playwright");
  await page.selectOption('[data-testid="snapshot-kind"]', "BASELINE");
  await page.getByRole("dialog").getByRole("button", { name: "Tạo snapshot", exact: true }).click();
  await page.waitForSelector('[data-testid="snapshot-label"]', { state: "detached", timeout: 10000 });
  await page.waitForFunction(() => document.body.innerText.includes("Baseline Playwright"), null, { timeout: 10000 });
  const baselineValue = await page.inputValue('[data-testid="baseline-select"]');
  record("snapshot-baseline", Boolean(baselineValue), `baseline selected`);

  const jsonDl = await downloadByClick(page, () => page.click('[data-testid="overview-export-json"]'), path.join(SHOT_DIR, "findings-export.json"));
  const jsonExport = JSON.parse(readFileSync(jsonDl.path, "utf8"));
  record("export-findings-json", Array.isArray(jsonExport.findings) && jsonExport.findings.length === 43, `findings=${jsonExport.findings?.length} file=${jsonDl.filename}`);
  const xlsxDl = await downloadByClick(page, () => page.click('[data-testid="overview-export-xlsx"]'), path.join(SHOT_DIR, "findings-export.xlsx"));
  record("export-findings-xlsx", xlsxDl.size > 2000, `size=${xlsxDl.size} file=${xlsxDl.filename}`);
  const drawioDl = await downloadByClick(page, () => page.click('[data-testid="overview-export-drawio"]'), path.join(SHOT_DIR, "diagram-export.drawio"));
  const drawioText = readFileSync(drawioDl.path, "utf8");
  record("export-drawio", drawioText.includes("<mxfile") || drawioText.includes("<diagram"), `size=${drawioDl.size} file=${drawioDl.filename}`);
  await shot(page, "overview-before");

  note("7. In-place verification of WEBADMIN in diagram drawer (MITIGATED_BY_CONTROL + SEGMENTATION)");
  await page.click('[data-testid="nav-diagram"]');
  await waitDiagramReady(page, { minNodes: 29 });
  const webadmin = page.locator('[data-node-id][data-node-label="WEBADMIN"]');
  await webadmin.click();
  await page.waitForSelector('[data-testid="node-drawer"]', { timeout: 5000 });
  await page.waitForSelector('[data-testid="node-drawer"] [data-testid^="node-finding-open-"]', { timeout: 10000 });
  const nodeFindingCount = await page.locator('[data-testid="node-drawer"] [data-testid^="node-finding-open-"]').count();
  await page.locator('[data-testid="node-drawer"] [data-testid^="node-finding-open-"]').first().click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { timeout: 5000 });
  const statusOptions = await page.locator('[data-testid^="verify-status-"]').count();
  const drawerText = await page.locator('[data-testid="verify-drawer"]').innerText();
  record("verify-drawer-no-safe", statusOptions === 5 && !drawerText.includes("SAFE"), `statusOptions=${statusOptions} nodeFindings=${nodeFindingCount}`);
  await page.click('[data-testid="verify-status-MITIGATED_BY_CONTROL"]');
  await page.selectOption("#verify-control", "SEGMENTATION");
  await page.fill('[data-testid="verify-note"]', "Bằng chứng Playwright: đã xác nhận phân vùng cách ly tại WEBADMIN.");
  await page.waitForFunction(() => {
    const el = document.querySelector('[data-testid="verify-preview"]');
    return el && el.textContent.includes("Trung bình") && el.textContent.includes("Nội bộ có lọc");
  }, null, { timeout: 8000 });
  await page.click('[data-testid="verify-save"]');
  await page.waitForSelector('[data-testid="verify-feedback"]', { timeout: 15000 });
  const feedbackText = await page.locator('[data-testid="verify-feedback"]').innerText();
  record(
    "verification-lateral-rule",
    feedbackText.includes("Đã triệt tiêu") && feedbackText.includes("di chuyển ngang"),
    feedbackText.replace(/\s+/g, " ").slice(0, 170),
  );
  await shot(page, "verification-drawer");
  await page.locator('[data-testid="verify-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { state: "detached", timeout: 5000 });
  await page.waitForFunction(() => {
    const node = document.querySelector('[data-node-id][data-node-label="WEBADMIN"]');
    return node && node.getAttribute("data-severity") === "MEDIUM";
  }, null, { timeout: 15000 });
  record("inplace-node-severity-updated", true, "WEBADMIN residual HIGH → MEDIUM (1 step only because of lateral flag)");
  await page.locator('[data-testid="node-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="node-drawer"]', { state: "detached", timeout: 5000 });
  await waitDiagramReady(page, { minNodes: 29 });

  note("7b. In-place verification of API-01 (strong isolation, no lateral flag → 2 steps, paths eliminated)");
  await page.locator('[data-node-id][data-node-label="API-01"]').click();
  await page.waitForSelector('[data-testid="node-drawer"]', { timeout: 5000 });
  await page.waitForSelector('[data-testid="node-drawer"] [data-testid^="node-finding-open-"]', { timeout: 10000 });
  await page.locator('[data-testid="node-drawer"] [data-testid^="node-finding-open-"]').first().click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { timeout: 5000 });
  await page.click('[data-testid="verify-status-MITIGATED_BY_CONTROL"]');
  await page.selectOption("#verify-control", "SEGMENTATION");
  await page.fill('[data-testid="verify-note"]', "Bằng chứng Playwright: phân vùng cách ly cho API-01 đã được xác nhận.");
  await page.waitForFunction(() => {
    const el = document.querySelector('[data-testid="verify-preview"]');
    return el && el.textContent.includes("Thông tin") && el.textContent.includes("Cách ly");
  }, null, { timeout: 8000 });
  await page.click('[data-testid="verify-save"]');
  await page.waitForSelector('[data-testid="verify-feedback"]', { timeout: 15000 });
  const feedbackStrong = await page.locator('[data-testid="verify-feedback"]').innerText();
  record("verification-strong-isolation", feedbackStrong.includes("Đã triệt tiêu") && /Đã triệt tiêu [1-9]/.test(feedbackStrong), feedbackStrong.replace(/\s+/g, " ").slice(0, 170));
  await page.locator('[data-testid="verify-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { state: "detached", timeout: 5000 });
  await page.waitForFunction(() => {
    const node = document.querySelector('[data-node-id][data-node-label="API-01"]');
    return node && node.getAttribute("data-severity") === "INFO";
  }, null, { timeout: 15000 });
  record("inplace-node-severity-updated-api01", true, "API-01 residual MEDIUM → INFO (2 steps, isolated) after graph refresh");
  await page.locator('[data-testid="node-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="node-drawer"]', { state: "detached", timeout: 5000 });
  await waitDiagramReady(page, { minNodes: 29 });

  note("8. Overview retest diff after verification");
  await page.click('[data-testid="nav-overview"]');
  await page.waitForSelector('[data-testid="kpi-layer-1"]', { timeout: 15000 });
  await page.waitForFunction(() => !document.body.innerText.includes("Đang tổng hợp KPI"));
  const baselineOptions = await page.locator('[data-testid="baseline-select"] option').allInnerTexts();
  assert(baselineOptions.some((text) => text.includes("Baseline Playwright")), "baseline snapshot missing in selector");
  await page.click('[data-testid="run-retest-diff"]');
  await page.waitForSelector('[data-testid="retest-diff-result"]', { timeout: 15000 });
  const diffPathsBlocked = Number(await page.locator('[data-testid="diff-paths-blocked"]').innerText());
  const diffStillOpen = Number(await page.locator('[data-testid="diff-still-open"]').innerText());
  const diffFixed = Number(await page.locator('[data-testid="diff-fixed"]').innerText());
  const diffNew = Number(await page.locator('[data-testid="diff-new"]').innerText());
  record("retest-diff", diffPathsBlocked > 0 && diffStillOpen > 0, `blockedPaths=${diffPathsBlocked} stillOpen=${diffStillOpen} fixed=${diffFixed} new=${diffNew}`);
  await page.getByRole("tab", { name: /Đường tấn công/ }).click();
  await page.waitForFunction(() => document.querySelector('[data-testid="retest-diff-result"]')?.textContent?.includes("Đã chặn"));
  const blockedItems = await page.locator('[data-testid="retest-diff-result"] li').count();
  record("retest-paths-tab", blockedItems > 0, `pathItems=${blockedItems}`);
  await shot(page, "overview-retest");

  note("9. Verifications page: KPI, filters, create + delete verification");
  await page.click('[data-testid="nav-verifications"]');
  await page.waitForSelector('[data-testid="findings-table"]', { timeout: 15000 });
  const rowsAll = await page.locator('[data-testid="findings-table"] tbody tr').count();
  record("verifications-table", rowsAll === 43, `rows=${rowsAll}`);
  await shot(page, "verifications");
  await page.selectOption('[data-testid="findings-filter-status"]', "MITIGATED_BY_CONTROL");
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="findings-table"] tbody tr').length === 2, null, { timeout: 5000 });
  const filteredRowText = await page.locator('[data-testid="findings-table"]').innerText();
  record(
    "verifications-filter-status",
    filteredRowText.toLowerCase().includes("webadmin") && filteredRowText.toLowerCase().includes("api-01"),
    "filter MITIGATED_BY_CONTROL → 2 rows (WEBADMIN + API-01)",
  );
  await page.getByRole("button", { name: "Xóa bộ lọc" }).click();
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="findings-table"] tbody tr').length === 43, null, { timeout: 5000 });
  await page.fill('[data-testid="findings-search"]', "WEBADMIN");
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="findings-table"] tbody tr').length === 1, null, { timeout: 5000 });
  record("verifications-search", true, "search WEBADMIN → 1 row");
  await page.getByRole("button", { name: "Xóa bộ lọc" }).click();
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="findings-table"] tbody tr').length === 43, null, { timeout: 5000 });

  const firstUnverified = page.locator('[data-testid="findings-table"] tbody tr', { hasText: "Chưa xác minh" }).first();
  const targetRef = await firstUnverified.getAttribute("data-finding-ref");
  await firstUnverified.click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { timeout: 5000 });
  await page.click('[data-testid="verify-status-FALSE_POSITIVE"]');
  await page.fill('[data-testid="verify-note"]', "Bằng chứng Playwright: kiểm tra thủ công xác nhận dương tính giả.");
  await page.waitForFunction(() => document.querySelector('[data-testid="verify-preview"]')?.textContent?.includes("Đã xử lý"), null, { timeout: 8000 });
  await page.click('[data-testid="verify-save"]');
  await page.waitForSelector('[data-testid="verify-feedback"]', { timeout: 15000 });
  await page.click('[data-testid="verify-delete"]');
  await page.waitForSelector('[role="dialog"][aria-label="Xóa bản ghi xác minh?"]');
  await page.getByRole("dialog", { name: "Xóa bản ghi xác minh?" }).getByRole("button", { name: "Xóa xác minh", exact: true }).click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { state: "detached", timeout: 10000 });
  await page.waitForFunction(
    (ref) => {
      const row = document.querySelector(`[data-finding-ref="${ref}"]`);
      return row && row.textContent.includes("Chưa xác minh");
    },
    targetRef,
    { timeout: 10000 },
  );
  record("verification-create-delete", true, `finding ${targetRef.slice(0, 16)}… false-positive then deleted → UNVERIFIED`);

  note("10. STRIDE matrix + manual note + unmapped tab");
  await page.click('[data-testid="nav-stride"]');
  await page.waitForSelector('[data-testid="stride-matrix"]', { timeout: 15000 });
  const strideRows = await page.locator('[data-testid="stride-matrix"] tbody tr').count();
  const emptyCell = page.locator('[data-testid="stride-matrix"] button[data-category][data-status="EMPTY"]').first();
  const emptyCount = await page.locator('[data-testid="stride-matrix"] button[data-category][data-status="EMPTY"]').count();
  const autoCount = await page.locator('[data-testid="stride-matrix"] button[data-category][data-status="AUTO"]').count();
  assert(await emptyCell.count(), "no EMPTY stride cell found");
  const cellInfo = await emptyCell.evaluate((el) => ({
    rowKey: el.closest("tr")?.getAttribute("data-target-key"),
    category: el.getAttribute("data-category"),
  }));
  await shot(page, "stride-matrix");
  await emptyCell.click();
  await page.waitForSelector('[data-testid="stride-drawer"]', { timeout: 5000 });
  const strideDrawerText = await page.locator('[data-testid="stride-drawer"]').innerText();
  const promptCount = await page.locator('[data-testid="stride-drawer"] ol li').count();
  record("stride-ai-default-off", strideDrawerText.includes("AI Advisory đang tắt") && promptCount > 0, `guidedPrompts=${promptCount}`);
  await page.fill('[data-testid="stride-note"]', "Playwright: cần kiểm tra thêm cấu hình xác thực hai đầu luồng.");
  await page.selectOption('[data-testid="stride-result"]', "NEEDS_REVIEW");
  await page.click('[data-testid="stride-save"]');
  await page.waitForSelector('[data-testid="stride-drawer"]', { state: "detached", timeout: 5000 }).catch(() => {});
  await page.waitForFunction(
    ({ rowKey, category }) => {
      const row = document.querySelector(`[data-testid="stride-matrix"] tbody tr[data-target-key="${CSS.escape(rowKey || "")}"]`);
      const cell = row?.querySelector(`button[data-category="${category}"]`);
      return cell && cell.getAttribute("data-status") === "MANUAL";
    },
    cellInfo,
    { timeout: 10000 },
  );
  record("stride-manual-note", true, `rows=${strideRows} emptyCells=${emptyCount} autoCells=${autoCount} → cell ${cellInfo.category} MANUAL`);
  if (await page.locator('[data-testid="stride-drawer"]').count()) {
    await page.locator('[data-testid="stride-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  }
  await page.waitForSelector('[data-testid="stride-drawer"]', { state: "detached", timeout: 5000 });
  await page.getByRole("tab", { name: /Phát hiện chưa gán nhãn/ }).click();
  await page.waitForTimeout(300);
  const unmappedBody = await page.locator("body").innerText();
  record(
    "stride-unmapped-tab",
    unmappedBody.includes("Tất cả phát hiện đã có ánh xạ STRIDE") || unmappedBody.includes("chưa có ánh xạ STRIDE"),
    "unmapped tab rendered",
  );

  note("11. Role checks: DEV_INFRA read-only");
  await logout(page);
  await login(page, "dev");
  const devBanner = await page.locator("body").innerText();
  record("dev-readonly-projects", devBanner.includes("DEV_INFRA") && (await page.locator('[data-testid="create-project-button"]').count()) === 0, "no create button + read-only banner");
  const demoCard = page.locator('[data-testid="project-card"]', { hasText: "Demo EVAT" }).first();
  assert(await demoCard.count(), "demo project card missing");
  const demoMenu = demoCard.locator('[data-testid^="project-menu-"]');
  await demoMenu.click();
  await page.getByRole("menuitem", { name: "Nạp dữ liệu" }).click();
  await page.waitForSelector('[data-testid="ingest-card-nessus"]', { timeout: 10000 });
  const devIngestText = await page.locator("body").innerText();
  const devSubmitDisabled = await page.locator('[data-testid="ingest-submit-nessus"]').isDisabled();
  const devInputDisabled = await page.locator('[data-testid="ingest-input-nessus"]').isDisabled();
  record("dev-readonly-ingest", devIngestText.includes("DEV_INFRA chỉ được xem") && devSubmitDisabled && devInputDisabled, `submitDisabled=${devSubmitDisabled} inputDisabled=${devInputDisabled}`);
  const demoProjectId = await page.evaluate(() => location.hash.match(/#\/projects\/([0-9a-f-]+)/)[1]);
  await page.click('[data-testid="nav-diagram"]');
  await waitDiagramReady(page, { minNodes: 20 });
  await page.locator('[data-node-id][data-node-label="WEBADMIN"]').click();
  await page.waitForSelector('[data-testid="node-drawer"]');
  await page.locator('[data-testid="node-drawer"] [data-testid^="node-finding-open-"]').first().click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { timeout: 5000 });
  const devDrawerText = await page.locator('[data-testid="verify-drawer"]').innerText();
  const devSaveCount = await page.locator('[data-testid="verify-save"]').count();
  record("dev-readonly-verification", devSaveCount === 0 && devDrawerText.includes("chỉ được xem dữ liệu"), `saveButtons=${devSaveCount}`);
  await page.locator('[data-testid="verify-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { state: "detached" });
  await page.locator('[data-testid="node-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="node-drawer"]', { state: "detached" });
  const devToken = await tokenOf(page);
  const devWrite = await api(devToken, `/projects/${demoProjectId}/verifications`, {
    method: "POST",
    body: { finding_ref_id: "VA:demo:1", status: "CONFIRMED", evidence_note: "should fail" },
    expectStatus: 403,
  });
  record("dev-api-403", devWrite.detail?.code === "READ_ONLY_ROLE", `code=${devWrite.detail?.code}`);
  await shot(page, "dev-readonly-drawer-closed");
  await logout(page);

  note("12. Role checks: PLATFORM_ADMIN admin console + project 403");
  await login(page, "admin");
  const userRows = await page.locator('[data-testid="admin-users-table"] tbody tr').count();
  const usersText = await page.locator('[data-testid="admin-users-table"]').innerText();
  record("admin-users", userRows >= 4 && ["lead", "engineer", "dev", "admin"].every((name) => usersText.includes(name)), `users=${userRows}`);
  await shot(page, "admin-users");
  await page.getByRole("tab", { name: /Nhật ký kiểm toán/ }).click();
  await page.waitForSelector('[data-testid="admin-audit-table"] tbody tr', { timeout: 10000 });
  const auditRows = await page.locator('[data-testid="admin-audit-table"] tbody tr').count();
  const auditText = await page.locator('[data-testid="admin-audit-table"]').innerText();
  record("admin-audit", auditRows > 0 && auditText.includes("Tạo dự án"), `rows=${auditRows}`);
  await page.getByRole("tab", { name: /Tính năng & Sức khỏe/ }).click();
  await page.waitForSelector('[data-testid="flag-ai-advisory"]', { timeout: 5000 });
  const featuresText = await page.locator("body").innerText();
  const cloudDisabled = await page.locator('[data-testid="flag-cloud-iac"]').isDisabled();
  record("admin-health-rls", featuresText.includes("9/9 bảng dữ liệu dự án") && cloudDisabled, `cloudIacDisabled=${cloudDisabled}`);
  const aiToggle = page.locator('[data-testid="flag-ai-advisory"]');
  assert((await aiToggle.getAttribute("aria-checked")) === "false", "AI advisory should default off");
  await aiToggle.click();
  await page.waitForFunction(() => document.querySelector('[data-testid="flag-ai-advisory"]')?.getAttribute("aria-checked") === "true", null, { timeout: 8000 });
  await aiToggle.click();
  await page.waitForFunction(() => document.querySelector('[data-testid="flag-ai-advisory"]')?.getAttribute("aria-checked") === "false", null, { timeout: 8000 });
  record("admin-ai-toggle-roundtrip", true, "AI advisory off → on → off");
  await shot(page, "admin-features");
  await page.evaluate(() => {
    location.hash = "#/projects";
  });
  await page.waitForSelector('[data-testid="forbidden-page"]', { timeout: 8000 });
  const forbiddenText = await page.locator('[data-testid="forbidden-page"]').innerText();
  record("admin-project-forbidden-ui", forbiddenText.includes("PLATFORM_ADMIN"), forbiddenText.replace(/\s+/g, " ").slice(0, 100));
  await shot(page, "admin-forbidden");
  const adminToken = await tokenOf(page);
  const adminProjects = await api(adminToken, "/projects", { expectStatus: 403 });
  record("admin-project-403-api", adminProjects.detail?.code === "PLATFORM_ADMIN_NO_PROJECT_ACCESS", `code=${adminProjects.detail?.code}`);
  await logout(page);

  note("13. VA_ENGINEER login + dark theme diagram screenshot");
  await login(page, "engineer");
  const engineerDemoCard = page.locator('[data-testid="project-card"]', { hasText: "Demo EVAT" }).first();
  await engineerDemoCard.locator('[data-testid^="project-menu-"]').click();
  await page.getByRole("menuitem", { name: "Mở sơ đồ DFD" }).click();
  await waitDiagramReady(page, { minNodes: 20 });
  await page.click('[data-testid="theme-toggle"]');
  await page.waitForFunction(() => document.documentElement.classList.contains("dark"), null, { timeout: 5000 });
  await page.waitForTimeout(250);
  await geometryCheck(page, "demo-dark", { minZoom: 0.7, minNodes: 20 });
  await shot(page, "diagram-dark");
  await page.click('[data-testid="theme-toggle"]');
  await page.waitForFunction(() => !document.documentElement.classList.contains("dark"), null, { timeout: 5000 });
  record("theme-toggle", true, "light → dark → light");
  await logout(page);

  note("14. Lead: project status transitions + delete temp project (DRAFT/TEST → 0 rows)");
  await login(page, "lead");
  const tempCard = page.locator('[data-testid="project-card"]', { hasText: tempProjectName }).first();
  await tempCard.waitFor({ timeout: 10000 });
  const menuButton = page.locator(`[data-testid="project-menu-${tempProjectCode}"]`);
  await menuButton.click();
  await page.getByRole("menuitem", { name: "Kích hoạt dự án" }).click();
  await page.waitForFunction((name) => {
    const card = Array.from(document.querySelectorAll('[data-testid="project-card"]')).find((el) => el.textContent.includes(name));
    return card && card.textContent.includes("Đang hoạt động");
  }, tempProjectName, { timeout: 10000 });
  await menuButton.click();
  await page.getByRole("menuitem", { name: "Chuyển sang kiểm thử" }).click();
  await page.waitForFunction((name) => {
    const card = Array.from(document.querySelectorAll('[data-testid="project-card"]')).find((el) => el.textContent.includes(name));
    return card && card.textContent.includes("Kiểm thử");
  }, tempProjectName, { timeout: 10000 });
  await menuButton.click();
  await page.getByRole("menuitem", { name: "Chuyển về bản nháp" }).click();
  await page.waitForFunction((name) => {
    const card = Array.from(document.querySelectorAll('[data-testid="project-card"]')).find((el) => el.textContent.includes(name));
    return card && card.textContent.includes("Bản nháp");
  }, tempProjectName, { timeout: 10000 });
  record("project-status-transitions", true, "DRAFT → ACTIVE → TEST → DRAFT");

  await menuButton.click();
  await page.getByRole("menuitem", { name: "Xóa dự án" }).click();
  await page.waitForSelector('[role="dialog"]');
  await page.getByRole("button", { name: "Xóa vĩnh viễn", exact: true }).click();
  await page.waitForSelector('[data-testid="evat-toast"]:has-text("Còn 0 bản ghi")', { timeout: 10000 });
  const deleteToast = await page.locator('[data-testid="evat-toast"]:has-text("Còn 0 bản ghi")').last().innerText();
  record("project-delete-cleanup", deleteToast.includes("Còn 0 bản ghi"), deleteToast.replace(/\s+/g, " ").slice(0, 120));
  await page.waitForFunction((code) => !document.querySelector(`[data-testid="project-menu-${code}"]`), tempProjectCode, { timeout: 10000 });
  const leadToken2 = await tokenOf(page);
  const projectsAfter = await api(leadToken2, "/projects");
  const leftover = projectsAfter.projects.find((project) => project.code === tempProjectCode);
  record("project-deleted-api", !leftover, `projectsRemaining=${projectsAfter.projects.length}`);

  note("15. Demo project final screenshots");
  const demoCardFinal = page.locator('[data-testid="project-card"]', { hasText: "Demo EVAT" }).first();
  await demoCardFinal.locator('[data-testid^="project-menu-"]').click();
  await page.getByRole("menuitem", { name: "Mở sơ đồ DFD" }).click();
  await waitDiagramReady(page, { minNodes: 20 });
  await geometryCheck(page, "demo-final", { minZoom: 0.7, minNodes: 20 });
  await shot(page, "demo-diagram");
  await page.click('[data-testid="nav-overview"]');
  await page.waitForSelector('[data-testid="kpi-layer-1"]', { timeout: 15000 });
  await page.waitForFunction(() => !document.body.innerText.includes("Đang tổng hợp KPI"));
  await shot(page, "demo-overview");

  note("16. Runtime hygiene checks");
  const expectedBad = (item) => item.includes(" 422 ") && item.includes("/ingest/nessus");
  const expectedConsole = (item) => item.includes("status of 422") && item.includes("Failed to load resource");
  const filteredBad = issues.badResponses.filter((item) => !item.includes("favicon") && !expectedBad(item));
  const filteredConsole = issues.console.filter((item) => !expectedConsole(item));
  record("console-errors", filteredConsole.length === 0, filteredConsole.slice(0, 5).join(" | "));
  record("expected-invalid-422-only", issues.badResponses.filter(expectedBad).length === 1 && issues.console.filter(expectedConsole).length === 1, "deliberate invalid Nessus upload rejected once with 422");
  record("page-errors", issues.pageErrors.length === 0, issues.pageErrors.slice(0, 5).join(" | "));
  record("http-errors", filteredBad.length === 0, filteredBad.slice(0, 8).join(" | "));
  record("external-requests", issues.externalRequests.length === 0, issues.externalRequests.slice(0, 5).join(" | "));
  record("request-failures", issues.requestFailures.length === 0, issues.requestFailures.slice(0, 5).join(" | "));

  console.log(`\nALL ${results.length} CHECKS PASSED`);
  console.log(`Screenshots: ${SHOT_DIR}`);
  writeFileSync(path.join(SHOT_DIR, "verify-summary.json"), JSON.stringify({ base: BASE, results, steps, issues, shots: shotIndex }, null, 2));
} catch (error) {
  console.error(`\nVERIFY FAILED: ${error.message}`);
  try {
    await shot(page, "failure");
    console.error(`Screenshot: ${path.join(SHOT_DIR, "failure.png")}`);
  } catch {
    // ignore screenshot failure
  }
  console.error("Recent issues:", JSON.stringify(issues, null, 2).slice(0, 3000));
  writeFileSync(path.join(SHOT_DIR, "verify-summary.json"), JSON.stringify({ base: BASE, results, steps, issues, error: String(error), shots: shotIndex }, null, 2));
  await browser.close();
  process.exit(1);
}

await browser.close();
