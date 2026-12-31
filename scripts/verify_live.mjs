import { chromium } from "playwright";
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync, existsSync } from "node:fs";
import { inflateSync } from "node:zlib";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BASE = process.env.EVAT_BASE_URL || "http://127.0.0.1:8091";
const SHOT_DIR = process.env.EVAT_SHOT_DIR || path.join(os.homedir(), ".capy/work/evat-shots-v23");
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
    const casingEls = Array.from(document.querySelectorAll("path[data-edge-casing]"));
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
        integrated: el.getAttribute("data-integrated-boundary") === "true",
        boundaryName: el.getAttribute("data-boundary-name") || "",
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
      integratedBoundaryCount: 0,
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
      casingCount: casingEls.length,
      casingWidthViolations: 0,
      casingColorViolations: 0,
      neutralDefaultEdges: 0,
      blueDefaultEdges: 0,
      laneOverlaps: 0,
      maxLaneOverlap: 0,
      labelsAboveNodes: false,
      details: [],
    };
    const push = (kind, msg) => {
      if (report.details.length < 30) report.details.push(`${kind}: ${msg}`);
    };
    const expectedCasing = document.documentElement.classList.contains("dark") ? "rgb(15, 23, 42)" : "rgb(248, 250, 252)";
    for (const casing of casingEls) {
      const cs = getComputedStyle(casing);
      if (cs.strokeWidth !== "4.5px") report.casingWidthViolations += 1;
      if (cs.stroke !== expectedCasing) report.casingColorViolations += 1;
    }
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
    const integratedFrames = nodes
      .filter((node) => node.integrated)
      .map((node) => ({
        key: node.boundaryName,
        x: node.x - 3,
        y: node.y - 3,
        w: node.w + 6,
        h: node.h + 6,
        headerHeight: 0,
        integrated: true,
      }));
    report.integratedBoundaryCount = integratedFrames.length;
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
        if (textEl.closest("[data-boundary-chip]")) continue;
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
      for (const frame of [...frames.map((entry) => ({ ...entry, headerHeight: 44, integrated: false })), ...integratedFrames]) {
        if (!frame.integrated) {
          const headerRect = { x: frame.x + 4, y: frame.y + 4, w: frame.w - 8, h: 36 };
          if (rectOverlapWorld(l.world, headerRect, 0)) {
            report.labelBoundaryBorderOverlap += 1;
            push("labelFrameHeader", `${l.text} x ${frame.title}`);
            continue;
          }
        }
        const gap = 10;
        const insideBody =
          l.world.x >= frame.x + gap &&
          l.world.x + l.world.w <= frame.x + frame.w - gap &&
          l.world.y >= frame.y + frame.headerHeight + gap &&
          l.world.y + l.world.h <= frame.y + frame.h - gap;
        const outsideFrame =
          l.world.x + l.world.w <= frame.x - gap ||
          l.world.x >= frame.x + frame.w + gap ||
          l.world.y + l.world.h <= frame.y - gap ||
          l.world.y >= frame.y + frame.h + gap;
        if (!insideBody && !outsideFrame) {
          report.labelBoundaryBorderOverlap += 1;
          push(frame.integrated ? "labelIntegratedBoundary" : "labelFrameBorder", `${l.text} x ${frame.key}`);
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
      const edgeStyle = getComputedStyle(el);
      if (["rgb(100, 116, 139)", "rgb(148, 163, 184)"].includes(edgeStyle.stroke)) report.neutralDefaultEdges += 1;
      if (["rgb(37, 99, 235)", "rgb(96, 165, 250)"].includes(edgeStyle.stroke)) report.blueDefaultEdges += 1;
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
    const laneSegments = [];
    for (const el of edgeEls) {
      const edgeId = el.getAttribute("data-edge-id") || "";
      const edgeLabel = el.getAttribute("data-edge-label") || "";
      const points = JSON.parse(el.getAttribute("data-points") || "[]");
      for (let index = 0; index < points.length - 1; index += 1) {
        const [x1, y1] = points[index];
        const [x2, y2] = points[index + 1];
        const vertical = Math.abs(x1 - x2) < 0.01;
        laneSegments.push({
          id: edgeId,
          label: edgeLabel,
          vertical,
          axis: vertical ? x1 : y1,
          a: Math.min(vertical ? y1 : x1, vertical ? y2 : x2),
          b: Math.max(vertical ? y1 : x1, vertical ? y2 : x2),
        });
      }
    }
    for (let i = 0; i < laneSegments.length; i += 1) {
      for (let j = i + 1; j < laneSegments.length; j += 1) {
        const s = laneSegments[i];
        const t = laneSegments[j];
        if (s.id === t.id || s.vertical !== t.vertical) continue;
        if (Math.abs(s.axis - t.axis) > 2) continue;
        const overlap = Math.min(s.b, t.b) - Math.max(s.a, t.a);
        if (overlap > 12) {
          report.laneOverlaps += 1;
          report.maxLaneOverlap = Math.max(report.maxLaneOverlap, overlap);
          push("laneOverlap", `${s.label || s.id} <> ${t.label || t.id} overlap=${overlap.toFixed(1)}px`);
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
    report.casingCount === report.edgeCount &&
    report.casingWidthViolations === 0 &&
    report.casingColorViolations === 0 &&
    report.blueDefaultEdges === 0 &&
    report.laneOverlaps === 0 &&
    report.labelsAboveNodes === true &&
    report.zoom >= minZoom &&
    (expectNodes === null || report.nodeCount === expectNodes) &&
    (expectEdges === null || report.edgeCount === expectEdges);
  record(
    `geometry:${label}`,
    ok,
    `nodes=${report.nodeCount} edges=${report.edgeCount} labels=${report.labelCount} frames=${report.frameCount} integrated=${report.integratedBoundaryCount} zoom=${report.zoom.toFixed(3)} (${report.zoomText}) dangling=${report.dangling} shortStems=${report.shortStems} edgeNode=${report.edgeNode} clippedPaths=${report.clippedPaths} clippedNodes=${report.clippedNodesViewport} textOverflow=${report.textOverflow} truncated=${report.nodeTextTruncated} labelNode=${report.labelNodeOverlap} labelLabel=${report.labelLabelOverlap} labelFrame=${report.labelBoundaryBorderOverlap} headerBadge=${report.headerBadgeOverlap} frameMinWidth=${report.frameMinWidthViolations} casings=${report.casingCount}/${report.edgeCount} neutral=${report.neutralDefaultEdges} blue=${report.blueDefaultEdges} laneOverlaps=${report.laneOverlaps} maxLaneOverlap=${report.maxLaneOverlap.toFixed(1)} labelsAboveNodes=${report.labelsAboveNodes}${report.details.length ? ` | ${report.details.join(" ; ")}` : ""}`,
  );
  return report;
}

async function findEdgePoint(page) {
  return page.evaluate(() => {
    const hits = Array.from(document.querySelectorAll("path[data-edge-hit-id]"));
    const labeled = new Set(Array.from(document.querySelectorAll("[data-label-for]")).map((el) => el.getAttribute("data-label-for")));
    hits.sort((a, b) => {
      const la = labeled.has(a.getAttribute("data-edge-hit-id")) ? 1 : 0;
      const lb = labeled.has(b.getAttribute("data-edge-hit-id")) ? 1 : 0;
      return lb - la;
    });
    const fractions = [0.5, 0.4, 0.6, 0.3, 0.7, 0.2, 0.8, 0.15, 0.85];
    for (const hit of hits) {
      const id = hit.getAttribute("data-edge-hit-id");
      const len = hit.getTotalLength();
      if (!len) continue;
      for (const fraction of fractions) {
        const pt = hit.getPointAtLength(len * fraction);
        const ctm = hit.getScreenCTM();
        if (!ctm) continue;
        const x = ctm.a * pt.x + ctm.c * pt.y + ctm.e;
        const y = ctm.b * pt.x + ctm.d * pt.y + ctm.f;
        if (x < 6 || y < 6 || x > window.innerWidth - 6 || y > window.innerHeight - 6) continue;
        const el = document.elementFromPoint(x, y);
        if (el === hit || (el && el.getAttribute && el.getAttribute("data-edge-hit-id") === id)) return { id, x, y };
      }
    }
    return null;
  });
}

async function findBlankCanvasPoint(page) {
  return page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    const forbidden = "[data-node-id],[data-edge-id],[data-edge-hit-id],[data-label-for],button";
    for (const fy of [0.92, 0.08, 0.5, 0.3, 0.7, 0.15, 0.85]) {
      for (const fx of [0.05, 0.1, 0.2, 0.8, 0.9, 0.95, 0.35, 0.65]) {
        const x = rect.left + rect.width * fx;
        const y = rect.top + rect.height * fy;
        const stack = document.elementsFromPoint(x, y);
        if (!stack.length) continue;
        const top = stack[0];
        const topIsBackdrop = top.classList.contains("drawer-backdrop");
        if (!topIsBackdrop && !top.closest('[data-testid="evat-canvas"]')) continue;
        const under = topIsBackdrop ? stack.slice(1) : stack;
        if (under.some((el) => el.closest(forbidden))) continue;
        const onCanvas = under.some((el) => el.closest('[data-testid="evat-canvas"]'));
        if (onCanvas) return { x, y };
      }
    }
    return null;
  });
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
const tempProjectName = `QA v23 ${stamp}`;
const tempProjectCode = `QA23-${stamp}`;
let tempProjectId = null;
let importedBundleProjectId = null;
let evidenceSnapshotBefore = [];
const PYTHON = process.env.EVAT_PYTHON || path.join(os.homedir(), ".capy/work/evat-venv/bin/python");

function readPng(filePath) {
  const buf = readFileSync(filePath);
  assert(buf.subarray(0, 8).toString("hex") === "89504e470d0a1a0a", `not a PNG: ${filePath}`);
  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  const idat = [];
  while (offset < buf.length) {
    const len = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString("ascii");
    const data = buf.subarray(offset + 8, offset + 8 + len);
    if (type === "IHDR") {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
    } else if (type === "IDAT") {
      idat.push(data);
    } else if (type === "IEND") {
      break;
    }
    offset += 12 + len;
  }
  const channels = colorType === 6 ? 4 : colorType === 2 ? 3 : colorType === 0 ? 1 : colorType === 4 ? 2 : 0;
  assert(channels > 0 && bitDepth === 8, `unsupported PNG format colorType=${colorType} bitDepth=${bitDepth}`);
  const raw = inflateSync(Buffer.concat(idat));
  const stride = width * channels;
  const out = Buffer.alloc(stride * height);
  let pos = 0;
  let prev = Buffer.alloc(stride);
  for (let y = 0; y < height; y += 1) {
    const filter = raw[pos];
    pos += 1;
    const line = Buffer.from(raw.subarray(pos, pos + stride));
    pos += stride;
    for (let x = 0; x < stride; x += 1) {
      const a = x >= channels ? line[x - channels] : 0;
      const b = prev[x];
      const c = x >= channels ? prev[x - channels] : 0;
      let val = line[x];
      if (filter === 1) val = (val + a) & 255;
      else if (filter === 2) val = (val + b) & 255;
      else if (filter === 3) val = (val + Math.floor((a + b) / 2)) & 255;
      else if (filter === 4) {
        const p = a + b - c;
        const pa = Math.abs(p - a);
        const pb = Math.abs(p - b);
        const pc = Math.abs(p - c);
        const pr = pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
        val = (val + pr) & 255;
      }
      line[x] = val;
    }
    line.copy(out, y * stride);
    prev = line;
  }
  const pixel = (x, y) => Array.from(out.subarray((y * width + x) * channels, (y * width + x) * channels + channels));
  return { width, height, colorType, pixel };
}

async function labelQualityCheck(page) {
  return page.evaluate(() => {
    const labels = Array.from(document.querySelectorAll("[data-label-for]")).map((el) => ({
      text: el.getAttribute("data-label-text") || "",
      x: Number(el.getAttribute("data-label-x") || 0),
      y: Number(el.getAttribute("data-label-y") || 0),
      w: Number(el.getAttribute("data-label-w") || 0),
      h: Number(el.getAttribute("data-label-h") || 0),
    }));
    const edges = Array.from(document.querySelectorAll("path[data-edge-id]")).map((el) => ({
      label: el.getAttribute("data-edge-label") || "",
      points: JSON.parse(el.getAttribute("data-points") || "[]"),
    }));
    const frames = Array.from(document.querySelectorAll("[data-frame]")).map((g) => {
      const r = g.querySelector(":scope > rect");
      return {
        key: g.getAttribute("data-frame"),
        x: Number(r?.getAttribute("x") || 0),
        y: Number(r?.getAttribute("y") || 0),
        w: Number(r?.getAttribute("width") || 0),
        h: Number(r?.getAttribute("height") || 0),
        headerHeight: 44,
      };
    });
    for (const g of Array.from(document.querySelectorAll('[data-node-id][data-integrated-boundary="true"]'))) {
      frames.push({
        key: `boundary:${g.getAttribute("data-boundary-name") || ""}`,
        x: Number(g.getAttribute("data-x") || 0) - 3,
        y: Number(g.getAttribute("data-y") || 0) - 3,
        w: Number(g.getAttribute("data-w") || 0) + 6,
        h: Number(g.getAttribute("data-h") || 0) + 6,
        headerHeight: 0,
      });
    }
    const segDist = (px, py, a, b) => {
      const dx = b[0] - a[0];
      const dy = b[1] - a[1];
      const len2 = dx * dx + dy * dy;
      let t = len2 ? ((px - a[0]) * dx + (py - a[1]) * dy) / len2 : 0;
      t = Math.max(0, Math.min(1, t));
      return Math.hypot(px - (a[0] + t * dx), py - (a[1] + t * dy));
    };
    let maxDistance = 0;
    const distances = [];
    for (const label of labels) {
      let best = Infinity;
      for (const edge of edges) {
        for (let i = 0; i < edge.points.length - 1; i += 1) {
          best = Math.min(best, segDist(label.x, label.y, edge.points[i], edge.points[i + 1]));
        }
      }
      distances.push({ text: label.text, dist: Number.isFinite(best) ? Number(best.toFixed(1)) : 9999 });
      maxDistance = Math.max(maxDistance, Number.isFinite(best) ? best : 9999);
    }
    const internalOutside = [];
    for (const label of labels) {
      const lx = label.x - label.w / 2;
      const ly = label.y - label.h / 2;
      for (const frame of frames) {
        const insideBody =
          lx >= frame.x + 10 &&
          lx + label.w <= frame.x + frame.w - 10 &&
          ly >= frame.y + frame.headerHeight + 10 &&
          ly + label.h <= frame.y + frame.h - 10;
        const insideOuter =
          lx >= frame.x - 1 && lx + label.w <= frame.x + frame.w + 1 && ly >= frame.y - 1 && ly + label.h <= frame.y + frame.h + 1;
        if (insideOuter && !insideBody) internalOutside.push({ text: label.text, frame: frame.key });
      }
    }
    const merged = labels.filter((label) => label.text.includes(" · ") || /×\d+/.test(label.text)).map((label) => label.text);
    return { labelCount: labels.length, edgeCount: edges.length, merged, maxDistance: Number(maxDistance.toFixed(1)), internalOutside, distances };
  });
}

function modifyVerificationWorkbook(sourcePath, targetPath, metaPath) {
  const script = `
import json, sys
from openpyxl import load_workbook
src, dst, meta = sys.argv[1], sys.argv[2], sys.argv[3]
wb = load_workbook(src)
ws = wb["Bảng 3 lớp"]
headers = [c.value for c in ws[1]]
idx = {h: i + 1 for i, h in enumerate(headers)}
rows = [r for r in range(2, ws.max_row + 1) if str(ws.cell(row=r, column=idx["Trạng thái xác minh"]).value or "") == "Chưa xác minh"]
a, b = rows[0], rows[1]
ref_a = str(ws.cell(row=a, column=idx["finding_ref_id"]).value)
ref_b = str(ws.cell(row=b, column=idx["finding_ref_id"]).value)
ws.cell(row=a, column=idx["Trạng thái xác minh"], value="Giảm thiểu bằng kiểm soát")
ws.cell(row=a, column=idx["Bằng chứng xác minh"], value="Bằng chứng Playwright: phân vùng cách ly đã xác nhận")
ws.cell(row=a, column=idx["Kiểm soát bù"], value="Phân vùng cách ly")
ws.cell(row=b, column=idx["Trạng thái xác minh"], value="Đã xác nhận")
ws.cell(row=b, column=idx["Bằng chứng xác minh"], value="Bằng chứng Playwright: đã đối chiếu log thực tế")
ws.cell(row=b, column=idx["Kiểm soát bù"], value="")
wb.save(dst)
with open(meta, "w", encoding="utf-8") as fh:
    json.dump({"ref_a": ref_a, "ref_b": ref_b}, fh)
`;
  execFileSync(PYTHON, ["-c", script, sourcePath, targetPath, metaPath], { stdio: "pipe" });
  return JSON.parse(readFileSync(metaPath, "utf8"));
}

function makeInvalidVerificationWorkbook(sourcePath, targetPath) {
  const script = `
import sys
from openpyxl import load_workbook
src, dst = sys.argv[1], sys.argv[2]
wb = load_workbook(src)
ws = wb["Bảng 3 lớp"]
headers = [c.value for c in ws[1]]
idx = {h: i + 1 for i, h in enumerate(headers)}
rows = [r for r in range(2, ws.max_row + 1) if str(ws.cell(row=r, column=idx["Trạng thái xác minh"]).value or "") == "Chưa xác minh"]
a, b = rows[0], rows[1]
ws.cell(row=a, column=idx["Trạng thái xác minh"], value="Đã xác nhận")
ws.cell(row=a, column=idx["Bằng chứng xác minh"], value="")
ws.cell(row=b, column=idx["Trạng thái xác minh"], value="Giảm thiểu bằng kiểm soát")
ws.cell(row=b, column=idx["Bằng chứng xác minh"], value="Có ghi chú nhưng sai kiểm soát")
ws.cell(row=b, column=idx["Kiểm soát bù"], value="Kiểm soát không tồn tại")
wb.save(dst)
`;
  execFileSync(PYTHON, ["-c", script, sourcePath, targetPath], { stdio: "pipe" });
}


try {
  note("0. Login page + lead login");
  await page.goto(`${BASE}/#/login`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("#login-username");
  const demoChips = await page.locator('[data-testid^="demo-account-"]').count();
  record("login-demo-accounts", demoChips === 4, `chips=${demoChips}`);
  await page.waitForTimeout(1350);
  await shot(page, "login");
  const loginLayout = await page.evaluate(() => {
    const card = document.querySelector('[data-testid="login-card"]')?.getBoundingClientRect();
    const text = document.body.innerText;
    return {
      cx: card ? card.left + card.width / 2 : 0,
      cy: card ? card.top + card.height / 2 : 0,
      vw: window.innerWidth,
      vh: window.innerHeight,
      cardWidth: card?.width || 0,
      marketing: text.includes("VA-first, bằng chứng trước") || text.includes("Đánh giá lỗ hổng dựa trên bằng chứng, kết nối thẳng"),
      demoNote: text.includes("Bấm để điền tài khoản"),
    };
  });
  record(
    "login-centered-minimal",
    Math.abs(loginLayout.cx - loginLayout.vw / 2) <= 8 &&
      Math.abs(loginLayout.cy - loginLayout.vh / 2) <= 70 &&
      loginLayout.cardWidth <= 400 &&
      !loginLayout.marketing &&
      !loginLayout.demoNote,
    JSON.stringify(loginLayout),
  );
  await page.click('[data-testid="demo-account-lead"]');
  await page.click('button[type="submit"]');
  await page.waitForSelector('[data-testid="project-list"]', { timeout: 15000 });
  const demoCard = page.locator('[data-testid="project-card"]', { hasText: "Demo EVAT" }).first();
  record("seeded-demo-project-visible", (await demoCard.count()) === 1, "EVAT-DEMO visible after login");
  const projectsLayout = await page.evaluate(() => {
    const wrap = document.querySelector('[data-testid="app-main"] > div');
    const card = document.querySelector('[data-testid="project-card"]');
    const wrapW = wrap?.getBoundingClientRect().width || 0;
    const cardW = card?.getBoundingClientRect().width || 0;
    return { wrap: Math.round(wrapW), card: Math.round(cardW), ratio: wrapW > 0 ? Number((cardW / wrapW).toFixed(3)) : 0 };
  });
  record("projects-card-full-width-balanced", projectsLayout.ratio >= 0.95, JSON.stringify(projectsLayout));
  const health = await api(null, "/health");
  record("health-version-2-3-3", health.version === "2.3.3" && health.rls_enabled_tables === 10 && health.rls_forced_all === true, `version=${health.version} rls=${health.rls_enabled_tables}/${health.rls_expected_tables}`);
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
    body: { name: tempProjectName, code: tempProjectCode, description: "Dự án kiểm thử tự động EVAT v2.3.3 (sẽ xóa sau khi kiểm thử)", status: "DRAFT" },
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
  const archButtonCount = await page.locator('[data-testid="arch-tools"] button').count();
  record(
    "ingest-architecture-card-v1",
    archCardText.includes("Kiến trúc bổ sung (YAML/JSON)") &&
      archButtonCount === 2 &&
      archCardText.includes("Tải mẫu YAML") &&
      archCardText.includes("Sao chép Prompt AI") &&
      !archCardText.includes("Thành phần và luồng dữ liệu khai báo theo schema"),
    `${archCardText.split("\n")[0]} buttons=${archButtonCount}`,
  );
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

  note("2. Demo DFD v2.3.3: Level0 Trust Boundary frames + integrated same-name boundaries, complex blocks, merged labels, 10px border clearance, geometry 1440/1280/1024, Focus, Level1 stubs, report exports");
  await page.goto(`${BASE}/#/projects/${demoProject.id}/diagram`, { waitUntil: "domcontentloaded" });
  await waitDiagramReady(page, { minNodes: 8 });
  await clearToasts(page);
  const demoGraph = await api(leadToken, `/projects/${demoProject.id}/graph`);
  const level0 = demoGraph.level0;
  assert(level0 && level0.frameless === false && Array.isArray(level0.boundaries) && level0.boundaries.length > 0, "level0 payload missing trust-boundary frames");
  const baselineSnap = await api(leadToken, `/projects/${demoProject.id}/snapshots`, {
    method: "POST",
    expectStatus: 201,
    body: { label: `Baseline QA v2.3 ${stamp}`, kind: "BASELINE" },
  });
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
    frameKeys: Array.from(document.querySelectorAll("[data-frame]")).map((el) => el.getAttribute("data-frame")).sort(),
    integrated: Array.from(document.querySelectorAll('[data-node-id][data-integrated-boundary="true"]'))
      .map((el) => ({ name: el.getAttribute("data-boundary-name") || "", label: el.getAttribute("data-node-label") || "" }))
      .sort((a, b) => a.name.localeCompare(b.name)),
    outlines: document.querySelectorAll("[data-boundary-outline]").length,
    chips: document.querySelectorAll("[data-boundary-chip]").length,
    complex: document.querySelectorAll('[data-node-id][data-complex="true"]').length,
    complexBorders: document.querySelectorAll('[data-complex-border="true"]').length,
    nodes: document.querySelectorAll("[data-node-id]").length,
    edges: document.querySelectorAll("path[data-edge-id]").length,
  }));
  const normalizeName = (value) => String(value || "").trim().toLocaleLowerCase("vi");
  const integratedExpected = level0.boundaries
    .filter((boundary) => {
      if (boundary.cluster_count !== 1) return false;
      const node = level0.nodes.find((item) => boundary.cluster_ids?.includes(item.id));
      return Boolean(node && node.is_complex && normalizeName(node.label || node.name) === normalizeName(boundary.name));
    })
    .map((boundary) => boundary.name)
    .sort((a, b) => a.localeCompare(b));
  const expectedFrameNames = level0.boundaries
    .map((boundary) => boundary.name)
    .filter((name) => !integratedExpected.includes(name))
    .sort();
  record(
    "diagram-level0-trust-boundary-frames-complex",
    level0State.frames === expectedFrameNames.length &&
      JSON.stringify(level0State.frameKeys) === JSON.stringify(expectedFrameNames) &&
      JSON.stringify(level0State.integrated.map((item) => item.name)) === JSON.stringify(integratedExpected) &&
      level0State.integrated.every((item) => normalizeName(item.label) === normalizeName(item.name)) &&
      level0State.outlines === integratedExpected.length &&
      level0State.chips === integratedExpected.length &&
      level0State.complex === complexBlocks.length &&
      level0State.complexBorders === complexBlocks.length &&
      level0State.nodes === level0.nodes.length &&
      level0State.edges === level0.edges.length,
    `frames=${level0State.frames}/${expectedFrameNames.length} integrated=${JSON.stringify(level0State.integrated.map((item) => item.name))} outlines=${level0State.outlines} complex=${level0State.complex}/${complexBlocks.length} borders=${level0State.complexBorders} nodes=${level0State.nodes}/${level0.nodes.length} edges=${level0State.edges}/${level0.edges.length}`,
  );
  const geo1440 = await geometryCheck(page, "demo-level0-1440", { minZoom: 0.7, minNodes: level0.nodes.length, expectNodes: level0.nodes.length, expectEdges: level0.edges.length });
  record("geometry-label-boundary-overlap-0", geo1440.labelBoundaryBorderOverlap === 0 && geo1440.headerBadgeOverlap === 0, `labelFrame=${geo1440.labelBoundaryBorderOverlap} headerBadge=${geo1440.headerBadgeOverlap}`);
  const labelQuality = await labelQualityCheck(page);
  record(
    "diagram-level0-labels-merged-anchored",
    labelQuality.labelCount < labelQuality.edgeCount &&
      labelQuality.merged.length >= 1 &&
      labelQuality.maxDistance <= 80 &&
      labelQuality.internalOutside.length === 0,
    `labels=${labelQuality.labelCount}/${labelQuality.edgeCount} merged=${labelQuality.merged.length} maxDist=${labelQuality.maxDistance} internalOutside=${labelQuality.internalOutside.length} sample=${labelQuality.merged.slice(0, 3).join(" | ")}`,
  );
  record(
    "diagram-level0-no-nested-same-name-frame",
    integratedExpected.length >= 2 &&
      !level0State.frameKeys.includes("CORP.EVAT.LOCAL") &&
      !level0State.frameKeys.includes("app") &&
      level0State.integrated.some((item) => item.name === "CORP.EVAT.LOCAL") &&
      level0State.integrated.some((item) => item.name === "app"),
    `integrated=${level0State.integrated.map((item) => item.name).join(", ")}`,
  );
  await page.mouse.move(10, 10);
  await shot(page, "dfd-level0-1440");

  await page.click('[data-testid="diagram-more-menu"]');
  await page.waitForSelector('[data-testid="diagram-json-open"]', { timeout: 5000 });
  const moreLabels = (await page.locator('[role="menu"] [role="menuitem"]').allInnerTexts()).map((item) => item.replace(/\s+/g, " ").trim());
  record(
    "diagram-more-menu-only-secondary",
    moreLabels.length >= 3 &&
      moreLabels.some((label) => label.includes("Làm mới")) &&
      moreLabels.some((label) => label.includes("Xem JSON dữ liệu")) &&
      moreLabels.some((label) => label.includes("Đặt lại bố cục")) &&
      !moreLabels.some((label) => /PNG|SVG|Draw\.io/i.test(label)),
    moreLabels.join(" | "),
  );
  await page.keyboard.press("Escape");
  await page.click('[data-testid="diagram-export-menu"]');
  await page.waitForSelector('[data-testid="diagram-export-menu-png-2x"]', { timeout: 5000 });
  const level0Png2Path = path.join(SHOT_DIR, "evat-dfd-level0.png");
  const level0Png2 = await downloadByClick(page, () => page.click('[data-testid="diagram-export-menu-png-2x"]'), level0Png2Path);
  const png2Info = readPng(level0Png2Path);
  record(
    "diagram-export-level0-png-2x-white",
    level0Png2.filename === "evat-dfd-level0.png" && level0Png2.size > 5000 && png2Info.width >= 1800 && png2Info.pixel(2, 2).every((v) => v === 255),
    `${level0Png2.filename} ${png2Info.width}x${png2Info.height} corner=${png2Info.pixel(2, 2).join(",")}`,
  );
  await page.click('[data-testid="diagram-export-menu"]');
  await page.waitForSelector('[data-testid="diagram-export-menu-png-3x"]', { timeout: 5000 });
  const level0Png3Path = path.join(SHOT_DIR, "evat-dfd-level0@3x.png");
  const level0Png3 = await downloadByClick(page, () => page.click('[data-testid="diagram-export-menu-png-3x"]'), level0Png3Path);
  const png3Info = readPng(level0Png3Path);
  const ratio3to2 = png3Info.width / png2Info.width;
  record(
    "diagram-export-level0-png-3x-white",
    level0Png3.filename === "evat-dfd-level0.png" && Math.abs(ratio3to2 - 1.5) < 0.02 && png3Info.pixel(2, 2).every((v) => v === 255),
    `${level0Png3.filename} ${png3Info.width}x${png3Info.height} ratio=${ratio3to2.toFixed(3)}`,
  );
  await page.click('[data-testid="diagram-export-menu"]');
  await page.waitForSelector('[data-testid="export-menu"]', { timeout: 5000 });
  const level0SvgPath = path.join(SHOT_DIR, "evat-dfd-level0.svg");
  const level0Svg = await downloadByClick(page, () => page.click('[data-testid="diagram-export-menu-svg"]'), level0SvgPath);
  const level0SvgText = readFileSync(level0SvgPath, "utf8");
  record(
    "diagram-export-level0-dropdown-svg-report",
    level0Svg.filename === "evat-dfd-level0.svg" && level0SvgText.includes("<svg") && level0SvgText.includes('fill="#ffffff"') && level0SvgText.includes("--canvas: #ffffff") && level0SvgText.includes("External") && level0SvgText.includes("CORP.EVAT.LOCAL"),
    `${level0Svg.filename} (${level0Svg.size} bytes)`,
  );
  const svgCasingCount = (level0SvgText.match(/data-edge-casing=/g) || []).length;
  const svgEdgeCount = (level0SvgText.match(/data-edge-id=/g) || []).length;
  const svgEdgeStrokes = Array.from(level0SvgText.matchAll(/data-edge-id="[^"]+"[^>]*?stroke="([^"]+)"/g)).map((match) => match[1]);
  record(
    "diagram-export-v232-clean-casing-svg",
    level0SvgText.includes("--diagram-edge-casing: #ffffff") &&
      level0SvgText.includes("--diagram-edge: #94a3b8") &&
      level0SvgText.includes("--diagram-edge-cross: #64748b") &&
      level0SvgText.includes("--diagram-edge-spotlight: #2563eb") &&
      level0SvgText.includes("--diagram-edge-attack: #dc2626") &&
      svgCasingCount === level0.edges.length &&
      svgEdgeCount === level0.edges.length &&
      svgEdgeStrokes.length === level0.edges.length &&
      svgEdgeStrokes.every((stroke) => stroke === "var(--diagram-edge)" || stroke === "var(--diagram-edge-cross)") &&
      !level0SvgText.includes("data-edge-hit-id") &&
      !level0SvgText.includes("data-spotlight-overlay") &&
      !level0SvgText.includes("data-spotlight-styled") &&
      !level0SvgText.includes("data-spotlight-dimmed"),
    `svg=${level0Svg.size} bytes casings=${svgCasingCount}/${level0.edges.length} edges=${svgEdgeCount}/${level0.edges.length} strokes=${Array.from(new Set(svgEdgeStrokes)).join(",")}`,
  );
  await page.click('[data-testid="diagram-export-menu"]');
  await page.waitForSelector('[data-testid="export-menu"]', { timeout: 5000 });
  const level0DropdownPngPath = path.join(SHOT_DIR, "evat-dfd-level0-dropdown-3x.png");
  const level0DropdownPng = await downloadByClick(page, () => page.click('[data-testid="diagram-export-menu-png-3x"]'), level0DropdownPngPath);
  const dropdownPngInfo = readPng(level0DropdownPngPath);
  record(
    "diagram-export-level0-dropdown-png-3x",
    level0DropdownPng.filename === "evat-dfd-level0.png" && dropdownPngInfo.width === png3Info.width && dropdownPngInfo.pixel(2, 2).every((v) => v === 255),
    `${level0DropdownPng.filename} ${dropdownPngInfo.width}x${dropdownPngInfo.height}`,
  );
  await clearToasts(page);
  const noOverflow1440 = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
  record("layout-no-horizontal-overflow-1440", noOverflow1440, "1440px");

  note("2b. DFD v2.3.3: neutral edges + casing + lane separation, Spotlight hover/pin edge & node, Esc/background clear, dark mode, export clean");
  const staticStyle = await page.evaluate(() => {
    const edges = Array.from(document.querySelectorAll("path[data-edge-id]"));
    const casings = Array.from(document.querySelectorAll("path[data-edge-casing]"));
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    const legend = document.querySelector('[data-testid="diagram-legend"]');
    const swatch = (label) => {
      const span = Array.from(legend?.querySelectorAll("span") || []).find((el) => (el.textContent || "").includes(label));
      const inner = span?.querySelector("span");
      return inner ? getComputedStyle(inner).backgroundColor : "";
    };
    const strokes = {};
    for (const edge of edges) {
      const stroke = getComputedStyle(edge).stroke;
      strokes[stroke] = (strokes[stroke] || 0) + 1;
    }
    const casingOk = casings.length === edges.length && casings.every((el) => {
      const cs = getComputedStyle(el);
      return cs.strokeWidth === "4.5px" && cs.stroke === "rgb(248, 250, 252)";
    });
    return {
      edges: edges.length,
      casings: casings.length,
      casingOk,
      strokes,
      blueEdges: Object.keys(strokes).filter((stroke) => stroke === "rgb(37, 99, 235)" || stroke === "rgb(96, 165, 250)").length,
      legendText: (legend?.textContent || "").replace(/\s+/g, " ").trim(),
      swatchQuanSat: swatch("Quan sát"),
      swatchCatBien: swatch("Cắt biên"),
      swatchSpotlight: swatch("Spotlight"),
      spotlightEnabled: canvas?.getAttribute("data-spotlight-enabled"),
      spotlightKind: canvas?.getAttribute("data-spotlight-kind"),
    };
  });
  record(
    "diagram-v232-neutral-casing-legend",
    staticStyle.edges === level0.edges.length &&
      staticStyle.casings === level0.edges.length &&
      staticStyle.casingOk &&
      staticStyle.blueEdges === 0 &&
      Object.keys(staticStyle.strokes).every((stroke) => ["rgb(100, 116, 139)", "rgb(148, 163, 184)"].includes(stroke)) &&
      staticStyle.legendText.includes("Quan sát") &&
      staticStyle.legendText.includes("Suy luận [Inferred]") &&
      staticStyle.legendText.includes("Cắt biên") &&
      staticStyle.legendText.includes("Spotlight / ghim") &&
      staticStyle.swatchQuanSat === "rgb(148, 163, 184)" &&
      staticStyle.swatchCatBien === "rgb(100, 116, 139)" &&
      staticStyle.swatchSpotlight === "rgb(37, 99, 235)" &&
      staticStyle.spotlightEnabled === "true" &&
      staticStyle.spotlightKind === "",
    JSON.stringify(staticStyle),
  );
  record(
    "diagram-v232-lanes-separated",
    geo1440.laneOverlaps === 0 && geo1440.maxLaneOverlap === 0 && geo1440.casingCount === geo1440.edgeCount && geo1440.casingWidthViolations === 0 && geo1440.casingColorViolations === 0 && geo1440.neutralDefaultEdges === geo1440.edgeCount,
    `laneOverlaps=${geo1440.laneOverlaps} maxLaneOverlap=${geo1440.maxLaneOverlap.toFixed(1)} casings=${geo1440.casingCount}/${geo1440.edgeCount} neutral=${geo1440.neutralDefaultEdges}/${geo1440.edgeCount}`,
  );
  record("diagram-v232-zoom-1440", geo1440.zoom >= 0.95, `zoom=${geo1440.zoom.toFixed(3)} (${geo1440.zoomText})`);

  await page.click('[data-testid="theme-toggle"]');
  await page.waitForTimeout(280);
  const darkEdgePoint = await findEdgePoint(page);
  assert(darkEdgePoint, "Không tìm thấy điểm hover cạnh ở dark mode");
  await page.mouse.move(darkEdgePoint.x, darkEdgePoint.y);
  await page.waitForTimeout(280);
  const darkSpotlight = await page.evaluate((edgeId) => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    const active = document.querySelector(`path[data-edge-id="${edgeId}"]`);
    const casing = document.querySelector("path[data-edge-casing]");
    const groups = Array.from(document.querySelectorAll("[data-edge-group]"));
    const cs = active ? getComputedStyle(active) : null;
    return {
      isDark: document.documentElement.classList.contains("dark"),
      kind: canvas?.getAttribute("data-spotlight-kind"),
      id: canvas?.getAttribute("data-spotlight-id"),
      stroke: cs?.stroke,
      width: parseFloat(cs?.strokeWidth || "0"),
      casingStroke: casing ? getComputedStyle(casing).stroke : null,
      dimmed: groups.filter((g) => g.getAttribute("data-edge-group") !== edgeId && parseFloat(getComputedStyle(g).opacity) <= 0.2).length,
    };
  }, darkEdgePoint.id);
  record(
    "diagram-v232-dark-spotlight-casing",
    darkSpotlight.isDark &&
      darkSpotlight.kind === "edge" &&
      darkSpotlight.id === darkEdgePoint.id &&
      darkSpotlight.stroke === "rgb(96, 165, 250)" &&
      darkSpotlight.width >= 2.2 &&
      darkSpotlight.casingStroke === "rgb(15, 23, 42)" &&
      darkSpotlight.dimmed === level0.edges.length - 1,
    JSON.stringify(darkSpotlight),
  );
  await page.mouse.move(10, 10);
  await page.waitForTimeout(220);
  await page.click('[data-testid="theme-toggle"]');
  await page.waitForTimeout(280);

  const edgePoint = await findEdgePoint(page);
  assert(edgePoint, "Không tìm thấy điểm hover cạnh");
  await page.mouse.move(edgePoint.x, edgePoint.y);
  await page.waitForTimeout(280);
  const edgeHover = await page.evaluate((edgeId) => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    const active = document.querySelector(`path[data-edge-id="${edgeId}"]`);
    const activeGroup = active?.closest("[data-edge-group]");
    const groups = Array.from(document.querySelectorAll("[data-edge-group]"));
    const labels = Array.from(document.querySelectorAll("[data-label-for]"));
    const activeLabel = document.querySelector(`[data-label-for="${edgeId}"]`);
    const overlayLayer = document.querySelector('[data-layer="spotlight-edges"]');
    const viewport = document.querySelector('[data-testid="evat-viewport"]');
    const layerIndex = (layer) => Array.from(viewport?.children || []).indexOf(layer);
    const overlayGroup = document.querySelector(`[data-spotlight-overlay="${edgeId}"]`);
    const overlayPaths = overlayGroup ? Array.from(overlayGroup.querySelectorAll("path")) : [];
    const cs = active ? getComputedStyle(active) : null;
    return {
      kind: canvas?.getAttribute("data-spotlight-kind"),
      id: canvas?.getAttribute("data-spotlight-id"),
      pinned: canvas?.getAttribute("data-spotlight-pinned"),
      stroke: cs?.stroke,
      width: parseFloat(cs?.strokeWidth || "0"),
      activeOpacity: activeGroup ? parseFloat(getComputedStyle(activeGroup).opacity) : null,
      dimmedEdges: groups.filter((g) => g.getAttribute("data-edge-group") !== edgeId && parseFloat(getComputedStyle(g).opacity) <= 0.2).length,
      labelCount: labels.length,
      hasActiveLabel: Boolean(activeLabel),
      activeLabelOpacity: activeLabel ? parseFloat(getComputedStyle(activeLabel).opacity) : null,
      dimmedLabels: labels.filter((l) => l.getAttribute("data-label-for") !== edgeId && parseFloat(getComputedStyle(l).opacity) <= 0.2).length,
      endpoints: document.querySelectorAll("[data-spotlight-endpoint]").length,
      overlay: document.querySelectorAll(`[data-spotlight-overlay="${edgeId}"]`).length,
      overlayStroke: overlayPaths.length ? getComputedStyle(overlayPaths[overlayPaths.length - 1]).stroke : null,
      overlayAboveNodes: Boolean(overlayLayer && layerIndex(overlayLayer) > layerIndex(document.querySelector('[data-layer="nodes"]')) && layerIndex(overlayLayer) < layerIndex(document.querySelector('[data-layer="labels"]'))),
    };
  }, edgePoint.id);
  record(
    "diagram-v232-hover-edge-spotlight",
    edgeHover.kind === "edge" &&
      edgeHover.id === edgePoint.id &&
      edgeHover.pinned === "false" &&
      edgeHover.stroke === "rgb(37, 99, 235)" &&
      edgeHover.width >= 2.2 &&
      edgeHover.activeOpacity === 1 &&
      edgeHover.dimmedEdges === level0.edges.length - 1 &&
      edgeHover.hasActiveLabel &&
      edgeHover.activeLabelOpacity === 1 &&
      edgeHover.dimmedLabels === edgeHover.labelCount - 1 &&
      edgeHover.endpoints === 2 &&
      edgeHover.overlay === 1 &&
      edgeHover.overlayStroke === "rgb(37, 99, 235)" &&
      edgeHover.overlayAboveNodes,
    JSON.stringify(edgeHover),
  );
  await shot(page, "dfd-level0-spotlight-edge");

  await page.mouse.click(edgePoint.x, edgePoint.y);
  await page.waitForTimeout(450);
  await page.mouse.move(10, 10);
  await page.waitForTimeout(300);
  const edgePin = await page.evaluate((edgeId) => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    const active = document.querySelector(`path[data-edge-id="${edgeId}"]`);
    const groups = Array.from(document.querySelectorAll("[data-edge-group]"));
    const cs = active ? getComputedStyle(active) : null;
    return {
      kind: canvas?.getAttribute("data-spotlight-kind"),
      id: canvas?.getAttribute("data-spotlight-id"),
      pinned: canvas?.getAttribute("data-spotlight-pinned"),
      stroke: cs?.stroke,
      width: parseFloat(cs?.strokeWidth || "0"),
      dimmedEdges: groups.filter((g) => g.getAttribute("data-edge-group") !== edgeId && parseFloat(getComputedStyle(g).opacity) <= 0.2).length,
      overlay: document.querySelectorAll(`[data-spotlight-overlay="${edgeId}"]`).length,
    };
  }, edgePoint.id);
  record(
    "diagram-v232-pin-edge-persists",
    edgePin.kind === "edge" && edgePin.id === edgePoint.id && edgePin.pinned === "true" && edgePin.stroke === "rgb(37, 99, 235)" && edgePin.width >= 2.2 && edgePin.dimmedEdges === level0.edges.length - 1 && edgePin.overlay === 1,
    JSON.stringify(edgePin),
  );
  await shot(page, "dfd-level0-spotlight-edge-pinned");
  await page.keyboard.press("Escape");
  await page.waitForTimeout(420);
  const clearedByEsc = await page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    const groups = Array.from(document.querySelectorAll("[data-edge-group]"));
    const labels = Array.from(document.querySelectorAll("[data-label-for]"));
    return {
      kind: canvas?.getAttribute("data-spotlight-kind"),
      pinned: canvas?.getAttribute("data-spotlight-pinned"),
      minEdgeOpacity: Math.min(...groups.map((g) => parseFloat(getComputedStyle(g).opacity))),
      minLabelOpacity: Math.min(...labels.map((l) => parseFloat(getComputedStyle(l).opacity))),
      endpoints: document.querySelectorAll("[data-spotlight-endpoint]").length,
      overlay: document.querySelectorAll("[data-spotlight-overlay]").length,
      selectionRings: document.querySelectorAll("[data-selection-ring]").length,
    };
  });
  record(
    "diagram-v232-esc-clears-pin",
    clearedByEsc.kind === "" && clearedByEsc.pinned === "false" && clearedByEsc.minEdgeOpacity === 1 && clearedByEsc.minLabelOpacity === 1 && clearedByEsc.endpoints === 0 && clearedByEsc.overlay === 0 && clearedByEsc.selectionRings === 0,
    JSON.stringify(clearedByEsc),
  );

  const fwNode = page.locator('[data-node-id][data-node-label="fw-edge"]').first();
  const fwNodeId = await fwNode.getAttribute("data-node-id");
  await fwNode.hover();
  await page.waitForTimeout(280);
  const nodeHover = await page.evaluate((nodeId) => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    const groups = Array.from(document.querySelectorAll("[data-edge-group]"));
    const labels = Array.from(document.querySelectorAll("[data-label-for]"));
    const nodes = Array.from(document.querySelectorAll("[data-node-id]"));
    const edges = Array.from(document.querySelectorAll("path[data-edge-id]"));
    const connectedIds = new Set();
    const neighborIds = new Set([nodeId]);
    for (const edge of edges) {
      const source = edge.getAttribute("data-source");
      const target = edge.getAttribute("data-target");
      if (source === nodeId || target === nodeId) {
        connectedIds.add(edge.getAttribute("data-edge-id"));
        if (source === nodeId) neighborIds.add(target);
        if (target === nodeId) neighborIds.add(source);
      }
    }
    const connected = groups.filter((g) => connectedIds.has(g.getAttribute("data-edge-group")));
    const unrelated = groups.filter((g) => !connectedIds.has(g.getAttribute("data-edge-group")));
    const activeNode = document.querySelector(`[data-node-id="${nodeId}"]`);
    const nodeStates = nodes.map((n) => ({ id: n.getAttribute("data-node-id"), opacity: parseFloat(getComputedStyle(n).opacity) }));
    return {
      kind: canvas?.getAttribute("data-spotlight-kind"),
      id: canvas?.getAttribute("data-spotlight-id"),
      pinned: canvas?.getAttribute("data-spotlight-pinned"),
      connectedCount: connectedIds.size,
      connectedOn: connected.every((g) => {
        const path = g.querySelector("path[data-edge-id]");
        const cs = path ? getComputedStyle(path) : null;
        return parseFloat(getComputedStyle(g).opacity) === 1 && cs?.stroke === "rgb(37, 99, 235)" && parseFloat(cs?.strokeWidth || "0") >= 2.1;
      }),
      unrelatedDim: unrelated.length > 0 && unrelated.every((g) => parseFloat(getComputedStyle(g).opacity) <= 0.2),
      overlays: document.querySelectorAll("[data-spotlight-overlay-kind='node']").length,
      activeNodeOpacity: activeNode ? parseFloat(getComputedStyle(activeNode).opacity) : null,
      activeNodeMarked: activeNode?.getAttribute("data-spotlight-node") === "true",
      neighborsOn: nodeStates.filter((n) => neighborIds.has(n.id)).every((n) => n.opacity === 1),
      unrelatedNodesDim: nodeStates.filter((n) => !neighborIds.has(n.id)).length > 0 && nodeStates.filter((n) => !neighborIds.has(n.id)).every((n) => n.opacity < 1),
      activeLabelsOn: labels.filter((l) => connectedIds.has(l.getAttribute("data-label-for"))).every((l) => parseFloat(getComputedStyle(l).opacity) === 1),
      unrelatedLabelsDim: labels.filter((l) => !connectedIds.has(l.getAttribute("data-label-for"))).every((l) => parseFloat(getComputedStyle(l).opacity) <= 0.2),
    };
  }, fwNodeId);
  record(
    "diagram-v232-hover-node-spotlight",
    nodeHover.kind === "node" &&
      nodeHover.id === fwNodeId &&
      nodeHover.pinned === "false" &&
      nodeHover.connectedCount >= 2 &&
      nodeHover.connectedOn &&
      nodeHover.unrelatedDim &&
      nodeHover.overlays === nodeHover.connectedCount &&
      nodeHover.activeNodeOpacity === 1 &&
      nodeHover.activeNodeMarked &&
      nodeHover.neighborsOn &&
      nodeHover.unrelatedNodesDim &&
      nodeHover.activeLabelsOn &&
      nodeHover.unrelatedLabelsDim,
    JSON.stringify(nodeHover),
  );

  await fwNode.click();
  await page.waitForTimeout(500);
  await page.mouse.move(10, 10);
  await page.waitForTimeout(300);
  const nodePin = await page.evaluate((nodeId) => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    const edges = Array.from(document.querySelectorAll("path[data-edge-id]"));
    const connectedIds = new Set();
    for (const edge of edges) {
      if (edge.getAttribute("data-source") === nodeId || edge.getAttribute("data-target") === nodeId) connectedIds.add(edge.getAttribute("data-edge-id"));
    }
    const groups = Array.from(document.querySelectorAll("[data-edge-group]"));
    return {
      kind: canvas?.getAttribute("data-spotlight-kind"),
      id: canvas?.getAttribute("data-spotlight-id"),
      pinned: canvas?.getAttribute("data-spotlight-pinned"),
      connectedCount: connectedIds.size,
      connectedOn: groups.filter((g) => connectedIds.has(g.getAttribute("data-edge-group"))).every((g) => parseFloat(getComputedStyle(g).opacity) === 1),
      unrelatedDim: groups.filter((g) => !connectedIds.has(g.getAttribute("data-edge-group"))).every((g) => parseFloat(getComputedStyle(g).opacity) <= 0.2),
      overlays: document.querySelectorAll("[data-spotlight-overlay-kind='node']").length,
    };
  }, fwNodeId);
  record(
    "diagram-v232-pin-node-persists",
    nodePin.kind === "node" && nodePin.id === fwNodeId && nodePin.pinned === "true" && nodePin.connectedCount >= 2 && nodePin.connectedOn && nodePin.unrelatedDim && nodePin.overlays === nodePin.connectedCount,
    JSON.stringify(nodePin),
  );
  await shot(page, "dfd-level0-spotlight-node");
  const blankPoint = await findBlankCanvasPoint(page);
  assert(blankPoint, "Không tìm thấy điểm nền trống trên canvas");
  await page.mouse.click(blankPoint.x, blankPoint.y);
  await page.waitForTimeout(520);
  const clearedByBackground = await page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    const groups = Array.from(document.querySelectorAll("[data-edge-group]"));
    const labels = Array.from(document.querySelectorAll("[data-label-for]"));
    return {
      kind: canvas?.getAttribute("data-spotlight-kind"),
      pinned: canvas?.getAttribute("data-spotlight-pinned"),
      minEdgeOpacity: Math.min(...groups.map((g) => parseFloat(getComputedStyle(g).opacity))),
      minLabelOpacity: Math.min(...labels.map((l) => parseFloat(getComputedStyle(l).opacity))),
      endpoints: document.querySelectorAll("[data-spotlight-endpoint]").length,
      overlay: document.querySelectorAll("[data-spotlight-overlay]").length,
      selectionRings: document.querySelectorAll("[data-selection-ring]").length,
    };
  });
  record(
    "diagram-v232-background-click-clears-pin",
    clearedByBackground.kind === "" && clearedByBackground.pinned === "false" && clearedByBackground.minEdgeOpacity === 1 && clearedByBackground.minLabelOpacity === 1 && clearedByBackground.endpoints === 0 && clearedByBackground.overlay === 0 && clearedByBackground.selectionRings === 0,
    JSON.stringify(clearedByBackground),
  );
  await page.mouse.move(10, 10);
  await page.waitForTimeout(220);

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
  await page.mouse.move(10, 10);
  await shot(page, "dfd-focus-db01");
  await page.click('[data-testid="diagram-export-menu"]');
  await page.waitForSelector('[data-testid="diagram-export-menu-png-2x"]', { timeout: 5000 });
  const focusPngPath = path.join(SHOT_DIR, "evat-dfd-focus-db-01.png");
  const focusPng = await downloadByClick(page, () => page.click('[data-testid="diagram-export-menu-png-2x"]'), focusPngPath);
  const focusPngInfo = readPng(focusPngPath);
  record(
    "diagram-export-focus-filename-white",
    focusPng.filename === "evat-dfd-focus-db-01.png" && focusPngInfo.pixel(2, 2).every((v) => v === 255),
    `${focusPng.filename} ${focusPngInfo.width}x${focusPngInfo.height}`,
  );
  await clearToasts(page);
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
    pills: Array.from(document.querySelectorAll('[data-testid="boundary-stub-pill"]')).map((el) => ({
      node: el.getAttribute("data-stub-node"),
      count: Number(el.getAttribute("data-stub-count")),
      text: (el.textContent || "").replace(/\s+/g, " ").trim(),
    })),
    nodes: document.querySelectorAll("[data-node-id]").length,
    edges: document.querySelectorAll("path[data-edge-id]").length,
  }));
  record("diagram-level1-breadcrumb", subState.crumb.includes("Tổng quan") && subState.crumb.includes("CORP.EVAT.LOCAL"), subState.crumb.trim());
  const stubNodes = subState.pills.map((pill) => pill.node);
  const stubDeduped = stubNodes.length >= 1 && new Set(stubNodes).size === stubNodes.length;
  const stubMulti = subState.pills.filter((pill) => pill.count > 1 && pill.text.includes(`×${pill.count}`));
  record(
    "diagram-level1-boundary-stubs-deduped",
    subState.stubs.includes("Cổng biên") && stubDeduped && stubMulti.length >= 1,
    `pills=${subState.pills.length} unique=${new Set(stubNodes).size} multi=${stubMulti.length} sample=${stubMulti[0]?.text || ""}`,
  );
  record("diagram-level1-nodes", subState.nodes === corpBlock.cluster_ids.length, `nodes=${subState.nodes}/${corpBlock.cluster_ids.length} edges=${subState.edges}`);
  const level1EdgePoint = await findEdgePoint(page);
  assert(level1EdgePoint, "Không tìm thấy điểm hover cạnh Level 1");
  await page.mouse.move(level1EdgePoint.x, level1EdgePoint.y);
  await page.waitForTimeout(260);
  const level1Spotlight = await page.evaluate((edgeId) => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    const active = document.querySelector(`path[data-edge-id="${edgeId}"]`);
    const cs = active ? getComputedStyle(active) : null;
    return {
      enabled: canvas?.getAttribute("data-spotlight-enabled"),
      kind: canvas?.getAttribute("data-spotlight-kind"),
      id: canvas?.getAttribute("data-spotlight-id"),
      width: parseFloat(cs?.strokeWidth || "0"),
      overlay: document.querySelectorAll(`[data-spotlight-overlay="${edgeId}"]`).length,
    };
  }, level1EdgePoint.id);
  record(
    "diagram-v232-level1-spotlight",
    level1Spotlight.enabled === "true" && level1Spotlight.kind === "edge" && level1Spotlight.id === level1EdgePoint.id && level1Spotlight.width >= 2.2 && level1Spotlight.overlay === 1,
    JSON.stringify(level1Spotlight),
  );
  await page.mouse.move(10, 10);
  await page.waitForTimeout(220);
  await shot(page, "dfd-level1-corp-breadcrumb");

  await page.click('[data-testid="diagram-export-menu"]');
  await page.waitForSelector('[data-testid="diagram-export-menu-svg"]', { timeout: 5000 });
  const svgPath = path.join(SHOT_DIR, "evat-dfd-chi-tiet-corp-evat-local.svg");
  const svgDownload = await downloadByClick(page, () => page.click('[data-testid="diagram-export-menu-svg"]'), svgPath);
  const svgText = readFileSync(svgPath, "utf8");
  record(
    "diagram-export-menu-svg-current-view",
    svgDownload.filename === "evat-dfd-chi-tiet-corp-evat-local.svg" && svgDownload.size > 1000 && svgText.includes("<svg") && svgText.includes('fill="#ffffff"') && svgText.includes("CORP.EVAT.LOCAL") && !svgText.includes("DB-01"),
    `${svgDownload.filename} (${svgDownload.size} bytes)`,
  );
  await page.click('[data-testid="diagram-export-menu"]');
  await page.waitForSelector('[data-testid="diagram-export-menu-png-2x"]', { timeout: 5000 });
  const pngPath = path.join(SHOT_DIR, "evat-dfd-chi-tiet-corp-evat-local.png");
  const pngDownload = await downloadByClick(page, () => page.click('[data-testid="diagram-export-menu-png-2x"]'), pngPath);
  const pngInfo = readPng(pngPath);
  record(
    "diagram-export-png-current-view",
    pngDownload.filename === "evat-dfd-chi-tiet-corp-evat-local.png" && pngDownload.size > 1000 && pngInfo.pixel(2, 2).every((v) => v === 255),
    `${pngDownload.filename} ${pngInfo.width}x${pngInfo.height} (${pngDownload.size} bytes)`,
  );
  await clearToasts(page);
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
  const attackEdgesExpected = demoGraph.edges.filter((edge) => attackPathClusters.has(edge.source) && attackPathClusters.has(edge.target)).length;
  record("diagram-attack-mode", onPathNodes === attackPathClusters.size && attackNodeCount === attackPathClusters.size, `onPathNodes=${onPathNodes} nodes=${attackNodeCount} expected=${attackPathClusters.size}`);
  await geometryCheck(page, "demo-attack-1440", { minZoom: 0.7, minNodes: attackPathClusters.size, expectNodes: attackPathClusters.size, expectEdges: attackEdgesExpected });
  const attackEdgePoint = await findEdgePoint(page);
  if (attackEdgePoint) {
    await page.mouse.move(attackEdgePoint.x, attackEdgePoint.y);
    await page.waitForTimeout(240);
  }
  const attackSpotlight = await page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    return {
      enabled: canvas?.getAttribute("data-spotlight-enabled"),
      kind: canvas?.getAttribute("data-spotlight-kind"),
      id: canvas?.getAttribute("data-spotlight-id"),
      overlays: document.querySelectorAll("[data-spotlight-overlay]").length,
      attackStroke: getComputedStyle(document.querySelector("path.sim-flow-pulse") || document.body).stroke,
    };
  });
  record(
    "attack-mode-spotlight-disabled",
    attackSpotlight.enabled === "false" && attackSpotlight.kind === "" && attackSpotlight.id === "" && attackSpotlight.overlays === 0,
    JSON.stringify(attackSpotlight),
  );
  await page.mouse.move(10, 10);
  await page.waitForTimeout(200);
  const attackDash = await page.evaluate(() => {
    const el = document.querySelector("path.sim-flow-pulse");
    if (!el) return null;
    const cs = getComputedStyle(el);
    return { name: cs.animationName, duration: cs.animationDuration, stroke: cs.stroke };
  });
  record(
    "attack-path-animated-dash-slow",
    Boolean(attackDash && attackDash.name.includes("evat-sim-dash") && parseFloat(attackDash.duration) >= 2),
    JSON.stringify(attackDash),
  );
  await page.mouse.move(10, 10);
  await shot(page, "dfd-attack-path");
  await page.click('[data-testid="diagram-export-menu"]');
  await page.waitForSelector('[data-testid="diagram-export-menu-png-2x"]', { timeout: 5000 });
  const attackPngPath = path.join(SHOT_DIR, "evat-dfd-attack-path.png");
  const attackPng = await downloadByClick(page, () => page.click('[data-testid="diagram-export-menu-png-2x"]'), attackPngPath);
  const attackPngInfo = readPng(attackPngPath);
  record(
    "diagram-export-attack-path-png",
    attackPng.filename === "evat-dfd-attack-path.png" && attackPng.size > 5000 && attackPngInfo.pixel(2, 2).every((v) => v === 255),
    `${attackPng.filename} ${attackPngInfo.width}x${attackPngInfo.height}`,
  );
  await page.click('[data-testid="diagram-export-menu"]');
  await page.waitForSelector('[data-testid="export-menu"]', { timeout: 5000 });
  const attackSvgPath = path.join(SHOT_DIR, "evat-dfd-attack-path.svg");
  const attackSvg = await downloadByClick(page, () => page.click('[data-testid="diagram-export-menu-svg"]'), attackSvgPath);
  const attackSvgText = readFileSync(attackSvgPath, "utf8");
  record(
    "diagram-export-attack-path-svg",
    attackSvg.filename === "evat-dfd-attack-path.svg" && attackSvgText.includes("<svg") && attackSvgText.includes('fill="#ffffff"') && attackSvgText.includes("stroke-dasharray") && attackSvgText.includes("dc2626") && !attackSvgText.includes("animation"),
    `${attackSvg.filename} (${attackSvg.size} bytes)`,
  );
  await clearToasts(page);
  await page.click('[data-testid="diagram-mode-report"]');
  await waitDiagramReady(page, { minNodes: 5 });
  const reportNodes = await page.locator("[data-node-id]").count();
  record("diagram-report-mode", reportNodes > 0 && reportNodes <= demoGraph.nodes.length, `reportNodes=${reportNodes}`);
  await page.click('[data-testid="diagram-export-menu"]');
  await page.waitForSelector('[data-testid="export-menu"]', { timeout: 5000 });
  const reportSvgPath = path.join(SHOT_DIR, "evat-dfd-level1.svg");
  const reportSvg = await downloadByClick(page, () => page.click('[data-testid="diagram-export-menu-svg"]'), reportSvgPath);
  record("diagram-export-report-level1-filename", reportSvg.filename === "evat-dfd-level1.svg" && reportSvg.size > 1000, `${reportSvg.filename} (${reportSvg.size} bytes)`);
  await clearToasts(page);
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
  await page.waitForTimeout(450);
  const whatIfBefore = Number(await page.locator('[data-testid="what-if-paths-before"]').innerText());
  const whatIfAfter = Number(await page.locator('[data-testid="what-if-paths-after"]').innerText());
  const whatIfMsg = await page.locator('[data-testid="what-if-message"]').innerText();
  const overlayCount = await page.locator('[data-what-if-eliminated="true"]').count();
  record("remediation-apply-what-if-result", whatIfBefore === 4 && whatIfAfter === 0 && whatIfMsg.includes("triệt tiêu") && overlayCount > 0, `paths ${whatIfBefore} → ${whatIfAfter}; overlay=${overlayCount}; ${whatIfMsg}`);
  record("what-if-dashed-green-eliminated-overlay", overlayCount > 0, `data-what-if-eliminated=${overlayCount}`);
  const elimDash = await page.evaluate(() => {
    const el = document.querySelector("path.whatif-eliminated-dash");
    if (!el) return null;
    const cs = getComputedStyle(el);
    return { name: cs.animationName, duration: cs.animationDuration };
  });
  record(
    "what-if-eliminated-animated-dash-slow",
    Boolean(elimDash && elimDash.name.includes("evat-elim-dash") && parseFloat(elimDash.duration) >= 2),
    JSON.stringify(elimDash),
  );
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
  const whatIfEdgePoint = await findEdgePoint(page);
  if (whatIfEdgePoint) {
    await page.mouse.move(whatIfEdgePoint.x, whatIfEdgePoint.y);
    await page.waitForTimeout(240);
  }
  const whatIfSpotlight = await page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    return {
      enabled: canvas?.getAttribute("data-spotlight-enabled"),
      kind: canvas?.getAttribute("data-spotlight-kind"),
      id: canvas?.getAttribute("data-spotlight-id"),
      overlays: document.querySelectorAll("[data-spotlight-overlay]").length,
    };
  });
  record(
    "what-if-spotlight-disabled",
    whatIfSpotlight.enabled === "false" && whatIfSpotlight.kind === "" && whatIfSpotlight.id === "" && whatIfSpotlight.overlays === 0,
    JSON.stringify(whatIfSpotlight),
  );
  await page.mouse.move(10, 10);
  await page.waitForTimeout(200);
  await shot(page, "dfd-what-if-eliminated-paths");
  record("what-if-canvas-banner", (await page.locator('[data-testid="what-if-result-banner"]').innerText()).includes("Nét đứt xanh"), "banner + dashed green");
  await page.click('[data-testid="what-if-clear-result-banner"]');
  await page.waitForSelector('[data-what-if-eliminated="true"]', { state: "detached", timeout: 5000 });

  note("4. Overview: trimmed copy, 1360 layout, TCVN disclaimer, snapshot-to-snapshot retest Excel, exports, sidebar motion");
  await page.click('[data-testid="nav-overview"]');
  await page.waitForSelector('[data-testid="kpi-layer-1"]', { timeout: 15000 });
  await page.waitForSelector('[data-testid="tcvn-card"]', { timeout: 15000 });
  await page.waitForTimeout(450);
  const overviewMotion = await page.evaluate(() => {
    const bar = document.querySelector('.evat-bar-grow');
    return {
      bars: document.querySelectorAll('.evat-bar-grow').length,
      numbers: document.querySelectorAll('[data-animated-number="true"]').length,
      animation: bar ? getComputedStyle(bar).animationName : "",
    };
  });
  record(
    "overview-motion-progress-numbers",
    overviewMotion.bars >= 6 && overviewMotion.numbers >= 16 && overviewMotion.animation.includes("evat-bar-grow"),
    JSON.stringify(overviewMotion),
  );
  const overviewText = await page.locator("body").innerText();
  const overviewMainText = await page.locator("main").innerText();
  const tcvnCardText = await page.locator('[data-testid="tcvn-card"]').innerText();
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
      !/.docx|python-docx/i.test(overviewText) &&
      !tcvnCardText.includes("Yêu cầu cơ bản về an toàn hệ thống thông tin theo cấp độ") &&
      !tcvnCardText.includes("Thiết lập, quản trị và vận hành"),
    `disclaimer="${disclaimer.trim()}" groups=${groupCount} levels=${levelCount}`,
  );
  const copyTrimmed =
    !overviewMainText.includes("Nhìn toàn cảnh ba lớp rủi ro") &&
    !overviewMainText.includes("Theo mức độ từ nguồn quét") &&
    !overviewMainText.includes("Bằng chứng đã thu thập và kết luận") &&
    !overviewMainText.includes("Mức độ còn lại sau kiểm soát") &&
    !overviewMainText.includes("Mô phỏng có trọng số tới Crown Jewel") &&
    !overviewMainText.includes("Quy mô dữ liệu đã nạp và phân bố");
  record("overview-copy-trimmed", copyTrimmed, "redundant subtitles/captions removed");
  const container = await page.evaluate(() => {
    const wrap = document.querySelector('[data-testid="app-main"] > div');
    if (!wrap) return null;
    const cs = getComputedStyle(wrap);
    const rootFont = parseFloat(getComputedStyle(document.documentElement).fontSize);
    return {
      maxWidth: cs.maxWidth,
      paddingLeft: parseFloat(cs.paddingLeft),
      paddingRight: parseFloat(cs.paddingRight),
      paddingTop: parseFloat(cs.paddingTop),
      expectedX: rootFont * 1.5,
      expectedY: rootFont * 1.25,
      classes: wrap.className,
    };
  });
  record(
    "layout-container-1360-gap-4",
    Boolean(
      container &&
        container.maxWidth === "1360px" &&
        container.classes.includes("max-w-[1360px]") &&
        container.classes.includes("mx-auto") &&
        container.classes.includes("px-6") &&
        container.classes.includes("py-5") &&
        Math.abs(container.paddingLeft - container.expectedX) < 0.1 &&
        Math.abs(container.paddingRight - container.expectedX) < 0.1 &&
        Math.abs(container.paddingTop - container.expectedY) < 0.1,
    ),
    JSON.stringify(container),
  );
  await clearToasts(page);
  await page.mouse.move(10, 10);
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
    Boolean(scrollCheck && scrollCheck.scrollTop > 0 && scrollCheck.shiftX === 0 && scrollCheck.shiftY === 0 && Math.round(scrollCheck.width) === 240),
    JSON.stringify(scrollCheck),
  );
  await page.click('[data-testid="sidebar-project-select"]');
  await page.waitForSelector('[data-testid="sidebar-project-popover"][data-state="open"]', { timeout: 5000 });
  const sidebarState = await page.evaluate(() => {
    const pop = document.querySelector('[data-testid="sidebar-project-popover"]');
    const indicator = document.querySelector('[data-testid="sidebar-nav-indicator"]');
    return {
      options: pop ? pop.querySelectorAll('[role="option"]').length : 0,
      dots: pop ? pop.querySelectorAll('span.rounded-full').length : 0,
      hasCheck: Boolean(pop?.querySelector("svg.lucide-check")),
      selected: pop?.querySelector('[role="option"][aria-selected="true"]')?.textContent?.trim() || "",
      indicator: Boolean(indicator),
      indicatorTransform: indicator ? getComputedStyle(indicator).transform : "",
    };
  });
  record(
    "sidebar-project-popover-motion",
    sidebarState.options >= 2 && sidebarState.dots >= 2 && sidebarState.hasCheck && sidebarState.selected.includes("EVAT-DEMO") && sidebarState.indicator,
    JSON.stringify(sidebarState),
  );
  await page.keyboard.press("Escape");
  await page.waitForSelector('[data-testid="sidebar-project-popover"]', { state: "detached", timeout: 5000 });
  await page.click('[data-testid="theme-toggle"]');
  await page.waitForTimeout(220);
  const themeIconClass = await page.evaluate(() => document.querySelector('[data-testid="theme-toggle"] .theme-icon-rotate')?.className || "");
  await page.click('[data-testid="theme-toggle"]');
  await page.waitForTimeout(220);
  record("sidebar-theme-micro-rotation", themeIconClass.includes("theme-icon-rotate"), themeIconClass);

  await page.selectOption('[data-testid="baseline-select"]', baselineSnap.id);
  const currentOptions = await page.locator('[data-testid="retest-current-select"] option').evaluateAll((opts) => opts.map((opt) => ({ value: opt.value, text: (opt.textContent || "").trim() })));
  const retestOption = currentOptions.find((opt) => opt.text.startsWith("RETEST"));
  assert(retestOption, "RETEST snapshot option missing in current select");
  await page.selectOption('[data-testid="retest-current-select"]', retestOption.value);
  await page.click('[data-testid="run-retest-diff"]');
  await page.waitForSelector('[data-testid="retest-diff-result"]', { timeout: 15000 });
  await page.waitForFunction(() => document.querySelector('[data-testid="retest-diff-result"]')?.textContent?.includes("RETEST"), null, { timeout: 15000 });
  await page.waitForTimeout(450);
  const snapshotDiffText = (await page.locator('[data-testid="retest-diff-result"]').innerText()).replace(/\s+/g, " ");
  record(
    "retest-snapshot-to-snapshot",
    snapshotDiffText.includes("Baseline QA v2.3") && snapshotDiffText.includes("Đối chiếu:") && snapshotDiffText.includes("(RETEST)") && snapshotDiffText.includes("Vẫn còn"),
    snapshotDiffText.slice(0, 180),
  );
  await page.selectOption('[data-testid="retest-current-select"]', "");
  await page.click('[data-testid="run-retest-diff"]');
  await page.waitForFunction(() => document.querySelector('[data-testid="retest-diff-result"]')?.textContent?.includes("Trạng thái hiện tại"), null, { timeout: 15000 });
  await page.waitForTimeout(450);
  const liveDiff = await page.evaluate(() => ({
    fixed: Number(document.querySelector('[data-testid="diff-fixed"]')?.textContent || "0"),
    stillOpen: Number(document.querySelector('[data-testid="diff-still-open"]')?.textContent || "0"),
    pathsBlocked: Number(document.querySelector('[data-testid="diff-paths-blocked"]')?.textContent || "0"),
  }));
  record("retest-live-diff-animated-numbers", liveDiff.stillOpen > 0 && liveDiff.fixed === 0, JSON.stringify(liveDiff));
  await clearToasts(page);
  const retestXlsxPath = path.join(SHOT_DIR, "evat-retest-diff.xlsx");
  const retestXlsx = await downloadByClick(page, () => page.click('[data-testid="retest-export-xlsx"]'), retestXlsxPath);
  const retestMagic = readFileSync(retestXlsxPath).subarray(0, 2).toString("hex");
  record(
    "retest-export-xlsx-ui",
    retestXlsx.size > 5000 && retestXlsx.filename.endsWith("-retest-diff.xlsx") && retestMagic === "504b",
    `${retestXlsx.filename} (${retestXlsx.size} bytes)`,
  );
  await clearToasts(page);
  await page.mouse.move(10, 10);
  await shot(page, "overview-retest-diff");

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
  await page.click('[data-testid="overview-export-menu"]');
  await page.waitForSelector('[data-testid="export-menu"]');
  const retestMenuPath = path.join(SHOT_DIR, "evat-retest-diff-menu.xlsx");
  const retestMenuDownload = await downloadByClick(page, () => page.click('[data-testid="overview-export-retest-diff"]'), retestMenuPath);
  record(
    "overview-export-retest-diff-menu",
    retestMenuDownload.size > 5000 && retestMenuDownload.filename.endsWith("-retest-diff.xlsx") && readFileSync(retestMenuPath).subarray(0, 2).toString("hex") === "504b",
    `${retestMenuDownload.filename} (${retestMenuDownload.size} bytes)`,
  );
  await clearToasts(page);

  note("4a. Sidebar v2.3.3: measured active indicator over 5 tabs, hierarchy/badges/footer, collapse rail 240↔64 at 1440/1280, dark mode");
  const sidebarAudit = await page.evaluate(() => {
    const sidebar = document.querySelector('[data-testid="sidebar"]');
    if (!sidebar) return null;
    const style = getComputedStyle(sidebar);
    const groups = Array.from(document.querySelectorAll('[data-testid="sidebar-group-label"]')).map((el) => (el.textContent || "").trim().toLowerCase());
    const sidebarText = sidebar.innerText || "";
    const badge = document.querySelector('[data-testid="sidebar-badge-verifications"]');
    const themeBtn = document.querySelector('[data-testid="theme-toggle"]');
    const logoutBtn = document.querySelector('[data-testid="logout-button"]');
    return {
      width: sidebar.getBoundingClientRect().width,
      classes: sidebar.className,
      borderRight: style.borderRightWidth,
      groups,
      footerName: (document.querySelector('[data-testid="sidebar-user-name"]')?.textContent || "").trim(),
      footerRole: (document.querySelector('[data-testid="sidebar-user-role"]')?.textContent || "").trim(),
      roleCount: (sidebarText.match(/Trưởng nhóm VA/g) || []).length,
      themeText: (themeBtn?.innerText || "").trim(),
      logoutText: (logoutBtn?.innerText || "").trim(),
      themeTitle: themeBtn?.getAttribute("title") || "",
      logoutTitle: logoutBtn?.getAttribute("title") || "",
      diagramBadge: (document.querySelector('[data-testid="sidebar-badge-diagram"]')?.textContent || "").trim(),
      verifBadge: (badge?.textContent || "").trim(),
      badgeClasses: badge?.className || "",
      projectSelectClasses: document.querySelector('[data-testid="sidebar-project-select"]')?.className || "",
      versionText: (document.querySelector('[data-testid="sidebar-version"]')?.textContent || "").trim(),
    };
  });
  record(
    "sidebar-v231-hierarchy-footer-badges",
    Boolean(
      sidebarAudit &&
        Math.round(sidebarAudit.width) === 240 &&
        sidebarAudit.classes.includes("bg-slate-50/90") &&
        sidebarAudit.classes.includes("border-slate-200/80") &&
        sidebarAudit.classes.includes("dark:bg-slate-950") &&
        sidebarAudit.classes.includes("dark:border-slate-800/80") &&
        sidebarAudit.borderRight === "1px" &&
        sidebarAudit.groups.length === 3 &&
        sidebarAudit.groups[0].includes("dữ liệu & mô hình") &&
        sidebarAudit.groups[1].includes("đánh giá & báo cáo") &&
        sidebarAudit.groups[2].includes("hệ thống") &&
        sidebarAudit.footerName === "lead" &&
        sidebarAudit.footerRole === "Trưởng nhóm VA" &&
        sidebarAudit.roleCount === 1 &&
        sidebarAudit.themeText === "" &&
        sidebarAudit.logoutText === "" &&
        sidebarAudit.themeTitle.length > 0 &&
        sidebarAudit.logoutTitle.length > 0 &&
        Number(sidebarAudit.diagramBadge) > 0 &&
        Number(sidebarAudit.verifBadge) > 0 &&
        sidebarAudit.badgeClasses.includes("text-[11px]") &&
        sidebarAudit.badgeClasses.includes("rounded-full") &&
        sidebarAudit.projectSelectClasses.includes("bg-white") &&
        sidebarAudit.projectSelectClasses.includes("border-slate-200/80") &&
        sidebarAudit.versionText.includes("2.3.3"),
    ),
    JSON.stringify(sidebarAudit),
  );
  const navAlignmentPlan = [
    ["projects", '[data-testid="project-list"]'],
    ["diagram", '[data-testid="evat-canvas"]'],
    ["stride", '[data-testid="stride-matrix"]'],
    ["verifications", '[data-testid="findings-table"]'],
    ["overview", '[data-testid="tcvn-card"]'],
  ];
  const alignment = [];
  for (const [key, selector] of navAlignmentPlan) {
    await page.click(`[data-testid="nav-${key}"]`);
    await page.waitForSelector(selector, { timeout: 15000 });
    await page.waitForTimeout(340);
    const measured = await page.evaluate((navKey) => {
      const ind = document.querySelector('[data-testid="sidebar-nav-indicator"]');
      const btn = document.querySelector(`[data-testid="nav-${navKey}"]`);
      if (!ind || !btn) return null;
      const a = ind.getBoundingClientRect();
      const b = btn.getBoundingClientRect();
      return {
        key: navKey,
        activeKey: ind.getAttribute("data-active-key"),
        ariaCurrent: btn.getAttribute("aria-current"),
        diff: Math.abs(a.top + a.height / 2 - (b.top + b.height / 2)),
        heightDiff: Math.abs(a.height - b.height),
        indCenter: Number((a.top + a.height / 2).toFixed(2)),
        btnCenter: Number((b.top + b.height / 2).toFixed(2)),
      };
    }, key);
    assert(measured, `sidebar indicator missing for ${key}`);
    alignment.push(measured);
    if (key === "stride") {
      await clearToasts(page);
      await page.mouse.move(10, 10);
      await shot(page, "sidebar-stride-light");
    }
    if (key === "overview") {
      await clearToasts(page);
      await page.mouse.move(10, 10);
      await shot(page, "sidebar-overview-light");
    }
  }
  const maxIndicatorDiff = Math.max(...alignment.map((item) => item.diff));
  record(
    "sidebar-active-indicator-alignment-5-tabs",
    alignment.every((item) => item.activeKey === item.key && item.ariaCurrent === "page" && item.diff <= 2 && item.heightDiff <= 1.5) && maxIndicatorDiff <= 2,
    `maxDiff=${maxIndicatorDiff.toFixed(2)} ${JSON.stringify(alignment)}`,
  );

  await page.click('[data-testid="theme-toggle"]');
  await page.waitForTimeout(280);
  const darkState = await page.evaluate(() => {
    const sidebar = document.querySelector('[data-testid="sidebar"]');
    return {
      isDark: document.documentElement.classList.contains("dark"),
      classes: sidebar?.className || "",
      background: sidebar ? getComputedStyle(sidebar).backgroundColor : "",
    };
  });
  await clearToasts(page);
  await page.mouse.move(10, 10);
  await shot(page, "sidebar-dark");
  record(
    "sidebar-dark-surface",
    darkState.isDark && darkState.classes.includes("dark:bg-slate-950") && darkState.classes.includes("dark:border-slate-800/80"),
    JSON.stringify(darkState),
  );
  await page.click('[data-testid="theme-toggle"]');
  await page.waitForTimeout(260);

  await page.click('[data-testid="sidebar-collapse-toggle"]');
  await page.waitForFunction(() => Math.round(document.querySelector('[data-testid="sidebar"]')?.getBoundingClientRect().width || 0) === 64, null, { timeout: 5000 });
  await page.waitForTimeout(300);
  const collapsedOverview = await page.evaluate(() => {
    const sidebar = document.querySelector('[data-testid="sidebar"]');
    const main = document.querySelector('[data-testid="app-main"]');
    if (!sidebar || !main) return null;
    const before = sidebar.getBoundingClientRect();
    main.scrollTop = 500;
    const after = sidebar.getBoundingClientRect();
    return {
      width: after.width,
      collapsed: sidebar.getAttribute("data-collapsed"),
      stored: localStorage.getItem("evat_sidebar_collapsed"),
      groupLabels: document.querySelectorAll('[data-testid="sidebar-group-label"]').length,
      indicator: Boolean(document.querySelector('[data-testid="sidebar-nav-indicator"]')),
      dot: Boolean(document.querySelector('[data-testid="sidebar-badge-dot-verifications"]')),
      shiftX: after.left - before.left,
      shiftY: after.top - before.top,
      scrollTop: main.scrollTop,
      overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
    };
  });
  await page.evaluate(() => {
    const main = document.querySelector('[data-testid="app-main"]');
    if (main) main.scrollTop = 0;
  });
  record(
    "sidebar-collapse-1440-64-240",
    Boolean(
      collapsedOverview &&
        Math.round(collapsedOverview.width) === 64 &&
        collapsedOverview.collapsed === "true" &&
        collapsedOverview.stored === "1" &&
        collapsedOverview.groupLabels === 0 &&
        collapsedOverview.indicator &&
        collapsedOverview.dot &&
        collapsedOverview.shiftX === 0 &&
        collapsedOverview.shiftY === 0 &&
        collapsedOverview.scrollTop > 0 &&
        !collapsedOverview.overflow,
    ),
    JSON.stringify(collapsedOverview),
  );
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.waitForSelector('[data-testid="sidebar"]', { timeout: 15000 });
  await page.waitForFunction(() => Math.round(document.querySelector('[data-testid="sidebar"]')?.getBoundingClientRect().width || 0) === 64, null, { timeout: 5000 });
  const persistedCollapsed = await page.evaluate(() => {
    const sidebar = document.querySelector('[data-testid="sidebar"]');
    return {
      width: Math.round(sidebar?.getBoundingClientRect().width || 0),
      collapsed: sidebar?.getAttribute("data-collapsed"),
      stored: localStorage.getItem("evat_sidebar_collapsed"),
      groupLabels: document.querySelectorAll('[data-testid="sidebar-group-label"]').length,
    };
  });
  record(
    "sidebar-collapse-persisted-reload",
    persistedCollapsed.width === 64 && persistedCollapsed.collapsed === "true" && persistedCollapsed.stored === "1" && persistedCollapsed.groupLabels === 0,
    JSON.stringify(persistedCollapsed),
  );
  await page.click('[data-testid="sidebar-collapse-toggle"]');
  await page.waitForFunction(() => Math.round(document.querySelector('[data-testid="sidebar"]')?.getBoundingClientRect().width || 0) === 240, null, { timeout: 5000 });
  await page.waitForTimeout(260);
  const expandedAgain = await page.evaluate(() => ({
    width: Math.round(document.querySelector('[data-testid="sidebar"]')?.getBoundingClientRect().width || 0),
    stored: localStorage.getItem("evat_sidebar_collapsed"),
  }));
  record("sidebar-expand-back-240", expandedAgain.width === 240 && expandedAgain.stored === "0", JSON.stringify(expandedAgain));

  await page.click('[data-testid="nav-diagram"]');
  await waitDiagramReady(page, { minNodes: 8 });
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.waitForTimeout(650);
  await waitDiagramReady(page, { minNodes: 8 });
  const expanded1280 = await page.evaluate(() => {
    const sidebar = document.querySelector('[data-testid="sidebar"]');
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    return {
      sidebarWidth: sidebar ? sidebar.getBoundingClientRect().width : 0,
      canvasWidth: canvas ? canvas.getBoundingClientRect().width : 0,
      overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
    };
  });
  await page.mouse.move(10, 10);
  await shot(page, "dfd-level0-1280-expanded");
  await page.click('[data-testid="sidebar-collapse-toggle"]');
  await page.waitForFunction(() => Math.round(document.querySelector('[data-testid="sidebar"]')?.getBoundingClientRect().width || 0) === 64, null, { timeout: 5000 });
  await page.waitForTimeout(750);
  const collapsed1280 = await page.evaluate(() => {
    const sidebar = document.querySelector('[data-testid="sidebar"]');
    const canvas = document.querySelector('[data-testid="evat-canvas"]');
    return {
      sidebarWidth: sidebar ? sidebar.getBoundingClientRect().width : 0,
      canvasWidth: canvas ? canvas.getBoundingClientRect().width : 0,
      overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
      stored: localStorage.getItem("evat_sidebar_collapsed"),
      zoom: parseFloat(canvas?.getAttribute("data-zoom") || "0"),
      dot: Boolean(document.querySelector('[data-testid="sidebar-badge-dot-diagram"]')),
    };
  });
  await page.hover('[data-testid="nav-diagram"]');
  await page.waitForTimeout(240);
  const railTooltip = await page.evaluate(() => {
    const tip = document.querySelector('[data-testid="sidebar-tooltip-diagram"]');
    if (!tip) return null;
    return { text: (tip.textContent || "").trim(), opacity: getComputedStyle(tip).opacity };
  });
  await page.mouse.move(10, 10);
  await shot(page, "dfd-level0-1280-collapsed");
  record(
    "sidebar-collapse-1280-canvas-expands",
    Math.round(expanded1280.sidebarWidth) === 240 &&
      Math.round(collapsed1280.sidebarWidth) === 64 &&
      collapsed1280.canvasWidth - expanded1280.canvasWidth > 100 &&
      !expanded1280.overflow &&
      !collapsed1280.overflow &&
      collapsed1280.stored === "1" &&
      collapsed1280.zoom >= 0.9 &&
      collapsed1280.dot &&
      Boolean(railTooltip && railTooltip.opacity === "1" && railTooltip.text.includes("Sơ đồ DFD")),
    JSON.stringify({ expanded1280, collapsed1280, railTooltip }),
  );
  await page.click('[data-testid="sidebar-collapse-toggle"]');
  await page.waitForFunction(() => Math.round(document.querySelector('[data-testid="sidebar"]')?.getBoundingClientRect().width || 0) === 240, null, { timeout: 5000 });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.waitForTimeout(600);
  const restoredRail = await page.evaluate(() => ({
    sidebarWidth: Math.round(document.querySelector('[data-testid="sidebar"]')?.getBoundingClientRect().width || 0),
    stored: localStorage.getItem("evat_sidebar_collapsed"),
    overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
  }));
  record("sidebar-rail-restored-1440", restoredRail.sidebarWidth === 240 && restoredRail.stored === "0" && !restoredRail.overflow, JSON.stringify(restoredRail));

  note("5. STRIDE matrix: DC layers AD+Mạng, trimmed copy, segmented tabs, manual S/R cells, evidence badge + drawer");
  await page.click('[data-testid="nav-stride"]');
  await page.waitForSelector('[data-testid="stride-matrix"]', { timeout: 15000 });
  const strideMainText = await page.locator("main").innerText();
  const strideTrimmed =
    !strideMainText.includes("Ma trận STRIDE theo từng thành phần và luồng cắt biên") &&
    !strideMainText.includes("Từ tín hiệu dữ liệu nạp") &&
    !strideMainText.includes("Có ghi chú của kỹ sư") &&
    !strideMainText.includes("Chưa có tín hiệu/ghi chú");
  record("stride-copy-trimmed", strideTrimmed, "subtitle + 6 tile hints removed");
  const strideTabsState = await page.evaluate(() => {
    const tabs = document.querySelector('[data-testid="stride-tabs"]');
    const indicator = document.querySelector('[data-testid="stride-tabs-indicator"]');
    return {
      role: tabs?.getAttribute("role") || "",
      tabs: tabs ? tabs.querySelectorAll('[role="tab"]').length : 0,
      indicator: Boolean(indicator),
      transform: indicator ? getComputedStyle(indicator).transform : "",
    };
  });
  await page.click('[data-testid="stride-tab-unmapped"]');
  await page.waitForTimeout(220);
  const strideIndicatorMoved = await page.evaluate(() => {
    const indicator = document.querySelector('[data-testid="stride-tabs-indicator"]');
    return indicator ? getComputedStyle(indicator).transform : "";
  });
  await page.click('[data-testid="stride-tab-matrix"]');
  await page.waitForSelector('[data-testid="stride-matrix"]', { timeout: 10000 });
  record(
    "stride-segmented-tabs-motion",
    strideTabsState.role === "tablist" && strideTabsState.tabs === 2 && strideTabsState.indicator && strideTabsState.transform !== strideIndicatorMoved,
    `${strideTabsState.transform} -> ${strideIndicatorMoved}`,
  );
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
  const verifMotion = await page.evaluate(() => {
    const bar = document.querySelector('.evat-bar-grow');
    return {
      bars: document.querySelectorAll('.evat-bar-grow').length,
      numbers: document.querySelectorAll('[data-animated-number="true"]').length,
      animation: bar ? getComputedStyle(bar).animationName : "",
    };
  });
  record(
    "verifications-motion-progress-numbers",
    verifMotion.bars >= 2 && verifMotion.numbers >= 8 && verifMotion.animation.includes("evat-bar-grow"),
    JSON.stringify(verifMotion),
  );
  const verifHeaderOrder = await page.evaluate(() => {
    const header = document.querySelector('[data-testid="verifications-more-menu"]')?.parentElement?.parentElement;
    const buttons = Array.from(header?.querySelectorAll('button') || []);
    const x = (el) => (el ? Math.round(el.getBoundingClientRect().left) : 0);
    const refresh = buttons.find((b) => (b.textContent || "").trim() === "Tải lại");
    const exp = header?.querySelector('[data-testid="export-menu-button"]');
    const more = header?.querySelector('[data-testid="verifications-more-menu"]');
    return { refresh: x(refresh), export: x(exp), more: x(more) };
  });
  record(
    "verifications-header-order-export-before-more",
    verifHeaderOrder.refresh > 0 && verifHeaderOrder.refresh < verifHeaderOrder.export && verifHeaderOrder.export < verifHeaderOrder.more,
    JSON.stringify(verifHeaderOrder),
  );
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
  const verifyDrawerCopy = await page.locator('[data-testid="verify-drawer"]').innerText();
  record(
    "verify-drawer-copy-trimmed",
    !verifyDrawerCopy.includes("Lỗ hổng tồn tại theo bằng chứng") &&
      !verifyDrawerCopy.includes("giảm tối đa 2 bậc") &&
      !verifyDrawerCopy.includes("Cảnh báo này được giữ nguyên") &&
      !verifyDrawerCopy.includes("Tối thiểu 3 ký tự"),
    verifyDrawerCopy.replace(/\s+/g, " ").slice(0, 160),
  );
  record("verification-drawer-seeded-evidence", (await page.locator('[data-testid="evidence-list"]').innerText()).includes("poc-sample.png"), "seeded finding evidence visible");
  await page.waitForTimeout(450);
  await clearToasts(page);
  await shot(page, "verification-drawer-evidence");
  await page.locator('[data-testid="verify-drawer"]').getByRole("button", { name: "Đóng", exact: true }).click();
  await page.waitForSelector('[data-testid="verify-drawer"]', { state: "detached", timeout: 5000 });
  await page.getByRole("button", { name: "Xóa bộ lọc" }).click();
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="findings-table"] tbody tr').length === 45, null, { timeout: 5000 });
  await clearToasts(page);

  await page.click('[data-testid="export-menu-button"]');
  await page.waitForSelector('[data-testid="export-menu"]');
  const verifExportPath = path.join(SHOT_DIR, "evat-verif-export.xlsx");
  const verifExport = await downloadByClick(page, () => page.click('[data-testid="export-xlsx"]'), verifExportPath);
  record("verifications-export-xlsx", verifExport.size > 5000 && verifExport.filename.endsWith("-findings.xlsx"), `${verifExport.filename} (${verifExport.size} bytes)`);
  await clearToasts(page);
  await page.click('[data-testid="export-menu-button"]');
  await page.waitForSelector('[data-testid="export-menu"]');
  const verifRetestPath = path.join(SHOT_DIR, "evat-retest-diff-verif.xlsx");
  const verifRetest = await downloadByClick(page, () => page.click('[data-testid="export-retest-diff"]'), verifRetestPath);
  record(
    "verifications-export-retest-diff-menu",
    verifRetest.size > 5000 && verifRetest.filename.endsWith("-retest-diff.xlsx") && readFileSync(verifRetestPath).subarray(0, 2).toString("hex") === "504b",
    `${verifRetest.filename} (${verifRetest.size} bytes)`,
  );
  await clearToasts(page);

  const roundtripPath = path.join(SHOT_DIR, "evat-verif-roundtrip.xlsx");
  const roundtripMetaPath = path.join(SHOT_DIR, "evat-verif-roundtrip.json");
  const roundtripMeta = modifyVerificationWorkbook(verifExportPath, roundtripPath, roundtripMetaPath);
  await page.click('[data-testid="verifications-more-menu"]');
  await page.waitForSelector('[data-testid="verifications-import-excel-menu"]', { timeout: 5000 });
  const [excelChooser] = await Promise.all([
    page.waitForEvent("filechooser"),
    page.click('[data-testid="verifications-import-excel-menu"]'),
  ]);
  await excelChooser.setFiles(roundtripPath);
  await page.waitForSelector('[data-testid="evat-toast"]:has-text("Đã nhập Excel xác minh")', { timeout: 20000 });
  const importToast = (await page.locator('[data-testid="evat-toast"]', { hasText: "Đã nhập Excel xác minh" }).last().innerText()).replace(/\s+/g, " ");
  await page.waitForFunction(
    (ref) => {
      const row = document.querySelector(`tr[data-finding-ref="${ref}"]`);
      return Boolean(row && row.textContent?.includes("Giảm thiểu bằng kiểm soát"));
    },
    roundtripMeta.ref_a,
    { timeout: 15000 },
  );
  const importedRowA = (await page.locator(`tr[data-finding-ref="${roundtripMeta.ref_a}"]`).innerText()).replace(/\s+/g, " ");
  const importedRowB = (await page.locator(`tr[data-finding-ref="${roundtripMeta.ref_b}"]`).innerText()).replace(/\s+/g, " ");
  record(
    "verification-excel-roundtrip-ui",
    importToast.includes("2 dòng cập nhật") &&
      importedRowA.includes("Giảm thiểu bằng kiểm soát") &&
      importedRowA.includes("Phân vùng cách ly") &&
      importedRowB.includes("Đã xác nhận"),
    `toast="${importToast.slice(0, 120)}" rows=${roundtripMeta.ref_a.slice(0, 8)},${roundtripMeta.ref_b.slice(0, 8)}`,
  );
  await clearToasts(page);
  const invalidWorkbookPath = path.join(SHOT_DIR, "evat-verif-invalid.xlsx");
  makeInvalidVerificationWorkbook(verifExportPath, invalidWorkbookPath);
  await page.setInputFiles('[data-testid="verifications-import-excel-input"]', invalidWorkbookPath);
  await page.waitForSelector('[data-testid="evat-toast"]:has-text("Không nhập được Excel xác minh")', { timeout: 15000 });
  const invalidToast = (await page.locator('[data-testid="evat-toast"]', { hasText: "Không nhập được Excel xác minh" }).last().innerText()).replace(/\s+/g, " ");
  record("verification-excel-import-error-422-ui", invalidToast.includes("2 dòng lỗi"), invalidToast.slice(0, 180));
  const expectedBadIndex = issues.badResponses.findIndex((line) => line.includes("422") && line.includes("/verifications/import-excel"));
  if (expectedBadIndex >= 0) issues.badResponses.splice(expectedBadIndex, 1);
  const expectedConsoleIndex = issues.console.findIndex((line) => line.includes("Failed to load resource") && line.includes("422"));
  if (expectedConsoleIndex >= 0) issues.console.splice(expectedConsoleIndex, 1);
  await clearToasts(page);

  note("6b. Portable bundle .evat.zip: import from Projects menu, export per-project, delete cleanup");
  const bundleResp = await fetch(`${BASE}/api/v1/projects/${demoProject.id}/bundle`, { headers: { Authorization: `Bearer ${leadToken}` } });
  assert(bundleResp.ok, `bundle export API failed: ${bundleResp.status}`);
  const demoBundlePath = path.join(SHOT_DIR, "evat-demo-bundle.evat.zip");
  writeFileSync(demoBundlePath, Buffer.from(await bundleResp.arrayBuffer()));
  await page.click('[data-testid="nav-projects"]');
  await page.waitForSelector('[data-testid="project-list"]', { timeout: 15000 });
  await page.click('[data-testid="projects-more-menu"]');
  await page.waitForSelector('[data-testid="bundle-import-menu-item"]', { timeout: 5000 });
  const [bundleChooser] = await Promise.all([
    page.waitForEvent("filechooser"),
    page.click('[data-testid="bundle-import-menu-item"]'),
  ]);
  await bundleChooser.setFiles(demoBundlePath);
  await page.waitForSelector('[data-testid="evat-toast"]:has-text("Đã nhập bundle")', { timeout: 30000 });
  const bundleToast = (await page.locator('[data-testid="evat-toast"]', { hasText: "Đã nhập bundle" }).last().innerText()).replace(/\s+/g, " ");
  const importedProjects = (await api(leadToken, "/projects")).projects;
  const importedProject = importedProjects.find((p) => p.id !== demoProject.id && p.name === "Demo EVAT" && p.status === "DRAFT" && p.code.startsWith("EVAT-DEMO"));
  assert(importedProject, "imported bundle project missing");
  importedBundleProjectId = importedProject.id;
  await page.waitForSelector(`[data-testid="project-card"]:has-text("${importedProject.code}")`, { timeout: 10000 });
  record(
    "bundle-import-ui-new-draft",
    importedProject.code !== "EVAT-DEMO" && importedProject.finding_count === 45 && bundleToast.includes(importedProject.code),
    `${importedProject.code} findings=${importedProject.finding_count} toast="${bundleToast.slice(0, 120)}"`,
  );
  await page.click(`[data-testid="project-menu-${importedProject.code}"]`);
  await page.waitForSelector(`[data-testid="project-export-bundle-${importedProject.code}"]`, { timeout: 5000 });
  const bundleOutPath = path.join(SHOT_DIR, "evat-demo-imported-bundle.evat.zip");
  const bundleOut = await downloadByClick(page, () => page.click(`[data-testid="project-export-bundle-${importedProject.code}"]`), bundleOutPath);
  const bundleOutMagic = readFileSync(bundleOutPath).subarray(0, 2).toString("hex");
  record(
    "bundle-export-project-menu",
    bundleOut.size > 2000 && bundleOut.filename === `evat-${importedProject.code}-bundle.evat.zip` && bundleOutMagic === "504b",
    `${bundleOut.filename} (${bundleOut.size} bytes)`,
  );
  await page.click('[data-testid="sidebar-project-select"]');
  await page.waitForSelector('[data-testid="sidebar-project-popover"][data-state="open"]', { timeout: 5000 });
  const sidebarPopoverText = (await page.locator('[data-testid="sidebar-project-popover"]').innerText()).replace(/\s+/g, " ");
  record("sidebar-popover-lists-imported", sidebarPopoverText.includes(importedProject.code), sidebarPopoverText.slice(0, 160));
  await page.keyboard.press("Escape");
  await page.waitForSelector('[data-testid="sidebar-project-popover"]', { state: "detached", timeout: 5000 });
  const importedDelete = await api(leadToken, `/projects/${importedProject.id}`, { method: "DELETE" });
  importedBundleProjectId = null;
  const importedRemaining = Object.values(importedDelete.remaining_rows || {}).reduce((sum, value) => sum + Number(value), 0);
  record("bundle-imported-delete-clean", importedRemaining === 0, JSON.stringify(importedDelete.remaining_rows));
  await clearToasts(page);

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

  note("7b. Settings: AI Provider + Prompt + theme, save persists, 3 tabs");
  await login(page, "lead");
  await page.click('[data-testid="nav-settings"]');
  await page.waitForSelector('[data-testid="settings-page"]', { timeout: 10000 });
  await page.waitForSelector('[data-testid="settings-ai-provider"]', { timeout: 10000 });
  const settingsTabs = (await page.locator('[data-testid="settings-tabs"] button').allInnerTexts()).map((item) => item.trim());
  record(
    "settings-tabs-provider-prompt-appearance",
    settingsTabs.length === 3 && settingsTabs.includes("Provider AI") && settingsTabs.includes("Prompt AI") && settingsTabs.includes("Giao diện"),
    settingsTabs.join(" | "),
  );
  await page.selectOption('[data-testid="settings-ai-provider"]', "openai_compatible");
  await page.fill('[data-testid="settings-ai-model"]', "evat-ui-test");
  await page.fill('[data-testid="settings-ai-endpoint"]', "http://10.0.0.50:8080/v1/chat/completions");
  await page.fill('[data-testid="settings-ai-timeout"]', "25");
  await page.fill('[data-testid="settings-ai-temperature"]', "0.3");
  await page.fill('[data-testid="settings-ai-max-tokens"]', "500");
  await page.click('[data-testid="settings-tab-prompt"]');
  await page.waitForSelector('[data-testid="settings-ai-prompt"]', { timeout: 5000 });
  await page.fill('[data-testid="settings-ai-prompt"]', "UI prompt {component} — {category}");
  await page.click('[data-testid="settings-save"]');
  await page.waitForSelector('[data-testid="evat-toast"]:has-text("Đã lưu cài đặt AI")', { timeout: 10000 });
  const settingsToken = await tokenOf(page);
  const savedAi = await api(settingsToken, "/settings/ai");
  record(
    "settings-ai-save-persist",
    savedAi.ai.provider === "openai_compatible" &&
      savedAi.ai.model === "evat-ui-test" &&
      savedAi.ai.endpoint === "http://10.0.0.50:8080/v1/chat/completions" &&
      savedAi.ai.timeout_seconds === 25 &&
      savedAi.ai.temperature === 0.3 &&
      savedAi.ai.max_tokens === 500 &&
      savedAi.ai.system_prompt === "UI prompt {component} — {category}" &&
      savedAi.ai.enable_ai_advisory === false,
    JSON.stringify({ provider: savedAi.ai.provider, model: savedAi.ai.model, endpoint: savedAi.ai.endpoint, prompt: savedAi.ai.system_prompt, enabled: savedAi.ai.enable_ai_advisory }),
  );
  await clearToasts(page);
  await page.click('[data-testid="settings-tab-appearance"]');
  await page.waitForSelector('[data-testid="settings-theme-dark"]', { timeout: 5000 });
  await page.click('[data-testid="settings-theme-dark"]');
  await page.waitForFunction(() => document.documentElement.classList.contains("dark"), null, { timeout: 5000 });
  const themeSaved = await page.evaluate(() => ({ dark: document.documentElement.classList.contains("dark"), stored: localStorage.getItem("evat_theme") }));
  await page.click('[data-testid="settings-theme-light"]');
  await page.waitForFunction(() => !document.documentElement.classList.contains("dark"), null, { timeout: 5000 });
  record("settings-theme-appearance", themeSaved.dark && themeSaved.stored === "dark", JSON.stringify(themeSaved));
  await page.click('[data-testid="settings-tab-provider"]');
  await clearToasts(page);
  await shot(page, "settings-ai-provider");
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
      noRedundantHint: !text.includes("Chưa có xác minh — cần thu thập bằng chứng thực tế.") && !text.includes("Có gợi ý bằng chứng cần thu thập"),
      text: text.slice(0, 180),
    };
  });
  record(
    "node-drawer-findings-before-override",
    drawerLayout.findingsBeforeAccordion && drawerLayout.panelInitiallyHidden && drawerLayout.noInternalTerms && drawerLayout.noRedundantHint,
    JSON.stringify(drawerLayout),
  );
  await clearToasts(page);
  await shot(page, "node-drawer-collapsed-override");
  await page.click('[data-testid="node-override-toggle"]');
  await page.waitForSelector('[data-testid="graph-override-panel"]', { timeout: 5000 });
  record("node-override-accordion-open", await page.locator('[data-testid="graph-override-panel"]').isVisible(), "accordion opens manually");
  const overrideUi = await page.evaluate(() => {
    const panel = document.querySelector('[data-testid="graph-override-panel"]');
    const text = panel?.innerText || "";
    const h = (selector) => Math.round(document.querySelector(selector)?.getBoundingClientRect().height || 0);
    return {
      longCopy: /bảo toàn khi nạp lại|ánh xạ lại khi nạp lại/.test(text),
      trustH: h('[data-testid="override-trust-input"]'),
      saveH: h('[data-testid="override-boundary-save"]'),
      mergeH: h('[data-testid="override-merge-target"]'),
      mergeBtnH: h('[data-testid="override-merge-button"]'),
    };
  });
  record(
    "node-override-compact-aligned",
    !overrideUi.longCopy &&
      Math.abs(overrideUi.trustH - overrideUi.saveH) <= 2 &&
      Math.abs(overrideUi.mergeH - overrideUi.mergeBtnH) <= 2,
    JSON.stringify(overrideUi),
  );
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
  await page.goto(`${BASE}/#/settings`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector('[data-testid="settings-page"]', { timeout: 10000 });
  await page.waitForSelector('[data-testid="settings-ai-provider"]', { timeout: 10000 });
  const devSettings = await page.evaluate(() => ({
    disabled: Boolean(document.querySelector('[data-testid="settings-ai-provider"]')?.disabled),
    save: Boolean(document.querySelector('[data-testid="settings-save"]')),
    note: (document.querySelector('[data-testid="settings-page"]')?.innerText || "").includes("Chỉ Trưởng nhóm VA"),
  }));
  record("dev-readonly-settings", devSettings.disabled && !devSettings.save && devSettings.note, JSON.stringify(devSettings));
  const devSettingsWrite = await api(devToken, "/settings/ai", { method: "PUT", expectStatus: 403, body: { provider: "ollama" } });
  record("dev-readonly-settings-api-403", devSettingsWrite.detail?.code === "FORBIDDEN", devSettingsWrite.detail?.code || "");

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
  if (importedBundleProjectId) {
    try {
      const token = await tokenOf(page);
      if (token) await api(token, `/projects/${importedBundleProjectId}`, { method: "DELETE" });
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
