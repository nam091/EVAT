import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(process.env.PW_REQUIRE_BASE || "/tmp/pw/node_modules/");
const { chromium } = require("playwright");

const BASE = "http://localhost:18080";
const API = BASE + "/api/v1";
const ROOT = process.cwd();
const SHOTS = path.join(ROOT, "benchmarks/screenshots");
const REPORT_PATH = path.join(ROOT, "benchmarks/reports/phase6_ad_verify.json");
const DATA_DIR = path.join(ROOT, "benchmarks/reports/cyber_sim_bloodhound");
const BLIND_DIR = path.join(ROOT, "benchmarks/reports/cyber_sim_bloodhound_blind");
const SCAN_PATH = path.join(ROOT, "benchmarks/reports/phase6_anti_hardcode_scan.json");
const CHROME_PATH = process.env.CHROME_PATH || path.join(os.homedir(), ".cache/ms-playwright/chromium-1260/chrome-linux64/chrome");
const PYTHON = path.join(ROOT, ".venv/bin/python");
fs.mkdirSync(SHOTS, { recursive: true });

const manifest = JSON.parse(fs.readFileSync(path.join(DATA_DIR, "manifest.json"), "utf8"));
const blindManifest = JSON.parse(fs.readFileSync(path.join(BLIND_DIR, "manifest.json"), "utf8"));
const FILE_NAMES = manifest.files;
const NORMAL_FILES = FILE_NAMES.map((name) => path.join(DATA_DIR, name));
const BLIND_FILES = FILE_NAMES.map((name) => path.join(BLIND_DIR, name));

const report = {
  suite: "phase6_ad_verify",
  milestone: "v4.3.1 Milestone 5 — Active Directory & Identity Graph",
  captured_at: new Date().toISOString(),
  dataset: {
    name: manifest.dataset,
    domain: manifest.domain,
    stats: manifest.stats,
    counts: manifest.counts,
    files: FILE_NAMES,
    sample_zip: "benchmarks/datasets/cyber_simulation/data/two_day_sample_cyber_simulator_json_format.zip",
  },
  anti_hardcode: null,
  ui: {},
  api: {},
  control_matrix: {},
  blind_rename: {},
  cleanup: {},
  checks: [],
  assertions: {},
  screenshots: [],
  errors: { console: [], page: [], csp: [], external: [], failed: [], bad: [] },
  all_pass: false,
  zero_errors: false,
};

function check(name, pass, detail) {
  report.checks.push({ name, pass: Boolean(pass), detail });
  report.assertions[name] = { pass: Boolean(pass), detail };
  console.log(pass ? "PASS" : "FAIL", name, detail === undefined ? "" : JSON.stringify(detail));
  if (!pass) process.exitCode = 1;
}

function pyJson(code, args = []) {
  const out = execFileSync(PYTHON, ["-c", code, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
  return JSON.parse(out);
}

function dbHash(pid) {
  return pyJson(
    "import json,sys; sys.path.insert(0,'benchmarks/scripts'); import sac_api; h,parts=sac_api.project_db_hash(sys.argv[1]); print(json.dumps({'hash':h,'parts':parts}))",
    [pid],
  );
}

function cleanupProjects(ids) {
  return pyJson(
    "import json,sys; sys.path.insert(0,'benchmarks/scripts'); import sac_api; sac_api.cleanup_projects(sys.argv[1:]); print(json.dumps({'cleaned':sys.argv[1:]}))",
    ids,
  );
}

function runAntiHardcodeScan() {
  try {
    execFileSync(PYTHON, ["benchmarks/scripts/phase6_anti_hardcode_scan.py"], {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
    });
  } catch {
    // The JSON report is still written when violations are found.
  }
  return JSON.parse(fs.readFileSync(SCAN_PATH, "utf8"));
}

async function api(token, method, apiPath, body) {
  const headers = { Authorization: "Bearer " + token };
  let payload;
  if (body instanceof FormData) {
    payload = body;
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const res = await fetch(API + apiPath, { method, headers, body: payload });
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("application/json") ? await res.json().catch(() => null) : await res.text();
  return { status: res.status, data };
}

async function ingestFiles(token, pid, dir) {
  const form = new FormData();
  for (const name of FILE_NAMES) {
    const buf = fs.readFileSync(path.join(dir, name));
    form.append("files", new Blob([buf], { type: name.endsWith(".zip") ? "application/zip" : "application/json" }), name);
  }
  return api(token, "POST", `/projects/${pid}/ingest/ad`, form);
}

function canonicalSummary(summary) {
  return {
    principals: {
      total: summary.principals.total,
      by_kind: summary.principals.by_kind,
      enabled: summary.principals.enabled,
      disabled: summary.principals.disabled,
      tier0: summary.principals.tier0,
    },
    relations: {
      total: summary.relations.total,
      by_type: summary.relations.by_type,
      acl: summary.relations.acl,
    },
    hygiene_findings: {
      total: summary.hygiene_findings.total,
      by_severity: summary.hygiene_findings.by_severity,
      by_rule: summary.hygiene_findings.by_rule,
    },
    attack_paths: {
      total: summary.attack_paths.total,
      entry_points: summary.attack_paths.entry_points,
      tier0_targets: summary.attack_paths.tier0_targets,
      shortest_length: summary.attack_paths.shortest_length,
    },
    choke_points: (summary.choke_points || [])
      .map((point) =>
        point.kind === "NODE"
          ? { kind: point.kind, principal_kind: point.principal_kind, is_tier0: point.is_tier0, path_count: point.path_count }
          : { kind: point.kind, edge_type: point.edge_type, path_count: point.path_count },
      )
      .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
  };
}

function canonicalSimulation(sim) {
  return {
    entry_count: sim.entry_object_ids.length,
    controls: sim.controls,
    summary: sim.summary,
    paths: sim.paths
      .map((p) => ({
        length: p.length,
        status: p.status,
        blocked_at_step: p.blocked_at_step,
        blocked_by: p.blocked_by,
        detection_status: p.detection_status,
        alerted: p.alerted,
        steps: p.steps.map((s) => ({ edge_type: s.edge_type, status: s.status, blocked_by: s.blocked_by, detected_by: s.detected_by })),
      }))
      .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
    choke_points: (sim.choke_points || [])
      .map((point) =>
        point.kind === "NODE"
          ? { kind: point.kind, principal_kind: point.principal_kind, is_tier0: point.is_tier0, path_count: point.path_count }
          : { kind: point.kind, edge_type: point.edge_type, path_count: point.path_count },
      )
      .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
  };
}

const browser = await chromium.launch({ headless: true, executablePath: CHROME_PATH, args: ["--no-sandbox"] });
const context = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
await context.addInitScript(() => {
  window.__csp = [];
  document.addEventListener("securitypolicyviolation", (e) =>
    window.__csp.push({ blockedURI: e.blockedURI, violatedDirective: e.violatedDirective }),
  );
});
const page = await context.newPage();
page.setDefaultTimeout(120000);
page.on("console", (m) => {
  if (m.type() === "error") report.errors.console.push(m.text());
});
page.on("pageerror", (e) => report.errors.page.push(e.message));
page.on("request", (r) => {
  try {
    const u = new URL(r.url());
    if (!["localhost", "127.0.0.1"].includes(u.hostname)) report.errors.external.push(r.url());
  } catch {}
});
page.on("requestfailed", (r) => {
  const err = r.failure()?.errorText || "";
  if (r.url().includes("/drawio/") && err.includes("ERR_ABORTED")) return;
  report.errors.failed.push({ url: r.url(), err });
});
page.on("response", (r) => {
  if (r.status() >= 400) report.errors.bad.push({ url: r.url(), status: r.status() });
});

await page.goto(BASE + "/", { waitUntil: "domcontentloaded" });
await page.getByRole("button", { name: "Đăng nhập bằng Keycloak" }).click();
await page.waitForURL(/\/realms\/sac-tm\/protocol\/openid-connect\/auth/, { timeout: 150000 });
await page.fill("#username", "va-lead");
await page.fill("#password", "Demo@12345");
await page.click("#kc-login");
await page.waitForURL((url) => url.origin === BASE && !url.pathname.startsWith("/realms"), { timeout: 150000 });
await page.waitForSelector('[data-testid="user-menu-button"]', { timeout: 150000 });
const token = await page.evaluate(() => JSON.parse(sessionStorage.getItem("vaa.auth.tokens") || "null").access_token);

const stamp = Date.now();
const uiProjectName = `M5 AD Verify UI ${stamp}`;
const blindProjectName = `M5 AD Verify Blind ${stamp}`;
const uiProject = await api(token, "POST", "/projects", { name: uiProjectName });
const blindProject = await api(token, "POST", "/projects", { name: blindProjectName });
if (uiProject.status !== 201 || blindProject.status !== 201) {
  throw new Error("project create failed " + JSON.stringify({ uiProject, blindProject }));
}
const uiPid = uiProject.data.project_id;
const blindPid = blindProject.data.project_id;
report.projects = { ui: { project_id: uiPid, name: uiProjectName }, blind: { project_id: blindPid, name: blindProjectName } };
console.log("PROJECTS", uiPid, blindPid);
const projectsLoaded = page
  .waitForResponse((r) => r.url().endsWith("/api/v1/projects") && r.request().method() === "GET", { timeout: 60000 })
  .catch(() => null);
await page.reload({ waitUntil: "domcontentloaded" });
await projectsLoaded;
await page.waitForSelector('[data-testid="user-menu-button"]', { timeout: 150000 });
await page.waitForTimeout(500);

report.anti_hardcode = runAntiHardcodeScan();
check("anti_hardcode_zero_violations", report.anti_hardcode.passed && report.anti_hardcode.violation_count === 0, {
  files_scanned: report.anti_hardcode.files_scanned,
  violation_count: report.anti_hardcode.violation_count,
  scope: report.anti_hardcode.scope,
});

async function openAdIngest(pid) {
  await page.goto(BASE + "/#/projects/" + pid + "/diagram");
  await page.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 120000 });
  await page.getByTestId("mode-draw").click();
  const toggle = page.getByTestId("inspector-toggle");
  if ((await toggle.getAttribute("aria-pressed")) === "false") await toggle.click();
  await page.getByTestId("inspector-tab-ingest").click();
  await page.getByTestId("ad-files-input").waitFor({ timeout: 30000 });
}

async function waitForAdElk() {
  await page.waitForFunction(
    () => {
      const canvas = document.querySelector('[data-testid="ad-graph-canvas"]');
      if (!canvas) return false;
      if (canvas.getAttribute("data-layout-engine") !== "elk" || canvas.getAttribute("data-elk-loading") !== "false") return false;
      return Boolean(canvas.getAttribute("data-elk-bundles"));
    },
    null,
    { timeout: 60000 },
  );
  await page.waitForTimeout(350);
}

async function measureAdGraph() {
  return page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="ad-graph-canvas"]');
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
    const nodeEls = Array.from(canvas.querySelectorAll('button[data-testid^="ad-node-"], button[data-testid^="ad-cluster-"]'));
    const nodes = nodeEls.map((el) => {
      const testId = el.getAttribute("data-testid") || "";
      const isCluster = testId.startsWith("ad-cluster-");
      const key = testId.replace(isCluster ? "ad-cluster-" : "ad-node-", "");
      const shape = el.getBoundingClientRect();
      const styleWidth = Number.parseFloat(el.style.width) || shape.width;
      const scale = shape.width / Math.max(1, styleWidth);
      const nameEl = el.querySelector(`[data-testid="ad-node-name-${key}"]`);
      const nameRect = nameEl?.getBoundingClientRect();
      const margins = nameRect
        ? {
            left: (nameRect.left - shape.left) / scale,
            right: (shape.right - nameRect.right) / scale,
            top: (nameRect.top - shape.top) / scale,
            bottom: (shape.bottom - nameRect.bottom) / scale,
          }
        : null;
      const fontSize = nameEl ? Number.parseFloat(getComputedStyle(nameEl).fontSize) : 0;
      const children = Array.from(el.querySelectorAll("[data-node-child]")).map((child) => {
        const role = child.getAttribute("data-node-child") || "";
        const rect = child.getBoundingClientRect();
        const style = getComputedStyle(child);
        const childFontSize = Number.parseFloat(style.fontSize) || 0;
        const lineHeight = Number.parseFloat(style.lineHeight) || childFontSize * 1.2;
        const rects = typeof child.getClientRects === "function" ? Array.from(child.getClientRects()) : [];
        return {
          role,
          text: (child.textContent || "").trim(),
          scrollWidth: child.scrollWidth,
          clientWidth: child.clientWidth,
          scrollHeight: child.scrollHeight,
          clientHeight: child.clientHeight,
          fontSize: childFontSize,
          lineHeight,
          rectCount: rects.length,
          width: rect.width,
          height: rect.height,
          outOfBounds:
            rect.left < shape.left - 1.5 ||
            rect.right > shape.right + 1.5 ||
            rect.top < shape.top - 1.5 ||
            rect.bottom > shape.bottom + 1.5,
          overflow: child.scrollWidth > child.clientWidth + 1 || child.scrollHeight > child.clientHeight + 1,
          wrapped:
            role === "badge"
              ? rects.length > 1 || rect.height > lineHeight + 8
              : rects.length > 1 || rect.height > lineHeight + 6,
        };
      });
      const titleChild = children.find((child) => child.role === "title");
      return {
        key,
        testId,
        isCluster,
        kind: el.getAttribute("data-kind") || "",
        name: el.getAttribute("data-node-name") || "",
        layer: Number(el.getAttribute("data-layer") || 0),
        tier0: el.getAttribute("data-tier0") === "true",
        pathStatus: el.getAttribute("data-path-status") || "",
        x: Number.parseFloat(el.style.left),
        y: Number.parseFloat(el.style.top),
        width: Number.parseFloat(el.style.width),
        height: Number.parseFloat(el.style.height),
        opacity: Number(getComputedStyle(el).opacity),
        margins,
        fontSize,
        titleFontSize: titleChild?.fontSize ?? fontSize,
        childCount: children.length,
        badgeCount: children.filter((child) => child.role === "badge").length,
        children,
        nameScrollWidth: nameEl ? nameEl.scrollWidth : 0,
        nameClientWidth: nameEl ? nameEl.clientWidth : 0,
      };
    });
    const nodeByKey = new Map(nodes.map((node) => [node.key, node]));
    const edges = Array.from(
      canvas.querySelectorAll('[data-testid^="ad-edge-"][data-source-key]:not([data-testid^="ad-edge-label-"])'),
    ).map((el) => {
      const testId = el.getAttribute("data-testid") || "";
      const key = testId.replace("ad-edge-", "");
      const pathEl = el.querySelector(`[data-testid="ad-edge-path-${key}"]`);
      const d = pathEl?.getAttribute("d") || "";
      return {
        key,
        source: el.getAttribute("data-source-key") || "",
        target: el.getAttribute("data-target-key") || "",
        edgeType: el.getAttribute("data-edge-type") || "",
        status: el.getAttribute("data-edge-status") || "",
        detected: el.getAttribute("data-detected") === "true",
        points: parsePoints(d),
        d,
        markerEnd: pathEl?.getAttribute("marker-end") || "",
        markerStart: pathEl?.getAttribute("marker-start") || "",
        opacity: Number(getComputedStyle(el).opacity),
        rect: pathEl?.getBoundingClientRect(),
      };
    });
    const labels = Array.from(canvas.querySelectorAll('[data-testid^="ad-edge-label-"]')).map((el) => {
      const rect = el.querySelector("rect");
      const text = el.querySelector("text");
      const bbox = text?.getBBox?.();
      return {
        key: el.getAttribute("data-testid") || "",
        x: Number(rect?.getAttribute("x")),
        y: Number(rect?.getAttribute("y")),
        width: Number(rect?.getAttribute("width")),
        height: Number(rect?.getAttribute("height")),
        opacity: Number(getComputedStyle(el).opacity),
        text: (el.textContent || "").trim(),
        textWidth: bbox?.width ?? 0,
        textHeight: bbox?.height ?? 0,
        suppressed: el.getAttribute("data-label-suppressed") || "",
        status: el.getAttribute("data-edge-status") || "",
        detected: el.getAttribute("data-detected") === "true",
      };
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
    const labelTextOverflow = labels
      .filter((label) => label.textWidth > label.width - 4 || label.textHeight > label.height + 1)
      .map((label) => ({ key: label.key, text: label.text, textWidth: label.textWidth, rectWidth: label.width, textHeight: label.textHeight, rectHeight: label.height }));
    const labelSvg = Array.from(canvas.querySelectorAll("svg")).find((item) => item.querySelector('[data-testid^="ad-edge-label-"]'));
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
      .filter((node) => node.margins && (node.margins.left < 16 || node.margins.right < 16 || node.margins.top < 16 || node.margins.bottom < 16))
      .map((node) => ({ key: node.key, margins: node.margins }));
    const nodeTextTruncated = nodes
      .filter((node) => node.nameScrollWidth > node.nameClientWidth + 1)
      .map((node) => ({ key: node.key, name: node.name, scrollWidth: node.nameScrollWidth, clientWidth: node.nameClientWidth }));
    const nodeChildOverflow = [];
    const nodeChildOutOfBounds = [];
    const badgeWrapped = [];
    const nodesWithoutChildren = [];
    for (const node of nodes) {
      if (node.childCount === 0) nodesWithoutChildren.push(node.key);
      for (const child of node.children) {
        if (child.overflow) {
          nodeChildOverflow.push({
            node: node.key,
            role: child.role,
            text: child.text,
            scrollWidth: child.scrollWidth,
            clientWidth: child.clientWidth,
            scrollHeight: child.scrollHeight,
            clientHeight: child.clientHeight,
          });
        }
        if (child.outOfBounds) {
          nodeChildOutOfBounds.push({ node: node.key, role: child.role, text: child.text });
        }
        if (child.role === "badge" && child.wrapped) {
          badgeWrapped.push({ node: node.key, text: child.text, height: child.height, lineHeight: child.lineHeight, rectCount: child.rectCount });
        }
      }
    }
    const minTextMargin = nodes.reduce((min, node) => {
      if (!node.margins) return min;
      return Math.min(min, node.margins.left, node.margins.right, node.margins.top, node.margins.bottom);
    }, Infinity);
    const minNodeFontSize = nodes.reduce((min, node) => (node.fontSize > 0 ? Math.min(min, node.fontSize) : min), Infinity);
    const minTitleFontSize = nodes.reduce((min, node) => (node.titleFontSize > 0 ? Math.min(min, node.titleFontSize) : min), Infinity);
    const layerXs = {};
    const layerYs = {};
    for (const node of nodes) {
      const layer = String(node.layer);
      layerXs[layer] = layerXs[layer] || { min: Infinity, max: -Infinity, count: 0 };
      layerXs[layer].min = Math.min(layerXs[layer].min, node.x);
      layerXs[layer].max = Math.max(layerXs[layer].max, node.x + node.width);
      layerXs[layer].count += 1;
      layerYs[layer] = layerYs[layer] || { min: Infinity, max: -Infinity, count: 0 };
      layerYs[layer].min = Math.min(layerYs[layer].min, node.y);
      layerYs[layer].max = Math.max(layerYs[layer].max, node.y + node.height);
      layerYs[layer].count += 1;
    }
    const layerOrderValidX =
      Boolean(layerXs["0"] && layerXs["1"] && layerXs["2"]) &&
      layerXs["0"].max <= layerXs["1"].min + 1 &&
      layerXs["1"].max <= layerXs["2"].min + 1;
    const layerOrderValidY =
      Boolean(layerYs["0"] && layerYs["1"] && layerYs["2"]) &&
      layerYs["0"].max <= layerYs["1"].min + 1 &&
      layerYs["1"].max <= layerYs["2"].min + 1;
    const layerOrderValid = layerOrderValidX || layerOrderValidY;
    return {
      engine: canvas.getAttribute("data-layout-engine") || "",
      elkMs: Number(canvas.getAttribute("data-elk-ms") || 0),
      elkBundles: canvas.getAttribute("data-elk-bundles") || "",
      layoutWidth,
      layoutHeight,
      nodeCount: nodes.length,
      edgeCount: edges.length,
      clusterCount: Number(canvas.getAttribute("data-cluster-count") || 0),
      labelCount: labels.length,
      pinnedNode: canvas.getAttribute("data-pinned-node") || "",
      pathsTotal: Number(canvas.getAttribute("data-paths-total") || 0),
      exploitedPaths: Number(canvas.getAttribute("data-exploited-paths") || 0),
      blockedPaths: Number(canvas.getAttribute("data-blocked-paths") || 0),
      detectedPaths: Number(canvas.getAttribute("data-detected-paths") || 0),
      controlsActive: canvas.getAttribute("data-controls-active") || "",
      crossings: crossings.length,
      crossingPairs: crossings.slice(0, 20),
      danglingArrowheads,
      shortArrowStems,
      edgeNodeIntersections,
      textOverflow,
      nodeTextTruncated,
      nodeChildOverflow,
      nodeChildOutOfBounds,
      badgeWrapped,
      nodesWithoutChildren,
      minTextMargin: Number.isFinite(minTextMargin) ? Math.round(minTextMargin * 10) / 10 : null,
      minNodeFontSize: Number.isFinite(minNodeFontSize) ? minNodeFontSize : null,
      minTitleFontSize: Number.isFinite(minTitleFontSize) ? minTitleFontSize : null,
      zoom: (document.querySelector('[data-testid="ad-zoom-value"]')?.textContent || "").trim(),
      clippedPaths,
      clippedPathsCanvas,
      labelNodeOverlap,
      labelTextOverflow,
      labelsAboveNodes,
      layerXs,
      layerYs,
      layerOrderValidX,
      layerOrderValidY,
      layerOrderValid,
      labels: labels.map((label) => ({ key: label.key, text: label.text, opacity: label.opacity, status: label.status, detected: label.detected, suppressed: label.suppressed })),
      edges: edges.map((edge) => ({ key: edge.key, source: edge.source, target: edge.target, edgeType: edge.edgeType, status: edge.status, detected: edge.detected, opacity: edge.opacity, markerEnd: edge.markerEnd, markerStart: edge.markerStart })),
      nodes: nodes.map((node) => ({ key: node.key, name: node.name, kind: node.kind, layer: node.layer, tier0: node.tier0, isCluster: node.isCluster, pathStatus: node.pathStatus, opacity: node.opacity, x: node.x, y: node.y, width: node.width, height: node.height, badgeCount: node.badgeCount, childCount: node.childCount, titleFontSize: node.titleFontSize })),
    };
  });
}

// --- VA + AD bridge setup: asset + minimal Nessus upload before BloodHound ingest ---
const computersData = JSON.parse(fs.readFileSync(path.join(DATA_DIR, "computers.json"), "utf8")).data;
const bridgeComputer = computersData.find((item) => item.Properties?.name) || computersData[0];
const bridgeHost = bridgeComputer.Properties.name;
const bridgeDomain = bridgeComputer.Properties.domain || manifest.domain;
const bridgeAssetKey = `ad-bridge-${stamp}`;
const bridgeAsset = await api(token, "POST", `/projects/${uiPid}/assets`, {
  asset_key: bridgeAssetKey,
  owner_team: "Platform",
  zone: "DATA",
  selectors: { hostnames: [bridgeHost], fqdns: [`${bridgeHost}.${bridgeDomain}`] },
  exposure_flags: {},
});
const bridgeXml = `<?xml version="1.0" encoding="UTF-8"?>
<NessusClientData_v2 xmlns:cm="http://www.nessus.org/cm">
<Report name="AD Bridge">
<ReportHost name="${bridgeHost}">
<HostProperties><tag name="host-ip">10.0.0.10</tag></HostProperties>
<ReportItem pluginID="12345" pluginName="CVE Plugin" severity="4" port="443" protocol="tcp"><cve>CVE-2026-0001</cve></ReportItem>
</ReportHost>
</Report>
</NessusClientData_v2>
`;
const bridgeForm = new FormData();
bridgeForm.append("file", new Blob([bridgeXml], { type: "application/xml" }), "ad-bridge.nessus");
const bridgeVa = await api(token, "POST", `/projects/${uiPid}/ingest/va/upload`, bridgeForm);
report.ui.bridge = {
  host: bridgeHost,
  asset_status: bridgeAsset.status,
  asset_id: bridgeAsset.data?.asset_id,
  va_status: bridgeVa.status,
  va_records: bridgeVa.data?.records,
};
if (bridgeAsset.status !== 201 || bridgeVa.status !== 200) {
  throw new Error("VA+AD bridge setup failed " + JSON.stringify(report.ui.bridge));
}

// --- UI ingest ---
await openAdIngest(uiPid);
await page.getByTestId("ad-files-input").setInputFiles(NORMAL_FILES);
await page.getByTestId("ad-file-list").waitFor({ timeout: 30000 });
const fileListText = await page.getByTestId("ad-file-list").innerText();
const ingestResponsePromise = page.waitForResponse(
  (r) => r.url().endsWith(`/projects/${uiPid}/ingest/ad`) && r.request().method() === "POST",
  { timeout: 120000 },
);
await page.getByTestId("ad-ingest-button").click();
const ingestResponse = await ingestResponsePromise;
const ingestData = await ingestResponse.json().catch(() => null);
await page.getByTestId("ingest-ad-summary").waitFor({ timeout: 30000 });
const ingestSummaryText = await page.getByTestId("ingest-ad-summary").innerText();
report.ui.ingest = {
  status: ingestResponse.status(),
  file_list_text: fileListText.replace(/\n/g, " | "),
  summary_text: ingestSummaryText.replace(/\n/g, " | "),
  response: ingestData,
};
check(
  "ui_ingest_ad_success",
  ingestResponse.status() === 200 &&
    ingestData?.principals?.total === 500 &&
    ingestData?.relations?.total > 0 &&
    ingestData?.tier0 === manifest.expected_tier0_targets.length &&
    ingestData?.files === FILE_NAMES.length &&
    fileListText.includes(`${FILE_NAMES.length} file`) &&
    ingestSummaryText.includes("500 principal") &&
    ingestSummaryText.includes(`${manifest.expected_tier0_targets.length} Tier-0`),
  {
    status: ingestResponse.status(),
    principals: ingestData?.principals,
    relations: ingestData?.relations,
    tier0: ingestData?.tier0,
    files: ingestData?.files,
    summary_text: ingestSummaryText.replace(/\n/g, " | "),
  },
);

// --- API summary / simulate baseline ---
const summaryDefault = await api(token, "GET", `/projects/${uiPid}/ad/summary`);
const summaryGraph = await api(token, "GET", `/projects/${uiPid}/ad/summary?include_graph=true`);
const baselineSim = await api(token, "POST", `/projects/${uiPid}/ad/simulate`, {});
const dbHashBefore = dbHash(uiPid);
const bridgeNode = (summaryGraph.data?.graph?.nodes || []).find((node) => node.name === bridgeHost);
report.ui.bridge = {
  ...report.ui.bridge,
  ingest_linked_assets: ingestData?.linked_assets ?? null,
  summary_linked_assets: summaryGraph.data?.principals?.linked_assets ?? null,
  graph_node_linked_asset_id: bridgeNode?.linked_asset_id ?? null,
};
check(
  "ui_va_ad_bridge_linked_assets",
  ingestResponse.status() === 200 &&
    (ingestData?.linked_assets ?? 0) > 0 &&
    (summaryGraph.data?.principals?.linked_assets ?? 0) > 0 &&
    bridgeNode?.linked_asset_id === bridgeAsset.data?.asset_id,
  report.ui.bridge,
);
report.api.summary_default = summaryDefault.data;
report.api.summary_graph_counts = {
  nodes: summaryGraph.data?.graph?.nodes?.length ?? 0,
  edges: summaryGraph.data?.graph?.edges?.length ?? 0,
};
report.api.baseline_simulation = baselineSim.data;
check(
  "api_summary_default_omits_graph",
  summaryDefault.status === 200 && summaryDefault.data && !("graph" in summaryDefault.data) && summaryGraph.status === 200 && summaryGraph.data?.graph?.nodes?.length === 500 && summaryGraph.data?.graph?.edges?.length === ingestData?.relations?.total,
  {
    default_has_graph: summaryDefault.data && "graph" in summaryDefault.data,
    graph_nodes: summaryGraph.data?.graph?.nodes?.length,
    graph_edges: summaryGraph.data?.graph?.edges?.length,
    relations_total: ingestData?.relations?.total,
  },
);
const expectedTier0 = new Set(manifest.expected_tier0_targets);
const actualTier0 = new Set((summaryGraph.data?.graph?.nodes || []).filter((node) => node.is_tier0).map((node) => node.object_id));
const tier0Matches = expectedTier0.size === actualTier0.size && [...expectedTier0].every((id) => actualTier0.has(id));
const expectedChainTarget = manifest.expected_chain[manifest.expected_chain.length - 1];
const expectedChainPath = (baselineSim.data?.paths || []).find(
  (p) => p.entry_object_id === manifest.entry_object_ids[0] && p.target_object_id === expectedChainTarget,
);
const chainMatches = Boolean(expectedChainPath && JSON.stringify(expectedChainPath.nodes) === JSON.stringify(manifest.expected_chain));
const hygieneRules = Object.keys(summaryDefault.data?.hygiene_findings?.by_rule || {});
const requiredRules = [
  "AD-DCSYNC",
  "AD-KERBEROAST",
  "AD-ASREP_ROASTING",
  "AD-UNCONSTRAINED_DELEGATION",
  "AD-RBCD",
  "AD-DELEGATION_ABUSE",
  "AD-RISKY_ACL",
  "AD-TIER0_SESSION",
  "AD-ADMINTO_NO_LAPS",
];
const missingRules = requiredRules.filter((rule) => !hygieneRules.includes(rule));
check(
  "api_graph_tier0_chain_and_hygiene",
  summaryDefault.status === 200 &&
    summaryDefault.data?.principals?.total === 500 &&
    summaryDefault.data?.principals?.tier0 === manifest.expected_tier0_targets.length &&
    summaryDefault.data?.relations?.total === 877 &&
    summaryDefault.data?.hygiene_findings?.total === 69 &&
    tier0Matches &&
    baselineSim.status === 200 &&
    baselineSim.data?.summary?.paths_total === 90 &&
    baselineSim.data?.summary?.exploited === baselineSim.data?.summary?.paths_total &&
    baselineSim.data?.summary?.blocked === 0 &&
    baselineSim.data?.summary?.detected === 0 &&
    baselineSim.data?.entry_object_ids?.includes(manifest.entry_object_ids[0]) &&
    chainMatches &&
    missingRules.length === 0,
  {
    principals: summaryDefault.data?.principals,
    relations: summaryDefault.data?.relations,
    tier0_matches: tier0Matches,
    expected_tier0: [...expectedTier0],
    actual_tier0: [...actualTier0],
    paths_total: baselineSim.data?.summary?.paths_total,
    hygiene_total: summaryDefault.data?.hygiene_findings?.total,
    relations_total: summaryDefault.data?.relations?.total,
    shortest_length: summaryDefault.data?.attack_paths?.shortest_length,
    entry_object_ids: baselineSim.data?.entry_object_ids,
    chain_matches: chainMatches,
    chain_path: expectedChainPath ? { nodes: expectedChainPath.nodes, length: expectedChainPath.length } : null,
    hygiene_rules: hygieneRules,
    missing_rules: missingRules,
  },
);

// --- UI identity mode + ELK geometry ---
const inspectorToggleAfterIngest = page.getByTestId("inspector-toggle");
if ((await inspectorToggleAfterIngest.getAttribute("aria-pressed")) === "true") {
  await inspectorToggleAfterIngest.click();
  await page.waitForTimeout(300);
}
await page.getByTestId("mode-identity").click();
await page.getByTestId("identity-graph-view").waitFor({ timeout: 60000 });
await page.getByTestId("ad-graph-canvas").waitFor({ timeout: 60000 });
await waitForAdElk();
const defaultMetrics = await measureAdGraph();
report.ui.default = defaultMetrics;
await page.screenshot({ path: path.join(SHOTS, "m5-ad-overview.png") });
report.screenshots.push("m5-ad-overview.png");
const insightsText = await page.getByTestId("ad-insights-counts").innerText();
const linkedAssetsMatch = insightsText.match(/Linked assets\s*(\d+)/);
const uiLinkedAssets = linkedAssetsMatch ? Number(linkedAssetsMatch[1]) : 0;
report.ui.bridge = {
  ...report.ui.bridge,
  ui_linked_assets: uiLinkedAssets,
  insights_text: insightsText.replace(/\n/g, " | "),
};
check(
  "ui_va_ad_bridge_insights_linked_assets",
  uiLinkedAssets > 0 && insightsText.includes("Linked assets"),
  { ui_linked_assets: uiLinkedAssets, insights_text: insightsText.replace(/\n/g, " | ") },
);
const entryId = manifest.entry_object_ids[0];
const itUserId = manifest.it_user_object_id;
const adminId = manifest.admin_user_object_id;
const nodeByKey = new Map(defaultMetrics.nodes.map((node) => [node.key, node]));
const entryNode = nodeByKey.get(entryId);
const itUserNode = nodeByKey.get(itUserId);
const adminNode = nodeByKey.get(adminId);
const dcPrimaryId = manifest.dc_object_ids.find((id) => nodeByKey.has(id)) ?? adminId;
const dcNode = nodeByKey.get(dcPrimaryId);
const clusterNames = defaultMetrics.nodes.filter((node) => node.isCluster).map((node) => node.name);
const zoomPercent = Number.parseInt(defaultMetrics.zoom, 10) || 0;
const chainOrdered = Boolean(
  entryNode &&
    itUserNode &&
    adminNode &&
    ((entryNode.x < itUserNode.x && itUserNode.x < adminNode.x) ||
      (entryNode.y < itUserNode.y && itUserNode.y < adminNode.y)),
);
const layerOrderValid =
  defaultMetrics.layerOrderValid &&
  entryNode?.layer === 0 &&
  itUserNode?.layer === 1 &&
  adminNode?.layer === 2 &&
  (!dcNode || dcNode.layer === 2) &&
  chainOrdered;
check(
  "ui_identity_mode_elk_ready",
  defaultMetrics.engine === "elk" &&
    defaultMetrics.elkMs > 0 &&
    defaultMetrics.elkBundles === String(defaultMetrics.edgeCount) &&
    defaultMetrics.nodeCount > 0 &&
    defaultMetrics.edgeCount > 0 &&
    defaultMetrics.clusterCount > 0 &&
    defaultMetrics.nodeCount < 500 &&
    defaultMetrics.pathsTotal === 90 &&
    defaultMetrics.exploitedPaths === defaultMetrics.pathsTotal &&
    defaultMetrics.blockedPaths === 0 &&
    defaultMetrics.detectedPaths === 0 &&
    clusterNames.some((name) => name.includes("MemberOf")) &&
    clusterNames.some((name) => name.includes("Contains")) &&
    zoomPercent >= 70,
  {
    engine: defaultMetrics.engine,
    elkMs: defaultMetrics.elkMs,
    elkBundles: defaultMetrics.elkBundles,
    nodeCount: defaultMetrics.nodeCount,
    edgeCount: defaultMetrics.edgeCount,
    clusterCount: defaultMetrics.clusterCount,
    clusterNames,
    zoom: defaultMetrics.zoom,
    zoomPercent,
    pathsTotal: defaultMetrics.pathsTotal,
    exploitedPaths: defaultMetrics.exploitedPaths,
    blockedPaths: defaultMetrics.blockedPaths,
    detectedPaths: defaultMetrics.detectedPaths,
  },
);
check(
  "ui_elk_geometry_clean",
  defaultMetrics.danglingArrowheads.length === 0 &&
    defaultMetrics.shortArrowStems.length === 0 &&
    defaultMetrics.edgeNodeIntersections.length === 0 &&
    defaultMetrics.clippedPaths.length === 0 &&
    defaultMetrics.clippedPathsCanvas.length === 0 &&
    defaultMetrics.textOverflow.length === 0 &&
    defaultMetrics.nodeTextTruncated.length === 0 &&
    defaultMetrics.labelNodeOverlap.length === 0 &&
    defaultMetrics.labelTextOverflow.length === 0 &&
    defaultMetrics.labelsAboveNodes &&
    defaultMetrics.labels.every((label) => label.suppressed === "false") &&
    defaultMetrics.nodeChildOverflow.length === 0 &&
    defaultMetrics.nodeChildOutOfBounds.length === 0 &&
    defaultMetrics.badgeWrapped.length === 0 &&
    defaultMetrics.nodesWithoutChildren.length === 0 &&
    (defaultMetrics.minNodeFontSize ?? 0) >= 15 &&
    (defaultMetrics.minTitleFontSize ?? 0) >= 15 &&
    (defaultMetrics.minTextMargin ?? 0) >= 16,
  {
    dangling: defaultMetrics.danglingArrowheads.length,
    shortStems: defaultMetrics.shortArrowStems.length,
    edgeNode: defaultMetrics.edgeNodeIntersections.length,
    clippedPaths: defaultMetrics.clippedPaths.length,
    clippedPathsCanvas: defaultMetrics.clippedPathsCanvas.length,
    textOverflow: defaultMetrics.textOverflow.length,
    nodeTextTruncated: defaultMetrics.nodeTextTruncated.length,
    nodeChildOverflow: defaultMetrics.nodeChildOverflow.length,
    nodeChildOutOfBounds: defaultMetrics.nodeChildOutOfBounds.length,
    badgeWrapped: defaultMetrics.badgeWrapped.length,
    nodesWithoutChildren: defaultMetrics.nodesWithoutChildren.length,
    labelNodeOverlap: defaultMetrics.labelNodeOverlap.length,
    labelTextOverflow: defaultMetrics.labelTextOverflow.length,
    labelsAboveNodes: defaultMetrics.labelsAboveNodes,
    minTextMargin: defaultMetrics.minTextMargin,
    minNodeFontSize: defaultMetrics.minNodeFontSize,
    minTitleFontSize: defaultMetrics.minTitleFontSize,
    crossings: defaultMetrics.crossings,
    samples: {
      dangling: defaultMetrics.danglingArrowheads.slice(0, 5),
      shortStems: defaultMetrics.shortArrowStems.slice(0, 5),
      edgeNode: defaultMetrics.edgeNodeIntersections.slice(0, 5),
      textOverflow: defaultMetrics.textOverflow.slice(0, 5),
      nodeTextTruncated: defaultMetrics.nodeTextTruncated.slice(0, 5),
      nodeChildOverflow: defaultMetrics.nodeChildOverflow.slice(0, 5),
      nodeChildOutOfBounds: defaultMetrics.nodeChildOutOfBounds.slice(0, 5),
      badgeWrapped: defaultMetrics.badgeWrapped.slice(0, 5),
      labelNodeOverlap: defaultMetrics.labelNodeOverlap.slice(0, 5),
      labelTextOverflow: defaultMetrics.labelTextOverflow.slice(0, 5),
    },
  },
);
check(
  "ui_layer_order_entry_users_lateral_tier0",
  layerOrderValid,
  {
    layerOrderValid: defaultMetrics.layerOrderValid,
    layerOrderValidX: defaultMetrics.layerOrderValidX,
    layerOrderValidY: defaultMetrics.layerOrderValidY,
    layerXs: defaultMetrics.layerXs,
    layerYs: defaultMetrics.layerYs,
    entry: entryNode ? { layer: entryNode.layer, x: entryNode.x, name: entryNode.name } : null,
    itUser: itUserNode ? { layer: itUserNode.layer, x: itUserNode.x, name: itUserNode.name } : null,
    admin: adminNode ? { layer: adminNode.layer, x: adminNode.x, name: adminNode.name } : null,
    dc: dcNode ? { layer: dcNode.layer, x: dcNode.x, name: dcNode.name } : null,
  },
);

// --- Cluster collapse / expand ---
const defaultNodeCount = defaultMetrics.nodeCount;
const defaultClusterCount = defaultMetrics.clusterCount;
const clusterCandidates = await page.locator('button[data-testid^="ad-cluster-"]').evaluateAll((els) =>
  els.map((el) => ({
    testId: el.getAttribute("data-testid") || "",
    name: el.getAttribute("data-node-name") || "",
    count: Number((el.getAttribute("data-node-name") || "").match(/^\+(\d+)/)?.[1] || 0),
  })),
);
clusterCandidates.sort((a, b) => a.count - b.count || a.testId.localeCompare(b.testId));
const clusterTestId = clusterCandidates[0]?.testId || "";
const clusterButton = page.getByTestId(clusterTestId);
await clusterButton.click();
await page.waitForFunction(
  (prevCount) => {
    const canvas = document.querySelector('[data-testid="ad-graph-canvas"]');
    return canvas && canvas.getAttribute("data-elk-loading") === "false" && Number(canvas.getAttribute("data-node-count") || 0) > prevCount;
  },
  defaultNodeCount,
  { timeout: 60000 },
);
await page.waitForTimeout(350);
const expandedMetrics = await measureAdGraph();
await page.screenshot({ path: path.join(SHOTS, "m5-ad-cluster-expanded.png") });
report.screenshots.push("m5-ad-cluster-expanded.png");
await page.getByTestId("ad-collapse-clusters").click();
await page.waitForFunction(
  (prevCount) => {
    const canvas = document.querySelector('[data-testid="ad-graph-canvas"]');
    return canvas && canvas.getAttribute("data-elk-loading") === "false" && Number(canvas.getAttribute("data-node-count") || 0) === prevCount;
  },
  defaultNodeCount,
  { timeout: 60000 },
);
await page.waitForTimeout(350);
const collapsedMetrics = await measureAdGraph();
await page.screenshot({ path: path.join(SHOTS, "m5-ad-cluster-collapsed.png") });
report.screenshots.push("m5-ad-cluster-collapsed.png");
const badgeNode = [...defaultMetrics.nodes].sort((a, b) => b.badgeCount - a.badgeCount)[0];
for (let i = 0; i < 3; i += 1) await page.getByTestId("ad-zoom-in").click();
await page.waitForTimeout(300);
await page.screenshot({ path: path.join(SHOTS, "m5-ad-node-badges-zoom.png") });
report.screenshots.push("m5-ad-node-badges-zoom.png");
report.ui.badge_zoom = {
  node: badgeNode?.key ?? null,
  name: badgeNode?.name ?? null,
  badgeCount: badgeNode?.badgeCount ?? 0,
  zoom: (await page.getByTestId("ad-zoom-value").innerText()).trim(),
};
await page.getByTestId("ad-zoom-fit").click();
await page.waitForTimeout(300);
check(
  "ui_cluster_collapse_expand",
  defaultClusterCount > 0 &&
    expandedMetrics.nodeCount > defaultNodeCount &&
    expandedMetrics.clusterCount < defaultClusterCount &&
    collapsedMetrics.nodeCount === defaultNodeCount &&
    collapsedMetrics.clusterCount === defaultClusterCount &&
    expandedMetrics.danglingArrowheads.length === 0 &&
    expandedMetrics.shortArrowStems.length === 0 &&
    expandedMetrics.edgeNodeIntersections.length === 0 &&
    expandedMetrics.labelNodeOverlap.length === 0 &&
    expandedMetrics.nodeChildOverflow.length === 0 &&
    expandedMetrics.nodeChildOutOfBounds.length === 0 &&
    expandedMetrics.badgeWrapped.length === 0 &&
    (expandedMetrics.minNodeFontSize ?? 0) >= 15 &&
    (expandedMetrics.minTextMargin ?? 0) >= 16,
  {
    clusterTestId,
    defaultNodeCount,
    defaultClusterCount,
    expandedNodeCount: expandedMetrics.nodeCount,
    expandedClusterCount: expandedMetrics.clusterCount,
    collapsedNodeCount: collapsedMetrics.nodeCount,
    collapsedClusterCount: collapsedMetrics.clusterCount,
    expandedGeometry: {
      dangling: expandedMetrics.danglingArrowheads.length,
      shortStems: expandedMetrics.shortArrowStems.length,
      edgeNode: expandedMetrics.edgeNodeIntersections.length,
      labelNodeOverlap: expandedMetrics.labelNodeOverlap.length,
      nodeChildOverflow: expandedMetrics.nodeChildOverflow.length,
      nodeChildOutOfBounds: expandedMetrics.nodeChildOutOfBounds.length,
      badgeWrapped: expandedMetrics.badgeWrapped.length,
      minTextMargin: expandedMetrics.minTextMargin,
      minNodeFontSize: expandedMetrics.minNodeFontSize,
    },
  },
);

// --- Click-to-pin incident-only ---
await page.getByTestId(`ad-node-${entryId}`).click();
await page.waitForFunction(
  (id) => document.querySelector('[data-testid="ad-graph-canvas"]')?.getAttribute("data-pinned-node") === id,
  entryId,
  { timeout: 30000 },
);
await page.waitForTimeout(350);
const pinnedMetrics = await measureAdGraph();
const incidentEdges = pinnedMetrics.edges.filter((edge) => edge.source === entryId || edge.target === entryId);
const nonIncidentEdges = pinnedMetrics.edges.filter((edge) => edge.source !== entryId && edge.target !== entryId);
const neighbors = new Set(incidentEdges.flatMap((edge) => [edge.source, edge.target]));
const neighborOnlyEdges = nonIncidentEdges.filter((edge) => neighbors.has(edge.source) && neighbors.has(edge.target));
const focusNodes = pinnedMetrics.nodes.filter((node) => node.opacity === 1);
const dimNodes = pinnedMetrics.nodes.filter((node) => node.opacity < 1);
const incidentOnly =
  pinnedMetrics.pinnedNode === entryId &&
  incidentEdges.length > 0 &&
  incidentEdges.every((edge) => edge.opacity === 1) &&
  nonIncidentEdges.length > 0 &&
  nonIncidentEdges.every((edge) => edge.opacity <= 0.14) &&
  neighborOnlyEdges.every((edge) => edge.opacity <= 0.14) &&
  focusNodes.some((node) => node.key === entryId) &&
  dimNodes.length > 0 &&
  dimNodes.every((node) => node.opacity <= 0.14);
check("ui_click_to_pin_incident_only", incidentOnly, {
  pinnedNode: pinnedMetrics.pinnedNode,
  incidentEdges: incidentEdges.length,
  incidentOpacityMin: incidentEdges.length ? Math.min(...incidentEdges.map((edge) => edge.opacity)) : null,
  nonIncidentEdges: nonIncidentEdges.length,
  nonIncidentOpacityMax: nonIncidentEdges.length ? Math.max(...nonIncidentEdges.map((edge) => edge.opacity)) : null,
  neighborOnlyEdges: neighborOnlyEdges.length,
  neighborOnlyOpacityMax: neighborOnlyEdges.length ? Math.max(...neighborOnlyEdges.map((edge) => edge.opacity)) : null,
  focusNodes: focusNodes.map((node) => node.key),
  dimNodes: dimNodes.length,
});
await page.screenshot({ path: path.join(SHOTS, "m5-ad-pinned.png") });
report.screenshots.push("m5-ad-pinned.png");
await page.keyboard.press("Escape");
await page.waitForTimeout(300);
const afterEsc = await measureAdGraph();
check(
  "ui_esc_clears_pin",
  afterEsc.pinnedNode === "" && afterEsc.edges.every((edge) => edge.opacity === 1),
  {
    pinnedNode: afterEsc.pinnedNode,
    minEdgeOpacity: afterEsc.edges.length ? Math.min(...afterEsc.edges.map((edge) => edge.opacity)) : null,
  },
);

// --- What-if UI: MFA blocks, SIEM detects only ---
const mfaResponsePromise = page.waitForResponse(
  (r) => r.url().endsWith(`/projects/${uiPid}/ad/simulate`) && r.request().method() === "POST",
  { timeout: 60000 },
);
await page.getByTestId("ad-whatif-MFA").check();
const mfaResponse = await mfaResponsePromise;
const mfaData = await mfaResponse.json().catch(() => null);
await page.waitForFunction(
  () => {
    const canvas = document.querySelector('[data-testid="ad-graph-canvas"]');
    return canvas && canvas.getAttribute("data-simulating") !== "true" && Number(canvas.getAttribute("data-blocked-paths") || 0) > 0;
  },
  null,
  { timeout: 60000 },
).catch(async () => {
  await page.waitForFunction(
    () => {
      const canvas = document.querySelector('[data-testid="ad-graph-canvas"]');
      return canvas && Number(canvas.getAttribute("data-blocked-paths") || 0) > 0;
    },
    null,
    { timeout: 60000 },
  );
});
await page.waitForTimeout(400);
const mfaMetrics = await measureAdGraph();
const mfaSummaryText = await page.getByTestId("ad-summary-blocked").innerText();
const mfaBlockedEdges = mfaMetrics.edges.filter((edge) => edge.status === "BLOCKED");
await page.screenshot({ path: path.join(SHOTS, "m5-ad-whatif-blocked.png") });
report.screenshots.push("m5-ad-whatif-blocked.png");
check(
  "ui_whatif_mfa_blocks_paths",
  mfaResponse.status() === 200 &&
    mfaData?.summary?.blocked > 0 &&
    mfaData?.summary?.exploited + mfaData?.summary?.blocked === mfaData?.summary?.paths_total &&
    mfaMetrics.controlsActive.includes("MFA") &&
    mfaMetrics.blockedPaths > 0 &&
    mfaMetrics.exploitedPaths < mfaMetrics.pathsTotal &&
    mfaBlockedEdges.length > 0 &&
    mfaSummaryText.includes(String(mfaMetrics.blockedPaths)),
  {
    status: mfaResponse.status(),
    summary: mfaData?.summary,
    controlsActive: mfaMetrics.controlsActive,
    blockedPaths: mfaMetrics.blockedPaths,
    exploitedPaths: mfaMetrics.exploitedPaths,
    blockedEdges: mfaBlockedEdges.length,
    summaryText: mfaSummaryText,
  },
);
const resetResponsePromise = page.waitForResponse(
  (r) => r.url().endsWith(`/projects/${uiPid}/ad/simulate`) && r.request().method() === "POST",
  { timeout: 60000 },
);
await page.getByTestId("ad-controls-reset").click();
await resetResponsePromise;
await page.waitForFunction(
  () => {
    const canvas = document.querySelector('[data-testid="ad-graph-canvas"]');
    return canvas && Number(canvas.getAttribute("data-blocked-paths") || 0) === 0 && canvas.getAttribute("data-controls-active") === "";
  },
  null,
  { timeout: 60000 },
);
await page.waitForTimeout(400);
const resetMetrics = await measureAdGraph();
await page.screenshot({ path: path.join(SHOTS, "m5-ad-attack-paths.png") });
report.screenshots.push("m5-ad-attack-paths.png");
check(
  "ui_reset_restores_attack_paths",
  resetMetrics.blockedPaths === 0 &&
    resetMetrics.exploitedPaths === resetMetrics.pathsTotal &&
    resetMetrics.controlsActive === "" &&
    resetMetrics.edges.every((edge) => edge.status !== "BLOCKED"),
  {
    blockedPaths: resetMetrics.blockedPaths,
    exploitedPaths: resetMetrics.exploitedPaths,
    pathsTotal: resetMetrics.pathsTotal,
    controlsActive: resetMetrics.controlsActive,
  },
);
const siemResponsePromise = page.waitForResponse(
  (r) => r.url().endsWith(`/projects/${uiPid}/ad/simulate`) && r.request().method() === "POST",
  { timeout: 60000 },
);
await page.getByTestId("ad-whatif-SIEM").check();
const siemResponse = await siemResponsePromise;
const siemData = await siemResponse.json().catch(() => null);
await page.waitForFunction(
  () => {
    const canvas = document.querySelector('[data-testid="ad-graph-canvas"]');
    return canvas && Number(canvas.getAttribute("data-detected-paths") || 0) > 0;
  },
  null,
  { timeout: 60000 },
);
await page.waitForTimeout(400);
const siemMetrics = await measureAdGraph();
check(
  "ui_whatif_siem_detects_without_blocking",
  siemResponse.status() === 200 &&
    siemData?.summary?.blocked === 0 &&
    siemData?.summary?.detected === siemData?.summary?.paths_total &&
    siemData?.summary?.exploited === siemData?.summary?.paths_total &&
    siemMetrics.controlsActive.includes("SIEM") &&
    siemMetrics.blockedPaths === 0 &&
    siemMetrics.detectedPaths === siemMetrics.pathsTotal &&
    siemMetrics.exploitedPaths === siemMetrics.pathsTotal &&
    siemMetrics.edges.every((edge) => edge.status !== "BLOCKED") &&
    siemMetrics.edges.some((edge) => edge.detected === true),
  {
    status: siemResponse.status(),
    summary: siemData?.summary,
    controlsActive: siemMetrics.controlsActive,
    blockedPaths: siemMetrics.blockedPaths,
    detectedPaths: siemMetrics.detectedPaths,
    exploitedPaths: siemMetrics.exploitedPaths,
    detectedEdges: siemMetrics.edges.filter((edge) => edge.detected).length,
  },
);
const resetSiemPromise = page.waitForResponse(
  (r) => r.url().endsWith(`/projects/${uiPid}/ad/simulate`) && r.request().method() === "POST",
  { timeout: 60000 },
);
await page.getByTestId("ad-controls-reset").click();
await resetSiemPromise;
await page.waitForFunction(
  () => {
    const canvas = document.querySelector('[data-testid="ad-graph-canvas"]');
    return canvas && Number(canvas.getAttribute("data-detected-paths") || 0) === 0 && canvas.getAttribute("data-controls-active") === "";
  },
  null,
  { timeout: 60000 },
);

// --- API control flip matrix + DB immutability ---
const controlMatrix = {};
const baselinePathsTotal = baselineSim.data.summary.paths_total;
for (const control of manifest.all_controls) {
  const sim = await api(token, "POST", `/projects/${uiPid}/ad/simulate`, { what_if_overrides: { [control]: true } });
  const data = sim.data;
  const summary = data?.summary || {};
  const paths = data?.paths || [];
  let pass = sim.status === 200 && data?.controls?.[control] === true && summary.paths_total === baselinePathsTotal;
  if (control === "SIEM") {
    pass =
      pass &&
      summary.blocked === 0 &&
      summary.detected === summary.paths_total &&
      summary.exploited === summary.paths_total &&
      paths.every((p) => p.status === "EXPLOITED" && p.detection_status === "DETECTED" && p.alerted === true && p.blocked_by.length === 0) &&
      paths.every((p) => p.steps.every((s) => s.status === "EXPLOITED" && s.detected_by.includes("SIEM")));
  } else {
    pass =
      pass &&
      summary.blocked > 0 &&
      summary.exploited + summary.blocked === summary.paths_total &&
      summary.detected === 0 &&
      (summary.blocked_by_control?.[control] || 0) > 0 &&
      paths.some((p) => p.status === "BLOCKED" && p.blocked_by.includes(control)) &&
      paths.every((p) => {
        if (p.status !== "BLOCKED") return p.blocked_at_step === null && p.steps.every((s) => s.status === "EXPLOITED");
        if (p.blocked_at_step === null) return false;
        return p.steps.every((s, index) => {
          if (index < p.blocked_at_step) return s.status === "EXPLOITED";
          if (index === p.blocked_at_step) return s.status === "BLOCKED" && s.blocked_by.length > 0;
          return s.status === "NOT_REACHED";
        });
      });
  }
  const expectedEffect = manifest.expected_control_effects?.[control];
  if (expectedEffect) {
    if (expectedEffect.blocked_min !== undefined) pass = pass && summary.blocked >= expectedEffect.blocked_min;
    if (expectedEffect.blocked !== undefined) pass = pass && summary.blocked === expectedEffect.blocked;
    if (expectedEffect.detected_min !== undefined) pass = pass && summary.detected >= expectedEffect.detected_min;
  }
  controlMatrix[control] = {
    pass,
    status: sim.status,
    summary,
    blocked_paths: paths.filter((p) => p.status === "BLOCKED").length,
    detected_paths: paths.filter((p) => p.detection_status === "DETECTED").length,
    blocked_by_control: summary.blocked_by_control || {},
  };
  check(`api_control_flip_${control}`, pass, controlMatrix[control]);
}
report.control_matrix = controlMatrix;
const unknownControl = await api(token, "POST", `/projects/${uiPid}/ad/simulate`, { what_if_overrides: { NOT_A_CONTROL: true } });
const unknownEntry = await api(token, "POST", `/projects/${uiPid}/ad/simulate`, { entry_object_ids: ["S-1-5-21-0-0-0-0"] });
check(
  "api_simulate_rejects_unknown_control_and_entry",
  unknownControl.status === 422 && unknownEntry.status === 422,
  { unknownControlStatus: unknownControl.status, unknownEntryStatus: unknownEntry.status },
);
const dbHashAfter = dbHash(uiPid);
check(
  "api_simulate_does_not_mutate_project_db",
  dbHashBefore.hash === dbHashAfter.hash,
  { before: dbHashBefore.hash, after: dbHashAfter.hash, parts_equal: JSON.stringify(dbHashBefore.parts) === JSON.stringify(dbHashAfter.parts) },
);

// --- Blind rename ingest + structural equivalence ---
const blindIngest = await ingestFiles(token, blindPid, BLIND_DIR);
const blindSummaryDefault = await api(token, "GET", `/projects/${blindPid}/ad/summary`);
const blindSummaryGraph = await api(token, "GET", `/projects/${blindPid}/ad/summary?include_graph=true`);
const blindBaselineSim = await api(token, "POST", `/projects/${blindPid}/ad/simulate`, {});
const blindDbHashBefore = dbHash(blindPid);
const normalCanonical = canonicalSummary(summaryDefault.data);
const blindCanonical = canonicalSummary(blindSummaryDefault.data);
const normalSimCanonical = canonicalSimulation(baselineSim.data);
const blindSimCanonical = canonicalSimulation(blindBaselineSim.data);
const blindControlMatrix = {};
for (const control of manifest.all_controls) {
  const sim = await api(token, "POST", `/projects/${blindPid}/ad/simulate`, { what_if_overrides: { [control]: true } });
  blindControlMatrix[control] = sim.data?.summary || null;
}
const blindDbHashAfter = dbHash(blindPid);
const originalNames = new Set([
  manifest.entry_account,
  manifest.it_user,
  manifest.admin_user,
  manifest.domain,
]);
const originalComputers = JSON.parse(fs.readFileSync(path.join(DATA_DIR, "computers.json"), "utf8")).data;
for (const computer of originalComputers) {
  if (manifest.dc_object_ids.includes(computer.ObjectIdentifier)) originalNames.add(computer.Properties.name);
}
const originalSids = new Set();
for (const name of FILE_NAMES) {
  const records = JSON.parse(fs.readFileSync(path.join(DATA_DIR, name), "utf8")).data;
  for (const record of records) originalSids.add(record.ObjectIdentifier);
}
const blindText = FILE_NAMES.map((name) => fs.readFileSync(path.join(BLIND_DIR, name), "utf8")).join("\n");
const leakedNames = [...originalNames].filter((name) => blindText.includes(name));
const leakedSids = [...originalSids].filter((sid) => blindText.includes(sid));
const blindGraphNames = (blindSummaryGraph.data?.graph?.nodes || []).map((node) => node.name);
const blindGraphLeaks = blindGraphNames.filter((name) => originalNames.has(name));
const controlMatrixEqual = manifest.all_controls.every(
  (control) => JSON.stringify(controlMatrix[control]?.summary || null) === JSON.stringify(blindControlMatrix[control] || null),
);
report.blind_rename = {
  ingest: { status: blindIngest.status, principals: blindIngest.data?.principals, relations: blindIngest.data?.relations, tier0: blindIngest.data?.tier0 },
  manifest: {
    domain: blindManifest.domain,
    entry_account: blindManifest.entry_account,
    it_user: blindManifest.it_user,
    admin_user: blindManifest.admin_user,
    blind_rename_applied: blindManifest.blind_rename_applied,
    blind_rename_seed: blindManifest.blind_rename_seed,
  },
  summary_equal: JSON.stringify(normalCanonical) === JSON.stringify(blindCanonical),
  simulation_equal: JSON.stringify(normalSimCanonical) === JSON.stringify(blindSimCanonical),
  control_matrix_equal: controlMatrixEqual,
  leaked_names: leakedNames,
  leaked_sids_count: leakedSids.length,
  blind_graph_leaks: blindGraphLeaks,
  normal_summary: normalCanonical,
  blind_summary: blindCanonical,
  normal_simulation_summary: baselineSim.data.summary,
  blind_simulation_summary: blindBaselineSim.data.summary,
};
check(
  "blind_rename_ingest_and_structural_equivalence",
  blindIngest.status === 200 &&
    blindIngest.data?.principals?.total === 500 &&
    blindIngest.data?.relations?.total === ingestData?.relations?.total &&
    blindManifest.blind_rename_applied === true &&
    blindManifest.entry_account !== manifest.entry_account &&
    blindManifest.domain !== manifest.domain &&
    JSON.stringify(normalCanonical) === JSON.stringify(blindCanonical) &&
    JSON.stringify(normalSimCanonical) === JSON.stringify(blindSimCanonical) &&
    controlMatrixEqual &&
    leakedNames.length === 0 &&
    leakedSids.length === 0 &&
    blindGraphLeaks.length === 0 &&
    blindDbHashBefore.hash === blindDbHashAfter.hash,
  {
    ingest_status: blindIngest.status,
    principals: blindIngest.data?.principals,
    relations: blindIngest.data?.relations,
    summary_equal: JSON.stringify(normalCanonical) === JSON.stringify(blindCanonical),
    simulation_equal: JSON.stringify(normalSimCanonical) === JSON.stringify(blindSimCanonical),
    control_matrix_equal: controlMatrixEqual,
    leaked_names: leakedNames,
    leaked_sids_count: leakedSids.length,
    blind_graph_leaks: blindGraphLeaks,
    blind_db_unchanged: blindDbHashBefore.hash === blindDbHashAfter.hash,
    normal_summary: normalCanonical,
    blind_summary: blindCanonical,
  },
);

// --- Screenshot validation ---
const screenshotChecks = {};
for (const name of [
  "m5-ad-overview.png",
  "m5-ad-attack-paths.png",
  "m5-ad-whatif-blocked.png",
  "m5-ad-pinned.png",
  "m5-ad-cluster-expanded.png",
  "m5-ad-cluster-collapsed.png",
  "m5-ad-node-badges-zoom.png",
]) {
  const file = path.join(SHOTS, name);
  const exists = fs.existsSync(file);
  const size = exists ? fs.statSync(file).size : 0;
  screenshotChecks[name] = { exists, size };
}
check(
  "screenshots_present",
  Object.values(screenshotChecks).every((item) => item.exists && item.size > 10000),
  screenshotChecks,
);

// --- Cleanup temp projects ---
const cleanup = cleanupProjects([uiPid, blindPid]);
const uiAfter = await api(token, "GET", `/projects/${uiPid}`);
const blindAfter = await api(token, "GET", `/projects/${blindPid}`);
const cleanupCounts = pyJson(
  "import json,sys; sys.path.insert(0,'benchmarks/scripts'); import sac_api; c=sac_api.db_connect(); cur=c.cursor(); out={}; cur.execute('SELECT count(*) FROM ad_principals WHERE project_id = ANY(%s::uuid[])', (sys.argv[1:],)); out['ad_principals']=cur.fetchone()[0]; cur.execute('SELECT count(*) FROM ad_relations WHERE project_id = ANY(%s::uuid[])', (sys.argv[1:],)); out['ad_relations']=cur.fetchone()[0]; cur.execute('SELECT count(*) FROM projects WHERE project_id = ANY(%s::uuid[])', (sys.argv[1:],)); out['projects']=cur.fetchone()[0]; c.close(); print(json.dumps(out))",
  [uiPid, blindPid],
);
report.cleanup = { cleanup, ui_after_status: uiAfter.status, blind_after_status: blindAfter.status, remaining_rows: cleanupCounts };
check(
  "cleanup_temp_projects",
  uiAfter.status === 404 && blindAfter.status === 404 && cleanupCounts.ad_principals === 0 && cleanupCounts.ad_relations === 0 && cleanupCounts.projects === 0,
  report.cleanup,
);

// --- Zero errors ---
report.errors.csp = await page.evaluate(() => window.__csp || []);
report.zero_errors =
  report.errors.console.length === 0 &&
  report.errors.page.length === 0 &&
  report.errors.csp.length === 0 &&
  report.errors.external.length === 0 &&
  report.errors.failed.length === 0 &&
  report.errors.bad.length === 0;
check("zero_console_page_csp_external_http_errors", report.zero_errors, {
  console: report.errors.console.length,
  page: report.errors.page.length,
  csp: report.errors.csp.length,
  external: report.errors.external.length,
  failed: report.errors.failed.length,
  bad: report.errors.bad.length,
  samples: {
    console: report.errors.console.slice(0, 5),
    page: report.errors.page.slice(0, 5),
    csp: report.errors.csp.slice(0, 5),
    external: report.errors.external.slice(0, 5),
    failed: report.errors.failed.slice(0, 5),
    bad: report.errors.bad.slice(0, 5),
  },
});

report.all_pass = report.checks.every((item) => item.pass);
report.finished_at = new Date().toISOString();
fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2) + "\n", "utf8");
console.log("REPORT", REPORT_PATH, "all_pass=" + report.all_pass, "checks=" + report.checks.length, "failed=" + report.checks.filter((c) => !c.pass).length);
await browser.close();
if (!report.all_pass) process.exitCode = 1;
