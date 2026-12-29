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
const REPORT_PATH = path.join(ROOT, "benchmarks/reports/phase8_network_verify.json");
const DATA_DIR = path.join(ROOT, "benchmarks/reports/network_lan_wan");
const BLIND_DIR = path.join(ROOT, "benchmarks/reports/network_lan_wan_blind");
const SCAN_PATH = path.join(ROOT, "benchmarks/reports/phase8_anti_hardcode_scan.json");
const CHROME_PATH = process.env.CHROME_PATH || path.join(os.homedir(), ".cache/ms-playwright/chromium-1260/chrome-linux64/chrome");
const PYTHON = path.join(ROOT, ".venv/bin/python");
fs.mkdirSync(SHOTS, { recursive: true });

const manifest = JSON.parse(fs.readFileSync(path.join(DATA_DIR, "manifest.json"), "utf8"));
const blindManifest = JSON.parse(fs.readFileSync(path.join(BLIND_DIR, "manifest.json"), "utf8"));
const NETWORK_CONTROLS = [
  "BLOCK_ANY_ANY_RULES",
  "RESTRICT_WAN_MGMT_PORTS",
  "ENFORCE_INTER_VLAN_SEGMENTATION",
  "ISOLATE_MGMT_OOB_VLAN",
  "DISABLE_LEGACY_MGMT_PROTO",
  "ENFORCE_VPN_IKEV2_MFA",
  "NETFLOW_SIEM",
];
const EXPECTED = {
  files: 3,
  records: 48,
  formats: { CSV: 1, FORTINET: 1, YAML: 1 },
  nodes_total: 36,
  links_total: 50,
  skipped_links: 0,
  secret_fields: 1,
  entry_points: 8,
  crown_jewels: 6,
  by_vendor: { CISCO: 20, FORTINET: 16 },
  by_type: {
    ACCESS_SWITCH: 6,
    CORE_SWITCH: 1,
    DMZ_ZONE: 2,
    FIREWALL: 3,
    MGMT_ZONE: 1,
    SERVER_ZONE: 5,
    SUBNET: 9,
    USER_ZONE: 1,
    VLAN_SEGMENT: 3,
    VPN_GATEWAY: 2,
    WAN_INTERNET: 3,
  },
  by_zone_tier: { BRANCH_WAN: 1, DMZ: 7, MGMT_OOB: 4, SERVER_LAN: 4, USER_LAN: 14, WAN: 6 },
  links_by_type: { EXPOSES_WAN: 3, INTER_VLAN: 2, MGMT_ACCESS: 5, PERMITS_TRAFFIC: 14, ROUTES_TO: 19, TRUNK_LINK: 6, VPN_TUNNEL: 1 },
  audit_total: 40,
  audit_by_rule: {
    "NET-ANY-ANY-RULE": 3,
    "NET-CLEARTEXT-SECRET": 1,
    "NET-EXPOSED-MGMT-PORT": 11,
    "NET-FLAT-INTER-VLAN": 4,
    "NET-LEGACY-MGMT-PROTO": 6,
    "NET-NO-OOB-MGMT": 2,
    "NET-NO-RULE-LOGGING": 12,
    "NET-WEAK-VPN-CRYPTO": 1,
  },
  attack_paths: 8,
  shortest_length: 2,
  control_blocked: {
    BLOCK_ANY_ANY_RULES: 1,
    RESTRICT_WAN_MGMT_PORTS: 6,
    ENFORCE_INTER_VLAN_SEGMENTATION: 2,
    ISOLATE_MGMT_OOB_VLAN: 1,
    DISABLE_LEGACY_MGMT_PROTO: 3,
    ENFORCE_VPN_IKEV2_MFA: 2,
    NETFLOW_SIEM: 0,
  },
  cisco: {
    files: 1,
    records: 13,
    formats: { CISCO: 13 },
    nodes_total: 61,
    links_total: 176,
    skipped_links: 0,
    secret_fields: 34,
    entry_points: 41,
    crown_jewels: 6,
    by_vendor: { CISCO: 61 },
    by_type: { ROUTER: 13, SUBNET: 47, WAN_INTERNET: 1 },
    by_zone_tier: { DMZ: 13, SERVER_LAN: 6, USER_LAN: 40, WAN: 2 },
    audit_total: 128,
    audit_by_rule: {
      "NET-ANY-ANY-RULE": 4,
      "NET-CLEARTEXT-SECRET": 9,
      "NET-EXPOSED-MGMT-PORT": 57,
      "NET-NO-OOB-MGMT": 1,
      "NET-NO-RULE-LOGGING": 57,
    },
    attack_paths: 205,
    shortest_length: 2,
  },
};

const report = {
  suite: "phase8_network_verify",
  milestone: "v4.5.1 — Milestone 7 Network LAN/WAN Modeling & Audit (adaptive fit + label layout)",
  captured_at: new Date().toISOString(),
  dataset: {
    name: manifest.dataset,
    format: manifest.format,
    source_files_count: manifest.source_files_count,
    dataset_sha256: manifest.dataset_sha256,
    adapter_sha256: manifest.adapter_sha256,
    files_sha256: manifest.files_sha256,
    blind_rename_seed: blindManifest.blind_rename_seed,
    blind_rename_summary: blindManifest.blind_rename_summary,
  },
  anti_hardcode: null,
  ui: {},
  api: {},
  control_matrix: {},
  blind_rename: {},
  cisco_parser: {},
  cisco_blind: {},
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
    maxBuffer: 64 * 1024 * 1024,
  });
  return JSON.parse(out);
}

function extractZip(zipPath, destDir) {
  fs.rmSync(destDir, { recursive: true, force: true });
  fs.mkdirSync(destDir, { recursive: true });
  execFileSync(PYTHON, ["-c", "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])", zipPath, destDir], { cwd: ROOT });
  return fs.readdirSync(destDir).sort();
}

function readZipEntries(zipPath) {
  return pyJson(
    "import json,sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); print(json.dumps({n:z.read(n).decode('utf-8','replace') for n in z.namelist()}))",
    [zipPath],
  );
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
    execFileSync(PYTHON, ["benchmarks/scripts/phase8_anti_hardcode_scan.py"], {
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

async function ingestFiles(token, pid, dir, names) {
  const form = new FormData();
  for (const name of names) {
    const buf = fs.readFileSync(path.join(dir, name));
    form.append("files", new Blob([buf]), name);
  }
  return api(token, "POST", `/projects/${pid}/ingest/network`, form);
}

async function ingestZip(token, pid, zipPath) {
  const form = new FormData();
  const buf = fs.readFileSync(zipPath);
  form.append("files", new Blob([buf]), path.basename(zipPath));
  return api(token, "POST", `/projects/${pid}/ingest/network`, form);
}

function sameCounts(actual, expected) {
  if (!actual || !expected) return false;
  const a = Object.entries(actual).sort(([x], [y]) => x.localeCompare(y));
  const b = Object.entries(expected).sort(([x], [y]) => x.localeCompare(y));
  return JSON.stringify(a) === JSON.stringify(b);
}

function canonicalSummary(summary, { includeChokePoints = true } = {}) {
  const result = {
    nodes: {
      total: summary.nodes.total,
      by_vendor: summary.nodes.by_vendor,
      by_type: summary.nodes.by_type,
      by_zone_tier: summary.nodes.by_zone_tier,
      entry_points: summary.nodes.entry_points,
      crown_jewels: summary.nodes.crown_jewels,
    },
    links: {
      total: summary.links.total,
      by_type: summary.links.by_type,
    },
    audit_findings: {
      total: summary.audit_findings.total,
      by_severity: summary.audit_findings.by_severity,
      by_rule: summary.audit_findings.by_rule,
    },
    attack_paths: {
      total: summary.attack_paths.total,
      entry_points: summary.attack_paths.entry_points,
      crown_jewel_targets: summary.attack_paths.crown_jewel_targets,
      shortest_length: summary.attack_paths.shortest_length,
    },
  };
  if (includeChokePoints) {
    result.choke_points = (summary.choke_points || [])
      .map((point) =>
        point.kind === "NODE"
          ? {
              kind: point.kind,
              node_type: point.node_type,
              zone_tier: point.zone_tier,
              vendor: point.vendor,
              is_crown_jewel: point.is_crown_jewel,
              is_entry: point.is_entry,
              path_count: point.path_count,
            }
          : { kind: point.kind, edge_type: point.edge_type, path_count: point.path_count },
      )
      .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
  }
  return result;
}

function canonicalSimulation(sim, { includeChokePoints = true } = {}) {
  const result = {
    entry_count: sim.entry_keys.length,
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
  };
  if (includeChokePoints) {
    result.choke_points = (sim.choke_points || [])
      .map((point) =>
        point.kind === "NODE"
          ? {
              kind: point.kind,
              node_type: point.node_type,
              zone_tier: point.zone_tier,
              vendor: point.vendor,
              is_crown_jewel: point.is_crown_jewel,
              is_entry: point.is_entry,
              path_count: point.path_count,
            }
          : { kind: point.kind, edge_type: point.edge_type, path_count: point.path_count },
      )
      .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
  }
  return result;
}

const NORMAL_EXTRACT = path.join(os.tmpdir(), "phase8_network_normal");
const BLIND_EXTRACT = path.join(os.tmpdir(), "phase8_network_blind");
const NORMAL_FILE_NAMES = extractZip(path.join(DATA_DIR, "enterprise_bundle.zip"), NORMAL_EXTRACT);
const BLIND_FILE_NAMES = extractZip(path.join(BLIND_DIR, "enterprise_bundle.zip"), BLIND_EXTRACT);
const NORMAL_FILES = NORMAL_FILE_NAMES.map((name) => path.join(NORMAL_EXTRACT, name));
const BLIND_FILES = BLIND_FILE_NAMES.map((name) => path.join(BLIND_EXTRACT, name));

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
await page.waitForLoadState("networkidle", { timeout: 15000 }).catch(() => null);
const token = await page.evaluate(() => JSON.parse(sessionStorage.getItem("vaa.auth.tokens") || "null").access_token);

const stamp = Date.now();
const uiProjectName = `M7 Network Verify UI ${stamp}`;
const blindProjectName = `M7 Network Verify Blind ${stamp}`;
const ciscoProjectName = `M7 Network Verify Cisco ${stamp}`;
const ciscoBlindProjectName = `M7 Network Verify Cisco Blind ${stamp}`;
const uiProject = await api(token, "POST", "/projects", { name: uiProjectName });
const blindProject = await api(token, "POST", "/projects", { name: blindProjectName });
const ciscoProject = await api(token, "POST", "/projects", { name: ciscoProjectName });
const ciscoBlindProject = await api(token, "POST", "/projects", { name: ciscoBlindProjectName });
if (uiProject.status !== 201 || blindProject.status !== 201 || ciscoProject.status !== 201 || ciscoBlindProject.status !== 201) {
  throw new Error("project create failed " + JSON.stringify({ uiProject, blindProject, ciscoProject, ciscoBlindProject }));
}
const uiPid = uiProject.data.project_id;
const blindPid = blindProject.data.project_id;
const ciscoPid = ciscoProject.data.project_id;
const ciscoBlindPid = ciscoBlindProject.data.project_id;
report.projects = {
  ui: { project_id: uiPid, name: uiProjectName },
  blind: { project_id: blindPid, name: blindProjectName },
  cisco: { project_id: ciscoPid, name: ciscoProjectName },
  cisco_blind: { project_id: ciscoBlindPid, name: ciscoBlindProjectName },
};
console.log("PROJECTS", uiPid, blindPid, ciscoPid, ciscoBlindPid);

const projectsLoaded = page
  .waitForResponse((r) => r.url().endsWith("/api/v1/projects") && r.request().method() === "GET", { timeout: 60000 })
  .catch(() => null);
await page.reload({ waitUntil: "domcontentloaded" });
await projectsLoaded;
await page.waitForSelector('[data-testid="user-menu-button"]', { timeout: 150000 });
await page.waitForLoadState("networkidle", { timeout: 15000 }).catch(() => null);
await page.waitForTimeout(500);

// --- VA + Network bridge asset before ingest ---
const bridgeAssetKey = `network-bridge-${stamp}`;
const bridgeAsset = await api(token, "POST", `/projects/${uiPid}/assets`, {
  asset_key: bridgeAssetKey,
  owner_team: "Platform",
  zone: "APP",
  selectors: { hostnames: ["edge-fw"], fqdns: ["edge-fw"] },
  exposure_flags: {},
});
report.ui.bridge = {
  asset_status: bridgeAsset.status,
  asset_id: bridgeAsset.data?.asset_id,
  asset_key: bridgeAssetKey,
};
if (bridgeAsset.status !== 201) {
  throw new Error("bridge asset setup failed " + JSON.stringify(report.ui.bridge));
}

async function openNetworkIngest(pid) {
  await page.goto(BASE + "/#/projects/" + pid + "/diagram");
  await page.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 120000 });
  await page.getByTestId("mode-draw").click();
  const toggle = page.getByTestId("inspector-toggle");
  if ((await toggle.getAttribute("aria-pressed")) === "false") await toggle.click();
  await page.getByTestId("inspector-tab-ingest").click();
  await page.getByTestId("network-files-input").waitFor({ timeout: 30000 });
}

async function waitForNetworkElk() {
  await page.waitForFunction(
    () => {
      const canvas = document.querySelector('[data-testid="network-graph-canvas"]');
      if (!canvas) return false;
      if (canvas.getAttribute("data-layout-engine") !== "elk" || canvas.getAttribute("data-elk-loading") !== "false") return false;
      return Boolean(canvas.getAttribute("data-elk-bundles"));
    },
    null,
    { timeout: 60000 },
  );
  await page.waitForTimeout(350);
}

async function measureNetworkGraph() {
  return page.evaluate(() => {
    const canvas = document.querySelector('[data-testid="network-graph-canvas"]');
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
    const nodeEls = Array.from(canvas.querySelectorAll('button[data-testid^="network-node-"], button[data-testid^="network-cluster-"]'));
    const nodes = nodeEls.map((el) => {
      const testId = el.getAttribute("data-testid") || "";
      const isCluster = testId.startsWith("network-cluster-");
      const key = testId.replace(isCluster ? "network-cluster-" : "network-node-", "");
      const shape = el.getBoundingClientRect();
      const nodeRect = { left: shape.left, right: shape.right, top: shape.top, bottom: shape.bottom };
      const styleWidth = Number.parseFloat(el.style.width) || shape.width;
      const scale = shape.width / Math.max(1, styleWidth);
      const nameEl = el.querySelector(`[data-testid="network-node-name-${key}"]`);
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
      const zoneTier = el.getAttribute("data-zone-tier") || "";
      const nodeType = el.getAttribute("data-node-type") || "";
      return {
        key,
        testId,
        isCluster,
        kind: el.getAttribute("data-kind") || "",
        nodeType,
        zoneTier,
        vendor: el.getAttribute("data-vendor") || "",
        name: el.getAttribute("data-node-name") || "",
        layer: Number(el.getAttribute("data-layer") || 0),
        crown: el.getAttribute("data-crown") === "true",
        entry: el.getAttribute("data-entry") === "true",
        public: zoneTier === "WAN" || nodeType === "WAN_INTERNET",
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
        rect: nodeRect,
      };
    });
    const nodeByKey = new Map(nodes.map((node) => [node.key, node]));
    const edges = Array.from(
      canvas.querySelectorAll('[data-testid^="network-edge-"][data-source-key]:not([data-testid^="network-edge-label-"])'),
    ).map((el) => {
      const testId = el.getAttribute("data-testid") || "";
      const key = testId.replace("network-edge-", "");
      const pathEl = el.querySelector(`[data-testid="network-edge-path-${key}"]`);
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
    const labels = Array.from(canvas.querySelectorAll('[data-testid^="network-edge-label-"]')).map((el) => {
      const rectEl = el.querySelector("rect");
      const text = el.querySelector("text");
      const bbox = text?.getBBox?.();
      const shape = rectEl?.getBoundingClientRect();
      return {
        key: el.getAttribute("data-testid") || "",
        x: Number(rectEl?.getAttribute("x")),
        y: Number(rectEl?.getAttribute("y")),
        width: Number(rectEl?.getAttribute("width")),
        height: Number(rectEl?.getAttribute("height")),
        opacity: Number(getComputedStyle(el).opacity),
        text: (el.textContent || "").trim(),
        textWidth: bbox?.width ?? 0,
        textHeight: bbox?.height ?? 0,
        suppressed: el.getAttribute("data-label-suppressed") || "",
        status: el.getAttribute("data-edge-status") || "",
        detected: el.getAttribute("data-detected") === "true",
        rect: shape ? { left: shape.left, right: shape.right, top: shape.top, bottom: shape.bottom } : null,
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
    const labelNodeOverlap = [];
    for (const label of labels) {
      for (const node of nodes) {
        if (label.x < node.x + node.width && label.x + label.width > node.x && label.y < node.y + node.height && label.y + label.height > node.y) {
          labelNodeOverlap.push({ label: label.key, node: node.key });
        }
      }
    }
    const clippedNodesViewport = nodes
      .filter(
        (node) =>
          node.rect &&
          (node.rect.left < canvasRect.left - 1 ||
            node.rect.right > canvasRect.right + 1 ||
            node.rect.top < canvasRect.top - 1 ||
            node.rect.bottom > canvasRect.bottom + 1),
      )
      .map((node) => ({
        key: node.key,
        rect: node.rect,
        canvas: { left: canvasRect.left, right: canvasRect.right, top: canvasRect.top, bottom: canvasRect.bottom },
      }));
    const labelLabelOverlap = [];
    for (let i = 0; i < labels.length; i += 1) {
      const a = labels[i];
      if (!a.rect) continue;
      for (let j = i + 1; j < labels.length; j += 1) {
        const b = labels[j];
        if (!b.rect) continue;
        const overlapWidth = Math.min(a.rect.right, b.rect.right) - Math.max(a.rect.left, b.rect.left);
        const overlapHeight = Math.min(a.rect.bottom, b.rect.bottom) - Math.max(a.rect.top, b.rect.top);
        if (overlapWidth > 0 && overlapHeight > 0) {
          labelLabelOverlap.push({
            a: a.key,
            b: b.key,
            aText: a.text,
            bText: b.text,
            overlapWidth: Math.round(overlapWidth * 100) / 100,
            overlapHeight: Math.round(overlapHeight * 100) / 100,
          });
        }
      }
    }
    const labelTextOverflow = labels
      .filter((label) => label.textWidth > label.width - 4 || label.textHeight > label.height + 1)
      .map((label) => ({ key: label.key, text: label.text, textWidth: label.textWidth, rectWidth: label.width, textHeight: label.textHeight, rectHeight: label.height }));
    const labelSvg = Array.from(canvas.querySelectorAll("svg")).find((item) => item.querySelector('[data-testid^="network-edge-label-"]'));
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
      zoom: (document.querySelector('[data-testid="network-zoom-value"]')?.textContent || "").trim(),
      clippedPaths,
      clippedPathsCanvas,
      clippedNodesViewport,
      labelNodeOverlap,
      labelLabelOverlap,
      labelTextOverflow,
      labelsAboveNodes,
      labels: labels.map((label) => ({ key: label.key, text: label.text, opacity: label.opacity, status: label.status, detected: label.detected, suppressed: label.suppressed })),
      edges: edges.map((edge) => ({ key: edge.key, source: edge.source, target: edge.target, edgeType: edge.edgeType, status: edge.status, detected: edge.detected, opacity: edge.opacity, markerEnd: edge.markerEnd, markerStart: edge.markerStart })),
      nodes: nodes.map((node) => ({ key: node.key, name: node.name, kind: node.kind, nodeType: node.nodeType, zoneTier: node.zoneTier, vendor: node.vendor, layer: node.layer, crown: node.crown, entry: node.entry, public: node.public, isCluster: node.isCluster, pathStatus: node.pathStatus, opacity: node.opacity, x: node.x, y: node.y, width: node.width, height: node.height, badgeCount: node.badgeCount, childCount: node.childCount, titleFontSize: node.titleFontSize })),
    };
  });
}

function geometrySummary(metrics) {
  return {
    dangling: metrics.danglingArrowheads.length,
    shortStems: metrics.shortArrowStems.length,
    edgeNode: metrics.edgeNodeIntersections.length,
    clippedPaths: metrics.clippedPaths.length,
    clippedPathsCanvas: metrics.clippedPathsCanvas.length,
    clippedNodesViewport: metrics.clippedNodesViewport.length,
    textOverflow: metrics.textOverflow.length,
    nodeTextTruncated: metrics.nodeTextTruncated.length,
    nodeChildOverflow: metrics.nodeChildOverflow.length,
    nodeChildOutOfBounds: metrics.nodeChildOutOfBounds.length,
    badgeWrapped: metrics.badgeWrapped.length,
    nodesWithoutChildren: metrics.nodesWithoutChildren.length,
    labelNodeOverlap: metrics.labelNodeOverlap.length,
    labelLabelOverlap: metrics.labelLabelOverlap.length,
    labelTextOverflow: metrics.labelTextOverflow.length,
    labelsAboveNodes: metrics.labelsAboveNodes,
    minTextMargin: metrics.minTextMargin,
    minNodeFontSize: metrics.minNodeFontSize,
    minTitleFontSize: metrics.minTitleFontSize,
    samples: {
      dangling: metrics.danglingArrowheads.slice(0, 5),
      shortStems: metrics.shortArrowStems.slice(0, 5),
      edgeNode: metrics.edgeNodeIntersections.slice(0, 5),
      textOverflow: metrics.textOverflow.slice(0, 5),
      nodeTextTruncated: metrics.nodeTextTruncated.slice(0, 5),
      nodeChildOverflow: metrics.nodeChildOverflow.slice(0, 5),
      nodeChildOutOfBounds: metrics.nodeChildOutOfBounds.slice(0, 5),
      badgeWrapped: metrics.badgeWrapped.slice(0, 5),
      clippedNodesViewport: metrics.clippedNodesViewport.slice(0, 5),
      labelNodeOverlap: metrics.labelNodeOverlap.slice(0, 5),
      labelLabelOverlap: metrics.labelLabelOverlap.slice(0, 5),
      labelTextOverflow: metrics.labelTextOverflow.slice(0, 5),
    },
  };
}

function geometryClean(metrics) {
  return (
    metrics.danglingArrowheads.length === 0 &&
    metrics.shortArrowStems.length === 0 &&
    metrics.edgeNodeIntersections.length === 0 &&
    metrics.clippedPaths.length === 0 &&
    metrics.clippedPathsCanvas.length === 0 &&
    metrics.clippedNodesViewport.length === 0 &&
    metrics.textOverflow.length === 0 &&
    metrics.nodeTextTruncated.length === 0 &&
    metrics.labelNodeOverlap.length === 0 &&
    metrics.labelLabelOverlap.length === 0 &&
    metrics.labelTextOverflow.length === 0 &&
    metrics.labelsAboveNodes &&
    metrics.labels.every((label) => label.suppressed === "false") &&
    metrics.nodeChildOverflow.length === 0 &&
    metrics.nodeChildOutOfBounds.length === 0 &&
    metrics.badgeWrapped.length === 0 &&
    metrics.nodesWithoutChildren.length === 0 &&
    (metrics.minNodeFontSize ?? 0) >= 15 &&
    (metrics.minTitleFontSize ?? 0) >= 15 &&
    (metrics.minTextMargin ?? 0) >= 16
  );
}

// --- UI ingest enterprise bundle ---
await openNetworkIngest(uiPid);
await page.getByTestId("network-files-input").setInputFiles(NORMAL_FILES);
await page.getByTestId("network-file-list").waitFor({ timeout: 30000 });
const fileListText = await page.getByTestId("network-file-list").innerText();
const ingestResponsePromise = page.waitForResponse(
  (r) => r.url().endsWith(`/projects/${uiPid}/ingest/network`) && r.request().method() === "POST",
  { timeout: 120000 },
);
await page.getByTestId("network-ingest-button").click();
const ingestResponse = await ingestResponsePromise;
const ingestData = await ingestResponse.json().catch(() => null);
await page.getByTestId("ingest-network-summary").waitFor({ timeout: 30000 });
const ingestSummaryText = await page.getByTestId("ingest-network-summary").innerText();
report.ui.ingest = {
  status: ingestResponse.status(),
  file_list_text: fileListText.replace(/\n/g, " | "),
  summary_text: ingestSummaryText.replace(/\n/g, " | "),
  response: ingestData,
};
check(
  "ui_ingest_network_success",
  ingestResponse.status() === 200 &&
    ingestData?.files === EXPECTED.files &&
    ingestData?.records === EXPECTED.records &&
    sameCounts(ingestData?.formats, EXPECTED.formats) &&
    ingestData?.nodes?.created === EXPECTED.nodes_total &&
    ingestData?.nodes?.total === EXPECTED.nodes_total &&
    ingestData?.links?.total === EXPECTED.links_total &&
    ingestData?.skipped_links === EXPECTED.skipped_links &&
    ingestData?.secret_fields === EXPECTED.secret_fields &&
    ingestData?.linked_assets > 0 &&
    ingestData?.entry_points === EXPECTED.entry_points &&
    ingestData?.crown_jewels === EXPECTED.crown_jewels &&
    sameCounts(ingestData?.by_vendor, EXPECTED.by_vendor) &&
    sameCounts(ingestData?.by_type, EXPECTED.by_type) &&
    sameCounts(ingestData?.by_zone_tier, EXPECTED.by_zone_tier) &&
    fileListText.includes(`${EXPECTED.files} file`) &&
    ingestSummaryText.includes(`${EXPECTED.nodes_total} node`) &&
    ingestSummaryText.includes(`${EXPECTED.links_total} link`) &&
    ingestSummaryText.includes(`${EXPECTED.crown_jewels} crown jewels`),
  {
    status: ingestResponse.status(),
    files: ingestData?.files,
    records: ingestData?.records,
    formats: ingestData?.formats,
    nodes: ingestData?.nodes,
    links: ingestData?.links,
    skipped_links: ingestData?.skipped_links,
    secret_fields: ingestData?.secret_fields,
    linked_assets: ingestData?.linked_assets,
    entry_points: ingestData?.entry_points,
    crown_jewels: ingestData?.crown_jewels,
    by_vendor: ingestData?.by_vendor,
    by_type: ingestData?.by_type,
    by_zone_tier: ingestData?.by_zone_tier,
    summary_text: ingestSummaryText.replace(/\n/g, " | "),
  },
);

// --- API summary / simulate baseline ---
const summaryDefault = await api(token, "GET", `/projects/${uiPid}/network/summary`);
const summaryGraph = await api(token, "GET", `/projects/${uiPid}/network/summary?include_graph=true`);
const baselineSim = await api(token, "POST", `/projects/${uiPid}/network/simulate`, {});
const dbHashBefore = dbHash(uiPid);
report.api.summary_default = summaryDefault.data;
report.api.summary_graph_counts = {
  nodes: summaryGraph.data?.graph?.nodes?.length ?? 0,
  links: summaryGraph.data?.graph?.links?.length ?? 0,
};
report.api.baseline_simulation = baselineSim.data;
const auditRules = summaryDefault.data?.audit_findings?.by_rule || {};
const auditRulesMatch = Object.entries(EXPECTED.audit_by_rule).every(([rule, count]) => auditRules[rule] === count);
check(
  "api_summary_default_omits_graph",
  summaryDefault.status === 200 &&
    summaryDefault.data &&
    !("graph" in summaryDefault.data) &&
    summaryGraph.status === 200 &&
    summaryGraph.data?.graph?.nodes?.length === EXPECTED.nodes_total &&
    summaryGraph.data?.graph?.links?.length === EXPECTED.links_total,
  {
    default_has_graph: summaryDefault.data && "graph" in summaryDefault.data,
    graph_nodes: summaryGraph.data?.graph?.nodes?.length,
    graph_links: summaryGraph.data?.graph?.links?.length,
    nodes_total: EXPECTED.nodes_total,
    links_total: EXPECTED.links_total,
  },
);
check(
  "api_network_summary_audit_paths_choke",
  summaryDefault.status === 200 &&
    summaryDefault.data?.nodes?.total === EXPECTED.nodes_total &&
    summaryDefault.data?.nodes?.entry_points === EXPECTED.entry_points &&
    summaryDefault.data?.nodes?.crown_jewels === EXPECTED.crown_jewels &&
    summaryDefault.data?.nodes?.linked_assets > 0 &&
    sameCounts(summaryDefault.data?.nodes?.by_vendor, EXPECTED.by_vendor) &&
    sameCounts(summaryDefault.data?.nodes?.by_type, EXPECTED.by_type) &&
    sameCounts(summaryDefault.data?.nodes?.by_zone_tier, EXPECTED.by_zone_tier) &&
    summaryDefault.data?.links?.total === EXPECTED.links_total &&
    sameCounts(summaryDefault.data?.links?.by_type, EXPECTED.links_by_type) &&
    summaryDefault.data?.audit_findings?.total === EXPECTED.audit_total &&
    auditRulesMatch &&
    summaryDefault.data?.attack_paths?.total === EXPECTED.attack_paths &&
    summaryDefault.data?.attack_paths?.entry_points === EXPECTED.entry_points &&
    summaryDefault.data?.attack_paths?.crown_jewel_targets === EXPECTED.crown_jewels &&
    summaryDefault.data?.attack_paths?.shortest_length === EXPECTED.shortest_length &&
    (summaryDefault.data?.choke_points || []).length > 0 &&
    baselineSim.status === 200 &&
    baselineSim.data?.summary?.paths_total === EXPECTED.attack_paths &&
    baselineSim.data?.summary?.exploited === EXPECTED.attack_paths &&
    baselineSim.data?.summary?.blocked === 0 &&
    baselineSim.data?.summary?.detected === 0 &&
    baselineSim.data?.entry_keys?.length === EXPECTED.entry_points,
  {
    nodes: summaryDefault.data?.nodes,
    links: summaryDefault.data?.links,
    audit_total: summaryDefault.data?.audit_findings?.total,
    audit_rules: auditRules,
    audit_rules_match: auditRulesMatch,
    attack_paths: summaryDefault.data?.attack_paths,
    choke_points: (summaryDefault.data?.choke_points || []).length,
    baseline_summary: baselineSim.data?.summary,
    entry_keys: baselineSim.data?.entry_keys,
  },
);

// --- UI Network mode + ELK geometry ---
const inspectorToggleAfterIngest = page.getByTestId("inspector-toggle");
if ((await inspectorToggleAfterIngest.getAttribute("aria-pressed")) === "true") {
  await inspectorToggleAfterIngest.click();
  await page.waitForTimeout(300);
}
await page.getByTestId("mode-network").click();
await page.getByTestId("network-graph-view").waitFor({ timeout: 60000 });
await page.getByTestId("network-graph-canvas").waitFor({ timeout: 60000 });
await waitForNetworkElk();
const defaultMetrics = await measureNetworkGraph();
report.ui.default = defaultMetrics;
await page.screenshot({ path: path.join(SHOTS, "m7-net-overview.png") });
report.screenshots.push("m7-net-overview.png");
const insightsText = await page.getByTestId("network-insights-counts").innerText();
const uiNodes = Number((await page.getByTestId("network-insights-nodes").innerText()).trim());
const uiEntryPoints = Number((await page.getByTestId("network-insights-entry-points").innerText()).trim());
const uiCrownJewels = Number((await page.getByTestId("network-insights-crown-jewels").innerText()).trim());
const uiLinkedAssets = Number((await page.getByTestId("network-insights-linked-assets").innerText()).trim());
const findingsPanelText = await page.getByTestId("network-findings-panel").innerText();
const chokePanelText = await page.getByTestId("network-choke-points-panel").innerText();
const linksPanelText = await page.getByTestId("network-links-panel").innerText();
const firstFindingTitle = page.locator('[data-testid^="network-finding-title-"]').first();
const firstFindingTitleAttr = await firstFindingTitle.getAttribute("title");
const firstFindingClass = await firstFindingTitle.getAttribute("class");
report.ui.insights = {
  nodes: uiNodes,
  entry_points: uiEntryPoints,
  crown_jewels: uiCrownJewels,
  linked_assets: uiLinkedAssets,
  insights_text: insightsText.replace(/\n/g, " | "),
  findings_panel_text: findingsPanelText.replace(/\n/g, " | ").slice(0, 300),
  choke_panel_text: chokePanelText.replace(/\n/g, " | ").slice(0, 300),
  links_panel_text: linksPanelText.replace(/\n/g, " | ").slice(0, 300),
  first_finding_title: firstFindingTitleAttr,
  first_finding_class: firstFindingClass,
};
check(
  "ui_network_insights_panel_and_bridge",
  uiNodes === EXPECTED.nodes_total &&
    uiEntryPoints === EXPECTED.entry_points &&
    uiCrownJewels === EXPECTED.crown_jewels &&
    uiLinkedAssets > 0 &&
    insightsText.includes("Linked assets") &&
    findingsPanelText.includes("Network Audit Findings") &&
    chokePanelText.includes("Top Choke Points") &&
    linksPanelText.includes("Links & Rules") &&
    Boolean(firstFindingTitleAttr) &&
    (firstFindingClass || "").includes("line-clamp-2"),
  report.ui.insights,
);
const clusterNames = defaultMetrics.nodes.filter((node) => node.isCluster).map((node) => node.name);
const zoomPercent = Number.parseInt(defaultMetrics.zoom, 10) || 0;
check(
  "ui_network_mode_elk_ready",
  defaultMetrics.engine === "elk" &&
    defaultMetrics.elkMs > 0 &&
    defaultMetrics.elkBundles === String(defaultMetrics.edgeCount) &&
    defaultMetrics.nodeCount > 0 &&
    defaultMetrics.edgeCount > 0 &&
    defaultMetrics.clusterCount > 0 &&
    defaultMetrics.nodeCount < EXPECTED.nodes_total &&
    defaultMetrics.pathsTotal === EXPECTED.attack_paths &&
    defaultMetrics.exploitedPaths === defaultMetrics.pathsTotal &&
    defaultMetrics.blockedPaths === 0 &&
    defaultMetrics.detectedPaths === 0 &&
    clusterNames.some((name) => name.includes("Access Switches") || name.includes("TRUNK_LINK")) &&
    zoomPercent >= 25 &&
    zoomPercent <= 100,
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
check("ui_elk_geometry_clean", geometryClean(defaultMetrics), geometrySummary(defaultMetrics));

// --- Node badges zoom screenshot ---
for (let i = 0; i < 3; i += 1) await page.getByTestId("network-zoom-in").click();
await page.waitForTimeout(300);
await page.screenshot({ path: path.join(SHOTS, "m7-net-node-badges-zoom.png") });
report.screenshots.push("m7-net-node-badges-zoom.png");
report.ui.badge_zoom = {
  zoom: (await page.getByTestId("network-zoom-value").innerText()).trim(),
  badge_nodes: defaultMetrics.nodes.filter((node) => node.badgeCount > 0).length,
  max_badges: Math.max(...defaultMetrics.nodes.map((node) => node.badgeCount), 0),
};
await page.getByTestId("network-zoom-fit").click();
await page.waitForTimeout(300);

// --- Click-to-pin + Esc ---
const pinTarget =
  defaultMetrics.nodes.find((node) => !node.isCluster && node.key === "wan-edge") ||
  defaultMetrics.nodes.find((node) => !node.isCluster && defaultMetrics.edges.some((edge) => edge.source === node.key || edge.target === node.key)) ||
  defaultMetrics.nodes.find((node) => !node.isCluster);
const pinNode = page.getByTestId(`network-node-${pinTarget.key}`);
await pinNode.click();
await page.waitForFunction(
  (key) => document.querySelector('[data-testid="network-graph-canvas"]')?.getAttribute("data-pinned-node") === key,
  pinTarget.key,
  { timeout: 30000 },
);
await page.waitForTimeout(350);
const pinnedMetrics = await measureNetworkGraph();
const pinnedEdges = pinnedMetrics.edges.filter((edge) => edge.source === pinTarget.key || edge.target === pinTarget.key);
const nonPinnedEdges = pinnedMetrics.edges.filter((edge) => edge.source !== pinTarget.key && edge.target !== pinTarget.key);
const pinnedNodes = pinnedMetrics.nodes.filter((node) => node.key !== pinTarget.key && !pinnedEdges.some((edge) => edge.source === node.key || edge.target === node.key));
await page.screenshot({ path: path.join(SHOTS, "m7-net-pinned.png") });
report.screenshots.push("m7-net-pinned.png");
report.ui.pinned = {
  target: pinTarget.key,
  pinned_node: pinnedMetrics.pinnedNode,
  incident_edges: pinnedEdges.length,
  incident_opacity_ok: pinnedEdges.every((edge) => edge.opacity === 1),
  non_incident_edges: nonPinnedEdges.length,
  non_incident_opacity_ok: nonPinnedEdges.every((edge) => edge.opacity === 0.14),
  dimmed_nodes: pinnedNodes.length,
  dimmed_nodes_ok: pinnedNodes.every((node) => node.opacity === 0.14),
};
check(
  "ui_click_to_pin_incident_only_and_esc",
  pinnedMetrics.pinnedNode === pinTarget.key &&
    pinnedEdges.length > 0 &&
    pinnedEdges.every((edge) => edge.opacity === 1) &&
    nonPinnedEdges.length > 0 &&
    nonPinnedEdges.every((edge) => edge.opacity === 0.14) &&
    pinnedNodes.length > 0 &&
    pinnedNodes.every((node) => node.opacity === 0.14),
  report.ui.pinned,
);
await page.keyboard.press("Escape");
await page.waitForFunction(
  () => document.querySelector('[data-testid="network-graph-canvas"]')?.getAttribute("data-pinned-node") === "",
  null,
  { timeout: 30000 },
);
await page.waitForTimeout(300);
const unpinnedMetrics = await measureNetworkGraph();
check(
  "ui_escape_clears_pin",
  unpinnedMetrics.pinnedNode === "" &&
    unpinnedMetrics.edges.every((edge) => edge.opacity === 1) &&
    unpinnedMetrics.nodes.every((node) => node.opacity === 1),
  {
    pinned_node: unpinnedMetrics.pinnedNode,
    edges_opacity_ok: unpinnedMetrics.edges.every((edge) => edge.opacity === 1),
    nodes_opacity_ok: unpinnedMetrics.nodes.every((node) => node.opacity === 1),
  },
);

// --- Cluster collapse / expand ---
const clusterButton = page.locator('button[data-testid^="network-cluster-"]').first();
const clusterTestId = await clusterButton.getAttribute("data-testid");
const clusterName = await clusterButton.getAttribute("data-node-name");
const clusterCountBefore = defaultMetrics.clusterCount;
const nodeCountBefore = defaultMetrics.nodeCount;
await clusterButton.click();
await page.waitForFunction(
  (before) => Number(document.querySelector('[data-testid="network-graph-canvas"]')?.getAttribute("data-node-count") || 0) > before,
  nodeCountBefore,
  { timeout: 30000 },
);
await waitForNetworkElk();
const expandedMetrics = await measureNetworkGraph();
await page.screenshot({ path: path.join(SHOTS, "m7-net-cluster-expanded.png") });
report.screenshots.push("m7-net-cluster-expanded.png");
report.ui.cluster = {
  cluster_testid: clusterTestId,
  cluster_name: clusterName,
  cluster_count_before: clusterCountBefore,
  node_count_before: nodeCountBefore,
  node_count_expanded: expandedMetrics.nodeCount,
  cluster_count_expanded: expandedMetrics.clusterCount,
  expanded_geometry_clean: geometryClean(expandedMetrics),
};
check(
  "ui_cluster_collapse_expand",
  expandedMetrics.nodeCount > nodeCountBefore &&
    expandedMetrics.clusterCount < clusterCountBefore &&
    expandedMetrics.engine === "elk" &&
    expandedMetrics.elkMs > 0 &&
    report.ui.cluster.expanded_geometry_clean,
  report.ui.cluster,
);
check(
  "ui_clipped_nodes_viewport",
  defaultMetrics.clippedNodesViewport.length === 0 && expandedMetrics.clippedNodesViewport.length === 0,
  {
    default: defaultMetrics.clippedNodesViewport,
    clusterExpanded: expandedMetrics.clippedNodesViewport,
  },
);
check(
  "ui_label_label_overlap",
  defaultMetrics.labelLabelOverlap.length === 0 && expandedMetrics.labelLabelOverlap.length === 0,
  {
    default: defaultMetrics.labelLabelOverlap,
    clusterExpanded: expandedMetrics.labelLabelOverlap,
  },
);
const collapseResponse = page
  .waitForFunction(
    (before) => Number(document.querySelector('[data-testid="network-graph-canvas"]')?.getAttribute("data-node-count") || 0) === before,
    nodeCountBefore,
    { timeout: 30000 },
  )
  .catch(() => null);
await page.getByTestId("network-collapse-clusters").click();
await collapseResponse;
await waitForNetworkElk();
const collapsedMetrics = await measureNetworkGraph();
check(
  "ui_cluster_collapse_restores_default",
  collapsedMetrics.nodeCount === nodeCountBefore &&
    collapsedMetrics.clusterCount === clusterCountBefore &&
    collapsedMetrics.engine === "elk",
  {
    node_count: collapsedMetrics.nodeCount,
    cluster_count: collapsedMetrics.clusterCount,
    expected_node_count: nodeCountBefore,
    expected_cluster_count: clusterCountBefore,
  },
);

// --- What-if UI controls (all 7) + screenshot ---
const uiControlResults = {};
for (const control of NETWORK_CONTROLS) {
  const responsePromise = page.waitForResponse(
    (r) => r.url().endsWith(`/projects/${uiPid}/network/simulate`) && r.request().method() === "POST",
    { timeout: 60000 },
  );
  await page.getByTestId(`network-control-${control}`).check();
  const response = await responsePromise;
  const data = await response.json().catch(() => null);
  await page.waitForFunction(
    (key) => {
      const canvas = document.querySelector('[data-testid="network-graph-canvas"]');
      return canvas && (canvas.getAttribute("data-controls-active") || "").split(",").includes(key);
    },
    control,
    { timeout: 60000 },
  );
  await page.waitForTimeout(250);
  const metrics = await measureNetworkGraph();
  uiControlResults[control] = {
    status: response.status(),
    summary: data?.summary || null,
    controls_active: metrics.controlsActive,
    blocked_paths: metrics.blockedPaths,
    detected_paths: metrics.detectedPaths,
    exploited_paths: metrics.exploitedPaths,
  };
  if (control === "BLOCK_ANY_ANY_RULES") {
    await page.screenshot({ path: path.join(SHOTS, "m7-net-whatif-blocked.png") });
    report.screenshots.push("m7-net-whatif-blocked.png");
  }
  const resetPromise = page.waitForResponse(
    (r) => r.url().endsWith(`/projects/${uiPid}/network/simulate`) && r.request().method() === "POST",
    { timeout: 60000 },
  );
  await page.getByTestId("network-controls-reset").click();
  await resetPromise;
  await page.waitForFunction(
    () => {
      const canvas = document.querySelector('[data-testid="network-graph-canvas"]');
      return canvas && canvas.getAttribute("data-controls-active") === "" && Number(canvas.getAttribute("data-blocked-paths") || 0) === 0 && Number(canvas.getAttribute("data-detected-paths") || 0) === 0;
    },
    null,
    { timeout: 60000 },
  );
}
report.ui.whatif = uiControlResults;
const uiWhatIfPass = NETWORK_CONTROLS.every((control) => {
  const result = uiControlResults[control];
  if (!result || result.status !== 200) return false;
  if (control === "NETFLOW_SIEM") {
    return (
      result.summary?.blocked === 0 &&
      result.summary?.detected === result.summary?.paths_total &&
      result.summary?.exploited === result.summary?.paths_total &&
      result.detected_paths === result.summary?.paths_total &&
      result.blocked_paths === 0
    );
  }
  return (
    result.summary?.blocked === EXPECTED.control_blocked[control] &&
    result.blocked_paths === EXPECTED.control_blocked[control] &&
    result.summary?.detected === 0
  );
});
check("ui_whatif_all_7_controls", uiWhatIfPass, uiControlResults);

// --- API control flip matrix + DB immutability ---
const controlMatrix = {};
const baselinePathsTotal = baselineSim.data.summary.paths_total;
for (const control of NETWORK_CONTROLS) {
  const sim = await api(token, "POST", `/projects/${uiPid}/network/simulate`, { what_if_overrides: { [control]: true } });
  const data = sim.data;
  const summary = data?.summary || {};
  const paths = data?.paths || [];
  let pass = sim.status === 200 && data?.controls?.[control] === true && summary.paths_total === baselinePathsTotal;
  if (control === "NETFLOW_SIEM") {
    pass =
      pass &&
      summary.blocked === 0 &&
      summary.detected === summary.paths_total &&
      summary.exploited === summary.paths_total &&
      paths.every((p) => p.status === "EXPLOITED" && p.detection_status === "DETECTED" && p.alerted === true && p.blocked_by.length === 0) &&
      paths.every((p) => p.steps.every((s) => s.status === "EXPLOITED" && s.detected_by.includes("NETFLOW_SIEM")));
  } else {
    pass =
      pass &&
      summary.blocked === EXPECTED.control_blocked[control] &&
      summary.exploited + summary.blocked === summary.paths_total &&
      summary.detected === 0 &&
      (summary.blocked_by_control?.[control] || 0) > 0 &&
      paths.some((p) => p.status === "BLOCKED" && p.blocked_by.includes(control)) &&
      paths.every((p) => {
        if (p.status !== "BLOCKED") return p.blocked_at_step === null && p.steps.every((s) => s.status === "EXPLOITED");
        if (p.blocked_at_step === null) return false;
        return p.steps.every((s) => {
          if (s.index < p.blocked_at_step) return s.status === "EXPLOITED";
          if (s.index === p.blocked_at_step) return s.status === "BLOCKED" && s.blocked_by.length > 0;
          return s.status === "NOT_REACHED";
        });
      });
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
const unknownControl = await api(token, "POST", `/projects/${uiPid}/network/simulate`, { what_if_overrides: { NOT_A_CONTROL: true } });
const unknownEntry = await api(token, "POST", `/projects/${uiPid}/network/simulate`, { entry_keys: ["not-a-real-node"] });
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
const blindIngest = await ingestFiles(token, blindPid, BLIND_EXTRACT, BLIND_FILE_NAMES);
const blindSummaryDefault = await api(token, "GET", `/projects/${blindPid}/network/summary`);
const blindSummaryGraph = await api(token, "GET", `/projects/${blindPid}/network/summary?include_graph=true`);
const blindBaselineSim = await api(token, "POST", `/projects/${blindPid}/network/simulate`, {});
const blindDbHashBefore = dbHash(blindPid);
const normalCanonical = canonicalSummary(summaryDefault.data);
const blindCanonical = canonicalSummary(blindSummaryDefault.data);
const normalSimCanonical = canonicalSimulation(baselineSim.data);
const blindSimCanonical = canonicalSimulation(blindBaselineSim.data);
const blindControlMatrix = {};
for (const control of NETWORK_CONTROLS) {
  const sim = await api(token, "POST", `/projects/${blindPid}/network/simulate`, { what_if_overrides: { [control]: true } });
  blindControlMatrix[control] = sim.data?.summary || null;
}
const blindDbHashAfter = dbHash(blindPid);
const originalHosts = new Set(manifest.identifiers?.hosts || []);
const originalIps = new Set(manifest.identifiers?.ips || []);
const originalRules = new Set(manifest.identifiers?.rules || []);
const originalVlans = new Set(manifest.identifiers?.vlans || []);
const blindEntries = readZipEntries(path.join(BLIND_DIR, "enterprise_bundle.zip"));
const blindText = Object.values(blindEntries).join("\n");
const leakedHosts = [...originalHosts].filter((value) => blindText.includes(value));
const leakedIps = [...originalIps].filter((value) => blindText.includes(value));
const leakedRules = [...originalRules].filter((value) => blindText.includes(value));
const blindVlanIds = new Set();
for (const match of blindText.matchAll(/vlan_id:\s*(\d+)/g)) blindVlanIds.add(match[1]);
for (const match of blindText.matchAll(/\bVLAN\s+(\d+)\b/gi)) blindVlanIds.add(match[1]);
const leakedVlans = [...originalVlans].filter((value) => blindVlanIds.has(value));
const blindGraphNodes = blindSummaryGraph.data?.graph?.nodes || [];
const blindGraphLeaks = blindGraphNodes.filter(
  (node) =>
    originalHosts.has(node.name) ||
    originalIps.has(node.cidr || "") ||
    (node.vlan_id !== null && node.vlan_id !== undefined && originalVlans.has(String(node.vlan_id))),
);
const controlMatrixEqual = NETWORK_CONTROLS.every(
  (control) => JSON.stringify(controlMatrix[control]?.summary || null) === JSON.stringify(blindControlMatrix[control] || null),
);
report.blind_rename = {
  ingest: {
    status: blindIngest.status,
    files: blindIngest.data?.files,
    nodes: blindIngest.data?.nodes,
    links: blindIngest.data?.links,
    entry_points: blindIngest.data?.entry_points,
    crown_jewels: blindIngest.data?.crown_jewels,
    secret_fields: blindIngest.data?.secret_fields,
  },
  manifest: {
    blind_rename: blindManifest.blind_rename,
    blind_rename_seed: blindManifest.blind_rename_seed,
    blind_rename_summary: blindManifest.blind_rename_summary,
  },
  summary_equal: JSON.stringify(normalCanonical) === JSON.stringify(blindCanonical),
  simulation_equal: JSON.stringify(normalSimCanonical) === JSON.stringify(blindSimCanonical),
  control_matrix_equal: controlMatrixEqual,
  leaked_hosts: leakedHosts,
  leaked_ips: leakedIps,
  leaked_rules: leakedRules,
  leaked_vlans: leakedVlans,
  blind_graph_leaks: blindGraphLeaks.map((node) => node.node_key),
  normal_summary: normalCanonical,
  blind_summary: blindCanonical,
  normal_simulation_summary: baselineSim.data.summary,
  blind_simulation_summary: blindBaselineSim.data.summary,
};
check(
  "blind_rename_ingest_and_structural_equivalence",
  blindIngest.status === 200 &&
    blindIngest.data?.nodes?.total === EXPECTED.nodes_total &&
    blindIngest.data?.links?.total === EXPECTED.links_total &&
    blindIngest.data?.entry_points === EXPECTED.entry_points &&
    blindIngest.data?.crown_jewels === EXPECTED.crown_jewels &&
    blindManifest.blind_rename === true &&
    JSON.stringify(normalCanonical) === JSON.stringify(blindCanonical) &&
    JSON.stringify(normalSimCanonical) === JSON.stringify(blindSimCanonical) &&
    controlMatrixEqual &&
    leakedHosts.length === 0 &&
    leakedIps.length === 0 &&
    leakedRules.length === 0 &&
    leakedVlans.length === 0 &&
    blindGraphLeaks.length === 0 &&
    blindDbHashBefore.hash === blindDbHashAfter.hash,
  {
    ingest_status: blindIngest.status,
    nodes: blindIngest.data?.nodes,
    links: blindIngest.data?.links,
    summary_equal: JSON.stringify(normalCanonical) === JSON.stringify(blindCanonical),
    simulation_equal: JSON.stringify(normalSimCanonical) === JSON.stringify(blindSimCanonical),
    control_matrix_equal: controlMatrixEqual,
    leaked_hosts: leakedHosts,
    leaked_ips: leakedIps,
    leaked_rules: leakedRules,
    leaked_vlans: leakedVlans,
    blind_graph_leaks: blindGraphLeaks.map((node) => node.node_key),
    blind_db_unchanged: blindDbHashBefore.hash === blindDbHashAfter.hash,
  },
);

// --- Cisco Batfish parser / scale coverage ---
const ciscoIngest = await ingestZip(token, ciscoPid, path.join(DATA_DIR, "cisco_batfish.zip"));
const ciscoSummary = await api(token, "GET", `/projects/${ciscoPid}/network/summary`);
const ciscoSim = await api(token, "POST", `/projects/${ciscoPid}/network/simulate`, {});
report.cisco_parser = {
  ingest: {
    status: ciscoIngest.status,
    files: ciscoIngest.data?.files,
    records: ciscoIngest.data?.records,
    formats: ciscoIngest.data?.formats,
    nodes: ciscoIngest.data?.nodes,
    links: ciscoIngest.data?.links,
    skipped_links: ciscoIngest.data?.skipped_links,
    secret_fields: ciscoIngest.data?.secret_fields,
    entry_points: ciscoIngest.data?.entry_points,
    crown_jewels: ciscoIngest.data?.crown_jewels,
    by_vendor: ciscoIngest.data?.by_vendor,
    by_type: ciscoIngest.data?.by_type,
    by_zone_tier: ciscoIngest.data?.by_zone_tier,
  },
  summary: ciscoSummary.data,
  simulation_summary: ciscoSim.data?.summary,
};
check(
  "cisco_batfish_parser_scale",
  ciscoIngest.status === 200 &&
    ciscoIngest.data?.files === EXPECTED.cisco.files &&
    ciscoIngest.data?.records === EXPECTED.cisco.records &&
    sameCounts(ciscoIngest.data?.formats, EXPECTED.cisco.formats) &&
    ciscoIngest.data?.nodes?.total === EXPECTED.cisco.nodes_total &&
    ciscoIngest.data?.links?.total === EXPECTED.cisco.links_total &&
    ciscoIngest.data?.skipped_links === EXPECTED.cisco.skipped_links &&
    ciscoIngest.data?.secret_fields === EXPECTED.cisco.secret_fields &&
    ciscoIngest.data?.entry_points === EXPECTED.cisco.entry_points &&
    ciscoIngest.data?.crown_jewels === EXPECTED.cisco.crown_jewels &&
    sameCounts(ciscoIngest.data?.by_vendor, EXPECTED.cisco.by_vendor) &&
    sameCounts(ciscoIngest.data?.by_type, EXPECTED.cisco.by_type) &&
    sameCounts(ciscoIngest.data?.by_zone_tier, EXPECTED.cisco.by_zone_tier) &&
    ciscoSummary.status === 200 &&
    ciscoSummary.data?.audit_findings?.total === EXPECTED.cisco.audit_total &&
    Object.entries(EXPECTED.cisco.audit_by_rule).every(([rule, count]) => ciscoSummary.data?.audit_findings?.by_rule?.[rule] === count) &&
    ciscoSummary.data?.attack_paths?.total === EXPECTED.cisco.attack_paths &&
    ciscoSummary.data?.attack_paths?.shortest_length === EXPECTED.cisco.shortest_length &&
    ciscoSim.status === 200 &&
    ciscoSim.data?.summary?.paths_total === EXPECTED.cisco.attack_paths &&
    ciscoSim.data?.summary?.exploited === EXPECTED.cisco.attack_paths &&
    ciscoSim.data?.summary?.blocked === 0 &&
    ciscoSim.data?.summary?.detected === 0,
  report.cisco_parser.ingest,
);

// --- Cisco blind parser structural equivalence (choke-point tie-breaks may vary) ---
const ciscoBlindIngest = await ingestZip(token, ciscoBlindPid, path.join(BLIND_DIR, "cisco_batfish.zip"));
const ciscoBlindSummary = await api(token, "GET", `/projects/${ciscoBlindPid}/network/summary`);
const ciscoBlindSim = await api(token, "POST", `/projects/${ciscoBlindPid}/network/simulate`, {});
const ciscoBlindText = Object.values(readZipEntries(path.join(BLIND_DIR, "cisco_batfish.zip"))).join("\n");
const ciscoLeakedHosts = [...originalHosts].filter((value) => ciscoBlindText.includes(value));
const ciscoLeakedIps = [...originalIps].filter((value) => ciscoBlindText.includes(value));
const ciscoSummaryEqual =
  JSON.stringify(canonicalSummary(ciscoSummary.data, { includeChokePoints: false })) ===
  JSON.stringify(canonicalSummary(ciscoBlindSummary.data, { includeChokePoints: false }));
const ciscoSimEqual =
  JSON.stringify(canonicalSimulation(ciscoSim.data, { includeChokePoints: false })) ===
  JSON.stringify(canonicalSimulation(ciscoBlindSim.data, { includeChokePoints: false }));
const ciscoControlMatrix = {};
const ciscoBlindControlMatrix = {};
for (const control of NETWORK_CONTROLS) {
  const normal = await api(token, "POST", `/projects/${ciscoPid}/network/simulate`, { what_if_overrides: { [control]: true } });
  const blind = await api(token, "POST", `/projects/${ciscoBlindPid}/network/simulate`, { what_if_overrides: { [control]: true } });
  ciscoControlMatrix[control] = normal.data?.summary || null;
  ciscoBlindControlMatrix[control] = blind.data?.summary || null;
}
const ciscoControlEqual = NETWORK_CONTROLS.every(
  (control) => JSON.stringify(ciscoControlMatrix[control]) === JSON.stringify(ciscoBlindControlMatrix[control]),
);
report.cisco_blind = {
  ingest: {
    status: ciscoBlindIngest.status,
    files: ciscoBlindIngest.data?.files,
    nodes: ciscoBlindIngest.data?.nodes,
    links: ciscoBlindIngest.data?.links,
    secret_fields: ciscoBlindIngest.data?.secret_fields,
  },
  summary_equal: ciscoSummaryEqual,
  simulation_equal: ciscoSimEqual,
  control_matrix_equal: ciscoControlEqual,
  leaked_hosts: ciscoLeakedHosts,
  leaked_ips: ciscoLeakedIps,
  normal_summary: canonicalSummary(ciscoSummary.data, { includeChokePoints: false }),
  blind_summary: canonicalSummary(ciscoBlindSummary.data, { includeChokePoints: false }),
};
check(
  "cisco_blind_parser_structural_equivalence",
  ciscoBlindIngest.status === 200 &&
    ciscoBlindIngest.data?.nodes?.total === EXPECTED.cisco.nodes_total &&
    ciscoBlindIngest.data?.links?.total === EXPECTED.cisco.links_total &&
    ciscoBlindIngest.data?.secret_fields === EXPECTED.cisco.secret_fields &&
    ciscoSummaryEqual &&
    ciscoSimEqual &&
    ciscoControlEqual &&
    ciscoLeakedHosts.length === 0 &&
    ciscoLeakedIps.length === 0,
  {
    ingest_status: ciscoBlindIngest.status,
    nodes: ciscoBlindIngest.data?.nodes,
    links: ciscoBlindIngest.data?.links,
    summary_equal: ciscoSummaryEqual,
    simulation_equal: ciscoSimEqual,
    control_matrix_equal: ciscoControlEqual,
    leaked_hosts: ciscoLeakedHosts,
    leaked_ips: ciscoLeakedIps,
  },
);

// --- Anti-hardcode scan ---
report.anti_hardcode = runAntiHardcodeScan();
check("anti_hardcode_zero_violations", report.anti_hardcode.passed && report.anti_hardcode.violation_count === 0, {
  files_scanned: report.anti_hardcode.files_scanned,
  violation_count: report.anti_hardcode.violation_count,
  scope: report.anti_hardcode.scope,
});

// --- Screenshot validation ---
const screenshotChecks = {};
for (const name of [
  "m7-net-overview.png",
  "m7-net-node-badges-zoom.png",
  "m7-net-whatif-blocked.png",
  "m7-net-pinned.png",
  "m7-net-cluster-expanded.png",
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
const cleanup = cleanupProjects([uiPid, blindPid, ciscoPid, ciscoBlindPid]);
const uiAfter = await api(token, "GET", `/projects/${uiPid}`);
const blindAfter = await api(token, "GET", `/projects/${blindPid}`);
const ciscoAfter = await api(token, "GET", `/projects/${ciscoPid}`);
const ciscoBlindAfter = await api(token, "GET", `/projects/${ciscoBlindPid}`);
const cleanupCounts = pyJson(
  "import json,sys; sys.path.insert(0,'benchmarks/scripts'); import sac_api; c=sac_api.db_connect(); cur=c.cursor(); out={}; cur.execute('SELECT count(*) FROM net_nodes WHERE project_id = ANY(%s::uuid[])', (sys.argv[1:],)); out['net_nodes']=cur.fetchone()[0]; cur.execute('SELECT count(*) FROM net_links WHERE project_id = ANY(%s::uuid[])', (sys.argv[1:],)); out['net_links']=cur.fetchone()[0]; cur.execute('SELECT count(*) FROM projects WHERE project_id = ANY(%s::uuid[])', (sys.argv[1:],)); out['projects']=cur.fetchone()[0]; c.close(); print(json.dumps(out))",
  [uiPid, blindPid, ciscoPid, ciscoBlindPid],
);
report.cleanup = {
  cleanup,
  ui_after_status: uiAfter.status,
  blind_after_status: blindAfter.status,
  cisco_after_status: ciscoAfter.status,
  cisco_blind_after_status: ciscoBlindAfter.status,
  remaining_rows: cleanupCounts,
};
check(
  "cleanup_temp_projects",
  uiAfter.status === 404 &&
    blindAfter.status === 404 &&
    ciscoAfter.status === 404 &&
    ciscoBlindAfter.status === 404 &&
    cleanupCounts.net_nodes === 0 &&
    cleanupCounts.net_links === 0 &&
    cleanupCounts.projects === 0,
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
