import crypto from "node:crypto";
import { execSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(process.env.PW_REQUIRE_BASE || "/tmp/pw/node_modules/");
const { chromium } = require("playwright");

const BASE = "http://localhost:18080";
const API = BASE + "/api/v1";
const MOCK = "http://127.0.0.1:18090";
const PASSWORD = "Demo@12345";
const SHOTS = "/tmp/verify_3";
fs.mkdirSync(SHOTS, { recursive: true });

const report = {
  steps: [],
  checks: {},
  consoleErrors: [],
  pageErrors: [],
  cspViolations: [],
  externalRequests: [],
  failedRequests: [],
  badResponses: [],
};

function step(name, detail) {
  report.steps.push({ name, detail });
  console.log("STEP", name, detail ? JSON.stringify(detail) : "");
}

function check(name, value, detail) {
  report.checks[name] = { ok: Boolean(value), detail };
  console.log(value ? "PASS" : "FAIL", name, detail ?? "");
  if (!value) process.exitCode = 1;
}

function attachMonitors(page, role) {
  page.on("console", (msg) => {
    if (msg.type() === "error") report.consoleErrors.push({ role, text: msg.text(), location: msg.location() });
  });
  page.on("pageerror", (err) => report.pageErrors.push({ role, text: err.message }));
  page.on("request", (req) => {
    try {
      const u = new URL(req.url());
      if (!["localhost", "127.0.0.1"].includes(u.hostname)) report.externalRequests.push({ role, url: req.url() });
    } catch {
      // ignore
    }
  });
  page.on("requestfailed", (req) => report.failedRequests.push({ role, url: req.url(), failure: req.failure()?.errorText }));
  page.on("response", (res) => {
    if (res.status() >= 400) report.badResponses.push({ role, url: res.url(), status: res.status() });
  });
}

async function collectCsp(page, role) {
  for (const frame of page.frames()) {
    try {
      const violations = await frame.evaluate(() => window.__cspViolations || []);
      for (const v of violations) report.cspViolations.push({ role, ...v });
    } catch {
      // frame detached
    }
  }
}

async function loginAs(browser, username) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
  await context.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener("securitypolicyviolation", (event) => {
      window.__cspViolations.push({
        blockedURI: event.blockedURI,
        violatedDirective: event.violatedDirective,
        sourceFile: event.sourceFile,
        lineNumber: event.lineNumber,
      });
    });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(60000);
  page.setDefaultNavigationTimeout(90000);
  attachMonitors(page, username);
  await page.goto(BASE + "/", { waitUntil: "domcontentloaded" });
  await page.getByRole("button", { name: "Đăng nhập bằng Keycloak" }).click();
  await page.waitForURL(/\/realms\/sac-tm\/protocol\/openid-connect\/auth/, { timeout: 150000 });
  await page.fill("#username", username);
  await page.fill("#password", PASSWORD);
  await page.click("#kc-login");
  await page.waitForURL((url) => url.origin === BASE && !url.pathname.startsWith("/realms"), { timeout: 150000 });
  await page.waitForSelector('[data-testid="user-menu-button"]', { timeout: 150000 });
  const me = await page.evaluate(async () => {
    const tokens = JSON.parse(sessionStorage.getItem("vaa.auth.tokens") || "null");
    const res = await fetch("/api/v1/auth/me", { headers: { Authorization: "Bearer " + tokens.access_token } });
    return res.json();
  });
  return { context, page, me };
}

async function closeSession(session, role) {
  await collectCsp(session.page, role);
  await session.context.close();
}

async function pageToken(page) {
  return page.evaluate(() => JSON.parse(sessionStorage.getItem("vaa.auth.tokens") || "null").access_token);
}

async function api(token, method, apiPath, body) {
  const headers = { Authorization: "Bearer " + token };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(API + apiPath, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  const contentType = res.headers.get("content-type") || "";
  let data = null;
  if (contentType.includes("application/json")) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  } else {
    data = Buffer.from(await res.arrayBuffer());
  }
  return { status: res.status, data, contentType, disposition: res.headers.get("content-disposition") || "" };
}

async function mockReset() {
  await fetch(MOCK + "/reset", { method: "POST" });
}

async function mockLast() {
  const res = await fetch(MOCK + "/last");
  return res.json();
}

function fingerprintFor(pid, title, rule = "R1") {
  return crypto.createHash("sha256").update(`${pid}|${title}|${rule}`).digest("hex");
}

function isoDate(offsetDays) {
  return new Date(Date.now() + offsetDays * 86400000).toISOString().slice(0, 10);
}

async function waitForDataRows(page, timeout = 30000) {
  await page.waitForFunction(
    () => {
      const rows = Array.from(document.querySelectorAll("table tbody tr"));
      if (rows.length === 0) return false;
      const first = rows[0].innerText || "";
      if (first.includes("Đang tải")) return false;
      if (rows.length === 1 && (first.includes("Chưa có") || first.includes("Không có") || first.includes("Không còn"))) return false;
      return true;
    },
    null,
    { timeout },
  );
}

async function readFindingsTable(page) {
  return page.evaluate(() => {
    const table = document.querySelector("table");
    const headers = Array.from(table?.querySelectorAll("thead th") || []).map((th) => (th.textContent || "").trim());
    const rows = Array.from(table?.querySelectorAll("tbody tr") || []).map((tr) => {
      const cells = Array.from(tr.querySelectorAll("td"));
      return {
        text: (tr.innerText || "").trim(),
        cells: cells.map((td) => ({
          text: (td.innerText || "").trim(),
          cls: td.className,
          whiteSpace: getComputedStyle(td).whiteSpace,
          verticalAlign: getComputedStyle(td).verticalAlign,
          height: Math.round(td.getBoundingClientRect().height),
          scrollWidth: td.scrollWidth,
          clientWidth: td.clientWidth,
        })),
      };
    });
    return { headers, rows, tableText: (table?.innerText || "").trim() };
  });
}

async function sidebarState(page) {
  return page.evaluate(() => {
    const el = document.querySelector('[data-testid="sidebar"]');
    const rect = el.getBoundingClientRect();
    return {
      collapsed: el.getAttribute("data-collapsed"),
      width: Math.round(rect.width),
      storage: localStorage.getItem("vaa.sidebar"),
      navText: el.querySelector("nav")?.innerText || "",
      footerText: el.innerText,
    };
  });
}

async function toggleSidebar(page) {
  await page.getByTestId("sidebar-toggle").click();
  await page.waitForTimeout(350);
}

async function checkSidebarToggle(page, role) {
  const expanded = await sidebarState(page);
  await toggleSidebar(page);
  const collapsed = await sidebarState(page);
  await toggleSidebar(page);
  const restored = await sidebarState(page);
  return {
    ok:
      expanded.collapsed === "false" &&
      expanded.width >= 230 &&
      expanded.width <= 250 &&
      collapsed.collapsed === "true" &&
      collapsed.width >= 55 &&
      collapsed.width <= 65 &&
      collapsed.storage === "collapsed" &&
      restored.collapsed === "false" &&
      restored.width >= 230 &&
      restored.width <= 250 &&
      restored.storage === "expanded",
    expanded: { collapsed: expanded.collapsed, width: expanded.width, storage: expanded.storage },
    collapsed: { collapsed: collapsed.collapsed, width: collapsed.width, storage: collapsed.storage },
    restored: { collapsed: restored.collapsed, width: restored.width, storage: restored.storage },
  };
}

async function createProjectViaUi(page, name, aiPolicy) {
  await page.goto(BASE + "/#/projects");
  await page.getByRole("button", { name: "Tạo dự án" }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.locator('[data-testid="project-name-input"]').fill(name);
  if (aiPolicy) await dialog.getByLabel("Chính sách AI").selectOption(aiPolicy);
  await dialog.getByRole("button", { name: "Tạo dự án" }).click();
  await page.waitForURL(/#\/projects\/[0-9a-f-]+\/diagram/, { timeout: 90000 });
  await page.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 90000 });
  return new URL(page.url()).hash.split("/")[2];
}

async function checkDrawioV0NoSpinner(page) {
  await page.waitForSelector('[data-testid="drawio-frame"][data-ready="true"]', { timeout: 150000 });
  await page.waitForTimeout(2500);
  return page.evaluate(() => {
    const iframe = document.querySelector('[data-testid="drawio-frame"] iframe');
    const doc = iframe.contentDocument;
    const win = iframe.contentWindow;
    const els = Array.from(doc.querySelectorAll("*"));
    const loadingText = els
      .filter((el) => el.children.length === 0 && (el.textContent || "").trim() === "Loading...")
      .map((el) => {
        const cs = win.getComputedStyle(el);
        const r = el.getBoundingClientRect();
        return { tag: el.tagName, id: el.id, cls: String(el.className), display: cs.display, visibility: cs.visibility, opacity: cs.opacity, w: r.width, h: r.height };
      });
    const visibleLoading = loadingText.filter(
      (e) => !e.cls.includes("geLiveRegion") && e.display !== "none" && e.visibility !== "hidden" && Number(e.opacity) > 0 && e.w > 4 && e.h > 4,
    );
    const spinnerVisible = els
      .filter((el) => {
        const cls = String(el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className || "");
        if (!/spin/i.test(cls) && !/spin/i.test(el.id || "")) return false;
        const cs = win.getComputedStyle(el);
        const r = el.getBoundingClientRect();
        return cs.display !== "none" && cs.visibility !== "hidden" && Number(cs.opacity) > 0 && r.width > 0 && r.height > 0;
      })
      .map((el) => ({ tag: el.tagName, id: el.id, cls: String(el.className).slice(0, 80) }));
    const container = doc.querySelector(".geDiagramContainer");
    const rect = container ? container.getBoundingClientRect() : null;
    return {
      hasEditorUi: Boolean(win.EditorUi || win.ui || container),
      containerSize: rect ? { w: Math.round(rect.width), h: Math.round(rect.height) } : null,
      visibleLoading,
      spinnerVisible,
    };
  });
}

async function downloadByClick(page, testId, destPath) {
  const [download] = await Promise.all([page.waitForEvent("download", { timeout: 90000 }), page.getByTestId(testId).click()]);
  await download.saveAs(destPath);
  return { filename: download.suggestedFilename(), size: fs.statSync(destPath).size };
}

async function exportFromMenu(page, testId, destPath) {
  await page.getByTestId("kpi-export-menu").click();
  const [download] = await Promise.all([page.waitForEvent("download", { timeout: 90000 }), page.getByTestId(testId).click()]);
  await download.saveAs(destPath);
  return { filename: download.suggestedFilename(), size: fs.statSync(destPath).size };
}

function docxText(docxPath) {
  const script = `import re, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
xml = z.read("word/document.xml").decode("utf-8")
xml = xml.replace("</w:p>", "\\n")
text = re.sub(r"<[^>]+>", "", xml)
print(text)`;
  fs.writeFileSync("/tmp/verify_3_docx_text.py", script);
  return execSync(`python3 /tmp/verify_3_docx_text.py ${JSON.stringify(docxPath)}`, { encoding: "utf-8", maxBuffer: 20 * 1024 * 1024 });
}

function psql(sql) {
  return execSync(
    `docker exec sac-tm-platform-postgres-1 psql -U postgres -d sac_tm -v ON_ERROR_STOP=1 -At -c ${JSON.stringify(sql)}`,
    { encoding: "utf-8" },
  ).trim();
}

const LIVE_DFD_XML = `<mxfile host="app.diagrams.net">
  <diagram id="live-dfd" name="Live DFD">
    <mxGraphModel dx="1200" dy="800" grid="1" gridSize="10">
      <root>
        <mxCell id="0"/>
        <mxCell id="1" parent="0"/>
        <object label="External User" asset_key="ext-user" id="c-ext"><mxCell style="rounded=0;" vertex="1" parent="1"><mxGeometry x="40" y="120" width="120" height="60" as="geometry"/></mxCell></object>
        <object label="Payment Gateway" asset_key="svc-payment-gw" id="c-pay"><mxCell style="rounded=1;" vertex="1" parent="1"><mxGeometry x="260" y="120" width="140" height="60" as="geometry"/></mxCell></object>
        <object label="Core DB" asset_key="db-core" id="c-db"><mxCell style="shape=cylinder3;" vertex="1" parent="1"><mxGeometry x="480" y="120" width="120" height="70" as="geometry"/></mxCell></object>
        <object label="Sidecar" asset_key="svc-sidecar" id="c-side"><mxCell style="rounded=1;" vertex="1" parent="1"><mxGeometry x="260" y="240" width="140" height="60" as="geometry"/></mxCell></object>
        <object label="Webhook HTTPS" flow_key="ext-user->svc-payment-gw:https-webhook" id="e-1"><mxCell edge="1" parent="1" source="c-ext" target="c-pay"><mxGeometry relative="1" as="geometry"/></mxCell></object>
        <object label="SQL TLS" flow_key="svc-payment-gw->db-core:postgres-tls" id="e-2"><mxCell edge="1" parent="1" source="c-pay" target="c-db"><mxGeometry relative="1" as="geometry"/></mxCell></object>
      </root>
    </mxGraphModel>
  </diagram>
</mxfile>`;

const CHROME_PATH = process.env.CHROME_PATH || path.join(os.homedir(), ".cache/ms-playwright/chromium-1260/chrome-linux64/chrome");
const browser = await chromium.launch({ headless: true, executablePath: CHROME_PATH, args: ["--no-sandbox"] });
const stamp = Date.now();
const projectName = "M3 Live " + stamp;
const SECRET_NOTES = "SECRET-NOTES-LIVE-XYZ";
const SECRET_EVIDENCE = "RAW-EVIDENCE-LIVE-XYZ";
const APPROVER = "Nguyen Van A — CISO";
const REFERENCE = "BB-2026-001";
const PREVIEW_FORBIDDEN = [SECRET_NOTES, SECRET_EVIDENCE, "pay.internal.example", "svc-payment-gw", "db-core", "ext-user", "waf-edge", "ing-public", "mq-orders", "redis-cache", "sso-keycloak", "nas-storage"];

try {
  await mockReset();

  // ---------- VA_LEAD ----------
  const lead = await loginAs(browser, "va-lead");
  const leadPage = lead.page;
  const leadToken = await pageToken(leadPage);
  const tenantId = lead.me.tenant_id;
  check("va_lead_login", lead.me.role === "VA_LEAD" && lead.me.permissions.approve_risk_acceptance === true && lead.me.permissions.read_audit_log === true, {
    role: lead.me.role,
    permissions: lead.me.permissions,
  });
  const leadNav = await leadPage.locator("nav").innerText();
  const leadNavLower = leadNav.toLowerCase();
  const leadFooter = await leadPage.locator("aside").innerText();
  const leadHeader = await leadPage.locator("header").first().innerText();
  check(
    "va_lead_nav_and_footer",
    ["tổng quan", "đánh giá", "quản trị"].every((label) => leadNavLower.includes(label)) &&
      ["Dự án", "Tổng quan KPI", "Sơ đồ & Đầu vào", "Hàng đợi xử lý", "Findings", "Risk Acceptance", "Cài đặt dự án", "Audit Log"].every((label) =>
        leadNav.includes(label),
      ) &&
      leadFooter.includes(tenantId) &&
      !leadFooter.includes("RBAC 4 vai trò") &&
      !leadFooter.includes("RLS enforced") &&
      leadHeader.includes("VA_LEAD") &&
      leadHeader.includes("va-lead"),
    { nav: leadNav.replace(/\n/g, " | "), footerTail: leadFooter.split("\n").slice(-2).join(" | ") },
  );

  // --- Create project via UI (CLOUD_ZDR) + Draw.io v0 ---
  const pid = await createProjectViaUi(leadPage, projectName, "CLOUD_ZDR");
  step("project_created", { pid, projectName });
  const leadHeaderWithProject = await leadPage.locator("header").first().innerText();
  check("topbar_no_uuid", !leadHeaderWithProject.includes(pid), { header: leadHeaderWithProject.replace(/\n/g, " | ").slice(0, 160) });
  const drawioV0 = await checkDrawioV0NoSpinner(leadPage);
  check(
    "drawio_v0_no_spinner",
    drawioV0.hasEditorUi && drawioV0.visibleLoading.length === 0 && drawioV0.spinnerVisible.length === 0 && drawioV0.containerSize && drawioV0.containerSize.w > 200,
    drawioV0,
  );

  // --- Sidebar expanded <-> collapsed (VA_LEAD) ---
  const leadSidebar = await checkSidebarToggle(leadPage, "va-lead");
  check("sidebar_toggle_va_lead", leadSidebar.ok, leadSidebar);
  await toggleSidebar(leadPage);
  await leadPage.locator('a[aria-label="Tổng quan KPI"]').hover();
  await leadPage.waitForTimeout(300);
  const tooltip = await leadPage.getByTestId("nav-tooltip-kpi").evaluate((el) => ({ text: el.innerText, opacity: getComputedStyle(el).opacity }));
  const collapsedLinkBox = await leadPage.locator('a[aria-label="Tổng quan KPI"]').boundingBox();
  check(
    "sidebar_collapsed_tooltip",
    tooltip.text === "Tổng quan KPI" && tooltip.opacity === "1" && collapsedLinkBox && collapsedLinkBox.width <= 44,
    { tooltip, linkWidth: collapsedLinkBox?.width },
  );
  await toggleSidebar(leadPage);

  // --- Seed assets + flows via API (before diagram lint/save) ---
  const assets = [
    { asset_key: "ext-user", owner_team: "Team-External", zone: "EXTERNAL", selectors: { component_type: "external_user" }, exposure_flags: {} },
    { asset_key: "waf-edge", owner_team: "Team-Infra", zone: "DMZ", selectors: { component_type: "waf_proxy" }, exposure_flags: {} },
    { asset_key: "ing-public", owner_team: "Team-Infra", zone: "DMZ", selectors: { component_type: "ingress_gateway" }, exposure_flags: {} },
    { asset_key: "svc-payment-gw", owner_team: "Team-Payment", zone: "APP", selectors: { component_type: "service_api", fqdn: "pay.internal.example", k8s_workload: "pay-gw" }, exposure_flags: { is_public_ingress: true } },
    { asset_key: "mq-orders", owner_team: "Team-Payment", zone: "APP", selectors: { component_type: "message_queue" }, exposure_flags: {} },
    { asset_key: "redis-cache", owner_team: "Team-Payment", zone: "APP", selectors: { component_type: "cache" }, exposure_flags: {} },
    { asset_key: "sso-keycloak", owner_team: "Team-Platform", zone: "APP", selectors: { component_type: "identity_sso" }, exposure_flags: {} },
    { asset_key: "svc-sidecar", owner_team: "Team-Platform", zone: "APP", selectors: { component_type: "sidecar_worker" }, exposure_flags: {} },
    { asset_key: "db-core", owner_team: "Team-Data", zone: "DATA", selectors: { component_type: "database", fqdn: "db.internal.example" }, exposure_flags: {} },
    { asset_key: "nas-storage", owner_team: "Team-Data", zone: "DATA", selectors: { component_type: "storage_nas" }, exposure_flags: {} },
  ];
  for (const asset of assets) {
    const res = await api(leadToken, "POST", `/projects/${pid}/assets`, asset);
    if (res.status !== 201) throw new Error("asset create failed " + JSON.stringify(res));
  }
  const flows = [
    { flow_key: "ext-user->waf-edge:https-webhook", crosses_trust_boundary: true, data_class: ["PII"], auth_mode: "JWT", op_type: "WRITE", has_object_id_param: true },
    { flow_key: "waf-edge->ing-public:https", crosses_trust_boundary: false, data_class: ["PII"], auth_mode: "MTLS", op_type: "READ_ONLY", has_object_id_param: false },
    { flow_key: "ing-public->svc-payment-gw:https", crosses_trust_boundary: true, data_class: ["PII"], auth_mode: "JWT", op_type: "WRITE", has_object_id_param: true },
    { flow_key: "svc-payment-gw->mq-orders:amqp", crosses_trust_boundary: false, data_class: ["FINANCIAL_TX"], auth_mode: "MTLS", op_type: "WRITE", has_object_id_param: false },
    { flow_key: "mq-orders->db-core:postgres-tls", crosses_trust_boundary: true, data_class: ["FINANCIAL_TX"], auth_mode: "MTLS", op_type: "READ_ONLY", has_object_id_param: false },
    { flow_key: "svc-payment-gw->redis-cache:redis-tls", crosses_trust_boundary: false, data_class: ["INTERNAL"], auth_mode: "MTLS", op_type: "READ_ONLY", has_object_id_param: false },
    { flow_key: "svc-payment-gw->sso-keycloak:oidc", crosses_trust_boundary: false, data_class: ["AUTH_TOKEN"], auth_mode: "OAUTH2", op_type: "READ_ONLY", has_object_id_param: false },
    { flow_key: "svc-payment-gw->svc-sidecar:grpc", crosses_trust_boundary: false, data_class: ["INTERNAL"], auth_mode: "MTLS", op_type: "READ_ONLY", has_object_id_param: false },
    { flow_key: "svc-payment-gw->nas-storage:nfs", crosses_trust_boundary: true, data_class: ["INTERNAL"], auth_mode: "MTLS", op_type: "READ_ONLY", has_object_id_param: false },
  ];
  for (const flow of flows) {
    const res = await api(leadToken, "POST", `/projects/${pid}/flows`, flow);
    if (res.status !== 201) throw new Error("flow create failed " + JSON.stringify(res));
  }
  step("graph_seeded", { assets: assets.length, flows: flows.length });

  // Refresh registry via version popover (no standalone refresh button in canvas-first header)
  await leadPage.getByTestId("version-pill").click();
  await leadPage.getByTestId("version-refresh").click();
  await leadPage.getByTestId("asset-card-svc-payment-gw").waitFor({ timeout: 60000 });

  // --- Diagram Studio: Smart Inspector (Assets/Flows/Ingest) ---
  const diagramHeading = await leadPage.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).innerText();
  const diagramTabs = await leadPage.getByRole("tab").allInnerTexts();
  const zoneGroups = await leadPage
    .locator('[data-testid^="zone-group-"]')
    .evaluateAll((els) => els.map((el) => el.getAttribute("data-testid")).filter((id) => id && !id.includes("toggle")));
  const assetCardText = await leadPage.getByTestId("asset-card-svc-payment-gw").innerText();
  const assetCardFlat = await leadPage.getByTestId("asset-card-svc-payment-gw").evaluate((el) => ({
    borderLeftWidth: getComputedStyle(el).borderLeftWidth,
    style: el.getAttribute("style"),
  }));
  const rawJsonLeak = assetCardText.includes('{"') || assetCardText.includes("k8s_workload");
  await leadPage.getByTestId("inspector-search").fill("payment");
  await leadPage.waitForTimeout(200);
  const searchFiltered =
    (await leadPage.getByTestId("asset-card-svc-payment-gw").count()) === 1 &&
    (await leadPage.getByTestId("asset-card-ext-user").count()) === 0;
  await leadPage.getByTestId("inspector-search").fill("");
  await leadPage.getByTestId("copy-asset-svc-payment-gw").click();
  const copiedAttr = await leadPage.getByTestId("copy-asset-svc-payment-gw").getAttribute("data-copied");
  await leadPage.getByTestId("inspector-tab-flows").click();
  const flowCardText = await leadPage.getByTestId("flow-card-ext-user->waf-edge:https-webhook").innerText();
  const flowVerifyText = await leadPage.getByTestId("flow-verify-ext-user->waf-edge:https-webhook").innerText();
  await leadPage.getByTestId("flow-card-ext-user->waf-edge:https-webhook").click();
  const flowDrawer = leadPage.getByRole("dialog", { name: "Flow · ext-user->waf-edge:https-webhook" });
  await flowDrawer.waitFor({ timeout: 30000 });
  const flowDrawerOk = (await flowDrawer.getByTestId("flow-drawer").count()) === 1;
  await flowDrawer.getByRole("button", { name: "Đóng" }).click();
  await leadPage.waitForTimeout(350);
  await leadPage.getByTestId("inspector-tab-ingest").click();
  const ingestDropzones =
    (await leadPage.getByTestId("k8s-dropzone").count()) === 1 && (await leadPage.getByTestId("va-dropzone").count()) === 1;
  await leadPage.getByTestId("inspector-tab-assets").click();
  check(
    "smart_inspector_assets_flows_ingest",
    diagramHeading.includes("Sơ đồ & Đầu vào") &&
      ["Assets", "Flows", "Nạp K8s / VA"].every((label) => diagramTabs.some((t) => t.includes(label))) &&
      ["zone-group-EXTERNAL", "zone-group-APP", "zone-group-DATA"].every((id) => zoneGroups.includes(id)) &&
      assetCardText.includes("Team-Payment") &&
      assetCardText.includes("Microservice / API") &&
      assetCardText.includes("K8s: pay-gw") &&
      assetCardText.includes("FQDN: pay.internal.example") &&
      !assetCardText.includes("Public Ingress") &&
      assetCardFlat.borderLeftWidth === "0px" &&
      assetCardFlat.style === null &&
      !rawJsonLeak &&
      searchFiltered &&
      copiedAttr === "true" &&
      flowCardText.includes("ext-user → waf-edge") &&
      flowCardText.includes("https-webhook") &&
      flowVerifyText.includes("5 chờ xác minh") &&
      flowDrawerOk &&
      ingestDropzones,
    { diagramTabs, zoneGroups, assetCardText: assetCardText.replace(/\n/g, " | "), assetCardFlat, rawJsonLeak, searchFiltered, copiedAttr, flowVerifyText, flowDrawerOk, ingestDropzones },
  );

  // --- Diagram Studio: draft DFD from Assets/Flows + Lint OK + save v1 ---
  const draftSuggestVisible = (await leadPage.getByTestId("draft-suggest").count()) === 0;
  await leadPage.getByTestId("studio-more-menu").click();
  await leadPage.getByTestId("studio-more-draft").click();
  await leadPage.waitForFunction(
    () => (document.querySelector('[data-testid="lint-badge"]')?.innerText || "").includes("Lint OK · 10 assets, 9 flows"),
    null,
    { timeout: 90000 },
  );
  await leadPage.waitForTimeout(3000);
  const drawioDraft = await leadPage.evaluate(() => {
    const iframe = document.querySelector('[data-testid="drawio-frame"] iframe');
    const doc = iframe.contentDocument;
    const text = doc.body.innerText || "";
    const sidebar = doc.querySelector(".geSidebarContainer");
    const sidebarText = sidebar?.innerText || text;
    const sidebarRect = sidebar?.getBoundingClientRect();
    const sacTitle = Array.from(sidebar?.querySelectorAll(".geTitle") || []).find((el) => (el.textContent || "").includes("SAC Architecture & DFD"));
    const sacContainer = sacTitle?.nextElementSibling;
    const sacItems = Array.from(sacContainer?.querySelectorAll(".geItem") || []);
    const sacRenderedItems = sacItems.length;
    const sacRenderedPositive = sacItems.filter((el) => {
      const rect = el.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    }).length;
    const zoneNames = ["EXTERNAL", "DMZ", "APP", "DATA"];
    const zoneTitlesClean =
      zoneNames.every((zone) => new RegExp(`${zone}\\s*·\\s*\\d+`).test(text)) &&
      !/(EXTERNAL|DMZ|APP|DATA)\s*\d/.test(text);
    const zoneTitleSamples = zoneNames.map((zone) => (text.match(new RegExp(`${zone}[^\\n]{0,10}`)) || [""])[0]);
    const sacRaw = localStorage.getItem("SAC Architecture & DFD") || "";
    let sacTitles = [];
    try {
      const libDoc = new DOMParser().parseFromString(sacRaw, "text/xml");
      sacTitles = JSON.parse(libDoc.documentElement.textContent || "[]").map((entry) => entry.title);
    } catch {
      sacTitles = [];
    }
    const expectedTitles = [
      "External User",
      "Client App",
      "External SaaS",
      "Firewall",
      "WAF / Reverse Proxy",
      "Load Balancer",
      "Ingress / API Gateway",
      "Bastion / VPN",
      "Web App",
      "Service / API",
      "K8s Workload",
      "Sidecar / Worker",
      "VM / Hypervisor",
      "Database",
      "Cache",
      "Message Queue",
      "Storage / NAS",
      "Identity / SSO",
      "Vault / KMS",
      "SIEM / Logging",
      "Trust Boundary (Zone)",
      "Trust Boundary (VPC)",
      "Data Flow (Internal)",
      "Data Flow (Cross-TB)",
      "People / Actor",
    ];
    return {
      sidebarVisible: Boolean(sidebarRect && sidebarRect.width > 100 && sidebarRect.height > 100),
      hasSACLibrary: ["SAC Architecture & DFD", "Kubernetes", "Network 2018", "Cisco 19"].every((label) => sidebarText.includes(label)),
      sacEntries: sacTitles.length,
      hasStencilShapes: expectedTitles.length === 25 && expectedTitles.every((label) => sacTitles.includes(label)),
      hasDraftZones: ["EXTERNAL", "DMZ", "APP", "DATA"].every((zone) => text.includes(zone)),
      hasDraftNodes: ["ext-user", "waf-edge", "ing-public", "svc-payment-gw", "mq-orders", "redis-cache", "sso-keycloak", "svc-sidecar", "db-core", "nas-storage"].every((key) => text.includes(key)),
      hasDraftFlows: text.includes("https-webhook · JWT") && text.includes("postgres-tls · MTLS"),
      sacRenderedItems,
      sacRenderedPositive,
      zoneTitlesClean,
      zoneTitleSamples,
      sidebarSnippet: sidebarText.replace(/\n/g, " | ").slice(0, 420),
    };
  });
  check(
    "drawio_sac_library_rendered",
    drawioDraft.sacRenderedItems === 25 && drawioDraft.sacRenderedPositive === 25,
    { rendered: drawioDraft.sacRenderedItems, positive: drawioDraft.sacRenderedPositive },
  );
  check("drawio_zone_titles_clean", drawioDraft.zoneTitlesClean, { samples: drawioDraft.zoneTitleSamples });
  await leadPage.getByTestId("sidebar-toggle").click();
  await leadPage.waitForTimeout(500);
  await leadPage.getByTestId("inspector-toggle").click();
  await leadPage.waitForTimeout(500);
  const drawioFrame = leadPage.frameLocator('[data-testid="drawio-frame"] iframe');
  await drawioFrame.locator(".geDiagramContainer").click({ position: { x: 100, y: 100 } });
  await leadPage.keyboard.press("Control+Shift+P");
  await leadPage.waitForTimeout(600);
  const zoomInput = drawioFrame.locator(".geZoomInput");
  await zoomInput.click();
  await zoomInput.fill("55%");
  await zoomInput.press("Enter");
  await leadPage.waitForTimeout(800);
  await leadPage.evaluate(() => {
    const iframe = document.querySelector('[data-testid="drawio-frame"] iframe');
    const doc = iframe.contentDocument;
    const container = doc.querySelector(".geDiagramContainer");
    const svg = container.querySelector("svg");
    const root = svg.firstElementChild;
    const groups = Array.from(root.querySelectorAll("g")).filter(
      (g) => (g.getAttribute("transform") || "").includes("scale(") && g.children.length > 10,
    );
    const group = groups[0];
    if (!group) return;
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const child of group.children) {
      const rect = child.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0 || rect.width > 1000 || rect.height > 1000) continue;
      minX = Math.min(minX, rect.left);
      minY = Math.min(minY, rect.top);
      maxX = Math.max(maxX, rect.right);
      maxY = Math.max(maxY, rect.bottom);
    }
    const containerRect = container.getBoundingClientRect();
    container.scrollLeft += (minX + maxX) / 2 - (containerRect.left + containerRect.width / 2);
    container.scrollTop += (minY + maxY) / 2 - (containerRect.top + containerRect.height / 2);
  });
  await leadPage.waitForTimeout(500);
  await leadPage.screenshot({ path: path.join(SHOTS, "01-diagram-studio.png") });
  await drawioFrame.locator(".geDiagramContainer").click({ position: { x: 100, y: 100 } });
  await leadPage.keyboard.press("Control+Shift+P");
  await leadPage.waitForTimeout(400);
  await leadPage.getByTestId("inspector-toggle").click();
  await leadPage.getByTestId("sidebar-toggle").click();
  await leadPage.waitForTimeout(600);
  await leadPage.getByTestId("diagram-save").click();
  await leadPage.getByText("Đã lưu phiên bản", { exact: true }).waitFor({ timeout: 90000 });
  await leadPage.waitForFunction(() => (document.querySelector('[data-testid="version-pill"]')?.innerText || "").includes("v1"), null, { timeout: 30000 });
  const diagramsRes = await api(leadToken, "GET", `/projects/${pid}/diagrams`);
  const diagramDetailRes = await api(leadToken, "GET", `/projects/${pid}/diagrams/${diagramsRes.data[0].diagram_id}`);
  const savedXmlV1 = diagramDetailRes.data.dfd_xml;
  const savedCleanV1 = !savedXmlV1.includes("sacRiskOverlay") && !savedXmlV1.includes("findings");
  const zoneXs = [...savedXmlV1.matchAll(/<mxCell id="zone-[A-Z]+"[^>]*>\s*<mxGeometry[^>]*\bx="(\d+)"/g)].map((match) => Number(match[1]));
  const draftGeometry = {
    externalRect: savedXmlV1.includes("rounded=0"),
    ingress: savedXmlV1.includes("mxgraph.kubernetes.icon2"),
    dataStore: savedXmlV1.includes("cylinder3"),
    sidecar: savedXmlV1.includes("arcSize=12") && savedXmlV1.includes("double=1") && !savedXmlV1.includes("arcSize=50"),
    componentTypeAttr: [
      "external_user",
      "waf_proxy",
      "ingress_gateway",
      "service_api",
      "message_queue",
      "cache",
      "identity_sso",
      "sidecar_worker",
      "database",
      "storage_nas",
    ].every((type) => savedXmlV1.includes(`component_type="${type}"`)),
    neutralZones:
      savedXmlV1.includes("strokeColor=#94a3b8") &&
      !savedXmlV1.includes("strokeColor=#d97706") &&
      !savedXmlV1.includes("strokeColor=#7c3aed"),
    crossFlowBlue: savedXmlV1.includes("strokeColor=#2563eb") && savedXmlV1.includes("strokeWidth=1.75"),
    databaseSpacing: savedXmlV1.includes("spacingTop=0") && savedXmlV1.includes("size=10") && !savedXmlV1.includes("size=14"),
    shapeTypography: savedXmlV1.includes("fontSize=15") && savedXmlV1.includes("align=center") && savedXmlV1.includes("verticalAlign=middle"),
    labelBelow: savedXmlV1.includes("verticalLabelPosition=bottom") && savedXmlV1.includes("verticalAlign=top") && savedXmlV1.includes("spacingTop=2") && savedXmlV1.includes("spacing=0") && savedXmlV1.includes("labelBackgroundColor=none"),
    edgeLabel: savedXmlV1.includes("labelBorderColor=#cbd5e1") && savedXmlV1.includes("fontColor=#334155") && savedXmlV1.includes("rounded=1") && savedXmlV1.includes("spacing=4"),
    zoneGap: zoneXs.length >= 2 && zoneXs.every((x, index) => index === 0 || x - zoneXs[index - 1] >= 320),
    compactLabels: !savedXmlV1.includes("Team-") && !savedXmlV1.includes("Microservice / Backend API") && savedXmlV1.includes("font-size:15px"),
    allAssetKeys: ["ext-user", "waf-edge", "ing-public", "svc-payment-gw", "mq-orders", "redis-cache", "sso-keycloak", "svc-sidecar", "db-core", "nas-storage"].every((key) => savedXmlV1.includes(`asset_key="${key}"`)),
  };
  const savedLintV1 = await api(leadToken, "POST", `/projects/${pid}/diagrams/lint`, { dfd_xml: savedXmlV1 });
  check(
    "diagram_draft_lint_save_clean",
    draftSuggestVisible &&
      drawioDraft.sidebarVisible &&
      drawioDraft.sacEntries === 25 &&
      drawioDraft.hasSACLibrary &&
      drawioDraft.hasStencilShapes &&
      drawioDraft.hasDraftZones &&
      drawioDraft.hasDraftNodes &&
      drawioDraft.hasDraftFlows &&
      Object.values(draftGeometry).every(Boolean) &&
      diagramsRes.status === 200 &&
      diagramsRes.data.length === 1 &&
      diagramsRes.data[0].version === 1 &&
      savedCleanV1 &&
      savedXmlV1.includes('asset_key="svc-payment-gw"') &&
      savedXmlV1.includes("flow_key=") &&
      savedLintV1.status === 200 &&
      savedLintV1.data.ok === true,
    { draftSuggestVisible, drawioDraft, draftGeometry, versions: diagramsRes.data?.length, savedCleanV1, lintOk: savedLintV1.data?.ok },
  );

  const draftGeometryCheck = await leadPage.evaluate((xml) => {
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    const objs = Array.from(doc.getElementsByTagName("object")).filter((obj) => obj.getAttribute("asset_key"));
    const boxes = objs.map((obj) => {
      const cell = obj.getElementsByTagName("mxCell")[0];
      const geom = cell.getElementsByTagName("mxGeometry")[0];
      const style = cell.getAttribute("style") || "";
      const height = Number(geom.getAttribute("height"));
      const labelBelow = style.includes("verticalLabelPosition=bottom");
      return {
        key: obj.getAttribute("asset_key"),
        x: Number(geom.getAttribute("x")),
        y: Number(geom.getAttribute("y")),
        w: Number(geom.getAttribute("width")),
        h: height,
        occupied: labelBelow ? height + 32 : height,
      };
    });
    const overlaps = [];
    for (let i = 0; i < boxes.length; i += 1) {
      for (let j = i + 1; j < boxes.length; j += 1) {
        const a = boxes[i];
        const b = boxes[j];
        if (a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.occupied && a.y + a.occupied > b.y) overlaps.push([a.key, b.key]);
      }
    }
    let minVerticalGap = Infinity;
    for (let i = 0; i < boxes.length; i += 1) {
      for (let j = 0; j < boxes.length; j += 1) {
        if (i === j) continue;
        const a = boxes[i];
        const b = boxes[j];
        if (a.x < b.x + b.w && a.x + a.w > b.x && b.y > a.y) {
          minVerticalGap = Math.min(minVerticalGap, b.y - (a.y + a.occupied));
        }
      }
    }
    const zoneFrames = Array.from(doc.getElementsByTagName("mxCell")).filter((cell) => (cell.getAttribute("id") || "").startsWith("zone-"));
    const zoneXs = zoneFrames.map((cell) => Number(cell.getElementsByTagName("mxGeometry")[0].getAttribute("x")));
    const zoneGapOk = zoneXs.length >= 2 && zoneXs.every((x, index) => index === 0 || x - zoneXs[index - 1] >= 320);
    const edgeStyles = Array.from(doc.getElementsByTagName("object"))
      .filter((obj) => obj.getAttribute("flow_key"))
      .map((obj) => obj.getElementsByTagName("mxCell")[0].getAttribute("style") || "");
    return {
      count: boxes.length,
      overlaps,
      minVerticalGap: Number.isFinite(minVerticalGap) ? Math.round(minVerticalGap) : null,
      zoneCount: zoneFrames.length,
      zoneGapOk,
      edgeCount: edgeStyles.length,
      edgeLabelsPill: edgeStyles.every((style) => style.includes("labelBackgroundColor=#ffffff") && style.includes("labelBorderColor=#cbd5e1") && style.includes("rounded=1")),
    };
  }, savedXmlV1);
  check(
    "diagram_draft_geometry_no_overlap",
    draftGeometryCheck.count === 10 &&
      draftGeometryCheck.overlaps.length === 0 &&
      draftGeometryCheck.minVerticalGap !== null &&
      draftGeometryCheck.minVerticalGap >= 20 &&
      draftGeometryCheck.zoneCount === 4 &&
      draftGeometryCheck.zoneGapOk &&
      draftGeometryCheck.edgeCount === 9 &&
      draftGeometryCheck.edgeLabelsPill,
    draftGeometryCheck,
  );

  const drawioIconAspectCheck = await leadPage.evaluate((xml) => {
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    const iconTypes = new Set([
      "firewall",
      "waf_proxy",
      "load_balancer",
      "ingress_gateway",
      "bastion_vpn",
      "web_app",
      "k8s_workload",
      "vm_host",
      "vault_kms",
      "siem_logging",
    ]);
    const rows = Array.from(doc.getElementsByTagName("object"))
      .filter((obj) => obj.getAttribute("asset_key"))
      .map((obj) => {
        const cell = obj.getElementsByTagName("mxCell")[0];
        const geom = cell.getElementsByTagName("mxGeometry")[0];
        return {
          key: obj.getAttribute("asset_key"),
          type: obj.getAttribute("component_type"),
          width: Number(geom.getAttribute("width")),
          height: Number(geom.getAttribute("height")),
          style: cell.getAttribute("style") || "",
        };
      });
    const iconRows = rows.filter((row) => iconTypes.has(row.type));
    const wafEdge = rows.find((row) => row.key === "waf-edge");
    return {
      iconCount: iconRows.length,
      allFixed: iconRows.every((row) => row.style.includes("aspect=fixed")),
      allBalanced: iconRows.every((row) => row.height > 0 && row.width / row.height <= 1.5),
      wafEdge: wafEdge ? { ...wafEdge, ratio: wafEdge.height > 0 ? Math.round((wafEdge.width / wafEdge.height) * 1000) / 1000 : null } : null,
    };
  }, savedXmlV1);
  check(
    "drawio_icon_aspect_fixed",
    drawioIconAspectCheck.iconCount >= 2 &&
      drawioIconAspectCheck.allFixed &&
      drawioIconAspectCheck.allBalanced &&
      drawioIconAspectCheck.wafEdge?.style.includes("aspect=fixed") &&
      drawioIconAspectCheck.wafEdge?.ratio <= 1.5,
    drawioIconAspectCheck,
  );

  const drawioSameColumnCheck = await leadPage.evaluate((xml) => {
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    const zoneFrames = Array.from(doc.getElementsByTagName("mxCell"))
      .filter((cell) => (cell.getAttribute("id") || "").startsWith("zone-"))
      .map((cell) => {
        const geom = cell.getElementsByTagName("mxGeometry")[0];
        return {
          zone: (cell.getAttribute("id") || "").replace("zone-", ""),
          x: Number(geom.getAttribute("x")),
          y: Number(geom.getAttribute("y")),
          width: Number(geom.getAttribute("width")),
          height: Number(geom.getAttribute("height")),
        };
      });
    const assetZones = new Map();
    for (const obj of Array.from(doc.getElementsByTagName("object")).filter((item) => item.getAttribute("asset_key"))) {
      const cell = obj.getElementsByTagName("mxCell")[0];
      const geom = cell.getElementsByTagName("mxGeometry")[0];
      const cx = Number(geom.getAttribute("x")) + Number(geom.getAttribute("width")) / 2;
      const cy = Number(geom.getAttribute("y")) + Number(geom.getAttribute("height")) / 2;
      const frame = zoneFrames.find((zone) => cx >= zone.x && cx <= zone.x + zone.width && cy >= zone.y && cy <= zone.y + zone.height);
      assetZones.set(obj.getAttribute("asset_key"), frame?.zone ?? null);
    }
    const rows = [];
    for (const obj of Array.from(doc.getElementsByTagName("object")).filter((item) => item.getAttribute("flow_key"))) {
      const cell = obj.getElementsByTagName("mxCell")[0];
      const source = (cell.getAttribute("source") || "").replace(/^asset-/, "");
      const target = (cell.getAttribute("target") || "").replace(/^asset-/, "");
      const sourceZone = assetZones.get(source);
      const targetZone = assetZones.get(target);
      if (!sourceZone || sourceZone !== targetZone) continue;
      const points = Array.from(cell.getElementsByTagName("mxPoint"));
      const laneX = points.length > 0 ? Number(points[0].getAttribute("x")) : null;
      const minY = points.length > 0 ? Math.min(...points.map((point) => Number(point.getAttribute("y")))) : null;
      const zoneTop = zoneFrames.find((zone) => zone.zone === sourceZone)?.y ?? 0;
      rows.push({
        flowKey: obj.getAttribute("flow_key"),
        zone: sourceZone,
        laneX,
        minY,
        zoneTop,
        waypointCount: points.length,
        aboveZone: minY !== null && minY < zoneTop - 20,
      });
    }
    const laneGaps = [];
    for (const zone of new Set(rows.map((row) => row.zone))) {
      const lanes = rows.filter((row) => row.zone === zone).map((row) => row.laneX).filter((value) => Number.isFinite(value)).sort((a, b) => a - b);
      for (let i = 1; i < lanes.length; i += 1) laneGaps.push(Math.round(lanes[i] - lanes[i - 1]));
    }
    return {
      sameCount: rows.length,
      rows,
      aboveZone: rows.filter((row) => row.aboveZone),
      allTwoWaypoints: rows.every((row) => row.waypointCount === 2),
      minLaneGap: laneGaps.length > 0 ? Math.min(...laneGaps) : null,
    };
  }, savedXmlV1);
  check(
    "drawio_same_column_c_routing",
    drawioSameColumnCheck.sameCount === 5 &&
      drawioSameColumnCheck.aboveZone.length === 0 &&
      drawioSameColumnCheck.allTwoWaypoints &&
      drawioSameColumnCheck.minLaneGap !== null &&
      drawioSameColumnCheck.minLaneGap >= 28,
    drawioSameColumnCheck,
  );

  const drawioLabelsCheck = await leadPage.evaluate(() => {
    const iframe = document.querySelector('[data-testid="drawio-frame"] iframe');
    const doc = iframe.contentDocument;
    const labels = Array.from(doc.querySelectorAll("div"))
      .filter((el) => el.children.length === 0 && / · /.test(el.textContent || ""))
      .map((el) => {
        const rect = el.getBoundingClientRect();
        return {
          text: (el.textContent || "").trim(),
          rect: { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom, width: rect.width, height: rect.height },
        };
      })
      .filter((item) => item.rect.width > 0 && item.rect.height > 0);
    const overlaps = (a, b, tolerance = 0.5) =>
      a.left < b.right - tolerance && a.right > b.left + tolerance && a.top < b.bottom - tolerance && a.bottom > b.top + tolerance;
    const labelOverlaps = [];
    for (let i = 0; i < labels.length; i += 1) {
      for (let j = i + 1; j < labels.length; j += 1) {
        if (overlaps(labels[i].rect, labels[j].rect)) labelOverlaps.push([labels[i].text, labels[j].text]);
      }
    }
    const zoneRects = Array.from(doc.querySelectorAll("rect"))
      .filter((rect) => rect.getAttribute("fill") === "#f8fafc" && rect.getAttribute("stroke-dasharray") === "6 4" && Number(rect.getAttribute("width")) >= 150)
      .map((rect) => {
        const box = rect.getBoundingClientRect();
        return { left: box.left, top: box.top, right: box.right, bottom: box.bottom };
      });
    const zoneOverlaps = [];
    for (const label of labels) {
      for (const zone of zoneRects) {
        if (overlaps(label.rect, zone)) zoneOverlaps.push(label.text);
      }
    }
    return {
      count: labels.length,
      labels: labels.map((label) => ({ text: label.text, width: Math.round(label.rect.width), height: Math.round(label.rect.height) })),
      labelOverlaps,
      zoneOverlaps,
      zoneCount: zoneRects.length,
    };
  });
  check(
    "drawio_labels_no_overlap",
    drawioLabelsCheck.count === 9 &&
      drawioLabelsCheck.labelOverlaps.length === 0 &&
      drawioLabelsCheck.zoneOverlaps.length === 0 &&
      drawioLabelsCheck.zoneCount === 4,
    drawioLabelsCheck,
  );

  // --- Version popover reload + toast top-center + export PNG/SVG ---
  await leadPage.getByTestId("version-pill").click();
  const versionMenuText = await leadPage.getByTestId("version-menu").innerText();
  await leadPage.getByTestId("version-reload").click();
  await leadPage.getByText("Đã tải lại canvas", { exact: true }).waitFor({ timeout: 30000 });
  const toastBox = await leadPage.getByTestId("toast-viewport").evaluate((el) => {
    const rect = el.getBoundingClientRect();
    return {
      top: Math.round(rect.top),
      centerX: Math.round(rect.left + rect.width / 2),
      viewportCenter: Math.round(window.innerWidth / 2),
      width: Math.round(rect.width),
      cls: el.className,
    };
  });
  check(
    "toast_top_center",
    toastBox.top >= 6 &&
      toastBox.top <= 20 &&
      Math.abs(toastBox.centerX - toastBox.viewportCenter) <= 2 &&
      toastBox.cls.includes("top-2") &&
      toastBox.cls.includes("left-1/2") &&
      toastBox.cls.includes("-translate-x-1/2") &&
      !toastBox.cls.includes("right-4"),
    toastBox,
  );
  await leadPage.getByTestId("studio-more-menu").click();
  const [dlPng] = await Promise.all([leadPage.waitForEvent("download", { timeout: 90000 }), leadPage.getByTestId("studio-more-export-png").click()]);
  const pngPath = path.join(SHOTS, "export-dfd.png");
  await dlPng.saveAs(pngPath);
  const pngMagic = fs.readFileSync(pngPath).subarray(0, 8).toString("hex");
  await leadPage.waitForTimeout(500);
  await leadPage.getByTestId("studio-more-menu").click();
  const [dlSvg] = await Promise.all([leadPage.waitForEvent("download", { timeout: 90000 }), leadPage.getByTestId("studio-more-export-svg").click()]);
  const svgPath = path.join(SHOTS, "export-dfd.svg");
  await dlSvg.saveAs(svgPath);
  const svgText = fs.readFileSync(svgPath, "utf8");
  check(
    "diagram_export_png_svg_offline",
    versionMenuText.toLowerCase().includes("lịch sử phiên bản") &&
      versionMenuText.includes("v1") &&
      pngMagic === "89504e470d0a1a0a" &&
      fs.statSync(pngPath).size > 1000 &&
      dlPng.suggestedFilename().endsWith(".png") &&
      svgText.includes("<svg") &&
      svgText.length > 1000 &&
      dlSvg.suggestedFilename().endsWith(".svg"),
    { versionMenuText: versionMenuText.replace(/\n/g, " | "), pngSize: fs.statSync(pngPath).size, svgSize: svgText.length, pngFile: dlPng.suggestedFilename(), svgFile: dlSvg.suggestedFilename() },
  );

  // --- Inspector collapse/focus + fullscreen toggle ---
  await leadPage.getByTestId("inspector-toggle").click();
  await leadPage.waitForTimeout(900);
  const inspectorCollapsed = await leadPage.evaluate(() => {
    const wrapper = document.querySelector('[data-testid="inspector-wrapper"]');
    const rect = wrapper.getBoundingClientRect();
    return { width: Math.round(rect.width), storage: localStorage.getItem("vaa.diagramInspector") };
  });
  await leadPage.screenshot({ path: path.join(SHOTS, "03-diagram-focus.png") });
  await leadPage.getByTestId("inspector-toggle").click();
  await leadPage.waitForTimeout(350);
  const inspectorRestored = await leadPage.evaluate(() => {
    const wrapper = document.querySelector('[data-testid="inspector-wrapper"]');
    return { width: Math.round(wrapper.getBoundingClientRect().width), storage: localStorage.getItem("vaa.diagramInspector") };
  });
  const rootBeforeFs = await leadPage.getByTestId("diagram-studio").getAttribute("class");
  check(
    "diagram_inspector_collapse_and_restore",
    inspectorCollapsed.width === 0 &&
      inspectorCollapsed.storage === "0" &&
      inspectorRestored.width >= 350 &&
      inspectorRestored.width <= 370 &&
      inspectorRestored.storage === "1" &&
      rootBeforeFs.includes("h-[calc(100vh-56px)]"),
    { inspectorCollapsed, inspectorRestored, rootBeforeFs: rootBeforeFs.slice(0, 120) },
  );

  // --- Focus Mode: draw (full viewport, compact pill, Esc) ---
  await leadPage.getByTestId("diagram-focus-quick").click();
  await leadPage.getByTestId("focus-pill").waitFor({ timeout: 30000 });
  await leadPage.waitForTimeout(900);
  const drawFocus = await leadPage.evaluate(() => {
    const root = document.querySelector('[data-testid="diagram-studio"]');
    const frame = document.querySelector('[data-testid="drawio-frame"]');
    const pill = document.querySelector('[data-testid="focus-pill"]');
    const inspector = document.querySelector('[data-testid="inspector-wrapper"]');
    const fr = frame.getBoundingClientRect();
    const pr = pill.getBoundingClientRect();
    const iframe = frame.querySelector("iframe");
    const doc = iframe?.contentDocument;
    const win = iframe?.contentWindow;
    const zoomInput = doc?.querySelector(".geZoomInput");
    const formatPanel = doc?.querySelector(".geFormatContainer");
    const formatRect = formatPanel?.getBoundingClientRect();
    const formatStyle = formatPanel && win ? win.getComputedStyle(formatPanel) : null;
    const formatPanelVisible = Boolean(
      formatPanel &&
        formatRect &&
        formatRect.width > 10 &&
        formatRect.height > 10 &&
        formatStyle &&
        formatStyle.display !== "none" &&
        formatStyle.visibility !== "hidden" &&
        Number(formatStyle.opacity) > 0,
    );
    const container = doc?.querySelector(".geDiagramContainer");
    const containerRect = container?.getBoundingClientRect();
    const dataEl = Array.from(doc?.querySelectorAll("div, span, text") || []).find((el) => {
      if (el.children.length > 0) return false;
      const text = (el.textContent || "").trim();
      if (!text.startsWith("DATA")) return false;
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    });
    const dataRect = dataEl?.getBoundingClientRect();
    const dataVisible = Boolean(
      dataRect &&
        containerRect &&
        dataRect.left >= containerRect.left - 1 &&
        dataRect.right <= containerRect.right + 1 &&
        dataRect.top >= containerRect.top - 1 &&
        dataRect.bottom <= containerRect.bottom + 1,
    );
    return {
      rootFocus: root.getAttribute("data-focus-mode"),
      rootClass: root.className,
      header: Boolean(document.querySelector('[data-testid="diagram-header"]')),
      sidebar: Boolean(document.querySelector('[data-testid="sidebar"]')),
      topbar: Boolean(document.querySelector('[data-testid="global-topbar"]')),
      frameWidth: Math.round(fr.width),
      frameHeight: Math.round(fr.height),
      viewportWidth: window.innerWidth,
      viewportHeight: window.innerHeight,
      pillButtons: pill.querySelectorAll("button").length,
      pillTop: Math.round(pr.top),
      pillRight: Math.round(window.innerWidth - pr.right),
      inspectorWidth: Math.round(inspector.getBoundingClientRect().width),
      save: Boolean(pill.querySelector('[data-testid="focus-save"]')),
      exit: Boolean(pill.querySelector('[data-testid="focus-exit"]')),
      zoom: zoomInput?.value || "",
      formatPanelVisible,
      dataVisible,
      dataRect: dataRect ? { left: Math.round(dataRect.left), top: Math.round(dataRect.top), right: Math.round(dataRect.right), bottom: Math.round(dataRect.bottom) } : null,
      containerRect: containerRect ? { left: Math.round(containerRect.left), top: Math.round(containerRect.top), right: Math.round(containerRect.right), bottom: Math.round(containerRect.bottom) } : null,
    };
  });
  await leadPage.screenshot({ path: path.join(SHOTS, "01-draw-centered.png") });
  check(
    "drawio_compact_zoom",
    parseInt(drawFocus.zoom, 10) >= 85 && parseInt(drawFocus.zoom, 10) <= 100,
    { zoom: drawFocus.zoom, frameWidth: drawFocus.frameWidth, frameHeight: drawFocus.frameHeight },
  );
  check(
    "drawio_focus_format_panel_closed_and_data_visible",
    drawFocus.formatPanelVisible === false && drawFocus.dataVisible === true,
    { formatPanelVisible: drawFocus.formatPanelVisible, dataVisible: drawFocus.dataVisible, dataRect: drawFocus.dataRect, containerRect: drawFocus.containerRect },
  );
  await leadPage.keyboard.press("Escape");
  await leadPage.getByTestId("diagram-header").waitFor({ timeout: 30000 });
  await leadPage.waitForTimeout(400);
  const drawFocusAfter = await leadPage.evaluate(() => {
    const root = document.querySelector('[data-testid="diagram-studio"]');
    const inspector = document.querySelector('[data-testid="inspector-wrapper"]');
    return {
      rootFocus: root.getAttribute("data-focus-mode"),
      rootClass: root.className,
      sidebar: Boolean(document.querySelector('[data-testid="sidebar"]')),
      topbar: Boolean(document.querySelector('[data-testid="global-topbar"]')),
      inspectorWidth: Math.round(inspector.getBoundingClientRect().width),
    };
  });
  check(
    "focus_mode_draw_fullscreen_pill_esc",
    drawFocus.rootFocus === "true" &&
      drawFocus.rootClass.includes("fixed inset-0") &&
      !drawFocus.header &&
      !drawFocus.sidebar &&
      !drawFocus.topbar &&
      drawFocus.frameWidth >= drawFocus.viewportWidth * 0.92 &&
      drawFocus.frameHeight >= drawFocus.viewportHeight * 0.92 &&
      drawFocus.pillButtons <= 5 &&
      drawFocus.pillTop >= 0 &&
      drawFocus.pillTop <= 24 &&
      drawFocus.pillRight >= 0 &&
      drawFocus.pillRight <= 24 &&
      drawFocus.inspectorWidth === 0 &&
      drawFocus.save &&
      drawFocus.exit &&
      drawFocusAfter.rootFocus === "false" &&
      !drawFocusAfter.rootClass.includes("fixed inset-0") &&
      drawFocusAfter.sidebar &&
      drawFocusAfter.topbar &&
      drawFocusAfter.inspectorWidth >= 350,
    { drawFocus, drawFocusAfter },
  );

  // --- Focus Mode: simulate (floating bar, collapsed log, Esc) ---
  await leadPage.getByTestId("mode-simulate").click();
  await leadPage.getByTestId("simulation-toolbar").waitFor({ timeout: 30000 });
  await leadPage.getByTestId("diagram-focus-quick").click();
  await leadPage.getByTestId("simulation-focus-bar").waitFor({ timeout: 30000 });
  await leadPage.waitForTimeout(500);
  const simFocus = await leadPage.evaluate(() => {
    const root = document.querySelector('[data-testid="diagram-studio"]');
    const bar = document.querySelector('[data-testid="simulation-focus-bar"]');
    const workspace = document.querySelector('[data-testid="simulation-workspace"]');
    const canvas = document.querySelector('[data-testid="topology-canvas"]');
    const log = document.querySelector('[data-testid="exploitation-log-wrapper"]');
    const cr = canvas.getBoundingClientRect();
    return {
      rootFocus: root.getAttribute("data-focus-mode"),
      header: Boolean(document.querySelector('[data-testid="diagram-header"]')),
      sidebar: Boolean(document.querySelector('[data-testid="sidebar"]')),
      topbar: Boolean(document.querySelector('[data-testid="global-topbar"]')),
      workspaceFocus: workspace.getAttribute("data-focus-mode"),
      barButtons: bar.querySelectorAll("button").length,
      barHasEntry: Boolean(bar.querySelector('[data-testid="sim-entry-select"]')),
      barHasTarget: Boolean(bar.querySelector('[data-testid="sim-target-select"]')),
      barHasRun: Boolean(bar.querySelector('[data-testid="sim-run"]')),
      barHasMore: Boolean(bar.querySelector('[data-testid="sim-more-menu"]')),
      barHasExit: Boolean(bar.querySelector('[data-testid="focus-exit"]')),
      canvasWidth: Math.round(cr.width),
      canvasHeight: Math.round(cr.height),
      viewportWidth: window.innerWidth,
      viewportHeight: window.innerHeight,
      logHeight: Math.round(log.getBoundingClientRect().height),
    };
  });
  await leadPage.screenshot({ path: path.join(SHOTS, "02-fullscreen-sim.png") });
  await leadPage.keyboard.press("Escape");
  await leadPage.getByTestId("diagram-header").waitFor({ timeout: 30000 });
  await leadPage.waitForTimeout(400);
  const simFocusAfter = await leadPage.evaluate(() => {
    const root = document.querySelector('[data-testid="diagram-studio"]');
    const log = document.querySelector('[data-testid="exploitation-log-wrapper"]');
    return {
      rootFocus: root.getAttribute("data-focus-mode"),
      header: Boolean(document.querySelector('[data-testid="diagram-header"]')),
      sidebar: Boolean(document.querySelector('[data-testid="sidebar"]')),
      topbar: Boolean(document.querySelector('[data-testid="global-topbar"]')),
      logHeight: Math.round(log.getBoundingClientRect().height),
    };
  });
  check(
    "focus_mode_simulate_floating_bar_collapsed_log_esc",
    simFocus.rootFocus === "true" &&
      !simFocus.header &&
      !simFocus.sidebar &&
      !simFocus.topbar &&
      simFocus.workspaceFocus === "true" &&
      simFocus.barButtons <= 5 &&
      simFocus.barHasEntry &&
      simFocus.barHasTarget &&
      simFocus.barHasRun &&
      simFocus.barHasMore &&
      simFocus.barHasExit &&
      simFocus.canvasWidth >= simFocus.viewportWidth * 0.92 &&
      simFocus.canvasHeight >= simFocus.viewportHeight * 0.80 &&
      simFocus.logHeight >= 32 &&
      simFocus.logHeight <= 40 &&
      simFocusAfter.rootFocus === "false" &&
      simFocusAfter.header &&
      simFocusAfter.sidebar &&
      simFocusAfter.topbar &&
      simFocusAfter.logHeight >= 200 &&
      simFocusAfter.logHeight <= 220,
    { simFocus, simFocusAfter },
  );
  await leadPage.getByTestId("mode-draw").click();

  // --- TriageHub: legacy routes + AI Advisory flow ---
  await leadPage.goto(BASE + "/#/projects/" + pid + "/questions");
  await leadPage.getByTestId("triage-run-rule").waitFor({ timeout: 90000 });
  await leadPage.goto(BASE + "/#/projects/" + pid + "/unmapped");
  await leadPage.getByTestId("unmapped-bulk-bind").waitFor({ timeout: 90000 });
  await leadPage.goto(BASE + "/#/projects/" + pid + "/ai");
  await leadPage.getByTestId("ai-open-preview").waitFor({ timeout: 90000 });
  await leadPage.getByText(/Chưa có đề xuất AI nào/).waitFor({ timeout: 90000 });
  const triageHeading = await leadPage.getByRole("heading", { name: "Hàng đợi xử lý" }).innerText();
  const triageTabs = await leadPage.getByRole("tab").allInnerTexts();
  check(
    "triage_hub_tabs_and_legacy_routes",
    triageHeading.includes("Hàng đợi xử lý") &&
      ["Câu hỏi xác minh", "VA chưa khớp", "Đề xuất AI"].every((label) => triageTabs.some((t) => t.includes(label))),
    { triageTabs },
  );

  await leadPage.getByTestId("ai-open-preview").click();
  const previewDrawer = leadPage.getByRole("dialog", { name: "Pre-flight AI Preview" });
  await previewDrawer.getByTestId("ai-preview-json").waitFor({ timeout: 90000 });
  const previewJson = await previewDrawer.getByTestId("ai-preview-json").innerText();
  const previewLeak = PREVIEW_FORBIDDEN.filter((s) => previewJson.includes(s));
  check("ai_preview_clean", previewJson.includes('"NODE_01"') && previewJson.includes('"FLOW_01"') && previewLeak.length === 0, { previewLeak });
  await leadPage.getByTestId("ai-analyze").click();
  await leadPage.getByText("Phân tích Cloud AI hoàn tất", { exact: true }).waitFor({ timeout: 90000 });
  await previewDrawer.waitFor({ state: "detached", timeout: 30000 });
  await leadPage.waitForFunction(() => document.querySelectorAll("table tbody tr").length === 4, null, { timeout: 90000 });
  const mockAfterAnalyze = await mockLast();
  check("ai_analyze_4_proposals", mockAfterAnalyze.count === 1 && mockAfterAnalyze.last?.model === "mock-zdr-1", { count: mockAfterAnalyze.count });
  await leadPage.screenshot({ path: path.join(SHOTS, "02-triage-hub.png") });

  await leadPage.locator("table tbody tr").first().getByTestId("ai-accept").click();
  await leadPage.getByText("Đã tạo finding TM-Design", { exact: true }).waitFor({ timeout: 90000 });
  await leadPage.waitForFunction(() => (document.querySelector("table tbody tr")?.innerText || "").includes("Đã chấp nhận"), null, { timeout: 90000 });
  const pendingAiRow = leadPage.locator("table tbody tr").filter({ hasText: "Chờ duyệt" }).first();
  await pendingAiRow.locator('[data-testid^="ai-row-more-"]').click();
  await leadPage.getByTestId("ai-dismiss").click();
  const dismissModal = leadPage.getByRole("dialog", { name: "Bỏ qua đề xuất AI (False Positive)" });
  await dismissModal.waitFor({ timeout: 30000 });
  await dismissModal.getByTestId("ai-dismiss-reason").fill("False positive — kiểm soát bù đã được xác minh");
  await dismissModal.getByTestId("ai-dismiss-confirm").click();
  await leadPage.getByText("Đã bỏ qua đề xuất (False Positive)", { exact: true }).waitFor({ timeout: 90000 });
  await leadPage.waitForFunction(
    () => Array.from(document.querySelectorAll("table tbody tr")).some((tr) => tr.innerText.includes("Đã bỏ qua")),
    null,
    { timeout: 90000 },
  );
  const proposalsRes = await api(leadToken, "GET", `/projects/${pid}/ai/proposals`);
  const proposals = proposalsRes.data || [];
  const byStatus = proposals.reduce((acc, p) => ({ ...acc, [p.status]: (acc[p.status] || 0) + 1 }), {});
  check(
    "ai_review_state",
    proposals.length === 4 && byStatus.ACCEPTED === 1 && byStatus.DISMISSED === 1 && byStatus.PENDING_REVIEW === 2,
    { byStatus },
  );

  // --- Seed additional findings (TM + VA-CVE split + VEX + CLOSED) ---
  const findingsToCreate = [
    {
      title: "TM High live " + stamp,
      jira_tag: "TM-Design",
      owner_type: "APP",
      owner_team: "Team-Payment",
      severity: "High",
      status: "OPEN",
      rule_id: "R-IDEM",
      target_key: "svc-payment-gw",
      affected_asset_keys: ["svc-payment-gw"],
      sac_exploit_notes: SECRET_NOTES,
      va_raw_evidence: SECRET_EVIDENCE,
    },
    {
      title: "VA APP Critical live " + stamp,
      jira_tag: "VA-CVE",
      owner_type: "APP",
      owner_team: "Team-Payment",
      severity: "Critical",
      status: "OPEN",
      rule_id: "CVE-2026-0001",
      target_key: "svc-payment-gw",
      affected_asset_keys: ["svc-payment-gw"],
    },
    {
      title: "VA INFRA High live " + stamp,
      jira_tag: "VA-CVE",
      owner_type: "INFRA_SIDECAR",
      owner_team: "Team-Platform",
      severity: "High",
      status: "OPEN",
      rule_id: "CVE-2026-0002",
      target_key: "svc-sidecar",
      affected_asset_keys: ["svc-sidecar"],
    },
    {
      title: "VA SHARED VEX live " + stamp,
      jira_tag: "VA-CVE",
      owner_type: "SHARED_BASE",
      owner_team: "Team-Platform",
      severity: "Medium",
      status: "SUPPRESSED_BY_VEX",
      vex_status: "NOT_AFFECTED",
      rule_id: "CVE-2026-0003",
      target_key: "base-image",
      affected_asset_keys: [],
    },
    {
      title: "VA APP Closed live " + stamp,
      jira_tag: "VA-CVE",
      owner_type: "APP",
      owner_team: "Team-Payment",
      severity: "High",
      status: "CLOSED",
      rule_id: "CVE-2026-0004",
      target_key: "svc-payment-gw",
      affected_asset_keys: ["svc-payment-gw"],
    },
  ];
  const createdFindings = {};
  for (const item of findingsToCreate) {
    const res = await api(leadToken, "POST", `/projects/${pid}/findings`, {
      fingerprint: fingerprintFor(pid, item.title),
      jira_tag: item.jira_tag,
      owner_type: item.owner_type,
      owner_team: item.owner_team,
      severity: item.severity,
      title: item.title,
      rule_id: item.rule_id,
      target_key: item.target_key,
      vex_status: item.vex_status || "AFFECTED",
      status: item.status,
      evidence_summary: "op_type=MONEY_MUTATION, idempotency_implemented=VERIFIED_FALSE",
      recommendation: "Use idempotency keys / upgrade dependency",
      affected_asset_keys: item.affected_asset_keys,
      sac_exploit_notes: item.sac_exploit_notes,
      va_raw_evidence: item.va_raw_evidence,
    });
    if (res.status !== 201) throw new Error("finding create failed " + JSON.stringify(res));
    createdFindings[item.title] = res.data;
  }
  step("findings_seeded", { count: Object.keys(createdFindings).length });

  // --- Diagram Studio: risk overlay (temporary) + clean save v2 + visual attack path ---
  await leadPage.goto(BASE + "/#/projects/" + pid + "/diagram");
  await leadPage.waitForSelector('[data-testid="drawio-frame"][data-ready="true"]', { timeout: 150000 });
  await leadPage.waitForTimeout(2500);
  await leadPage.getByTestId("studio-more-menu").click();
  await leadPage.getByTestId("studio-more-risk-overlay").click();
  await leadPage.waitForFunction(
    () => {
      const iframe = document.querySelector('[data-testid="drawio-frame"] iframe');
      return (iframe?.contentDocument?.body?.innerText || "").includes("findings");
    },
    null,
    { timeout: 60000 },
  );
  await leadPage.getByTestId("studio-more-menu").click();
  const overlayPressed = await leadPage.getByTestId("studio-more-risk-overlay").getAttribute("aria-pressed");
  await leadPage.getByTestId("studio-more-menu").click();
  const overlayText = await leadPage.evaluate(() => {
    const iframe = document.querySelector('[data-testid="drawio-frame"] iframe');
    return iframe.contentDocument.body.innerText;
  });
  await leadPage.getByTestId("diagram-save").click();
  await leadPage.getByText("Đã lưu phiên bản", { exact: true }).waitFor({ timeout: 90000 });
  await leadPage.waitForFunction(() => (document.querySelector('[data-testid="version-pill"]')?.innerText || "").includes("v2"), null, { timeout: 30000 });
  const diagramsV2 = await api(leadToken, "GET", `/projects/${pid}/diagrams`);
  const latestV2 = [...diagramsV2.data].sort((a, b) => b.version - a.version)[0];
  const detailV2 = await api(leadToken, "GET", `/projects/${pid}/diagrams/${latestV2.diagram_id}`);
  const savedXmlV2 = detailV2.data.dfd_xml;
  const savedCleanV2 = !savedXmlV2.includes("sacRiskOverlay") && !savedXmlV2.includes("findings");
  const lintV2 = await api(leadToken, "POST", `/projects/${pid}/diagrams/lint`, { dfd_xml: savedXmlV2 });
  await leadPage.getByTestId("studio-more-menu").click();
  const overlayOffAfterSave = (await leadPage.getByTestId("studio-more-risk-overlay").getAttribute("aria-pressed")) === "false";
  await leadPage.getByTestId("studio-more-menu").click();
  check(
    "diagram_risk_overlay_clean_save",
    overlayPressed === "true" &&
      / · [2-9] findings/.test(overlayText) &&
      overlayText.includes(" · 1 findings") &&
      savedCleanV2 &&
      overlayOffAfterSave &&
      lintV2.status === 200 &&
      lintV2.data.ok === true,
    { overlayPressed, overlayOffAfterSave, savedCleanV2, lintOk: lintV2.data?.ok, overlaySnippet: overlayText.slice(-260) },
  );

  await leadPage.getByTestId("mode-visual").click();
  await leadPage.getByTestId("topology-canvas").waitFor({ timeout: 30000 });
  await leadPage.waitForFunction(() => document.querySelector('[data-testid="topology-canvas"]')?.getAttribute("data-layout-engine") === "elk", null, { timeout: 60000 });
  await leadPage.waitForTimeout(250);
  const topologyZones = await leadPage
    .locator('[data-testid^="topology-zone-"]')
    .evaluateAll((els) => els.map((el) => el.getAttribute("data-testid")));
  const topologyNodeTypes = await leadPage
    .locator('button[data-testid^="topology-node-"]')
    .evaluateAll((els) => Object.fromEntries(els.map((el) => [el.getAttribute("data-testid"), el.getAttribute("data-component-type")])));
  await leadPage.getByTestId("attack-path-toggle").click();
  const attackSummary = await leadPage.getByTestId("attack-path-summary").innerText();
  const topologyGeometry = await leadPage.evaluate(() => {
    const nodes = Array.from(document.querySelectorAll('button[data-testid^="topology-node-"]'));
    const nodeRects = nodes.map((el) => {
      const r = el.getBoundingClientRect();
      const styleWidth = Number.parseFloat(el.style.width) || r.width;
      const scale = r.width / styleWidth;
      return {
        key: el.getAttribute("data-testid"),
        type: el.getAttribute("data-component-type"),
        rect: { left: r.left, top: r.top, right: r.right, bottom: r.bottom, width: r.width, height: r.height },
        scale,
        safe: {
          top: Number(el.getAttribute("data-safe-top") || 0),
          right: Number(el.getAttribute("data-safe-right") || 0),
          bottom: Number(el.getAttribute("data-safe-bottom") || 0),
          left: Number(el.getAttribute("data-safe-left") || 0),
        },
      };
    });
    const overlaps = (a, b, tolerance = 0.5) =>
      a.left < b.right - tolerance && a.right > b.left + tolerance && a.top < b.bottom - tolerance && a.bottom > b.top + tolerance;
    const nodeOverlaps = [];
    for (let i = 0; i < nodeRects.length; i += 1) {
      for (let j = i + 1; j < nodeRects.length; j += 1) {
        if (overlaps(nodeRects[i].rect, nodeRects[j].rect)) nodeOverlaps.push([nodeRects[i].key, nodeRects[j].key]);
      }
    }
    const textViolations = [];
    for (const node of nodeRects) {
      const el = document.querySelector(`[data-testid="${node.key}"]`);
      const safeLeft = node.rect.left + node.safe.left * node.scale;
      const safeRight = node.rect.right - node.safe.right * node.scale;
      const safeTop = node.rect.top + node.safe.top * node.scale;
      const safeBottom = node.rect.bottom - node.safe.bottom * node.scale;
      const textEls = Array.from(el.querySelectorAll("span, p")).filter((child) => (child.textContent || "").trim().length > 0);
      for (const child of textEls) {
        const tr = child.getBoundingClientRect();
        if (tr.width === 0 || tr.height === 0) continue;
        if (tr.left < safeLeft - 1 || tr.right > safeRight + 1 || tr.top < safeTop - 1 || tr.bottom > safeBottom + 1) {
          textViolations.push({
            node: node.key,
            text: (child.textContent || "").trim().slice(0, 40),
            textRect: { left: Math.round(tr.left), top: Math.round(tr.top), right: Math.round(tr.right), bottom: Math.round(tr.bottom) },
            safe: { left: Math.round(safeLeft), top: Math.round(safeTop), right: Math.round(safeRight), bottom: Math.round(safeBottom) },
          });
        }
      }
    }
    const labelEls = Array.from(document.querySelectorAll('[data-testid^="topology-edge-label-"]'));
    const labelRects = labelEls.map((el) => ({ key: el.getAttribute("data-testid"), rect: el.getBoundingClientRect() }));
    const labelOverlaps = [];
    for (const label of labelRects) {
      for (const node of nodeRects) {
        if (overlaps(label.rect, node.rect)) labelOverlaps.push([label.key, node.key]);
      }
    }
    const zoneEls = Array.from(document.querySelectorAll('[data-testid^="topology-zone-"]'));
    const zoneRects = zoneEls.map((el) => ({ key: el.getAttribute("data-testid"), rect: el.getBoundingClientRect() }));
    const labelZoneOverlaps = [];
    for (const label of labelRects) {
      for (const zone of zoneRects) {
        if (overlaps(label.rect, zone.rect)) labelZoneOverlaps.push([label.key, zone.key]);
      }
    }
    const labelLabelOverlaps = [];
    for (let i = 0; i < labelRects.length; i += 1) {
      for (let j = i + 1; j < labelRects.length; j += 1) {
        if (overlaps(labelRects[i].rect, labelRects[j].rect)) labelLabelOverlaps.push([labelRects[i].key, labelRects[j].key]);
      }
    }
    const sameRows = Array.from(document.querySelectorAll('[data-testid^="topology-edge-"][data-edge-kind="same-column"]')).map((el) => {
      const flowKey = el.getAttribute("data-flow-key") || "";
      const sourceKey = flowKey.split("->")[0];
      const node = document.querySelector(`[data-testid="topology-node-${sourceKey}"]`);
      const zone = node?.getAttribute("data-zone") || "";
      const zoneEl = document.querySelector(`[data-testid="topology-zone-${zone}"]`);
      const zoneTop = zoneEl ? Number.parseFloat(zoneEl.style.top) : 0;
      const d = el.querySelector("path")?.getAttribute("d") || "";
      const points = [...d.matchAll(/[ML] ([-\d.]+) ([-\d.]+)/g)].map((match) => ({ x: Number(match[1]), y: Number(match[2]) }));
      const xs = points.map((point) => point.x);
      const ys = points.map((point) => point.y);
      const laneX = xs.length > 1 ? xs[1] : null;
      const minY = ys.length > 0 ? Math.min(...ys) : null;
      return { flowKey, zone, zoneTop, laneX, minY, aboveZone: minY !== null && minY < zoneTop - 20 };
    });
    const laneGaps = [];
    for (const zone of new Set(sameRows.map((row) => row.zone))) {
      const lanes = sameRows.filter((row) => row.zone === zone).map((row) => row.laneX).filter((value) => Number.isFinite(value)).sort((a, b) => a - b);
      for (let i = 1; i < lanes.length; i += 1) laneGaps.push(Math.round(lanes[i] - lanes[i - 1]));
    }
    const attackNodes = Array.from(document.querySelectorAll('button[data-testid^="topology-node-"]')).filter((el) => {
      const shape = el.querySelector("svg rect, svg polygon, svg path, svg ellipse");
      return shape && shape.getAttribute("fill") === "#fff1f2";
    });
    const boxShadowViolations = attackNodes.filter((el) => el.style.boxShadow && el.style.boxShadow !== "none").map((el) => el.getAttribute("data-testid"));
    const shapeMismatches = attackNodes
      .filter((el) => {
        const shapes = Array.from(el.querySelectorAll("svg rect, svg polygon, svg path, svg ellipse")).filter((shape) => shape.getAttribute("fill") === "#fff1f2");
        return shapes.length === 0 || shapes.some((shape) => shape.getAttribute("stroke") !== "#e11d48");
      })
      .map((el) => el.getAttribute("data-testid"));
    const nodeTexts = nodeRects.map((node) => {
      const el = document.querySelector(`[data-testid="${node.key}"]`);
      const keyEl = el?.querySelector('[data-testid^="topology-node-key-"]');
      return {
        key: node.key,
        text: (el?.innerText || "").trim(),
        fontSize: keyEl ? Number.parseFloat(getComputedStyle(keyEl).fontSize) : 0,
      };
    });
    const compactTypography = {
      noTeamOrActive: nodeTexts.every((node) => !node.text.includes("Team-") && !node.text.includes("• ACTIVE") && !node.text.includes("ACTIVE")),
      minTitleFontSize: nodeTexts.length > 0 ? Math.min(...nodeTexts.map((node) => node.fontSize)) : 0,
      samples: nodeTexts.slice(0, 3),
    };
    const centering = nodeRects.map((node) => {
      const el = document.querySelector(`[data-testid="${node.key}"]`);
      const children = Array.from(el.children).filter((child) => child.tagName.toLowerCase() !== "svg");
      const rects = children.map((child) => child.getBoundingClientRect()).filter((r) => r.width > 0 && r.height > 0);
      if (rects.length === 0) return { key: node.key, dx: 999, dy: 999 };
      const contentLeft = Math.min(...rects.map((r) => r.left));
      const contentRight = Math.max(...rects.map((r) => r.right));
      const contentTop = Math.min(...rects.map((r) => r.top));
      const contentBottom = Math.max(...rects.map((r) => r.bottom));
      const contentCenterX = (contentLeft + contentRight) / 2;
      const contentCenterY = (contentTop + contentBottom) / 2;
      const shapeCenterX = node.rect.left + node.rect.width / 2;
      const styleHeight = node.rect.height / node.scale;
      const bodyCenterY = node.rect.top + ((node.safe.top + (styleHeight - node.safe.bottom)) / 2) * node.scale;
      return {
        key: node.key,
        dx: Math.round(Math.abs(contentCenterX - shapeCenterX) * 10) / 10,
        dy: Math.round(Math.abs(contentCenterY - bodyCenterY) * 10) / 10,
      };
    });
    const edgePathEls = Array.from(document.querySelectorAll('[data-testid^="topology-edge-path-"]'));
    const orthogonalViolations = [];
    for (const pathEl of edgePathEls) {
      const d = pathEl.getAttribute("d") || "";
      const tokens = d.match(/[MLQ]|-?\d+(?:\.\d+)?/g) || [];
      let index = 0;
      let command = null;
      let current = null;
      let bad = 0;
      while (index < tokens.length) {
        if (/^[MLQ]$/.test(tokens[index])) {
          command = tokens[index];
          index += 1;
        }
        if (command === "M" || command === "L") {
          const point = [Number(tokens[index]), Number(tokens[index + 1])];
          index += 2;
          if (current && Math.abs(point[0] - current[0]) > 0.5 && Math.abs(point[1] - current[1]) > 0.5) bad += 1;
          current = point;
        } else if (command === "Q") {
          const control = [Number(tokens[index]), Number(tokens[index + 1])];
          const end = [Number(tokens[index + 2]), Number(tokens[index + 3])];
          index += 4;
          if (current && Math.abs(control[0] - current[0]) > 0.5 && Math.abs(control[1] - current[1]) > 0.5) bad += 1;
          if (Math.abs(end[0] - control[0]) > 0.5 && Math.abs(end[1] - control[1]) > 0.5) bad += 1;
          current = end;
        } else {
          index += 1;
        }
      }
      if (bad > 0) orthogonalViolations.push({ key: pathEl.getAttribute("data-testid"), bad });
    }
    const canvasEl = document.querySelector('[data-testid="topology-canvas"]');
    return {
      layoutEngine: canvasEl?.getAttribute("data-layout-engine") || "",
      edgeCount: edgePathEls.length,
      orthogonalViolations,
      nodeCount: nodeRects.length,
      labelCount: labelRects.length,
      nodeOverlaps,
      textViolations,
      labelOverlaps,
      labelZoneOverlaps,
      labelLabelOverlaps,
      sameColumn: {
        count: sameRows.length,
        rows: sameRows,
        aboveZone: sameRows.filter((row) => row.aboveZone),
        minLaneGap: laneGaps.length > 0 ? Math.min(...laneGaps) : null,
      },
      attackHighlight: {
        attackNodeCount: attackNodes.length,
        boxShadowViolations,
        shapeMismatches,
      },
      compactTypography,
      centering,
      sample: nodeRects.slice(0, 3).map((node) => ({ key: node.key, type: node.type, scale: Math.round(node.scale * 100) / 100 })),
    };
  });
  await leadPage.getByTestId("topology-edge-label-svc-payment-gw->mq-orders:amqp").hover();
  await leadPage.waitForTimeout(250);
  const hoverState = await leadPage.evaluate(() => {
    const hoveredEdge = document.querySelector('[data-testid="topology-edge-svc-payment-gw->mq-orders:amqp"]');
    const otherEdge = document.querySelector('[data-testid="topology-edge-svc-payment-gw->redis-cache:redis-tls"]');
    const sourceNode = document.querySelector('[data-testid="topology-node-svc-payment-gw"]');
    const targetNode = document.querySelector('[data-testid="topology-node-mq-orders"]');
    const otherNode = document.querySelector('[data-testid="topology-node-db-core"]');
    return {
      hoveredAttr: hoveredEdge?.getAttribute("data-hovered"),
      hoveredOpacity: hoveredEdge ? getComputedStyle(hoveredEdge).opacity : null,
      otherOpacity: otherEdge ? getComputedStyle(otherEdge).opacity : null,
      sourceOpacity: sourceNode ? getComputedStyle(sourceNode).opacity : null,
      targetOpacity: targetNode ? getComputedStyle(targetNode).opacity : null,
      otherNodeOpacity: otherNode ? getComputedStyle(otherNode).opacity : null,
    };
  });
  check(
    "visual_topology_hover_highlight",
    hoverState.hoveredAttr === "true" &&
      Number(hoverState.hoveredOpacity) === 1 &&
      Number(hoverState.otherOpacity) < 0.5 &&
      Number(hoverState.sourceOpacity) === 1 &&
      Number(hoverState.targetOpacity) === 1 &&
      Number(hoverState.otherNodeOpacity) < 1,
    hoverState,
  );
  await leadPage.mouse.move(10, 10);
  await leadPage.getByTestId("topology-node-svc-payment-gw").click();
  const assetDrawer = leadPage.getByRole("dialog", { name: "Asset · svc-payment-gw" });
  await assetDrawer.waitFor({ timeout: 30000 });
  const assetDrawerText = await assetDrawer.innerText();
  const assetDrawerInputs = await assetDrawer.locator("input").evaluateAll((els) => els.map((el) => el.value));
  const assetComponentType = await assetDrawer.getByTestId("asset-component-type-select").evaluate((el) => ({
    value: el.value,
    options: el.options.length,
    groups: el.querySelectorAll("optgroup").length,
  }));
  const assetDrawerHeaderFlat = await assetDrawer.getByTestId("asset-drawer-header").evaluate((el) => ({
    borderLeftWidth: getComputedStyle(el).borderLeftWidth,
    cls: el.className,
  }));
  await leadPage.waitForFunction(() => document.querySelectorAll('[data-testid="toast"]').length === 0, null, { timeout: 6000 }).catch(() => {});
  await leadPage.waitForTimeout(450);
  await leadPage.screenshot({ path: path.join(SHOTS, "02-asset-drawer.png") });
  check(
    "visual_topology_attack_path_and_asset_drawer",
    ["topology-zone-EXTERNAL", "topology-zone-DMZ", "topology-zone-APP", "topology-zone-DATA"].every((id) => topologyZones.includes(id)) &&
      topologyNodeTypes["topology-node-ext-user"] === "external_user" &&
      topologyNodeTypes["topology-node-waf-edge"] === "waf_proxy" &&
      topologyNodeTypes["topology-node-ing-public"] === "ingress_gateway" &&
      topologyNodeTypes["topology-node-svc-payment-gw"] === "service_api" &&
      topologyNodeTypes["topology-node-mq-orders"] === "message_queue" &&
      topologyNodeTypes["topology-node-redis-cache"] === "cache" &&
      topologyNodeTypes["topology-node-sso-keycloak"] === "identity_sso" &&
      topologyNodeTypes["topology-node-svc-sidecar"] === "sidecar_worker" &&
      topologyNodeTypes["topology-node-db-core"] === "database" &&
      topologyNodeTypes["topology-node-nas-storage"] === "storage_nas" &&
      /\d+ node · \d+ luồng/.test(attackSummary) &&
      !attackSummary.startsWith("0 node") &&
      assetDrawerText.includes("Findings đang mở") &&
      assetDrawerText.includes("Public Ingress") &&
      assetDrawerText.toLowerCase().includes("loại thành phần") &&
      !assetDrawerText.includes("Lọc sẵn theo asset_key") &&
      !assetDrawerText.includes("is_public_ingress") &&
      !assetDrawerText.includes("owner_team") &&
      assetComponentType.value === "service_api" &&
      assetComponentType.options === 21 &&
      assetComponentType.groups === 6 &&
      assetDrawerHeaderFlat.borderLeftWidth === "0px" &&
      assetDrawerInputs.some((value) => value.includes("k8s_workload")) &&
      assetDrawerInputs.some((value) => value.includes("pay-gw")) &&
      assetDrawerText.includes("Xem Findings của asset"),
    { topologyZones, topologyNodeTypes, attackSummary, assetComponentType, assetDrawerHeaderFlat, assetDrawerInputs, drawerSnippet: assetDrawerText.replace(/\n/g, " | ").slice(0, 420) },
  );
  check(
    "visual_topology_geometry_no_overlap",
    topologyGeometry.nodeCount === 10 &&
      topologyGeometry.labelCount === 9 &&
      topologyGeometry.nodeOverlaps.length === 0 &&
      topologyGeometry.textViolations.length === 0 &&
      topologyGeometry.labelOverlaps.length === 0 &&
      topologyGeometry.labelLabelOverlaps.length === 0,
    topologyGeometry,
  );
  check(
    "visual_topology_compact_typography",
    topologyGeometry.compactTypography.noTeamOrActive && topologyGeometry.compactTypography.minTitleFontSize >= 15.5,
    topologyGeometry.compactTypography,
  );
  check(
    "visual_topology_centered_content",
    topologyGeometry.nodeCount === 10 &&
      topologyGeometry.centering.every((node) => node.dx <= 4 && node.dy <= 6) &&
      topologyGeometry.textViolations.length === 0 &&
      topologyGeometry.compactTypography.minTitleFontSize >= 15.5,
    topologyGeometry.centering,
  );
  check(
    "visual_topology_elk_routing",
    topologyGeometry.layoutEngine === "elk" &&
      topologyGeometry.edgeCount === 9 &&
      topologyGeometry.orthogonalViolations.length === 0,
    {
      layoutEngine: topologyGeometry.layoutEngine,
      edgeCount: topologyGeometry.edgeCount,
      orthogonalViolations: topologyGeometry.orthogonalViolations,
    },
  );
  check(
    "visual_topology_attack_shape_highlight",
    topologyGeometry.attackHighlight.attackNodeCount >= 1 &&
      topologyGeometry.attackHighlight.boxShadowViolations.length === 0 &&
      topologyGeometry.attackHighlight.shapeMismatches.length === 0,
    topologyGeometry.attackHighlight,
  );
  await assetDrawer.getByRole("button", { name: "Đóng" }).click();
  await leadPage.waitForTimeout(350);
  await leadPage.getByTestId("inspector-toggle").click();
  await leadPage.waitForTimeout(800);
  await leadPage.screenshot({ path: path.join(SHOTS, "02-topology-centered.png") });
  await leadPage.getByTestId("inspector-toggle").click();
  await leadPage.waitForTimeout(350);
  await leadPage.getByTestId("mode-draw").click();

  // --- Assumptions via SQL (overdue + future) ---
  psql(
    `INSERT INTO assumptions (tenant_id, project_id, assumption, impact_if_wrong, verifier, owner, due_date, status) VALUES ('${tenantId}', '${pid}', 'Overdue assumption ${stamp}', 'Spoofing', 'DevInfra', 'Team-Payment', CURRENT_DATE - 5, 'OPEN'), ('${tenantId}', '${pid}', 'Future assumption ${stamp}', 'Tampering', 'DevInfra', 'Team-Payment', CURRENT_DATE + 20, 'OPEN');`,
  );

  // --- Findings UI check ---
  await leadPage.goto(BASE + "/#/projects/" + pid + "/findings");
  await waitForDataRows(leadPage);
  const findingsHeading = await leadPage.getByRole("heading", { name: "Findings" }).innerText();
  const findingsTabs = await leadPage.getByRole("tab").allInnerTexts();
  const findingsFilters = await leadPage.locator("main").innerText();
  const exportExcelCount = await leadPage.getByRole("button", { name: /Export Excel/i }).count();
  const findingsFilterBar = await leadPage.getByTestId("findings-filter-bar").evaluate((el) => ({
    height: Math.round(el.getBoundingClientRect().height),
    flexWrap: getComputedStyle(el).flexWrap,
  }));
  const syncJiraBeforeMenu = await leadPage.getByTestId("findings-sync-jira").count();
  await leadPage.getByTestId("findings-more-menu").click();
  const syncJiraInMenu = await leadPage.getByTestId("findings-sync-jira").count();
  const findingsRefreshInMenu = await leadPage.getByTestId("findings-refresh").count();
  await leadPage.keyboard.press("Escape");
  await leadPage.waitForTimeout(250);
  const tmTabText = await leadPage.locator("table").innerText();
  const tmTable = await readFindingsTable(leadPage);
  await leadPage.getByRole("tab", { name: /VA-CVE/ }).click();
  await leadPage.waitForFunction(() => (document.querySelector("table")?.innerText || "").includes("CVE-2026-0001"), null, { timeout: 30000 });
  const vaTabText = await leadPage.locator("table").innerText();
  const vaTable = await readFindingsTable(leadPage);
  await leadPage.getByRole("tab", { name: /VEX đã lọc/ }).click();
  await leadPage.waitForFunction(() => (document.querySelector("table")?.innerText || "").includes("CVE-2026-0003"), null, { timeout: 30000 });
  const vexTabText = await leadPage.locator("table").innerText();
  const vexTable = await readFindingsTable(leadPage);
  check(
    "findings_board_lists_tm_and_va",
    findingsHeading.includes("Findings") &&
      ["TM-Design", "VA-CVE", "VEX đã lọc"].every((label) => findingsTabs.some((t) => t.includes(label))) &&
      ["mức độ", "trạng thái", "đội ngũ"].every((label) => findingsFilters.toLowerCase().includes(label)) &&
      exportExcelCount === 0 &&
      syncJiraBeforeMenu === 0 &&
      syncJiraInMenu === 1 &&
      findingsRefreshInMenu === 1 &&
      findingsFilterBar.height <= 56 &&
      findingsFilterBar.flexWrap === "nowrap" &&
      tmTabText.includes("AI-ADVISORY") &&
      tmTabText.includes("TM High live " + stamp) &&
      vaTabText.includes("CVE-2026-0001") &&
      vaTabText.includes("CVE-2026-0002") &&
      vaTabText.includes("CVE-2026-0004") &&
      !vaTabText.includes("CVE-2026-0003") &&
      vexTabText.includes("CVE-2026-0003"),
    { findingsTabs, exportExcelCount, syncJiraBeforeMenu, syncJiraInMenu, findingsRefreshInMenu, findingsFilterBar, tmRows: tmTabText.split("\n").length, vaRows: vaTabText.split("\n").length },
  );
  const findingsAudit = {
    headers: { tm: tmTable.headers, va: vaTable.headers, vex: vexTable.headers },
    ownerIndex: tmTable.headers.findIndex((header) => header.toLowerCase() === "đội ngũ"),
    statusIndex: tmTable.headers.findIndex((header) => header.toLowerCase() === "trạng thái"),
    rows: [...tmTable.rows, ...vaTable.rows, ...vexTable.rows],
    tableText: [tmTable.tableText, vaTable.tableText, vexTable.tableText].join("\n"),
    tmText: tmTable.tableText,
    vaText: vaTable.tableText,
    vexText: vexTable.tableText,
  };
  const ownerCells = findingsAudit.rows.map((row) => row.cells[findingsAudit.ownerIndex]).filter(Boolean);
  const allCells = findingsAudit.rows.flatMap((row) => row.cells);
  const rawStatuses = ["OPEN", "IN_PROGRESS", "READY_FOR_RETEST", "NEEDS_CHECK", "CLOSED", "SUPPRESSED_BY_VEX", "PENDING_DECOMMISSION", "OBSOLETE"];
  const findingsAlignment = {
    ownerOneLine: ownerCells.length > 0 && ownerCells.every((cell) => cell.whiteSpace === "nowrap" && cell.text.split("\n").length === 1 && !/\b(APP|INFRA_SIDECAR|SHARED_BASE)\b/.test(cell.text)),
    alignMiddle: allCells.length > 0 && allCells.every((cell) => cell.verticalAlign === "middle"),
    noRawStatus: rawStatuses.every((status) => !new RegExp(`(^|\\s)${status}(\\s|$)`).test(findingsAudit.tableText)),
    localizedStatus: findingsAudit.tmText.includes("Mở") && findingsAudit.vaText.includes("Đã xử lý") && findingsAudit.vexText.includes("Đã lọc VEX"),
    jiraHidden: !findingsAudit.headers.tm.includes("Jira") && !findingsAudit.headers.va.includes("Jira") && !findingsAudit.headers.vex.includes("Jira"),
    ownerSamples: ownerCells.slice(0, 3).map((cell) => ({ text: cell.text, whiteSpace: cell.whiteSpace })),
    headers: findingsAudit.headers,
  };
  check(
    "findings_board_compact_alignment",
    findingsAlignment.ownerOneLine &&
      findingsAlignment.alignMiddle &&
      findingsAlignment.noRawStatus &&
      findingsAlignment.localizedStatus &&
      findingsAlignment.jiraHidden,
    findingsAlignment,
  );
  await leadPage.screenshot({ path: path.join(SHOTS, "03-findings.png") });
  await leadPage.screenshot({ path: path.join(SHOTS, "03-findings-aligned.png") });

  // --- Risk Acceptance UI (VA_LEAD, modal form + 7-column table) ---
  const vaCritical = createdFindings["VA APP Critical live " + stamp];
  const tmHigh = createdFindings["TM High live " + stamp];
  const vaInfra = createdFindings["VA INFRA High live " + stamp];
  await leadPage.goto(BASE + "/#/projects/" + pid + "/signoff");
  await leadPage.getByRole("heading", { name: "Risk Acceptance" }).waitFor({ timeout: 90000 });
  await leadPage.getByTestId("risk-acceptance-new").click();
  const approveDialog = leadPage.getByRole("dialog", { name: "Phê duyệt Risk Acceptance" });
  await approveDialog.waitFor({ timeout: 30000 });
  await approveDialog.getByLabel("Finding").selectOption(vaCritical.finding_id);
  await approveDialog.getByTestId("external-approver-input").fill(APPROVER);
  await approveDialog.getByTestId("approval-reference-input").fill(REFERENCE);
  await approveDialog.getByTestId("review-date-input").fill(isoDate(10));
  await approveDialog.getByTestId("justification-input").fill("Accepted with compensating WAF + monitoring controls");
  await approveDialog.getByTestId("approve-risk-acceptance").click();
  await leadPage.getByText("Đã phê duyệt Risk Acceptance", { exact: true }).waitFor({ timeout: 90000 });
  await leadPage.waitForFunction(
    ({ approver, reference }) => {
      const t = document.querySelector("table")?.innerText || "";
      return t.includes(approver) && t.includes(reference);
    },
    { approver: APPROVER, reference: REFERENCE },
    { timeout: 90000 },
  );
  const snapshotsRes = await api(leadToken, "GET", `/projects/${pid}/snapshots`);
  const snapshot = (snapshotsRes.data || [])[0];
  const acceptedFinding = await api(leadToken, "GET", `/projects/${pid}/findings/${vaCritical.finding_id}`);
  const signoffHeaders = await leadPage.locator("table thead").innerText();
  const riskNewLabel = await leadPage.getByTestId("risk-acceptance-new").innerText();
  const copyBeforeMenu = await leadPage.getByTestId("copy-snapshot").count();
  await leadPage.locator("table tbody tr").first().getByRole("button", { name: "Tùy chọn khác" }).click();
  const copyButtons = await leadPage.getByTestId("copy-snapshot").count();
  await leadPage.keyboard.press("Escape");
  await leadPage.waitForTimeout(250);
  check(
    "va_lead_risk_acceptance_ui",
    ["MÃ SNAPSHOT", "FINDING", "NGƯỜI PHÊ DUYỆT", "CHỨNG TỪ", "NGÀY RÀ SOÁT", "THỜI GIAN KÝ", "THAO TÁC"].every((h) => signoffHeaders.includes(h)) &&
      !signoffHeaders.includes("NGƯỜI KÝ") &&
      !signoffHeaders.includes("RECORDED_BY") &&
      riskNewLabel.includes("Tạo đề xuất") &&
      copyBeforeMenu === 0 &&
      copyButtons === 1 &&
      snapshotsRes.status === 200 &&
      snapshotsRes.data.length === 1 &&
      snapshot.approved_by === lead.me.subject &&
      snapshot.recorded_by === lead.me.subject &&
      snapshot.external_approver_name === APPROVER &&
      snapshot.approval_reference === REFERENCE &&
      /^[0-9a-f]{64}$/.test(snapshot.frozen_payload_hash) &&
      acceptedFinding.data.disposition === "ACCEPT" &&
      acceptedFinding.data.external_approver_name === APPROVER &&
      acceptedFinding.data.approval_reference === REFERENCE,
    { snapshotId: snapshot?.snapshot_id, hash: snapshot?.frozen_payload_hash?.slice(0, 16), disposition: acceptedFinding.data?.disposition, signoffHeaders: signoffHeaders.replace(/\n/g, " | ") },
  );
  await leadPage.getByRole("button", { name: "Xem" }).first().click();
  const detailDialog = leadPage.getByRole("dialog", { name: "Chi tiết Snapshot" });
  const detailPage = detailDialog.getByTestId("word-page");
  await detailPage.waitFor({ timeout: 30000 });
  const detailText = await detailPage.innerText();
  check(
    "risk_acceptance_detail_word_page",
    detailText.includes(APPROVER) && detailText.includes(REFERENCE) && detailText.includes(lead.me.subject) && detailText.includes(snapshot.frozen_payload_hash),
    { length: detailText.length },
  );
  await leadPage.keyboard.press("Escape");
  await detailDialog.waitFor({ state: "detached", timeout: 30000 });
  await leadPage.screenshot({ path: path.join(SHOTS, "04-risk-acceptance.png") });

  // Second acceptance via API with overdue review_date (KPI overdue metric)
  const overdueAccept = await api(leadToken, "POST", `/projects/${pid}/findings/${tmHigh.finding_id}/risk-acceptance`, {
    review_date: isoDate(-5),
    external_approver_name: "Tran Thi B — CRO",
    approval_reference: "BB-2025-099",
    justification: "Accepted with compensating controls — overdue review for KPI test",
  });
  check("va_lead_overdue_acceptance_api", overdueAccept.status === 201, { status: overdueAccept.status });

  // --- KPI Dashboard UI ---
  await leadPage.goto(BASE + "/#/projects/" + pid + "/kpi");
  await leadPage.getByTestId("kpi-total-findings").waitFor({ timeout: 90000 });
  const kpiTexts = {};
  for (const id of [
    "kpi-total-findings",
    "kpi-vex-suppressed",
    "kpi-pending-decommission",
    "kpi-tier1-closure",
    "kpi-acceptance-rate",
    "kpi-fp-rate",
    "kpi-overdue-assumptions",
    "kpi-overdue-risk-acceptance",
    "kpi-due-soon-risk-acceptance",
  ]) {
    kpiTexts[id] = (await leadPage.getByTestId(id).innerText()).trim();
  }
  const kpiRes = await api(leadToken, "GET", `/projects/${pid}/kpi`);
  const kpi = kpiRes.data;
  const kpiAiCard = await leadPage.getByTestId("kpi-ai-card").innerText();
  check(
    "kpi_dashboard_values",
    kpiRes.status === 200 &&
      kpi.findings.total === 6 &&
      kpi.findings.by_severity.Critical === 1 &&
      kpi.findings.by_severity.High === 4 &&
      kpi.findings.by_severity.Medium === 1 &&
      kpi.findings.by_severity.Low === 0 &&
      kpi.findings.tm_design.total === 2 &&
      kpi.findings.va_cve.total === 4 &&
      kpi.findings.by_owner_type.APP === 4 &&
      kpi.findings.by_owner_type.INFRA_SIDECAR === 1 &&
      kpi.findings.by_owner_type.SHARED_BASE === 1 &&
      kpi.findings.vex_suppressed === 1 &&
      kpi.findings.pending_decommission === 0 &&
      kpi.ai_advisory.total === 4 &&
      kpi.ai_advisory.accepted === 1 &&
      kpi.ai_advisory.dismissed === 1 &&
      kpi.ai_advisory.pending_review === 2 &&
      kpi.ai_advisory.acceptance_rate === 0.5 &&
      kpi.ai_advisory.false_positive_rate === 0.5 &&
      kpi.governance.assumptions_total === 2 &&
      kpi.governance.assumptions_overdue === 1 &&
      kpi.governance.risk_acceptance_total === 2 &&
      kpi.governance.risk_acceptance_overdue === 1 &&
      kpi.governance.risk_acceptance_due_soon === 1 &&
      kpi.governance.tier1_total === 5 &&
      kpi.governance.tier1_closed === 1 &&
      kpi.governance.tier1_closure_rate === 0.2 &&
      kpiTexts["kpi-total-findings"] === "6" &&
      kpiTexts["kpi-tier1-closure"] === "20% · 1/5" &&
      kpiTexts["kpi-acceptance-rate"] === "50%" &&
      kpiTexts["kpi-fp-rate"] === "50%" &&
      kpiTexts["kpi-overdue-assumptions"] === "1" &&
      kpiTexts["kpi-overdue-risk-acceptance"] === "1" &&
      kpiTexts["kpi-due-soon-risk-acceptance"] === "1" &&
      kpiAiCard.includes("1 chấp nhận · 1 bỏ qua · 2 chờ duyệt"),
    { kpiTexts, governance: kpi.governance, ai: kpi.ai_advisory, kpiAiCard: kpiAiCard.replace(/\n/g, " | ") },
  );
  const severitySvg = await leadPage.getByTestId("kpi-severity-bars").evaluate((el) => el.tagName.toLowerCase());
  check("kpi_svg_bars_rendered", severitySvg === "svg", { severitySvg });
  await leadPage.waitForTimeout(700);
  const stackedBars = await leadPage.evaluate(() => {
    return ["kpi-tm-vs-va", "kpi-owner-type"].map((id) => {
      const root = document.querySelector(`[data-testid="${id}"]`);
      const label = root.querySelector("p");
      const bar = root.querySelector(`[data-testid="${id}-bar"]`);
      const segs = Array.from(bar.querySelectorAll(".kpi-bar-fill"));
      const lr = label.getBoundingClientRect();
      const br = bar.getBoundingClientRect();
      return {
        id,
        labelLeft: Math.round(lr.left),
        barLeft: Math.round(br.left),
        barWidth: Math.round(br.width),
        segCount: segs.length,
        segWidths: segs.map((seg) => Math.round(seg.getBoundingClientRect().width)),
        cls: bar.className,
      };
    });
  });
  check(
    "kpi_stacked_bars_aligned_left",
    stackedBars.every(
      (bar) =>
        Math.abs(bar.labelLeft - bar.barLeft) <= 1 &&
        bar.barWidth > 200 &&
        bar.segCount > 0 &&
        bar.segWidths.some((width) => width > 0) &&
        bar.cls.includes("w-full"),
    ),
    stackedBars,
  );
  await leadPage.screenshot({ path: path.join(SHOTS, "05-kpi-dashboard.png") });

  // --- Sidebar collapsed screenshot on KPI + badge dot + tooltip ---
  await toggleSidebar(leadPage);
  const kpiCollapsed = await sidebarState(leadPage);
  const badgeDot = await leadPage.getByTestId("nav-triage-badge").first().evaluate((el) => ({ cls: el.className, w: el.getBoundingClientRect().width }));
  await leadPage.locator('a[aria-label="Tổng quan KPI"]').hover();
  await leadPage.waitForTimeout(300);
  const kpiTooltip = await leadPage.getByTestId("nav-tooltip-kpi").evaluate((el) => ({ text: el.innerText, opacity: getComputedStyle(el).opacity }));
  check(
    "sidebar_collapsed_kpi_badge_and_tooltip",
    kpiCollapsed.collapsed === "true" &&
      kpiCollapsed.width >= 55 &&
      kpiCollapsed.width <= 65 &&
      kpiCollapsed.storage === "collapsed" &&
      badgeDot.cls.includes("rounded-full") &&
      badgeDot.w > 0 &&
      kpiTooltip.text === "Tổng quan KPI" &&
      kpiTooltip.opacity === "1",
    { kpiCollapsed: { collapsed: kpiCollapsed.collapsed, width: kpiCollapsed.width, storage: kpiCollapsed.storage }, badgeDot, kpiTooltip },
  );
  await leadPage.screenshot({ path: path.join(SHOTS, "05b-kpi-sidebar-collapsed.png") });
  await toggleSidebar(leadPage);

  // --- Exports: Excel + TM-BOM from dropdown ---
  const xlsxPath = path.join(SHOTS, "export.xlsx");
  const xlsx = await exportFromMenu(leadPage, "kpi-export-excel", xlsxPath);
  const xlsxMagic = fs.readFileSync(xlsxPath).subarray(0, 2).toString("utf8");
  check("export_excel_download", xlsx.size > 1000 && xlsxMagic === "PK" && xlsx.filename.endsWith(".xlsx"), { filename: xlsx.filename, size: xlsx.size });

  const tmbomPath = path.join(SHOTS, "tmbom.json");
  const tmbomDl = await exportFromMenu(leadPage, "kpi-export-tmbom", tmbomPath);
  const tmbomRaw = fs.readFileSync(tmbomPath, "utf8");
  const tmbom = JSON.parse(tmbomRaw);
  const tmbomStates = Object.fromEntries(tmbom.vulnerabilities.map((v) => [v.description, v.analysis.state]));
  const tmbomLeak = [SECRET_NOTES, SECRET_EVIDENCE].filter((s) => tmbomRaw.includes(s));
  const tmbomComponents = tmbom.components.map((c) => c.name);
  const tmbomServices = tmbom.services.map((s) => s.name);
  const tmbomDeps = Object.fromEntries(tmbom.dependencies.map((d) => [d.ref, d.dependsOn]));
  check(
    "export_tmbom_cyclonedx",
    tmbomDl.filename.endsWith(".json") &&
      tmbom.bomFormat === "CycloneDX" &&
      tmbom.specVersion === "1.5" &&
      tmbom.metadata.tools[0].name === "sac-tm-tmbom-exporter" &&
      tmbom.metadata.properties.some((p) => p.name === "sac:tmbom:schema" && p.value === "sac-tm.tmbom.v2") &&
      ["ext-user", "waf-edge", "ing-public", "svc-payment-gw", "mq-orders", "redis-cache", "sso-keycloak", "svc-sidecar", "db-core", "nas-storage"].every((k) => tmbomComponents.includes(k)) &&
      tmbomServices.includes("ext-user->waf-edge:https-webhook") &&
      tmbomServices.includes("mq-orders->db-core:postgres-tls") &&
      tmbomDeps["flow:ext-user->waf-edge:https-webhook"].includes("asset:ext-user") &&
      tmbomDeps["flow:ext-user->waf-edge:https-webhook"].includes("asset:waf-edge") &&
      tmbom.vulnerabilities.length === 6 &&
      tmbomStates["VA APP Closed live " + stamp] === "resolved" &&
      tmbomStates["VA SHARED VEX live " + stamp] === "not_affected" &&
      tmbomStates["VA APP Critical live " + stamp] === "exploitable" &&
      tmbom.annotations.length === 4 &&
      tmbomLeak.length === 0,
    { components: tmbomComponents, services: tmbomServices, vulns: tmbom.vulnerabilities.length, states: tmbomStates, annotations: tmbom.annotations.length, tmbomLeak },
  );

  await leadPage.getByTestId("toast").first().waitFor({ timeout: 10000 });
  const kpiToast = await leadPage.evaluate(() => {
    const toast = document.querySelector('[data-testid="toast"]');
    const viewport = document.querySelector('[data-testid="toast-viewport"]');
    const button = document.querySelector('[data-testid="kpi-export-menu"]');
    const tr = toast.getBoundingClientRect();
    const vr = viewport.getBoundingClientRect();
    const br = button.getBoundingClientRect();
    const overlap = !(tr.right <= br.left || tr.left >= br.right || tr.bottom <= br.top || tr.top >= br.bottom);
    return {
      top: Math.round(vr.top),
      centerX: Math.round(vr.left + vr.width / 2),
      viewportCenter: Math.round(window.innerWidth / 2),
      toastBottom: Math.round(tr.bottom),
      buttonTop: Math.round(br.top),
      overlap,
      cls: viewport.className,
    };
  });
  check(
    "kpi_toast_centered_no_overlap",
    kpiToast.top >= 6 &&
      kpiToast.top <= 20 &&
      Math.abs(kpiToast.centerX - kpiToast.viewportCenter) <= 2 &&
      kpiToast.overlap === false &&
      kpiToast.cls.includes("top-2") &&
      kpiToast.cls.includes("left-1/2") &&
      kpiToast.cls.includes("-translate-x-1/2"),
    kpiToast,
  );
  await leadPage.screenshot({ path: path.join(SHOTS, "04-kpi-toast.png") });

  // --- Global topbar user popover (theme + logout) ---
  const themeButtonsBefore = (await leadPage.getByTestId("theme-light").count()) + (await leadPage.getByTestId("theme-dark").count()) + (await leadPage.getByTestId("theme-system").count());
  const userMenuLabel = await leadPage.getByTestId("user-menu-button").innerText();
  await leadPage.getByTestId("user-menu-button").click();
  await leadPage.getByTestId("user-menu-panel").waitFor({ timeout: 10000 });
  const userPanel = await leadPage.getByTestId("user-menu-panel").innerText();
  const themeButtonsInPanel = (await leadPage.getByTestId("theme-light").count()) + (await leadPage.getByTestId("theme-dark").count()) + (await leadPage.getByTestId("theme-system").count());
  const logoutInPanel = await leadPage.getByTestId("logout-button").count();
  check(
    "global_topbar_user_popover",
    themeButtonsBefore === 0 &&
      userMenuLabel.includes("va-lead") &&
      userMenuLabel.includes("VA_LEAD") &&
      themeButtonsInPanel === 3 &&
      logoutInPanel === 1 &&
      userPanel.includes("Sáng") &&
      userPanel.includes("Tối") &&
      userPanel.includes("Hệ thống") &&
      userPanel.includes("Đăng xuất"),
    { themeButtonsBefore, userMenuLabel: userMenuLabel.replace(/\n/g, " | "), themeButtonsInPanel, logoutInPanel },
  );

  // --- Word preview modal (.word-page white in Dark Mode) + .docx download ---
  await leadPage.getByTestId("theme-dark").click();
  await leadPage.waitForFunction(() => document.documentElement.classList.contains("dark"), null, { timeout: 10000 });
  await leadPage.keyboard.press("Escape");
  await leadPage.waitForTimeout(250);
  await leadPage.getByTestId("kpi-export-menu").click();
  await leadPage.getByTestId("kpi-export-word").click();
  const wordDialog = leadPage.getByRole("dialog", { name: "Word Report Preview (.docx)" });
  const wordPage = wordDialog.getByTestId("word-page");
  await wordPage.waitFor({ timeout: 90000 });
  const wordPreviewText = await wordPage.innerText();
  const wordPreviewLeak = [SECRET_NOTES, SECRET_EVIDENCE].filter((s) => wordPreviewText.includes(s));
  check(
    "word_preview_sections_and_grc",
    wordPreviewText.includes(projectName) &&
      wordPreviewText.includes("5.1 APP") &&
      wordPreviewText.includes("5.2 INFRA_SIDECAR") &&
      wordPreviewText.includes("5.3 SHARED_BASE") &&
      wordPreviewText.includes("8.2 Immutable Snapshots") &&
      wordPreviewText.includes(APPROVER) &&
      wordPreviewText.includes(REFERENCE) &&
      wordPreviewText.includes(lead.me.subject) &&
      wordPreviewText.includes(snapshot.frozen_payload_hash) &&
      wordPreviewText.includes("Overdue assumption " + stamp) &&
      wordPreviewLeak.length === 0,
    { wordPreviewLeak, length: wordPreviewText.length },
  );
  const wordColors = await wordPage.evaluate((el) => {
    const cs = getComputedStyle(el);
    return { bg: cs.backgroundColor, color: cs.color, dark: document.documentElement.classList.contains("dark") };
  });
  check(
    "word_page_white_in_dark_mode",
    wordColors.dark === true && wordColors.bg === "rgb(255, 255, 255)" && wordColors.color === "rgb(17, 24, 39)",
    wordColors,
  );
  await leadPage.screenshot({ path: path.join(SHOTS, "06-word-preview-dark.png") });
  const docxPath = path.join(SHOTS, "report.docx");
  const docxDl = await downloadByClick(leadPage, "word-download-docx", docxPath);
  const docxMagic = fs.readFileSync(docxPath).subarray(0, 2).toString("utf8");
  const docxBody = docxText(docxPath);
  const docxLeak = [SECRET_NOTES, SECRET_EVIDENCE].filter((s) => docxBody.includes(s));
  check(
    "export_word_docx",
    docxDl.filename.endsWith(".docx") &&
      docxMagic === "PK" &&
      docxDl.size > 5000 &&
      docxBody.includes(projectName) &&
      docxBody.includes("5.1 APP") &&
      docxBody.includes("5.2 INFRA_SIDECAR") &&
      docxBody.includes("5.3 SHARED_BASE") &&
      docxBody.includes(APPROVER) &&
      docxBody.includes(REFERENCE) &&
      docxBody.includes(lead.me.subject) &&
      docxBody.includes(snapshot.frozen_payload_hash) &&
      docxLeak.length === 0,
    { filename: docxDl.filename, size: docxDl.size, docxLeak },
  );
  await leadPage.keyboard.press("Escape");
  await wordDialog.waitFor({ state: "detached", timeout: 30000 });
  await leadPage.getByTestId("user-menu-button").click();
  await leadPage.getByTestId("user-menu-panel").waitFor({ timeout: 10000 });
  await leadPage.getByTestId("theme-light").click();
  await leadPage.waitForFunction(() => !document.documentElement.classList.contains("dark"), null, { timeout: 10000 });
  await leadPage.keyboard.press("Escape");
  await leadPage.waitForTimeout(250);

  // --- Project Settings UI: legacy /members route + policy tab ---
  const engineerPre = await loginAs(browser, "va-engineer");
  const engineerSubject = engineerPre.me.subject;
  check("va_engineer_login", engineerPre.me.role === "VA_ENGINEER" && engineerPre.me.permissions.approve_risk_acceptance === false, {
    role: engineerPre.me.role,
    subject: engineerSubject,
  });
  await closeSession(engineerPre, "va-engineer-pre");
  const devPre = await loginAs(browser, "dev-infra");
  const devSubject = devPre.me.subject;
  check("dev_infra_login", devPre.me.role === "DEV_INFRA" && devPre.me.permissions.write_project_data === false, {
    role: devPre.me.role,
    subject: devSubject,
  });
  await closeSession(devPre, "dev-infra-pre");

  await leadPage.goto(BASE + "/#/projects/" + pid + "/members");
  await leadPage.getByRole("heading", { name: "Cài đặt dự án" }).waitFor({ timeout: 90000 });
  const settingsTabs = await leadPage.getByRole("tab").allInnerTexts();
  await leadPage.getByTestId("member-subject-input").fill(engineerSubject);
  await leadPage.getByLabel("Vai trò").selectOption("VA_ENGINEER");
  await leadPage.getByRole("button", { name: "Thêm thành viên" }).click();
  await leadPage.getByText("Đã thêm thành viên", { exact: true }).waitFor({ timeout: 60000 });
  await leadPage.getByTestId("member-subject-input").fill(devSubject);
  await leadPage.getByLabel("Vai trò").selectOption("DEV_INFRA");
  await leadPage.getByRole("button", { name: "Thêm thành viên" }).click();
  await leadPage.getByText("Đã thêm thành viên", { exact: true }).waitFor({ timeout: 60000 });
  await leadPage.waitForFunction(() => document.querySelectorAll("table tbody tr").length === 3, null, { timeout: 60000 });
  const membersTable = await leadPage.locator("table").innerText();
  await leadPage.screenshot({ path: path.join(SHOTS, "08-settings.png") });
  await leadPage.getByRole("tab", { name: /Chính sách AI & Từ điển/ }).click();
  await leadPage.getByTestId("project-policy-select").waitFor({ timeout: 30000 });
  const policyValue = await leadPage.getByTestId("project-policy-select").inputValue();
  await leadPage.getByTestId("project-glossary-input").fill("PAY-GW, CARD-VAULT");
  await leadPage.getByTestId("project-policy-save").click();
  await leadPage.getByText("Đã lưu chính sách dự án", { exact: true }).waitFor({ timeout: 60000 });
  const projectAfterPolicy = await api(leadToken, "GET", `/projects/${pid}`);
  check(
    "va_lead_project_settings_ui",
    ["Thành viên", "Chính sách AI & Từ điển"].every((label) => settingsTabs.some((t) => t.includes(label))) &&
      membersTable.includes(engineerSubject) &&
      membersTable.includes("VA_ENGINEER") &&
      membersTable.includes(devSubject) &&
      membersTable.includes("DEV_INFRA") &&
      policyValue === "CLOUD_ZDR" &&
      projectAfterPolicy.status === 200 &&
      (projectAfterPolicy.data.glossary_terms || []).includes("PAY-GW") &&
      (projectAfterPolicy.data.glossary_terms || []).includes("CARD-VAULT"),
    { settingsTabs, policyValue, glossary: projectAfterPolicy.data?.glossary_terms, rows: 3 },
  );

  // --- Audit Log UI (VA_LEAD tenant-wide, compact table + JSON drawer) ---
  await leadPage.goto(BASE + "/#/audit");
  await leadPage.waitForFunction(
    () => {
      const t = document.querySelector("table")?.innerText || "";
      return t.includes("risk_acceptance.approved") && t.includes("report.word_exported") && t.includes("report.tmbom_exported");
    },
    null,
    { timeout: 90000 },
  );
  const auditTable = await leadPage.locator("table").innerText();
  const auditMain = await leadPage.locator("main").innerText();
  const requiredEvents = [
    "project.created",
    "ai.preview_generated",
    "ai.analysis_completed",
    "ai.proposal_accepted",
    "ai.proposal_dismissed",
    "risk_acceptance.approved",
    "snapshot.created",
    "report.word_exported",
    "report.tmbom_exported",
    "project.member_added",
  ];
  const missingEvents = requiredEvents.filter((ev) => !auditTable.includes(ev));
  const firstEventType = (await leadPage.locator("table tbody tr").first().locator("td").first().innerText()).trim();
  await leadPage.locator("table tbody tr").first().click();
  const auditDrawer = leadPage.getByTestId("audit-drawer");
  await auditDrawer.waitFor({ timeout: 30000 });
  const auditDrawerText = await auditDrawer.innerText();
  await leadPage.keyboard.press("Escape");
  await auditDrawer.waitFor({ state: "detached", timeout: 30000 });
  check(
    "va_lead_audit_tenant_wide",
    missingEvents.length === 0 &&
      auditTable.includes("VA_LEAD") &&
      !auditMain.includes("Append-only") &&
      !auditMain.includes("hash-chain SHA-256") &&
      auditDrawerText.includes(firstEventType) &&
      auditDrawerText.toLowerCase().includes("metadata"),
    { missingEvents, firstEventType, drawerLength: auditDrawerText.length },
  );
  await leadPage.screenshot({ path: path.join(SHOTS, "07-audit.png") });
  // --- Architecture YAML template download + import + clean diagram ---
  const yamlProject = await api(leadToken, "POST", "/projects", { name: `YAML Live ${stamp}`, ai_policy: "DISABLED" });
  const yamlPid = yamlProject.data?.project_id;
  await leadPage.goto(BASE + "/#/projects/" + yamlPid + "/diagram");
  await leadPage.getByRole("heading", { name: "Sơ đồ & Đầu vào" }).waitFor({ timeout: 90000 });
  await leadPage.waitForSelector('[data-testid="drawio-frame"][data-ready="true"]', { timeout: 150000 });
  await leadPage.waitForTimeout(1500);
  await leadPage.getByTestId("studio-more-menu").click();
  const [dlTemplate] = await Promise.all([
    leadPage.waitForEvent("download", { timeout: 90000 }),
    leadPage.getByTestId("studio-more-template-yaml").click(),
  ]);
  const templatePath = path.join(SHOTS, "architecture-template.yaml");
  await dlTemplate.saveAs(templatePath);
  const templateText = fs.readFileSync(templatePath, "utf8");
  await leadPage.getByTestId("studio-more-menu").click();
  await leadPage.getByTestId("studio-more-import-yaml").click();
  const yamlDialog = leadPage.getByRole("dialog", { name: "Nạp Architecture YAML" });
  await yamlDialog.waitFor({ timeout: 30000 });
  await yamlDialog.getByTestId("yaml-import-file").setInputFiles(templatePath);
  await yamlDialog.getByTestId("yaml-import-submit").click();
  await leadPage.getByText("Đã nạp YAML — 4 assets, 3 flows", { exact: true }).waitFor({ timeout: 90000 });
  await yamlDialog.waitFor({ state: "detached", timeout: 30000 });
  await leadPage.waitForTimeout(2500);
  const yamlDraw = await leadPage.evaluate(() => {
    const iframe = document.querySelector('[data-testid="drawio-frame"] iframe');
    const text = iframe?.contentDocument?.body?.innerText || "";
    return {
      text,
      hasPeople: text.includes("Khách hàng"),
      hasWaf: text.includes("waf-edge"),
      hasService: text.includes("svc-payment-gw"),
      hasDb: text.includes("db-core"),
      hasFlows: text.includes("PUBLIC_AUTH_ENDPOINT") && text.includes("postgres-tls") && text.includes("MTLS"),
      hasZones: ["EXTERNAL", "DMZ", "APP", "DATA"].every((zone) => text.includes(zone)),
    };
  });
  const yamlExport = await api(leadToken, "GET", `/projects/${yamlPid}/architecture/export-yaml`);
  const yamlExportText = Buffer.isBuffer(yamlExport.data) ? yamlExport.data.toString("utf8") : String(yamlExport.data || "");
  const yamlAudit = await api(leadToken, "GET", `/audit/events?project_id=${yamlPid}`);
  const yamlAuditEvents = (yamlAudit.data?.events || []).filter((event) => event.event?.event_type === "architecture.yaml_imported");
  await leadPage.getByTestId("mode-visual").click();
  await leadPage.getByTestId("topology-canvas").waitFor({ timeout: 30000 });
  await leadPage.getByTestId("topology-node-people-customer").waitFor({ timeout: 30000 });
  await leadPage.waitForFunction(() => document.querySelector('[data-testid="topology-canvas"]')?.getAttribute("data-layout-engine") === "elk", null, { timeout: 60000 });
  await leadPage.waitForTimeout(250);
  const yamlVisual = await leadPage.evaluate(() => {
    const nodes = Array.from(document.querySelectorAll('button[data-testid^="topology-node-"]'));
    const zones = Array.from(document.querySelectorAll('[data-testid^="topology-zone-"]'));
    const people = document.querySelector('[data-testid="topology-node-people-customer"]');
    const labels = Array.from(document.querySelectorAll('[data-testid^="topology-edge-label-"]'));
    return {
      nodeCount: nodes.length,
      zoneCount: zones.length,
      labelCount: labels.length,
      peopleText: (people?.innerText || "").trim(),
      allText: nodes.map((node) => (node.innerText || "").trim()).join(" | "),
    };
  });
  const yamlInspectorToggle = leadPage.getByTestId("inspector-toggle");
  if ((await yamlInspectorToggle.getAttribute("aria-pressed")) === "true") {
    await yamlInspectorToggle.click();
    await leadPage.waitForTimeout(600);
  }
  await leadPage.screenshot({ path: path.join(SHOTS, "03-yaml-import-result.png") });
  check(
    "architecture_yaml_template_import_clean_diagram",
    yamlProject.status === 201 &&
      dlTemplate.suggestedFilename().endsWith(".yaml") &&
      ["EXTERNAL", "DMZ", "APP", "DATA"].every((zone) => templateText.includes(`zone: ${zone}`)) &&
      templateText.includes("component_type: people_actor") &&
      templateText.includes("flows:") &&
      yamlDraw.hasPeople &&
      yamlDraw.hasWaf &&
      yamlDraw.hasService &&
      yamlDraw.hasDb &&
      yamlDraw.hasFlows &&
      yamlDraw.hasZones &&
      yamlExport.status === 200 &&
      yamlExport.contentType.includes("application/yaml") &&
      yamlExportText.includes("people-customer") &&
      !yamlExportText.includes("_flag_sources") &&
      !yamlExportText.includes("tenant_id") &&
      yamlAuditEvents.length >= 1 &&
      yamlVisual.nodeCount === 4 &&
      yamlVisual.zoneCount === 4 &&
      yamlVisual.labelCount === 3 &&
      yamlVisual.peopleText.includes("Khách hàng") &&
      yamlVisual.peopleText.includes("Người dùng thường") &&
      !yamlVisual.allText.includes("Team-") &&
      !yamlVisual.allText.includes("ACTIVE"),
    {
      yamlProjectStatus: yamlProject.status,
      templateFile: dlTemplate.suggestedFilename(),
      yamlDraw: { ...yamlDraw, text: yamlDraw.text.replace(/\n/g, " | ").slice(0, 260) },
      yamlExportStatus: yamlExport.status,
      yamlExportType: yamlExport.contentType,
      yamlAuditEvents: yamlAuditEvents.length,
      yamlVisual,
    },
  );
  await closeSession(lead, "va-lead");

  // ---------- VA_ENGINEER ----------
  const eng = await loginAs(browser, "va-engineer");
  const engPage = eng.page;
  const engToken = await pageToken(engPage);
  const engNav = await engPage.locator("nav").innerText();
  const engSidebar = await checkSidebarToggle(engPage, "va-engineer");
  check(
    "va_engineer_nav",
    engNav.includes("Tổng quan KPI") &&
      engNav.includes("Hàng đợi xử lý") &&
      engNav.includes("Cài đặt dự án") &&
      !engNav.includes("Audit Log") &&
      engSidebar.ok,
    { nav: engNav.replace(/\n/g, " | "), sidebar: engSidebar },
  );
  await engPage.goto(BASE + "/#/projects/" + pid + "/signoff");
  await engPage.getByTestId("risk-acceptance-readonly").waitFor({ timeout: 90000 });
  const engReadonly = await engPage.getByTestId("risk-acceptance-readonly").innerText();
  const engHasForm = await engPage.getByTestId("external-approver-input").count();
  const engHasNew = await engPage.getByTestId("risk-acceptance-new").count();
  check("va_engineer_signoff_readonly", engReadonly.includes("Chỉ xem") && engHasForm === 0 && engHasNew === 0, { engReadonly, engHasForm, engHasNew });

  const engAccept = await api(engToken, "POST", `/projects/${pid}/findings/${vaInfra.finding_id}/risk-acceptance`, {
    review_date: isoDate(30),
    external_approver_name: APPROVER,
    approval_reference: REFERENCE,
    justification: "VA_ENGINEER must be blocked by Maker-Checker",
  });
  const engPolicy = await api(engToken, "PATCH", `/projects/${pid}`, { ai_policy: "DISABLED" });
  const engMembers = await api(engToken, "POST", `/projects/${pid}/members`, { user_subject: "user-x", role: "DEV_INFRA" });
  const engAudit = await api(engToken, "GET", "/audit/events");
  const engWord = await api(engToken, "POST", `/projects/${pid}/reports/word`);
  const engTmbom = await api(engToken, "POST", `/projects/${pid}/reports/tmbom`);
  const engKpi = await api(engToken, "GET", `/projects/${pid}/kpi`);
  const engCreate = await api(engToken, "POST", "/projects", { name: "Engineer Live " + stamp });
  const engCreatePolicy = await api(engToken, "POST", "/projects", { name: "Engineer Policy Bypass " + stamp, ai_policy: "CLOUD_ZDR" });
  const engNewPid = engCreate.data?.project_id;
  const engNewGet = engNewPid ? await api(engToken, "GET", `/projects/${engNewPid}`) : { status: 0 };
  const engNewMembers = engNewPid ? await api(engToken, "GET", `/projects/${engNewPid}/members`) : { status: 0, data: [] };
  check(
    "va_engineer_maker_checker_api",
    engAccept.status === 403 &&
      engPolicy.status === 403 &&
      engMembers.status === 403 &&
      engAudit.status === 403 &&
      engWord.status === 200 &&
      engWord.contentType.includes("wordprocessingml") &&
      engTmbom.status === 200 &&
      engKpi.status === 200 &&
      engCreate.status === 201 &&
      engCreatePolicy.status === 403 &&
      engNewGet.status === 200 &&
      engNewMembers.status === 200 &&
      engNewMembers.data.length === 1 &&
      engNewMembers.data[0].role === "VA_ENGINEER",
    {
      statuses: {
        riskAcceptance: engAccept.status,
        policy: engPolicy.status,
        members: engMembers.status,
        audit: engAudit.status,
        word: engWord.status,
        tmbom: engTmbom.status,
        kpi: engKpi.status,
        create: engCreate.status,
        createPolicy: engCreatePolicy.status,
      },
      selfMembership: engNewMembers.data,
    },
  );
  await engPage.goto(BASE + "/#/projects/" + pid + "/ai");
  await engPage.getByTestId("ai-policy-badge").waitFor({ timeout: 90000 });
  const engAiBadge = await engPage.getByTestId("ai-policy-badge").innerText();
  const engForbidden = await engPage.getByTestId("forbidden-card").count();
  check("va_engineer_ai_page_allowed", engAiBadge.includes("CLOUD_ZDR") && engForbidden === 0, { engAiBadge });
  await waitForDataRows(engPage);
  await engPage.screenshot({ path: path.join(SHOTS, "09-engineer-ai.png") });
  await engPage.goto(BASE + "/#/projects/" + pid + "/kpi");
  await engPage.getByTestId("kpi-total-findings").waitFor({ timeout: 90000 });
  await engPage.getByTestId("kpi-export-menu").click();
  const engWordBtn = await engPage.getByTestId("kpi-export-word").count();
  await engPage.keyboard.press("Escape");
  const engAiCard = await engPage.getByTestId("kpi-ai-card").count();
  check("va_engineer_kpi_word_button", engWordBtn === 1 && engAiCard === 1, { engWordBtn, engAiCard });

  await engPage.goto(BASE + "/#/projects/" + pid + "/settings");
  await engPage.getByRole("heading", { name: "Cài đặt dự án" }).waitFor({ timeout: 90000 });
  const engSettingsReadonly = await engPage.getByTestId("settings-readonly").innerText();
  const engMemberInput = await engPage.getByTestId("member-subject-input").count();
  await engPage.getByRole("tab", { name: /Chính sách AI & Từ điển/ }).click();
  await engPage.getByTestId("project-policy-select").waitFor({ timeout: 30000 });
  const engPolicyDisabled = await engPage.getByTestId("project-policy-select").isDisabled();
  const engGlossaryDisabled = await engPage.getByTestId("project-glossary-input").isDisabled();
  const engPolicySave = await engPage.getByTestId("project-policy-save").count();
  check(
    "va_engineer_settings_readonly",
    engSettingsReadonly.includes("Chỉ xem") && engMemberInput === 0 && engPolicyDisabled && engGlossaryDisabled && engPolicySave === 0,
    { engSettingsReadonly, engMemberInput, engPolicyDisabled, engGlossaryDisabled, engPolicySave },
  );
  await closeSession(eng, "va-engineer");

  // ---------- DEV_INFRA ----------
  const dev = await loginAs(browser, "dev-infra");
  const devPage = dev.page;
  const devToken = await pageToken(devPage);
  const devNav = await devPage.locator("nav").innerText();
  const devSidebar = await checkSidebarToggle(devPage, "dev-infra");
  check(
    "dev_infra_nav",
    devNav.includes("Tổng quan KPI") &&
      devNav.includes("Hàng đợi xử lý") &&
      devNav.includes("Findings") &&
      devNav.includes("Risk Acceptance") &&
      !devNav.includes("Cài đặt dự án") &&
      !devNav.includes("Audit Log") &&
      devSidebar.ok,
    { nav: devNav.replace(/\n/g, " | "), sidebar: devSidebar },
  );
  await devPage.goto(BASE + "/#/projects/" + pid + "/ai");
  await devPage.waitForSelector('[data-testid="forbidden-card"]', { timeout: 90000 });
  const devForbidden = await devPage.locator('[data-testid="forbidden-card"]').innerText();
  check("dev_infra_ai_forbidden", devForbidden.includes("403") && devForbidden.includes("VA_LEAD"), devForbidden.replace(/\n/g, " | ").slice(0, 160));
  await devPage.goto(BASE + "/#/projects/" + pid + "/settings");
  await devPage.waitForSelector('[data-testid="forbidden-card"]', { timeout: 90000 });
  const devSettingsForbidden = await devPage.locator('[data-testid="forbidden-card"]').innerText();
  check(
    "dev_infra_settings_forbidden",
    devSettingsForbidden.includes("403") && devSettingsForbidden.includes("Cài đặt dự án") && devSettingsForbidden.includes("VA_LEAD"),
    devSettingsForbidden.replace(/\n/g, " | ").slice(0, 160),
  );
  await devPage.goto(BASE + "/#/projects/" + pid + "/kpi");
  await devPage.getByTestId("kpi-total-findings").waitFor({ timeout: 90000 });
  await devPage.getByTestId("kpi-export-menu").click();
  const devWordBtn = await devPage.getByTestId("kpi-export-word").count();
  await devPage.keyboard.press("Escape");
  const devAiCard = await devPage.getByTestId("kpi-ai-card").count();
  check("dev_infra_kpi_no_word_button", devWordBtn === 0 && devAiCard === 0, { devWordBtn, devAiCard });
  await devPage.screenshot({ path: path.join(SHOTS, "10-dev-kpi.png") });

  await devPage.goto(BASE + "/#/projects/" + pid + "/findings");
  await waitForDataRows(devPage);
  await devPage.locator("table tbody tr").first().click();
  const devDrawer = devPage.getByRole("dialog").first();
  await devDrawer.waitFor({ timeout: 30000 });
  const devDrawerText = await devDrawer.innerText();
  const devNotesTab = await devDrawer.getByRole("tab", { name: /SAC Exploit Notes/ }).count();
  const devEvidenceTab = await devDrawer.getByRole("tab", { name: /VA Raw Evidence/ }).count();
  await devPage.keyboard.press("Escape");
  await devDrawer.waitFor({ state: "detached", timeout: 30000 });
  check(
    "dev_infra_findings_drawer_masks_notes",
    devNotesTab === 0 && devEvidenceTab === 0 && !devDrawerText.includes("bị ẩn với vai trò"),
    { devNotesTab, devEvidenceTab },
  );

  const devFindings = await api(devToken, "GET", `/projects/${pid}/findings`);
  const devFindingsRaw = JSON.stringify(devFindings.data);
  const devLeak = [SECRET_NOTES, SECRET_EVIDENCE].filter((s) => devFindingsRaw.includes(s));
  const devHasNotesKey = (devFindings.data || []).some((f) => "sac_exploit_notes" in f || "va_raw_evidence" in f);
  const devClose = await api(devToken, "PATCH", `/projects/${pid}/findings/${vaInfra.finding_id}/status`, { status: "CLOSED" });
  const devRetest = await api(devToken, "PATCH", `/projects/${pid}/findings/${vaInfra.finding_id}/status`, { status: "READY_FOR_RETEST" });
  const devWord = await api(devToken, "POST", `/projects/${pid}/reports/word`);
  const devTmbom = await api(devToken, "POST", `/projects/${pid}/reports/tmbom`);
  const devAudit = await api(devToken, "GET", "/audit/events");
  const devAccept = await api(devToken, "POST", `/projects/${pid}/findings/${vaInfra.finding_id}/risk-acceptance`, {
    review_date: isoDate(30),
    external_approver_name: APPROVER,
    approval_reference: REFERENCE,
    justification: "DEV_INFRA must never approve risk acceptance",
  });
  check(
    "dev_infra_rbac_and_no_leak",
    devFindings.status === 200 &&
      devLeak.length === 0 &&
      !devHasNotesKey &&
      devClose.status === 403 &&
      devRetest.status === 200 &&
      devWord.status === 403 &&
      devTmbom.status === 200 &&
      devAudit.status === 403 &&
      devAccept.status === 403,
    {
      leak: devLeak,
      hasNotesKey: devHasNotesKey,
      statuses: { close: devClose.status, retest: devRetest.status, word: devWord.status, tmbom: devTmbom.status, audit: devAudit.status, accept: devAccept.status },
    },
  );
  await closeSession(dev, "dev-infra");

  // ---------- PLATFORM_ADMIN ----------
  const admin = await loginAs(browser, "sac-admin");
  const adminPage = admin.page;
  const adminToken = await pageToken(adminPage);
  const adminNav = await adminPage.locator("nav").innerText();
  await adminPage.waitForSelector("text=Sức khỏe hệ thống", { timeout: 90000 });
  const adminSidebar = await checkSidebarToggle(adminPage, "sac-admin");
  const adminProjects = await api(adminToken, "GET", "/projects");
  const adminKpi = await api(adminToken, "GET", `/projects/${pid}/kpi`);
  const adminAudit = await api(adminToken, "GET", "/audit/events");
  const adminWord = await api(adminToken, "POST", `/projects/${pid}/reports/word`);
  const adminTmbom = await api(adminToken, "POST", `/projects/${pid}/reports/tmbom`);
  const adminHealth = await api(adminToken, "GET", "/admin/health");
  check(
    "platform_admin_admin_only",
    admin.me.role === "PLATFORM_ADMIN" &&
      !adminNav.includes("Dự án") &&
      adminNav.includes("Sức khỏe hệ thống") &&
      adminSidebar.ok &&
      adminProjects.status === 403 &&
      adminKpi.status === 403 &&
      adminAudit.status === 403 &&
      adminWord.status === 403 &&
      adminTmbom.status === 403 &&
      adminHealth.status === 200 &&
      adminHealth.data.components.rls.status === "enforced",
    {
      nav: adminNav.replace(/\n/g, " | "),
      sidebar: adminSidebar,
      statuses: { projects: adminProjects.status, kpi: adminKpi.status, audit: adminAudit.status, word: adminWord.status, tmbom: adminTmbom.status, health: adminHealth.status },
    },
  );
  await adminPage.goto(BASE + "/#/admin/health");
  await adminPage.waitForTimeout(1500);
  await adminPage.evaluate(() => window.scrollTo(0, 0));
  await adminPage.waitForTimeout(300);
  await adminPage.screenshot({ path: path.join(SHOTS, "11-admin-health.png") });
  await adminPage.goto(BASE + "/#/projects");
  await adminPage.waitForSelector('[data-testid="forbidden-card"]', { timeout: 90000 });
  const adminForbidden = await adminPage.locator('[data-testid="forbidden-card"]').innerText();
  check("platform_admin_projects_forbidden_ui", adminForbidden.includes("403") && adminForbidden.includes("PLATFORM_ADMIN"), adminForbidden.replace(/\n/g, " | ").slice(0, 160));
  await closeSession(admin, "sac-admin");

  // ---------- Global zero-error assertions ----------
  check("zero_console_errors", report.consoleErrors.length === 0, report.consoleErrors.slice(0, 5));
  check("zero_page_errors", report.pageErrors.length === 0, report.pageErrors.slice(0, 5));
  check("zero_csp_violations", report.cspViolations.length === 0, report.cspViolations.slice(0, 5));
  check("zero_external_requests", report.externalRequests.length === 0, report.externalRequests.slice(0, 5));
  check("zero_failed_requests", report.failedRequests.length === 0, report.failedRequests.slice(0, 5));
  check("zero_http_error_responses", report.badResponses.length === 0, report.badResponses.slice(0, 5));
} catch (error) {
  console.error("FATAL", error);
  report.fatal = String(error?.stack || error);
  process.exitCode = 1;
} finally {
  await browser.close();
  fs.writeFileSync("/tmp/verify_3_report.json", JSON.stringify(report, null, 2));
  console.log("REPORT /tmp/verify_3_report.json");
  const failed = Object.entries(report.checks).filter(([, v]) => !v.ok).map(([k]) => k);
  console.log(
    "SUMMARY",
    JSON.stringify({
      total: Object.keys(report.checks).length,
      failed,
      consoleErrors: report.consoleErrors.length,
      csp: report.cspViolations.length,
      external: report.externalRequests.length,
      badResponses: report.badResponses.length,
    }),
  );
}
