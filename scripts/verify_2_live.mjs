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
const SHOTS = "/tmp/verify_2";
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
  await page.waitForSelector('[data-testid="theme-light"]', { timeout: 150000 });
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
  let data = null;
  try {
    data = await res.json();
  } catch {
    // no body
  }
  return { status: res.status, data };
}

async function mockReset() {
  await fetch(MOCK + "/reset", { method: "POST" });
}

async function mockLast() {
  const res = await fetch(MOCK + "/last");
  return res.json();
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

async function createProjectViaUi(page, name, aiPolicy) {
  await page.goto(BASE + "/#/projects");
  await page.getByRole("button", { name: "Tạo dự án" }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.locator('input[placeholder="VD: Payments Pilot"]').fill(name);
  if (aiPolicy) await dialog.getByLabel("AI Policy").selectOption(aiPolicy);
  await dialog.getByRole("button", { name: "Tạo dự án" }).click();
  await page.waitForURL(/#\/projects\/[0-9a-f-]+\/diagram/, { timeout: 90000 });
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
      loadingText,
    };
  });
}

const CHROME_PATH = process.env.CHROME_PATH || path.join(os.homedir(), ".cache/ms-playwright/chromium-1260/chrome-linux64/chrome");
const browser = await chromium.launch({ headless: true, executablePath: CHROME_PATH, args: ["--no-sandbox"] });
const stamp = Date.now();
const disabledName = "AI Disabled " + stamp;
const zdrName = "AI Cloud ZDR " + stamp;
const SENTINEL = "HDB_CORE_SECRET_TEAM";
const FORBIDDEN = [SENTINEL, "pay.internal.example", "svc-payment-gw", "svc-auth", "db-core", "ext-user", "https-webhook", "postgres-tls", "NODE_99"];
const VIET_RE = /[àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđĐ]/;

try {
  await mockReset();

  // ---------- Pre-login RISK_OWNER to capture subject UUID ----------
  const riskPre = await loginAs(browser, "sac-riskowner");
  const riskSub = riskPre.me.subject;
  check("risk_owner_prelogin", riskPre.me.role === "RISK_OWNER", { role: riskPre.me.role, subject: riskSub });
  await closeSession(riskPre, "sac-riskowner-pre");

  // ---------- SAC_LEAD flow ----------
  const sac = await loginAs(browser, "sac-lead");
  const sacPage = sac.page;
  const sacToken = await pageToken(sacPage);
  check("sac_login", sac.me.role === "SAC_LEAD", { role: sac.me.role, subject: sac.me.subject });
  const sacNav = await sacPage.locator("nav").innerText();
  check("sac_nav_has_ai_advisory", sacNav.includes("AI Advisory"), sacNav.replace(/\n/g, " | "));

  // --- Project 1: DISABLED (default) — Polish 1 Draw.io v0 + AI locked ---
  const pidDisabled = await createProjectViaUi(sacPage, disabledName, "DISABLED");
  step("disabled_project_created", { pidDisabled, disabledName });
  const drawioV0 = await checkDrawioV0NoSpinner(sacPage);
  check(
    "drawio_v0_no_spinner",
    drawioV0.hasEditorUi && drawioV0.visibleLoading.length === 0 && drawioV0.spinnerVisible.length === 0 && drawioV0.containerSize && drawioV0.containerSize.w > 200,
    drawioV0,
  );
  await sacPage.screenshot({ path: path.join(SHOTS, "01-drawio-v0.png") });

  await sacPage.goto(BASE + "/#/projects/" + pidDisabled + "/ai");
  await sacPage.waitForSelector('[data-testid="ai-policy-locked"]', { timeout: 90000 });
  const disabledBadge = await sacPage.getByTestId("ai-policy-badge").innerText();
  const disabledLockedText = await sacPage.getByTestId("ai-policy-locked").innerText();
  const previewBtnDisabled = await sacPage.getByTestId("ai-open-preview").isDisabled();
  check(
    "ai_disabled_ui_locked",
    disabledBadge.includes("ai_policy: DISABLED") && disabledLockedText.includes("ai_policy = DISABLED") && previewBtnDisabled,
    { disabledBadge, previewBtnDisabled },
  );
  await sacPage.screenshot({ path: path.join(SHOTS, "02-ai-disabled.png") });

  const disabledPreview = await api(sacToken, "POST", `/projects/${pidDisabled}/ai/preview`);
  const disabledAnalyze = await api(sacToken, "POST", `/projects/${pidDisabled}/ai/analyze`, { confirm_token: "x".repeat(40) });
  const disabledList = await api(sacToken, "GET", `/projects/${pidDisabled}/ai/proposals`);
  const disabledAccept = await api(sacToken, "POST", `/projects/${pidDisabled}/ai/proposals/00000000-0000-0000-0000-000000000001/accept`);
  const disabledDismiss = await api(sacToken, "POST", `/projects/${pidDisabled}/ai/proposals/00000000-0000-0000-0000-000000000001/dismiss`, { reason: "no" });
  const mockAfterDisabled = await mockLast();
  check(
    "ai_disabled_api_403",
    [disabledPreview, disabledAnalyze, disabledList, disabledAccept, disabledDismiss].every((r) => r.status === 403 && r.data?.detail?.code === "ai_policy_disabled") &&
      mockAfterDisabled.count === 0,
    { statuses: [disabledPreview.status, disabledAnalyze.status, disabledList.status, disabledAccept.status, disabledDismiss.status], mockCount: mockAfterDisabled.count },
  );

  // --- Project 2: CLOUD_ZDR ---
  const pidAi = await createProjectViaUi(sacPage, zdrName, "CLOUD_ZDR");
  step("zdr_project_created", { pidAi, zdrName });
  await sacPage.waitForSelector('[data-testid="drawio-frame"][data-ready="true"]', { timeout: 150000 });

  const assets = [
    { asset_key: "ext-user", owner_team: "Team-External", zone: "EXTERNAL", selectors: {}, exposure_flags: {} },
    { asset_key: "svc-auth", owner_team: "Team-Identity", zone: "APP", selectors: { k8s_workload: "svc-auth" }, exposure_flags: {} },
    { asset_key: "svc-payment-gw", owner_team: SENTINEL, zone: "APP", selectors: { fqdn: "pay.internal.example", k8s_workload: "pay-gw" }, exposure_flags: { is_public_ingress: true } },
    { asset_key: "db-core", owner_team: "Team-Data", zone: "DATA", selectors: { fqdn: "db.internal.example" }, exposure_flags: {} },
  ];
  for (const asset of assets) {
    const res = await api(sacToken, "POST", `/projects/${pidAi}/assets`, asset);
    if (res.status !== 201) throw new Error("asset create failed " + JSON.stringify(res));
  }
  const flows = [
    { flow_key: "ext-user->svc-payment-gw:https-webhook", crosses_trust_boundary: true, data_class: ["PII"], auth_mode: "JWT", op_type: "WRITE", has_object_id_param: true },
    { flow_key: "svc-payment-gw->db-core:postgres-tls", crosses_trust_boundary: true, data_class: ["FINANCIAL_TX"], auth_mode: "MTLS", op_type: "READ_ONLY", has_object_id_param: false },
  ];
  for (const flow of flows) {
    const res = await api(sacToken, "POST", `/projects/${pidAi}/flows`, flow);
    if (res.status !== 201) throw new Error("flow create failed " + JSON.stringify(res));
  }
  step("graph_seeded", { assets: assets.length, flows: flows.length });

  // --- Guardrail 422 live (glossary term "JWT" matches projected auth_mode) ---
  const patchGlossary = await api(sacToken, "PATCH", `/projects/${pidAi}`, { glossary_terms: ["JWT"] });
  const guardrailPreview = await api(sacToken, "POST", `/projects/${pidAi}/ai/preview`);
  const patchGlossaryBack = await api(sacToken, "PATCH", `/projects/${pidAi}`, { glossary_terms: [] });
  check(
    "ai_guardrail_422_live",
    patchGlossary.status === 200 &&
      guardrailPreview.status === 422 &&
      guardrailPreview.data?.detail?.code === "guardrail_violation" &&
      (guardrailPreview.data?.detail?.violations || []).some((v) => v.rule === "GLOSSARY_TERM") &&
      patchGlossaryBack.status === 200,
    { status: guardrailPreview.status, rules: (guardrailPreview.data?.detail?.violations || []).map((v) => v.rule) },
  );

  // --- 409 payload_changed live ---
  const previewBeforeChange = await api(sacToken, "POST", `/projects/${pidAi}/ai/preview`);
  const addWorker = await api(sacToken, "POST", `/projects/${pidAi}/assets`, {
    asset_key: "svc-worker",
    owner_team: "Team-Payment",
    zone: "APP",
    selectors: {},
    exposure_flags: {},
  });
  const analyzeStale = await api(sacToken, "POST", `/projects/${pidAi}/ai/analyze`, { confirm_token: previewBeforeChange.data.confirm_token });
  check(
    "ai_payload_changed_409_live",
    previewBeforeChange.status === 200 && addWorker.status === 201 && analyzeStale.status === 409 && analyzeStale.data?.detail?.code === "payload_changed",
    { previewStatus: previewBeforeChange.status, analyzeStatus: analyzeStale.status, code: analyzeStale.data?.detail?.code },
  );

  // --- UI: Pre-flight AI Preview drawer ---
  await sacPage.goto(BASE + "/#/projects/" + pidAi + "/ai");
  await sacPage.getByText(/Chưa có đề xuất AI nào/).waitFor({ timeout: 90000 });
  const zdrBadge = await sacPage.getByTestId("ai-policy-badge").innerText();
  check("ai_zdr_badge", zdrBadge.includes("ai_policy: CLOUD_ZDR"), zdrBadge);

  await sacPage.getByTestId("ai-open-preview").click();
  const previewDrawer = sacPage.getByRole("dialog", { name: "Pre-flight AI Preview" });
  await previewDrawer.getByTestId("ai-preview-json").waitFor({ timeout: 90000 });
  const previewJson = await previewDrawer.getByTestId("ai-preview-json").innerText();
  const previewSha = await previewDrawer.getByTestId("ai-payload-sha256").innerText();
  const guardrailText = await previewDrawer.getByTestId("ai-guardrail-result").innerText();
  const jsonClass = await previewDrawer.getByTestId("ai-preview-json").getAttribute("class");
  const overflowOpen = await sacPage.evaluate(() => document.body.style.overflow);
  const previewLeak = FORBIDDEN.filter((s) => previewJson.includes(s));
  check(
    "ai_preview_drawer_ui",
    previewJson.includes('"NODE_01"') &&
      previewJson.includes('"FLOW_01"') &&
      previewJson.includes('"schema": "sac_ai_outbound_v1"') &&
      previewLeak.length === 0 &&
      /^[0-9a-f]{64}$/.test(previewSha.trim()) &&
      guardrailText.includes("PASS") &&
      jsonClass.includes("font-mono") &&
      overflowOpen === "hidden",
    { sha: previewSha.trim().slice(0, 12) + "…", previewLeak, guardrail: guardrailText.replace(/\n/g, " | "), overflowOpen },
  );
  await sacPage.screenshot({ path: path.join(SHOTS, "03-ai-preview.png") });
  await sacPage.keyboard.press("Escape");
  await previewDrawer.waitFor({ state: "detached", timeout: 30000 });
  const overflowClosed = await sacPage.evaluate(() => document.body.style.overflow);
  check("ai_preview_drawer_esc_scroll_unlock", overflowClosed === "", { overflowClosed });

  // --- UI: Analyze ---
  await sacPage.getByTestId("ai-open-preview").click();
  await previewDrawer.getByTestId("ai-preview-json").waitFor({ timeout: 90000 });
  await sacPage.getByTestId("ai-analyze").click();
  await sacPage.getByText("Phân tích Cloud AI hoàn tất", { exact: true }).waitFor({ timeout: 90000 });
  await previewDrawer.waitFor({ state: "detached", timeout: 30000 });
  await sacPage.waitForFunction(() => document.querySelectorAll("table tbody tr").length === 4, null, { timeout: 90000 });
  const queueText = await sacPage.locator("table").innerText();
  const firstBadgeClass = await sacPage.locator("table tbody tr").first().locator("span", { hasText: "AI ADVISORY" }).first().getAttribute("class");
  check(
    "ai_analyze_ui_queue",
    queueText.includes("AI ADVISORY") &&
      queueText.includes("PENDING_REVIEW") &&
      !queueText.includes("hallucinated") &&
      !queueText.includes("NODE_99") &&
      (firstBadgeClass || "").includes("sev-vex"),
    { rows: 4, badgeClass: firstBadgeClass },
  );
  await sacPage.screenshot({ path: path.join(SHOTS, "04-ai-queue.png") });

  // --- Mock ZDR contract ---
  const mockAfterAnalyze = await mockLast();
  const lastReq = mockAfterAnalyze.last;
  const payload = lastReq?.payload || {};
  const nodeKeys = new Set(["node_id", "role_enum", "zone_enum", "exposure_flags"]);
  const flowKeys = new Set(["flow_id", "source_node", "target_node", "data_class", "auth_mode", "op_type", "has_object_id_param", "crosses_trust_boundary", "verification_states"]);
  const payloadAllowlist =
    Object.keys(payload).sort().join(",") === "flows,nodes,schema" &&
    payload.schema === "sac_ai_outbound_v1" &&
    payload.nodes.every((n) => Object.keys(n).every((k) => nodeKeys.has(k))) &&
    payload.flows.every((f) => Object.keys(f).every((k) => flowKeys.has(k)));
  const raw = lastReq?.raw_user_content || "";
  const rawLeak = FORBIDDEN.filter((s) => raw.includes(s));
  check(
    "ai_mock_zdr_contract",
    mockAfterAnalyze.count === 1 &&
      typeof lastReq.temperature === "number" &&
      lastReq.temperature <= 0.2 &&
      lastReq.model === "mock-zdr-1" &&
      lastReq.response_format?.type === "json_object" &&
      lastReq.authorization_present === true &&
      payloadAllowlist &&
      rawLeak.length === 0 &&
      !VIET_RE.test(raw),
    { count: mockAfterAnalyze.count, temperature: lastReq?.temperature, model: lastReq?.model, payloadAllowlist, rawLeak },
  );

  // --- UI: Accept first proposal -> TM-Design finding ---
  const firstRowText = await sacPage.locator("table tbody tr").first().innerText();
  const targetMatch = /(?:ASSET|FLOW) · ([^\s]+) ·/.exec(firstRowText);
  const acceptedTarget = targetMatch ? targetMatch[1] : null;
  await sacPage.locator("table tbody tr").first().getByRole("button", { name: "Accept" }).click();
  await sacPage.getByText("Đã tạo finding TM-Design", { exact: true }).waitFor({ timeout: 90000 });
  await sacPage.waitForFunction(() => document.querySelector("table tbody tr")?.innerText.includes("ACCEPTED"), null, { timeout: 90000 });
  check("ai_accept_ui", true, { acceptedTarget });

  await sacPage.goto(BASE + "/#/projects/" + pidAi + "/findings");
  await waitForDataRows(sacPage);
  const findingsTable = await sacPage.locator("table").innerText();
  const aiRow = sacPage.locator("table tbody tr", { hasText: "AI-ADVISORY" }).first();
  const aiRowCount = await sacPage.locator("table tbody tr", { hasText: "AI-ADVISORY" }).count();
  await aiRow.click();
  const findingDrawer = sacPage.getByRole("dialog");
  await findingDrawer.waitFor({ timeout: 90000 });
  const findingText = await findingDrawer.innerText();
  const fpMatch = /[0-9a-f]{64}/.exec(findingText);
  check(
    "ai_accept_creates_tm_design_finding",
    findingsTable.includes("AI-ADVISORY") &&
      aiRowCount === 1 &&
      findingText.includes("TM-Design") &&
      findingText.includes("AI-ADVISORY") &&
      Boolean(fpMatch) &&
      (!acceptedTarget || findingText.includes(acceptedTarget)),
    { aiRowCount, fingerprint: fpMatch ? fpMatch[0].slice(0, 16) + "…" : null, acceptedTarget },
  );
  await sacPage.screenshot({ path: path.join(SHOTS, "05-finding-tm-design.png") });
  await sacPage.keyboard.press("Escape");
  await findingDrawer.waitFor({ state: "detached", timeout: 30000 });

  // --- UI: Dismiss second proposal with reason ---
  await sacPage.goto(BASE + "/#/projects/" + pidAi + "/ai");
  await sacPage.waitForFunction(() => document.querySelectorAll("table tbody tr").length === 4, null, { timeout: 90000 });
  await sacPage.getByRole("button", { name: "Dismiss", exact: true }).first().click();
  const dismissModal = sacPage.getByRole("dialog", { name: "Dismiss đề xuất AI (False Positive)" });
  await dismissModal.waitFor({ timeout: 30000 });
  const confirmDisabledBefore = await dismissModal.getByTestId("ai-dismiss-confirm").isDisabled();
  await dismissModal.getByTestId("ai-dismiss-reason").fill("False positive — kiểm soát bù đã được xác minh");
  const confirmEnabledAfter = await dismissModal.getByTestId("ai-dismiss-confirm").isEnabled();
  await dismissModal.getByTestId("ai-dismiss-confirm").click();
  await sacPage.getByText("Đã Dismiss đề xuất (False Positive)", { exact: true }).waitFor({ timeout: 90000 });
  await sacPage.waitForFunction(
    () => Array.from(document.querySelectorAll("table tbody tr")).some((tr) => tr.innerText.includes("DISMISSED")),
    null,
    { timeout: 90000 },
  );
  check("ai_dismiss_ui", confirmDisabledBefore && confirmEnabledAfter, { confirmDisabledBefore, confirmEnabledAfter });
  await sacPage.screenshot({ path: path.join(SHOTS, "06-ai-queue-reviewed.png") });

  const proposalsRes = await api(sacToken, "GET", `/projects/${pidAi}/ai/proposals`);
  const proposals = proposalsRes.data || [];
  const byStatus = proposals.reduce((acc, p) => ({ ...acc, [p.status]: (acc[p.status] || 0) + 1 }), {});
  const accepted = proposals.find((p) => p.status === "ACCEPTED");
  const dismissed = proposals.find((p) => p.status === "DISMISSED");
  check(
    "ai_proposals_api_state",
    proposalsRes.status === 200 &&
      proposals.length === 4 &&
      byStatus.ACCEPTED === 1 &&
      byStatus.DISMISSED === 1 &&
      byStatus.PENDING_REVIEW === 2 &&
      Boolean(accepted?.finding_id) &&
      dismissed?.dismiss_reason === "False positive — kiểm soát bù đã được xác minh" &&
      proposals.every((p) => !/NODE_|FLOW_/.test(p.target_id)),
    { byStatus, acceptedFinding: accepted?.finding_id, dismissedReason: dismissed?.dismiss_reason },
  );

  // --- Add RISK_OWNER membership to CLOUD_ZDR project ---
  const addMember = await api(sacToken, "POST", `/projects/${pidAi}/members`, { user_subject: riskSub, role: "RISK_OWNER" });
  check("risk_owner_membership_added", addMember.status === 201, { status: addMember.status, riskSub });
  await closeSession(sac, "sac-lead");

  // ---------- RISK_OWNER: membership audit scope + AI RBAC negative ----------
  const risk = await loginAs(browser, "sac-riskowner");
  const riskPage = risk.page;
  const riskToken = await pageToken(riskPage);
  const riskNav = await riskPage.locator("nav").innerText();
  check("risk_owner_nav_no_ai", !riskNav.includes("AI Advisory"), riskNav.replace(/\n/g, " | "));

  await riskPage.goto(BASE + "/#/projects/" + pidAi + "/ai");
  await riskPage.waitForSelector('[data-testid="forbidden-card"]', { timeout: 90000 });
  const riskForbidden = await riskPage.locator('[data-testid="forbidden-card"]').innerText();
  check("risk_owner_ai_page_forbidden", riskForbidden.includes("403") && riskForbidden.includes("SAC_LEAD"), riskForbidden.replace(/\n/g, " | ").slice(0, 160));

  await riskPage.goto(BASE + "/#/audit");
  await riskPage.waitForFunction(() => document.querySelector("table")?.innerText.includes("ai.proposal_dismissed"), null, { timeout: 90000 });
  const riskAuditText = await riskPage.locator("table").innerText();
  const requiredEvents = ["ai.preview_generated", "ai.preview_rejected", "ai.analysis_completed", "ai.proposal_accepted", "ai.proposal_dismissed", "project.member_added"];
  const missingEvents = requiredEvents.filter((ev) => !riskAuditText.includes(ev));
  const showsAiProject = riskAuditText.includes(pidAi.slice(0, 12));
  const hidesDisabledProject = !riskAuditText.includes(pidDisabled.slice(0, 12));
  check("risk_owner_audit_membership_scope", missingEvents.length === 0 && showsAiProject && hidesDisabledProject, { missingEvents, showsAiProject, hidesDisabledProject });
  await riskPage.screenshot({ path: path.join(SHOTS, "07-risk-owner-audit.png") });

  const auditRes = await api(riskToken, "GET", "/audit/events?limit=300");
  const auditEvents = auditRes.data?.events || [];
  const projectEvents = auditEvents.filter((r) => r.event.project_id === pidAi);
  const aiEvents = projectEvents.filter((r) => r.event.event_type.startsWith("ai."));
  const allowedMeta = new Set([
    "payload_sha256", "node_count", "flow_count", "proposed_count", "grounded_count", "dropped_count", "duplicates_skipped",
    "model", "proposal_id", "finding_id", "target_kind", "finding_created", "violation_count", "rules",
  ]);
  const badMeta = aiEvents.filter((r) => Object.keys(r.event.metadata || {}).some((k) => !allowedMeta.has(k)));
  const auditSerialized = JSON.stringify(aiEvents);
  const auditLeak = [...FORBIDDEN, "NODE_01", "FLOW_01", "node_mapping", "flow_mapping", "Mock ZDR"].filter((s) => auditSerialized.includes(s));
  check(
    "risk_owner_audit_ai_metadata_clean",
    auditRes.status === 200 &&
      aiEvents.length >= 5 &&
      badMeta.length === 0 &&
      auditLeak.length === 0 &&
      !auditSerialized.includes('"payload"'),
    { aiEventCount: aiEvents.length, badMeta: badMeta.length, auditLeak },
  );

  const riskPreview = await api(riskToken, "POST", `/projects/${pidAi}/ai/preview`);
  const riskList = await api(riskToken, "GET", `/projects/${pidAi}/ai/proposals`);
  const riskAccept = await api(riskToken, "POST", `/projects/${pidAi}/ai/proposals/${proposals[0].proposal_id}/accept`);
  const riskDismiss = await api(riskToken, "POST", `/projects/${pidAi}/ai/proposals/${proposals[0].proposal_id}/dismiss`, { reason: "no" });
  const riskAuditDisabled = await api(riskToken, "GET", `/audit/events?project_id=${pidDisabled}`);
  check(
    "risk_owner_ai_rbac_403",
    [riskPreview, riskList, riskAccept, riskDismiss].every((r) => r.status === 403) && riskAuditDisabled.status === 403,
    { statuses: [riskPreview.status, riskList.status, riskAccept.status, riskDismiss.status, riskAuditDisabled.status] },
  );
  await closeSession(risk, "sac-riskowner");

  // ---------- DEV_INFRA: AI RBAC negative ----------
  const dev = await loginAs(browser, "dev-infra");
  const devPage = dev.page;
  const devToken = await pageToken(devPage);
  const devNav = await devPage.locator("nav").innerText();
  check("dev_infra_nav_no_ai", !devNav.includes("AI Advisory"), devNav.replace(/\n/g, " | "));
  await devPage.goto(BASE + "/#/projects/" + pidAi + "/ai");
  await devPage.waitForSelector('[data-testid="forbidden-card"]', { timeout: 90000 });
  const devForbidden = await devPage.locator('[data-testid="forbidden-card"]').innerText();
  const devPreview = await api(devToken, "POST", `/projects/${pidAi}/ai/preview`);
  const devList = await api(devToken, "GET", `/projects/${pidAi}/ai/proposals`);
  check(
    "dev_infra_ai_rbac_403",
    devForbidden.includes("403") && devPreview.status === 403 && devList.status === 403,
    { forbidden: devForbidden.replace(/\n/g, " | ").slice(0, 120), statuses: [devPreview.status, devList.status] },
  );
  await closeSession(dev, "dev-infra");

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
  fs.writeFileSync("/tmp/verify_2_report.json", JSON.stringify(report, null, 2));
  console.log("REPORT /tmp/verify_2_report.json");
  const failed = Object.entries(report.checks).filter(([, v]) => !v.ok).map(([k]) => k);
  console.log("SUMMARY", JSON.stringify({ total: Object.keys(report.checks).length, failed, consoleErrors: report.consoleErrors.length, csp: report.cspViolations.length, external: report.externalRequests.length, badResponses: report.badResponses.length }));
}

